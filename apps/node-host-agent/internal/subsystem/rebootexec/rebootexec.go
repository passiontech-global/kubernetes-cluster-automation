// rebootexec.go — P13 host-side coordinated reboot executor.
// Watches Node annotations stamped by node-automation-controller's P13
// Reboot Orchestrator, independently verifies the singleton Lease, local
// kernel boot_id, control-plane guard, maintenance hold, and persisted
// at-most-once nonce in hoststate before executing systemctl reboot.
package rebootexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// Annotation and Lease contracts shared with node-automation-controller P13.
const (
	AnnoRebootRequestNonce     = "passiontech.dev/reboot-request-nonce"
	AnnoRebootRequestBootID    = "passiontech.dev/reboot-request-boot-id"
	AnnoRebootOrchestratorLock = "passiontech.dev/reboot-orchestrator-lock"
	AnnoRebootState            = "passiontech.dev/reboot-state"
	AnnoRebootNonce            = "passiontech.dev/reboot-nonce"
	LeaseStateRebooting        = "REBOOTING"

	DefaultLeaseNamespace = "node-ops"
	DefaultLeaseName      = "node-reboot-orchestrator"

	defaultInterval    = 30 * time.Second
	defaultKubeTimeout = 10 * time.Second
)

// Config configures the P13 coordinated reboot executor.
type Config struct {
	subframe.Base
	Client         kubernetes.Interface
	Coord          *nodecoord.Coord
	NodeName       string
	Enabled        bool
	AllowCP        bool
	DryRun         bool
	LeaseNamespace string
	LeaseName      string

	// Test seams (optional; production defaults apply when nil).
	BootIDFn func() string
	RebootFn func(ctx context.Context) error
}

func (c *Config) applyDefaults() {
	if c.Interval <= 0 {
		c.Interval = defaultInterval
	}
	if c.ProcRoot == "" {
		c.ProcRoot = "/proc"
	}
	if c.HostRoot == "" {
		c.HostRoot = hostexec.DefaultHostRoot
	}
	if c.LeaseNamespace == "" {
		c.LeaseNamespace = DefaultLeaseNamespace
	}
	if c.LeaseName == "" {
		c.LeaseName = DefaultLeaseName
	}
	if c.Clock == nil {
		c.Clock = timex.NewCell(nil)
	}
	if c.HostExec == nil && c.RebootFn == nil {
		c.HostExec = hostexec.New(hostexec.Config{
			HostRoot:        c.HostRoot,
			ScrubSystemdEnv: true,
		})
	}
}

// Executor runs the P13 fail-closed reboot verification and execution loop.
type Executor struct {
	cfg      Config
	store    *hoststate.Store
	attempts *prometheus.CounterVec
}

// New constructs a rebootexec Executor and registers Prometheus counters on reg.
func New(cfg Config, reg prometheus.Registerer) (*Executor, error) {
	if cfg.Client == nil {
		return nil, errors.New("rebootexec: Config.Client is required")
	}
	if strings.TrimSpace(cfg.NodeName) == "" {
		return nil, errors.New("rebootexec: Config.NodeName is required")
	}
	cfg.applyDefaults()

	e := &Executor{
		cfg:   cfg,
		store: subframe.StoreAt(cfg.WatchdogStateDir, cfg.WatchdogLogFile, cfg.Clock, logger),
		attempts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "node_host_agent_reboot_exec_attempts_total",
			Help: "Reboot executor evaluation outcomes by result.",
		}, []string{"result"}),
	}
	if reg != nil {
		if err := reg.Register(e.attempts); err != nil {
			return nil, fmt.Errorf("rebootexec: register attempts metric: %w", err)
		}
	}
	return e, nil
}

// Name satisfies agent.Subsystem.
func (e *Executor) Name() string { return "rebootexec" }

// Run blocks until ctx is cancelled, polling on cfg.Interval.
func (e *Executor) Run(ctx context.Context) {
	if !e.cfg.Enabled {
		cycle.Idle(ctx)
		return
	}
	cycle.Every("rebootexec", e.cfg.Interval, e.Cycle).Run(ctx)
}

// Cycle executes one fail-closed reboot verification pass.
func (e *Executor) Cycle(ctx context.Context) {
	if !e.cfg.Enabled {
		return
	}
	log := logger()

	nodeCtx, nodeCancel := context.WithTimeout(ctx, defaultKubeTimeout)
	node, err := e.cfg.Client.CoreV1().Nodes().Get(nodeCtx, e.cfg.NodeName, metav1.GetOptions{})
	nodeCancel()
	if err != nil {
		if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) {
			log.Warn("rebootexec: skipping cycle — node read unavailable",
				"node", e.cfg.NodeName, "error", err)
			e.attempts.WithLabelValues("skipped").Inc()
			return
		}
		log.Warn("rebootexec: node fetch failed", "node", e.cfg.NodeName, "error", err)
		e.attempts.WithLabelValues("error").Inc()
		return
	}

	nonce := strings.TrimSpace(node.Annotations[AnnoRebootRequestNonce])
	if nonce == "" {
		return
	}
	reqBootID := strings.TrimSpace(node.Annotations[AnnoRebootRequestBootID])
	lockVal := strings.TrimSpace(node.Annotations[AnnoRebootOrchestratorLock])
	if reqBootID == "" || lockVal == "" || strings.EqualFold(lockVal, "false") {
		log.Warn("rebootexec: refusing incomplete or unlocked reboot request",
			"node", e.cfg.NodeName, "nonce", nonce, "hasBootID", reqBootID != "", "lock", lockVal)
		e.attempts.WithLabelValues("refused_incomplete").Inc()
		return
	}

	if isControlPlaneNode(node, e.cfg.HostRoot) && !e.cfg.AllowCP {
		log.Warn("rebootexec: refusing reboot on control-plane node",
			"node", e.cfg.NodeName, "nonce", nonce)
		e.attempts.WithLabelValues("refused_cp").Inc()
		return
	}

	now := e.cfg.Clock.Now()
	if e.maintenanceHeld(ctx, node, now) {
		log.Warn("rebootexec: refusing reboot — maintenance hold active",
			"node", e.cfg.NodeName, "nonce", nonce)
		e.attempts.WithLabelValues("refused_maint").Inc()
		return
	}

	localBootID := strings.TrimSpace(e.bootID())
	if localBootID == "" || reqBootID != localBootID {
		log.Warn("rebootexec: refusing reboot — boot_id mismatch",
			"node", e.cfg.NodeName, "nonce", nonce,
			"requestedBootID", reqBootID, "localBootID", localBootID)
		e.attempts.WithLabelValues("refused_boot_id").Inc()
		return
	}

	leaseCtx, leaseCancel := context.WithTimeout(ctx, defaultKubeTimeout)
	lease, err := e.cfg.Client.CoordinationV1().Leases(e.cfg.LeaseNamespace).Get(
		leaseCtx, e.cfg.LeaseName, metav1.GetOptions{})
	leaseCancel()
	if err != nil {
		if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) {
			log.Warn("rebootexec: skipping reboot — singleton Lease missing or forbidden",
				"node", e.cfg.NodeName, "nonce", nonce,
				"lease", e.cfg.LeaseNamespace+"/"+e.cfg.LeaseName, "error", err)
			e.attempts.WithLabelValues("skipped").Inc()
			return
		}
		log.Warn("rebootexec: refusing reboot — singleton Lease read failed",
			"node", e.cfg.NodeName, "nonce", nonce,
			"lease", e.cfg.LeaseNamespace+"/"+e.cfg.LeaseName, "error", err)
		e.attempts.WithLabelValues("error").Inc()
		return
	}

	holder := ""
	if lease.Spec.HolderIdentity != nil {
		holder = strings.TrimSpace(*lease.Spec.HolderIdentity)
	}
	if holder == "" || holder != e.cfg.NodeName {
		log.Warn("rebootexec: refusing reboot — Lease holder mismatch",
			"node", e.cfg.NodeName, "nonce", nonce, "holder", holder)
		e.attempts.WithLabelValues("refused_lease").Inc()
		return
	}
	if !leaseUnexpired(lease, now) {
		log.Warn("rebootexec: refusing reboot — singleton Lease expired or untimestamped",
			"node", e.cfg.NodeName, "nonce", nonce, "holder", holder)
		e.attempts.WithLabelValues("refused_lease").Inc()
		return
	}
	leaseState := strings.TrimSpace(lease.Annotations[AnnoRebootState])
	leaseNonce := strings.TrimSpace(lease.Annotations[AnnoRebootNonce])
	if leaseState != LeaseStateRebooting || leaseNonce != nonce {
		log.Warn("rebootexec: refusing reboot — Lease state/nonce mismatch",
			"node", e.cfg.NodeName, "nonce", nonce, "leaseState", leaseState, "leaseNonce", leaseNonce)
		e.attempts.WithLabelValues("refused_lease").Inc()
		return
	}

	if e.store.HasRebootNonce(nonce) {
		log.Info("rebootexec: refusing reboot — nonce already executed",
			"node", e.cfg.NodeName, "nonce", nonce)
		e.attempts.WithLabelValues("refused_nonce").Inc()
		return
	}

	if e.cfg.DryRun {
		log.Warn("[dry-run] would execute systemctl reboot",
			"node", e.cfg.NodeName, "nonce", nonce, "boot_id", localBootID)
		e.attempts.WithLabelValues("dry_run").Inc()
		return
	}

	claimed, err := e.store.ClaimRebootNonce(nonce)
	if err != nil {
		log.Error("rebootexec: refusing reboot — failed to persist nonce",
			"node", e.cfg.NodeName, "nonce", nonce, "error", err)
		e.attempts.WithLabelValues("error").Inc()
		return
	}
	if !claimed {
		log.Info("rebootexec: refusing reboot — nonce already claimed",
			"node", e.cfg.NodeName, "nonce", nonce)
		e.attempts.WithLabelValues("refused_nonce").Inc()
		return
	}

	log.Warn("rebootexec: executing coordinated host reboot via systemctl reboot",
		"node", e.cfg.NodeName, "nonce", nonce, "boot_id", localBootID)
	if err := e.reboot(ctx); err != nil {
		log.Error("rebootexec: systemctl reboot execution failed",
			"node", e.cfg.NodeName, "nonce", nonce, "error", err)
		e.attempts.WithLabelValues("error").Inc()
		return
	}
	e.attempts.WithLabelValues("executed").Inc()
}

func (e *Executor) bootID() string {
	if e.cfg.BootIDFn != nil {
		return e.cfg.BootIDFn()
	}
	return procfs.BootID(e.cfg.ProcRoot)
}

func (e *Executor) reboot(ctx context.Context) error {
	if e.cfg.RebootFn != nil {
		return e.cfg.RebootFn(ctx)
	}
	_, err := e.cfg.HostExec.Exec(ctx, hostexec.NSAll, "systemctl", "reboot")
	return err
}

func (e *Executor) maintenanceHeld(ctx context.Context, node *corev1.Node, now time.Time) bool {
	if node != nil {
		var taintKeys []string
		if len(node.Spec.Taints) > 0 {
			taintKeys = make([]string, 0, len(node.Spec.Taints))
			for _, t := range node.Spec.Taints {
				taintKeys = append(taintKeys, t.Key)
			}
		}
		if nodecond.EvaluateCoord(node.Annotations, taintKeys, now).Active {
			return true
		}
	}
	return e.cfg.Coord != nil && e.cfg.Coord.HoldLocalAction(ctx)
}

func isControlPlaneNode(node *corev1.Node, hostRoot string) bool {
	if node != nil {
		if _, cp := node.Labels["node-role.kubernetes.io/control-plane"]; cp {
			return true
		}
		if _, m := node.Labels["node-role.kubernetes.io/master"]; m {
			return true
		}
	}
	if hostRoot == "" {
		hostRoot = "/"
	}
	_, err := os.Stat(filepath.Join(hostRoot, "etc/systemd/system/k0scontroller.service"))
	return err == nil
}

func leaseUnexpired(lease *coordinationv1.Lease, now time.Time) bool {
	if lease == nil || lease.Spec.LeaseDurationSeconds == nil || *lease.Spec.LeaseDurationSeconds <= 0 {
		return false
	}
	var ref time.Time
	switch {
	case lease.Spec.RenewTime != nil && !lease.Spec.RenewTime.IsZero():
		ref = lease.Spec.RenewTime.Time
	case lease.Spec.AcquireTime != nil && !lease.Spec.AcquireTime.IsZero():
		ref = lease.Spec.AcquireTime.Time
	default:
		return false
	}
	expiry := ref.Add(time.Duration(*lease.Spec.LeaseDurationSeconds) * time.Second)
	return now.Before(expiry)
}
