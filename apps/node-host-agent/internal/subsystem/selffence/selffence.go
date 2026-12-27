// selffence.go — P15 lightweight peer-consensus self-fencing subsystem.
// Worker-only opt-in guard: exposes a mesh-bound GET /v1/api-health
// status handler and arms self-fencing only when local kube-apiserver
// reachability is lost continuously for >=90s, >=2 distinct peers confirm
// api_healthy==true (proving local minority partition rather than a control
// plane outage or total isolation), and no maintenance hold was active prior
// to partition. After a 30s grace period with a final API re-check, triggers
// an injectable self-fence seam (dry-run log-only by default).
// Control-plane nodes are strictly and unconditionally forbidden from self-fencing.
package selffence

import (
	"context"
	"crypto/subtle"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

const (
	defaultInterval        = 15 * time.Second
	defaultLossThreshold   = 90 * time.Second
	defaultGracePeriod     = 30 * time.Second
	defaultMinHealthyPeers = 2
	defaultPeerTimeout     = 5 * time.Second
	defaultProbeTimeout    = 5 * time.Second
	defaultSyncTimeout     = 4 * time.Second
	maxPeerClockSkew       = 30 * time.Second
	minPeerFreshnessWindow = 60 * time.Second
	maxPeerResponseBytes   = 64 << 10
)

// APIHealthResponse is the JSON payload returned by GET /v1/api-health.
type APIHealthResponse struct {
	Node       string `json:"node"`
	APIHealthy bool   `json:"api_healthy"`
	CheckedAt  string `json:"checked_at"`
}

// Config configures the P15 peer-consensus self-fencing subsystem.
type Config struct {
	subframe.Base
	Client          kubernetes.Interface
	KubeClientFn    func() (kubernetes.Interface, error)
	Coord           *nodecoord.Coord
	NodeName        string
	Enabled         bool
	DryRun          bool
	IsControlPlane  bool
	ListenAddr      string
	Token           string
	Peers           []string
	LossThreshold   time.Duration
	GracePeriod     time.Duration
	MinHealthyPeers int
	PeerTimeout     time.Duration
	HTTPClient      *http.Client

	// Injectable test seams (production defaults apply when nil).
	APIHealthProbe    func(ctx context.Context) bool
	IsControlPlaneFn  func(ctx context.Context) bool
	MaintenanceHoldFn func(ctx context.Context) bool
	SyncFn            func()
	FenceFn           func(ctx context.Context) error
	RebootFn          func(cmd int) error
	InNetNSFn         func(pid int, fn func() error) error
	syncTimeout       time.Duration
}

func (c *Config) applyDefaults() {
	if c.Interval <= 0 {
		c.Interval = defaultInterval
	}
	if c.LossThreshold <= 0 {
		c.LossThreshold = defaultLossThreshold
	}
	if c.GracePeriod <= 0 {
		c.GracePeriod = defaultGracePeriod
	}
	if c.MinHealthyPeers <= 0 {
		c.MinHealthyPeers = defaultMinHealthyPeers
	}
	if c.PeerTimeout <= 0 {
		c.PeerTimeout = defaultPeerTimeout
	}
	if c.ProcRoot == "" {
		c.ProcRoot = "/proc"
	}
	if c.HostRoot == "" {
		c.HostRoot = hostexec.DefaultHostRoot
	}
	if c.Clock == nil {
		c.Clock = timex.NewCell(nil)
	}
	if c.HTTPClient == nil {
		tr := httpx.PooledTransport(4, nil)
		inNetNS := c.hostNetNSRunner()
		if inNetNS != nil {
			tr.DialContext = func(dctx context.Context, network, addr string) (net.Conn, error) {
				// Disable Happy Eyeballs parallel racing so socket+connect stay
				// strictly on the OS thread locked inside InNetNS(1, ...).
				d := net.Dialer{Timeout: c.PeerTimeout, FallbackDelay: -1}
				var conn net.Conn
				err := inNetNS(1, func() error {
					var derr error
					conn, derr = d.DialContext(dctx, network, addr)
					return derr
				})
				return conn, err
			}
		}
		c.HTTPClient = &http.Client{
			Timeout:   c.PeerTimeout,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	if c.syncTimeout <= 0 {
		c.syncTimeout = defaultSyncTimeout
	}
}

// hostNetNSRunner returns the host-netns wrapper when selffence should bind
// and dial in PID 1's network namespace (e.g., containerized DaemonSet pods
// without hostNetwork: true). Returns nil when already sharing PID 1's netns
// or when running standalone.
func (c *Config) hostNetNSRunner() func(pid int, fn func() error) error {
	if c.InNetNSFn != nil {
		return c.InNetNSFn
	}
	if c.HostRoot == "" || c.HostRoot == "/" {
		return nil
	}
	same, err := netlinkx.SameNetNS(1)
	if err != nil {
		if c.HostRoot == hostexec.DefaultHostRoot {
			logger().Warn("selffence: cannot inspect host netns (/proc/1/ns/net) — ensure hostNetwork: true or hostPID+CAP_SYS_ADMIN",
				"error", err)
		}
		return nil
	}
	if same {
		return nil
	}
	return netlinkx.InNetNS
}

// ValidateMeshListenAddr ensures ListenAddr specifies an explicit host/IP and
// port and rejects wildcards ("", "0.0.0.0", "::", "[::]") so the peer-status
// endpoint only binds to the configured Nebula/mesh address.
func ValidateMeshListenAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("listen address %q must specify a port", addr)
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return fmt.Errorf("listen address %q has invalid port %q: %w", addr, port, err)
	}
	if host == "" {
		return fmt.Errorf("listen address %q must specify an explicit IP/host (wildcards rejected)", addr)
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().IsUnspecified() {
		return fmt.Errorf("listen address %q must not bind unspecified wildcard address", addr)
	}
	return nil
}

func normalizePeers(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "://") {
			s = "http://" + s
		}
		u, err := url.Parse(s)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("selffence: invalid peer URL %q", entry)
		}
		if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" {
			return nil, fmt.Errorf("selffence: peer URL %q must not contain userinfo, path, query, or fragment", entry)
		}
		u.Host = strings.ToLower(u.Host)
		u.Path = ""
		u.RawPath = ""
		norm := u.String()
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

// SelfFence implements the P15 peer-consensus self-fencing subsystem.
type SelfFence struct {
	cfg   Config
	peers []string

	clientMu sync.Mutex
	client   kubernetes.Interface

	stickyCP atomic.Bool

	stateMu                    sync.Mutex
	lastAPIHealthy             bool
	lastCheckedAt              time.Time
	unhealthySince             time.Time
	armedSince                 time.Time
	maintActiveBeforePartition bool

	apiHealthyGauge   prometheus.Gauge
	armedGauge        prometheus.Gauge
	healthyPeersGauge prometheus.Gauge
	triggers          *prometheus.CounterVec
}

// New constructs a SelfFence subsystem and registers Prometheus metrics on reg.
func New(cfg Config, reg prometheus.Registerer) (*SelfFence, error) {
	if strings.TrimSpace(cfg.NodeName) == "" {
		return nil, errors.New("selffence: Config.NodeName is required")
	}
	if cfg.ListenAddr != "" {
		if err := ValidateMeshListenAddr(cfg.ListenAddr); err != nil {
			return nil, fmt.Errorf("selffence: %w", err)
		}
	}
	peers, err := normalizePeers(cfg.Peers)
	if err != nil {
		return nil, err
	}
	cfg.applyDefaults()

	sf := &SelfFence{
		cfg:    cfg,
		peers:  peers,
		client: cfg.Client,
		apiHealthyGauge: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "node_host_agent_self_fence_api_healthy",
			Help: "1 when local kube-apiserver reachability probe succeeded; 0 otherwise.",
		}),
		armedGauge: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "node_host_agent_self_fence_armed",
			Help: "1 while self-fence grace timer is armed after minority-partition quorum.",
		}),
		healthyPeersGauge: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "node_host_agent_self_fence_healthy_peers",
			Help: "Number of distinct peers reporting api_healthy=true on the latest evaluation.",
		}),
		triggers: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "node_host_agent_self_fence_triggers_total",
			Help: "Self-fence consensus outcomes by result.",
		}, []string{"result"}),
	}
	if cfg.IsControlPlane || hasControlPlaneUnit(cfg.HostRoot) {
		sf.stickyCP.Store(true)
	}
	if reg != nil {
		for _, col := range []prometheus.Collector{
			sf.apiHealthyGauge, sf.armedGauge, sf.healthyPeersGauge, sf.triggers,
		} {
			if err := reg.Register(col); err != nil {
				return nil, fmt.Errorf("selffence: register metric: %w", err)
			}
		}
	}
	return sf, nil
}

// Name satisfies agent.Subsystem.
func (sf *SelfFence) Name() string { return "selffence" }

// Handler returns the peer-status HTTP handler serving GET /v1/api-health.
func (sf *SelfFence) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/api-health", sf.handleAPIHealth)
	return mux
}

func (sf *SelfFence) handleAPIHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if sf.cfg.Token != "" && !bearerTokenMatches(r.Header.Get("Authorization"), sf.cfg.Token) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	sf.stateMu.Lock()
	healthy := sf.lastAPIHealthy
	checkedAt := sf.lastCheckedAt
	sf.stateMu.Unlock()

	if checkedAt.IsZero() {
		healthy = sf.probeLocalAPI(r.Context())
		checkedAt = sf.cfg.Clock.Now()
		sf.stateMu.Lock()
		sf.lastAPIHealthy = healthy
		sf.lastCheckedAt = checkedAt
		sf.stateMu.Unlock()
	}

	payload, err := json.Marshal(APIHealthResponse{
		Node:       sf.cfg.NodeName,
		APIHealthy: healthy,
		CheckedAt:  checkedAt.UTC().Format(time.RFC3339),
	})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func bearerTokenMatches(authHeader, want string) bool {
	const prefix = "Bearer "
	if !strings.HasPrefix(authHeader, prefix) {
		return false
	}
	got := strings.TrimPrefix(authHeader, prefix)
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// Run serves GET /v1/api-health (when ListenAddr is set) and drives the
// peer-consensus loop until ctx is cancelled. Control-plane nodes remain
// strictly forbidden from self-fencing and idle harmlessly.
func (sf *SelfFence) Run(ctx context.Context) {
	if !sf.cfg.Enabled {
		cycle.Idle(ctx)
		return
	}
	if sf.isControlPlane(ctx) {
		logger().Error("selffence: strictly forbidden on control-plane nodes — parking idle",
			"node", sf.cfg.NodeName)
		sf.triggers.WithLabelValues("held_cp").Inc()
		cycle.Idle(ctx)
		return
	}

	var (
		srv     *httpx.Server
		srvDone <-chan error
	)
	if sf.cfg.ListenAddr != "" {
		opts := httpx.Opts{
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		var err error
		if inNetNS := sf.cfg.hostNetNSRunner(); inNetNS != nil {
			err = inNetNS(1, func() error {
				var lerr error
				srv, lerr = httpx.New(sf.cfg.ListenAddr, sf.Handler(), opts)
				return lerr
			})
		} else {
			srv, err = httpx.New(sf.cfg.ListenAddr, sf.Handler(), opts)
		}
		if err != nil {
			logger().Error("selffence: failed to bind mesh HTTP listener",
				"addr", sf.cfg.ListenAddr, "error", err)
			return
		}
		srvDone = srv.Serve()
		defer func() {
			sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer scancel()
			_ = srv.Shutdown(sctx)
		}()
	}

	loopCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		cycle.Every("selffence", sf.cfg.Interval, sf.Cycle).Run(loopCtx)
	}()

	if srvDone == nil {
		<-doneCh
		return
	}
	select {
	case <-ctx.Done():
		cancel()
		<-doneCh
	case err := <-srvDone:
		if err != nil && ctx.Err() == nil {
			logger().Error("selffence: mesh HTTP listener exited unexpectedly", "error", err)
		}
		cancel()
		<-doneCh
	}
}

// Cycle executes one peer-consensus self-fencing evaluation pass.
func (sf *SelfFence) Cycle(ctx context.Context) {
	if !sf.cfg.Enabled {
		return
	}
	log := logger()

	// Hard safety invariant: control-plane nodes NEVER self-fence.
	if sf.isControlPlaneLocal(ctx) {
		sf.disarm()
		sf.triggers.WithLabelValues("held_cp").Inc()
		log.Error("selffence: control-plane role detected — self-fencing unconditionally disabled",
			"node", sf.cfg.NodeName)
		return
	}
	if !sf.hasAPIProbe() {
		sf.disarm()
		sf.apiHealthyGauge.Set(0)
		sf.triggers.WithLabelValues("no_client").Inc()
		log.Warn("selffence: no Kubernetes client or API health probe available — refusing to arm/fence",
			"node", sf.cfg.NodeName)
		return
	}

	now := sf.cfg.Clock.Now()
	isCP, apiOK := sf.probeLocalAPIAndCheckCP(ctx)
	if isCP {
		sf.disarm()
		sf.triggers.WithLabelValues("held_cp").Inc()
		log.Error("selffence: control-plane role detected — self-fencing unconditionally disabled",
			"node", sf.cfg.NodeName)
		return
	}
	sf.recordAPIStatus(apiOK, now)
	if apiOK {
		sf.apiHealthyGauge.Set(1)
		maintNow := sf.checkMaintenanceHold(ctx, true)
		sf.stateMu.Lock()
		wasArmed := !sf.armedSince.IsZero()
		sf.unhealthySince = time.Time{}
		sf.armedSince = time.Time{}
		sf.maintActiveBeforePartition = maintNow
		sf.stateMu.Unlock()
		sf.armedGauge.Set(0)
		sf.healthyPeersGauge.Set(0)
		if wasArmed {
			sf.triggers.WithLabelValues("cancelled").Inc()
			log.Info("selffence: cancelled — local kube-apiserver reachability recovered",
				"node", sf.cfg.NodeName)
		}
		return
	}
	sf.apiHealthyGauge.Set(0)

	// Record continuous loss start.
	sf.stateMu.Lock()
	if sf.unhealthySince.IsZero() {
		sf.unhealthySince = now
	}
	unhealthySince := sf.unhealthySince
	sf.stateMu.Unlock()

	if sf.checkMaintenanceHold(ctx, false) {
		sf.disarm()
		sf.triggers.WithLabelValues("held_maint").Inc()
		log.Warn("selffence: held — local maintenance hold active prior to or during partition",
			"node", sf.cfg.NodeName)
		return
	}

	lossDur := now.Sub(unhealthySince)
	if lossDur < sf.cfg.LossThreshold {
		return
	}

	// Query peers to distinguish local minority partition from CP outage / total isolation.
	healthyPeers, respondedPeers := sf.queryPeerQuorum(ctx)
	sf.healthyPeersGauge.Set(float64(healthyPeers))
	if healthyPeers < sf.cfg.MinHealthyPeers {
		sf.disarm()
		sf.triggers.WithLabelValues("no_quorum").Inc()
		log.Warn("selffence: peer quorum not met — staying in data-plane survival mode",
			"node", sf.cfg.NodeName,
			"healthyPeers", healthyPeers,
			"respondedPeers", respondedPeers,
			"requiredPeers", sf.cfg.MinHealthyPeers,
			"lossDuration", lossDur.Round(time.Second))
		return
	}

	sf.stateMu.Lock()
	if sf.armedSince.IsZero() {
		sf.armedSince = now
		sf.stateMu.Unlock()
		sf.armedGauge.Set(1)
		log.Warn("selffence: ARMED — local API unreachable and peer quorum confirms API healthy",
			"node", sf.cfg.NodeName,
			"lossDuration", lossDur.Round(time.Second),
			"healthyPeers", healthyPeers,
			"gracePeriod", sf.cfg.GracePeriod)
		return
	}
	armedSince := sf.armedSince
	sf.stateMu.Unlock()

	graceElapsed := now.Sub(armedSince)
	if graceElapsed < sf.cfg.GracePeriod {
		return
	}

	// Bounded grace timer expired: perform final re-checks before firing.
	if sf.isControlPlaneLocal(ctx) {
		sf.disarm()
		sf.triggers.WithLabelValues("held_cp").Inc()
		log.Error("selffence: aborted pre-fire — control-plane role detected",
			"node", sf.cfg.NodeName)
		return
	}
	if sf.checkMaintenanceHold(ctx, false) {
		sf.disarm()
		sf.triggers.WithLabelValues("held_maint").Inc()
		log.Warn("selffence: aborted pre-fire — maintenance hold active",
			"node", sf.cfg.NodeName)
		return
	}
	preCP, preAPIOK := sf.probeLocalAPIAndCheckCP(ctx)
	if preCP {
		sf.disarm()
		sf.triggers.WithLabelValues("held_cp").Inc()
		log.Error("selffence: aborted pre-fire — control-plane role detected",
			"node", sf.cfg.NodeName)
		return
	}
	if preAPIOK {
		sf.recordAPIStatus(true, sf.cfg.Clock.Now())
		sf.apiHealthyGauge.Set(1)
		sf.disarm()
		sf.stateMu.Lock()
		sf.unhealthySince = time.Time{}
		sf.stateMu.Unlock()
		sf.triggers.WithLabelValues("cancelled").Inc()
		log.Info("selffence: cancelled during 30s grace — kube-apiserver reachability recovered",
			"node", sf.cfg.NodeName)
		return
	}

	if sf.cfg.DryRun {
		log.Warn("[dry-run] would trigger self-fence",
			"node", sf.cfg.NodeName,
			"lossDuration", lossDur.Round(time.Second),
			"graceElapsed", graceElapsed.Round(time.Second),
			"healthyPeers", healthyPeers)
		sf.triggers.WithLabelValues("dry_run").Inc()
		return
	}

	log.Error("selffence: EXECUTING self-fence — minority partition confirmed by peer quorum",
		"node", sf.cfg.NodeName,
		"lossDuration", lossDur.Round(time.Second),
		"graceElapsed", graceElapsed.Round(time.Second),
		"healthyPeers", healthyPeers)
	sf.syncHost()
	if err := sf.triggerFence(ctx); err != nil {
		log.Error("selffence: self-fence trigger failed",
			"node", sf.cfg.NodeName, "error", err)
		sf.triggers.WithLabelValues("error").Inc()
		return
	}
	sf.triggers.WithLabelValues("executed").Inc()
}

func (sf *SelfFence) recordAPIStatus(healthy bool, checkedAt time.Time) {
	sf.stateMu.Lock()
	sf.lastAPIHealthy = healthy
	sf.lastCheckedAt = checkedAt
	sf.stateMu.Unlock()
}

func (sf *SelfFence) disarm() {
	sf.stateMu.Lock()
	sf.armedSince = time.Time{}
	sf.stateMu.Unlock()
	sf.armedGauge.Set(0)
}

func (sf *SelfFence) kubeClient() kubernetes.Interface {
	sf.clientMu.Lock()
	cs := sf.client
	fn := sf.cfg.KubeClientFn
	sf.clientMu.Unlock()
	if cs != nil || fn == nil {
		return cs
	}
	recovered, err := fn()
	if err != nil || recovered == nil {
		return nil
	}
	sf.clientMu.Lock()
	if sf.client == nil {
		sf.client = recovered
	}
	cs = sf.client
	sf.clientMu.Unlock()
	return cs
}

func (sf *SelfFence) hasAPIProbe() bool {
	return sf.cfg.APIHealthProbe != nil || sf.kubeClient() != nil
}

func (sf *SelfFence) probeLocalAPI(ctx context.Context) bool {
	if sf.cfg.APIHealthProbe != nil {
		return sf.cfg.APIHealthProbe(ctx)
	}
	_, ok := sf.probeLocalAPIAndCheckCP(ctx)
	return ok
}

// probeLocalAPIAndCheckCP shares a single Nodes().Get per cycle for both
// control-plane label detection and API reachability when using the default
// Kubernetes client probe.
func (sf *SelfFence) probeLocalAPIAndCheckCP(ctx context.Context) (isCP, apiOK bool) {
	if sf.cfg.APIHealthProbe != nil {
		if sf.isControlPlane(ctx) {
			return true, false
		}
		return false, sf.cfg.APIHealthProbe(ctx)
	}
	cs := sf.kubeClient()
	if cs == nil {
		return false, false
	}
	pctx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
	defer cancel()
	n, err := cs.CoreV1().Nodes().Get(pctx, sf.cfg.NodeName, metav1.GetOptions{})
	if err != nil {
		var se *apierrors.StatusError
		if apierrors.IsUnauthorized(err) || apierrors.IsForbidden(err) || apierrors.IsNotFound(err) ||
			(errors.As(err, &se) && se.Status().Code >= 400 && se.Status().Code < 500 && se.Status().Code != http.StatusTooManyRequests) {
			logger().Warn("selffence: kube-apiserver responded with non-network HTTP error — treating API as reachable",
				"node", sf.cfg.NodeName, "error", err)
			return false, true
		}
		return false, false
	}
	if hasControlPlaneLabels(n) {
		sf.stickyCP.Store(true)
		return true, true
	}
	return false, true
}

func (sf *SelfFence) isControlPlaneLocal(ctx context.Context) bool {
	if sf.cfg.IsControlPlane || sf.stickyCP.Load() {
		return true
	}
	if hasControlPlaneUnit(sf.cfg.HostRoot) {
		sf.stickyCP.Store(true)
		return true
	}
	if sf.cfg.IsControlPlaneFn != nil && sf.cfg.IsControlPlaneFn(ctx) {
		sf.stickyCP.Store(true)
		return true
	}
	return false
}

func (sf *SelfFence) isControlPlane(ctx context.Context) bool {
	if sf.isControlPlaneLocal(ctx) {
		return true
	}
	if cs := sf.kubeClient(); cs != nil {
		pctx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		n, err := cs.CoreV1().Nodes().Get(pctx, sf.cfg.NodeName, metav1.GetOptions{})
		cancel()
		if err == nil && hasControlPlaneLabels(n) {
			sf.stickyCP.Store(true)
			return true
		}
	}
	return false
}

func (sf *SelfFence) checkMaintenanceHold(ctx context.Context, apiHealthy bool) bool {
	if sf.cfg.MaintenanceHoldFn != nil && sf.cfg.MaintenanceHoldFn(ctx) {
		return true
	}
	if sf.cfg.Coord != nil {
		if apiHealthy {
			_, _ = sf.cfg.Coord.Maintenance(ctx)
		}
		if sf.cfg.Coord.HoldEmergencyHeal(ctx) {
			return true
		}
	}
	if !apiHealthy {
		sf.stateMu.Lock()
		heldPrior := sf.maintActiveBeforePartition
		sf.stateMu.Unlock()
		return heldPrior
	}
	return false
}

func (sf *SelfFence) queryPeerQuorum(ctx context.Context) (healthyCount, respondedCount int) {
	if len(sf.peers) == 0 {
		return 0, 0
	}
	type peerResult struct {
		peerID     string
		responded  bool
		apiHealthy bool
	}
	results := make([]peerResult, len(sf.peers))
	var wg sync.WaitGroup
	wg.Add(len(sf.peers))
	for i, baseURL := range sf.peers {
		go func(idx int, base string) {
			defer wg.Done()
			res, ok := sf.queryOnePeer(ctx, base)
			if !ok {
				return
			}
			id := strings.TrimSpace(res.Node)
			if id == "" {
				return
			}
			results[idx] = peerResult{
				peerID:     id,
				responded:  true,
				apiHealthy: res.APIHealthy,
			}
		}(i, baseURL)
	}
	wg.Wait()

	respondedIDs := make(map[string]bool, len(results))
	healthyIDs := make(map[string]bool, len(results))
	for _, r := range results {
		if !r.responded {
			continue
		}
		if r.peerID == sf.cfg.NodeName {
			// Self never counts toward peer quorum.
			continue
		}
		respondedIDs[r.peerID] = true
		if r.apiHealthy {
			healthyIDs[r.peerID] = true
		}
	}
	return len(healthyIDs), len(respondedIDs)
}

func (sf *SelfFence) queryOnePeer(ctx context.Context, baseURL string) (APIHealthResponse, bool) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return APIHealthResponse{}, false
	}
	targetURL := base.ResolveReference(&url.URL{Path: "/v1/api-health"}).String()

	qctx, cancel := context.WithTimeout(ctx, sf.cfg.PeerTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(qctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return APIHealthResponse{}, false
	}
	if sf.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+sf.cfg.Token)
	}
	resp, err := sf.cfg.HTTPClient.Do(req)
	if err != nil {
		return APIHealthResponse{}, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return APIHealthResponse{}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPeerResponseBytes))
	if err != nil {
		return APIHealthResponse{}, false
	}
	var out APIHealthResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return APIHealthResponse{}, false
	}
	if strings.TrimSpace(out.Node) == "" {
		return APIHealthResponse{}, false
	}
	checkedAt, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(out.CheckedAt))
	if err != nil {
		return APIHealthResponse{}, false
	}
	now := sf.cfg.Clock.Now()
	maxAge := max(3*sf.cfg.Interval, minPeerFreshnessWindow)
	if now.Sub(checkedAt) > maxAge || checkedAt.Sub(now) > maxPeerClockSkew {
		return APIHealthResponse{}, false
	}
	return out, true
}

func (sf *SelfFence) syncHost() {
	fn := sf.cfg.SyncFn
	if fn == nil {
		fn = unix.Sync
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	timer := time.NewTimer(sf.cfg.syncTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		logger().Warn("selffence: syncHost timed out — proceeding to immediate reset",
			"node", sf.cfg.NodeName, "timeout", sf.cfg.syncTimeout)
	}
}

const sysrqEnableBootBit = 0x80

// enableSysRqReboot ensures kernel.sysrq permits immediate reboot ("b") by
// setting the SYSRQ_ENABLE_BOOT bit (0x80) when kernel.sysrq is neither 1
// (all functions) nor already carrying 0x80. On hardened kernels where
// kernel.sysrq defaults to 0, writing "b" to /proc/sysrq-trigger returns nil
// while silently doing nothing — enabling and verifying kernel.sysrq first
// prevents silent split-brain no-ops.
func enableSysRqReboot(sysrqCtlPath string) error {
	raw, err := os.ReadFile(sysrqCtlPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", sysrqCtlPath, err)
	}
	cur, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return fmt.Errorf("parse %s (%q): %w", sysrqCtlPath, strings.TrimSpace(string(raw)), err)
	}
	if cur == 1 || (cur&sysrqEnableBootBit) != 0 {
		return nil
	}
	want := cur | sysrqEnableBootBit
	if err := os.WriteFile(sysrqCtlPath, []byte(strconv.Itoa(want)+"\n"), 0o600); err != nil {
		return fmt.Errorf("write %s=%d: %w", sysrqCtlPath, want, err)
	}
	verifyRaw, err := os.ReadFile(sysrqCtlPath)
	if err != nil {
		return fmt.Errorf("verify %s: %w", sysrqCtlPath, err)
	}
	got, err := strconv.Atoi(strings.TrimSpace(string(verifyRaw)))
	if err != nil || (got != 1 && (got&sysrqEnableBootBit) == 0) {
		return fmt.Errorf("%s did not retain reboot bit (got %q)", sysrqCtlPath, strings.TrimSpace(string(verifyRaw)))
	}
	return nil
}

func (sf *SelfFence) triggerFence(ctx context.Context) error {
	if sf.cfg.FenceFn != nil {
		return sf.cfg.FenceFn(ctx)
	}
	sysrqCtlPath := filepath.Join(sf.cfg.ProcRoot, "sys", "kernel", "sysrq")
	sysrqTrigPath := filepath.Join(sf.cfg.ProcRoot, "sysrq-trigger")

	sysrqErr := enableSysRqReboot(sysrqCtlPath)
	if sysrqErr == nil {
		if err := os.WriteFile(sysrqTrigPath, []byte("b"), 0o200); err == nil {
			return nil
		} else {
			sysrqErr = fmt.Errorf("write %s: %w", sysrqTrigPath, err)
		}
	}
	logger().Warn("selffence: SysRq reboot unavailable — falling back to reboot(2)",
		"node", sf.cfg.NodeName, "error", sysrqErr)
	rebootFn := sf.cfg.RebootFn
	if rebootFn == nil {
		rebootFn = unix.Reboot
	}
	if rerr := rebootFn(unix.LINUX_REBOOT_CMD_RESTART); rerr != nil {
		return fmt.Errorf("sysrq (%w) and reboot(2) fallback failed: %w", sysrqErr, rerr)
	}
	return nil
}

func hasControlPlaneUnit(hostRoot string) bool {
	if hostRoot == "" {
		hostRoot = "/"
	}
	_, err := os.Stat(filepath.Join(hostRoot, "etc/systemd/system/k0scontroller.service"))
	return err == nil
}

func hasControlPlaneLabels(n *corev1.Node) bool {
	if n == nil {
		return false
	}
	if _, ok := n.Labels["node-role.kubernetes.io/control-plane"]; ok {
		return true
	}
	if _, ok := n.Labels["node-role.kubernetes.io/master"]; ok {
		return true
	}
	for _, t := range n.Spec.Taints {
		if slices.Contains([]string{
			"node-role.kubernetes.io/control-plane",
			"node-role.kubernetes.io/master",
		}, t.Key) {
			return true
		}
	}
	return false
}
