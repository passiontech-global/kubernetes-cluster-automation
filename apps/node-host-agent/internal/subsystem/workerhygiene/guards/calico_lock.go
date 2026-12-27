// calico_lock.go — cluster-wide concurrency=1 Lease mutex, peer calico-node
// readiness gate, local cooldown + 3h sliding-window breaker, and
// UID-preconditioned pod deletion shared across all Calico self-healing paths.
package guards

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	calicoRestartLeaseNamespace   = "node-ops"
	calicoRestartLeaseName        = "node-host-agent-calico-restart-lock"
	calicoRestartLeaseDurationSec = int32(180)
	calicoRestartGraceSeconds     = int64(5)

	calicoRestartBreakerMax    = 2
	calicoRestartBreakerWindow = 3 * time.Hour
	calicoRestartBreakerFile   = "calico-restart-breaker"
	calicoBreakerFutureSkewSec = 60
)

type calicoRestartOpts struct {
	kindLabel           string
	actionCounterLabel  string
	actionReason        string
	minPodAge           time.Duration
	allowOverloadedNode bool
}

func isCalicoNodePod(p *corev1.Pod) bool {
	if p == nil {
		return false
	}
	return calicoNodePodRe.MatchString(p.Name) || p.Labels["k8s-app"] == "calico-node"
}

func (c *CalicoCheck) localNodeName(felix *corev1.Pod) string {
	if c.d != nil && c.d.Cfg.NodeName != "" {
		return c.d.Cfg.NodeName
	}
	if felix != nil && felix.Spec.NodeName != "" {
		return felix.Spec.NodeName
	}
	return ""
}

func (c *CalicoCheck) incLeaseDeferred(node string) {
	if c.d != nil && c.d.CalicoRestartLockDeferred != nil {
		c.d.CalicoRestartLockDeferred.WithLabelValues(node).Inc()
	}
}

// tryRestartCalicoPod enforces tiered NodeOverloaded gating, optional young-pod
// guard, maintenance hold, local 30m cooldown, 2-restarts/3h breaker, peer
// calico-node readiness (>= 1 Ready peer on another node), and cluster-wide
// concurrency=1 Lease CAS before deleting the vetted calico-node pod by UID.
func (c *CalicoCheck) tryRestartCalicoPod(ctx context.Context, e *wdeps.CycleEnv, felix *corev1.Pod, opts calicoRestartOpts) bool {
	now := c.d.Cfg.Seams.Host.Clock.Now()
	switch {
	case felix == nil:
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: calico-hygiene %s detected but no Running calico-node pod — skip restart", opts.kindLabel))
		return false
	case c.d.Cfg.Client == nil:
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: calico-hygiene %s pod delete skipped — kubernetes client nil", opts.kindLabel))
		return false
	case !opts.allowOverloadedNode && c.d.State.Exists(latchdefs.LatchNodeOverloaded):
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: calico-hygiene %s but node overloaded — skip pod restart", opts.kindLabel))
		return false
	case opts.minPodAge > 0 && podTooYoungForRestart(felix, now, opts.minPodAge):
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: calico-hygiene %s detected but calico-node pod young (<%dm) — skip restart",
			opts.kindLabel, int(opts.minPodAge.Minutes())))
		return false
	case c.holdEmergencyHeal(ctx, e):
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: calico-hygiene %s pod delete held — cluster maintenance in progress", opts.kindLabel))
		return false
	case !c.d.State.RateOK("last-calico-restart", c.d.Cfg.MinRestartInterval):
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: calico-hygiene %s but pod restart in cooldown — skip", opts.kindLabel))
		return false
	case len(c.loadBreakerEpochs(now)) >= calicoRestartBreakerMax:
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: calico-hygiene %s restart breaker open (%d restarts in %s) — skip",
			opts.kindLabel, calicoRestartBreakerMax, calicoRestartBreakerWindow))
		return false
	}

	myNode := c.localNodeName(felix)
	hasPeer, reason, err := c.hasHealthyPeerCalicoNode(ctx, myNode, felix)
	if err != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: calico-hygiene %s peer readiness check failed (%v) — abort restart", opts.kindLabel, err))
		return false
	}
	if !hasPeer {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: calico-hygiene %s aborted — %s", opts.kindLabel, reason))
		return false
	}

	holder := myNode
	if holder == "" {
		holder = felix.Name
	}
	acquired, deferReason, lerr := c.acquireCalicoRestartLease(ctx, holder, now)
	if lerr != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: calico-hygiene %s lease acquire failed (%v) — abort restart", opts.kindLabel, lerr))
		return false
	}
	if !acquired {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: calico-hygiene %s deferred — %s", opts.kindLabel, deferReason))
		return false
	}

	c.d.StampPodHealed(ctx, felix.Namespace, felix.Name)

	deleteOpts := kubeutil.UIDDeleteOptions(felix.UID, "")
	grace := calicoRestartGraceSeconds
	deleteOpts.GracePeriodSeconds = &grace
	if derr := c.d.Cfg.Client.CoreV1().Pods(felix.Namespace).Delete(ctx, felix.Name, deleteOpts); derr != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: calico-hygiene delete %s/%s failed: %v",
			felix.Namespace, felix.Name, derr))
		c.releaseCalicoRestartLease(ctx, holder)
		return false
	}

	// Only spend local cooldown + breaker after peer readiness, Lease CAS, AND
	// UID-preconditioned pod Delete succeed, so transient delete errors or UID
	// conflicts never burn this node's local restart budget.
	c.d.State.RateSpend("last-calico-restart")
	c.recordBreakerEpoch(now)

	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION: calico-hygiene deleted pod %s/%s - %s",
		felix.Namespace, felix.Name, opts.actionReason))

	if c.d.Actions != nil {
		c.d.Actions.WithLabelValues(wdeps.CheckCalico, opts.actionCounterLabel).Inc()
	}
	return true
}

func (c *CalicoCheck) holdEmergencyHeal(ctx context.Context, e *wdeps.CycleEnv) bool {
	if e != nil {
		return c.d.CycleHoldEmergencyHeal(ctx, e)
	}
	return c.d.HoldEmergencyHeal(ctx)
}

func (c *CalicoCheck) hasHealthyPeerCalicoNode(ctx context.Context, myNode string, localFelix *corev1.Pod) (bool, string, error) {
	if c.d.Cfg.Census != nil {
		pods, ok := c.d.Cfg.Census.Pods(ctx)
		if ok {
			for i := range pods {
				p := &pods[i]
				if p.Namespace != "kube-system" && p.Namespace != "calico-system" {
					continue
				}
				if (!calicoNodePodRe.MatchString(p.Name) && p.K8sApp != "calico-node") || p.Deleting || !p.Ready {
					continue
				}
				if localFelix != nil && p.Namespace == localFelix.Namespace && p.Name == localFelix.Name {
					continue
				}
				if p.NodeName == "" || (myNode != "" && p.NodeName == myNode) {
					continue
				}
				return true, "", nil
			}
			return false, "0 healthy peer calico-node pods ready", nil
		}
		if c.d.Cfg.Client == nil {
			return false, "", errors.New("census pods unsynced")
		}
	}
	var firstErr error
	listedOK := false
	for _, ns := range []string{"kube-system", "calico-system"} {
		list, err := c.d.Cfg.Client.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{ResourceVersion: "0"})
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		listedOK = true
		for i := range list.Items {
			p := &list.Items[i]
			if !isCalicoNodePod(p) || p.DeletionTimestamp != nil || !wdeps.PodReady(p) {
				continue
			}
			if localFelix != nil && p.Namespace == localFelix.Namespace && p.Name == localFelix.Name {
				continue
			}
			if p.Spec.NodeName == "" || (myNode != "" && p.Spec.NodeName == myNode) {
				continue
			}
			return true, "", nil
		}
	}
	if !listedOK {
		return false, "", firstErr
	}
	return false, "0 healthy peer calico-node pods ready", nil
}

func (c *CalicoCheck) acquireCalicoRestartLease(ctx context.Context, holder string, now time.Time) (bool, string, error) {
	leases := c.d.Cfg.Client.CoordinationV1().Leases(calicoRestartLeaseNamespace)
	mtNow := metav1.MicroTime{Time: now.UTC()}
	ttlSec := calicoRestartLeaseDurationSec

	cur, err := leases.Get(ctx, calicoRestartLeaseName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		want := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: calicoRestartLeaseNamespace,
				Name:      calicoRestartLeaseName,
			},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       &holder,
				LeaseDurationSeconds: &ttlSec,
				AcquireTime:          &mtNow,
				RenewTime:            &mtNow,
			},
		}
		if _, cerr := leases.Create(ctx, want, metav1.CreateOptions{}); cerr != nil {
			if apierrors.IsAlreadyExists(cerr) || apierrors.IsConflict(cerr) {
				c.incLeaseDeferred(holder)
				return false, "cluster lease creation contended", nil
			}
			return false, "", cerr
		}
		return true, "", nil
	}
	if err != nil {
		return false, "", err
	}

	curHolder := ""
	if cur.Spec.HolderIdentity != nil {
		curHolder = *cur.Spec.HolderIdentity
	}
	curTTL := ttlSec
	if cur.Spec.LeaseDurationSeconds != nil && *cur.Spec.LeaseDurationSeconds > 0 {
		curTTL = *cur.Spec.LeaseDurationSeconds
	}
	var refTime time.Time
	if cur.Spec.RenewTime != nil && !cur.Spec.RenewTime.IsZero() {
		refTime = cur.Spec.RenewTime.Time
	} else if cur.Spec.AcquireTime != nil && !cur.Spec.AcquireTime.IsZero() {
		refTime = cur.Spec.AcquireTime.Time
	}
	if curHolder != "" && curHolder != holder && !refTime.IsZero() {
		expiresAt := refTime.Add(time.Duration(curTTL) * time.Second)
		if expiresAt.After(now) {
			c.incLeaseDeferred(holder)
			return false, fmt.Sprintf("cluster lease held by %s (expires %s)", curHolder, expiresAt.UTC().Format(time.RFC3339)), nil
		}
	}

	next := cur.DeepCopy()
	if curHolder != holder {
		next.Spec.HolderIdentity = &holder
		next.Spec.AcquireTime = &mtNow
		if curHolder != "" {
			var trans int32 = 1
			if next.Spec.LeaseTransitions != nil {
				trans = *next.Spec.LeaseTransitions + 1
			}
			next.Spec.LeaseTransitions = &trans
		}
	}
	next.Spec.LeaseDurationSeconds = &ttlSec
	next.Spec.RenewTime = &mtNow

	if _, uerr := leases.Update(ctx, next, metav1.UpdateOptions{}); uerr != nil {
		if apierrors.IsConflict(uerr) {
			c.incLeaseDeferred(holder)
			return false, "cluster lease update CAS conflict", nil
		}
		return false, "", uerr
	}
	return true, "", nil
}

// releaseCalicoRestartLease best-effort clears HolderIdentity on the cluster
// restart lock when Pods().Delete fails after Lease acquisition, so other
// nodes are not blocked for the full 180s LeaseDurationSeconds TTL.
func (c *CalicoCheck) releaseCalicoRestartLease(ctx context.Context, holder string) {
	if c.d == nil || c.d.Cfg.Client == nil || holder == "" {
		return
	}
	leases := c.d.Cfg.Client.CoordinationV1().Leases(calicoRestartLeaseNamespace)
	cur, err := leases.Get(ctx, calicoRestartLeaseName, metav1.GetOptions{})
	if err != nil || cur.Spec.HolderIdentity == nil || *cur.Spec.HolderIdentity != holder {
		return
	}
	next := cur.DeepCopy()
	next.Spec.HolderIdentity = nil
	_, _ = leases.Update(ctx, next, metav1.UpdateOptions{})
}

func pruneBreakerEpochs(epochs []int64, now time.Time) []int64 {
	windowSec := int64(calicoRestartBreakerWindow.Seconds())
	nowUnix := now.Unix()
	var kept []int64
	for _, ts := range epochs {
		age := nowUnix - ts
		if age >= -calicoBreakerFutureSkewSec && age < windowSec {
			kept = append(kept, ts)
		}
	}
	slices.Sort(kept)
	return kept
}

func (c *CalicoCheck) loadBreakerEpochs(now time.Time) []int64 {
	raw := c.breakerEpochs
	if len(raw) == 0 && c.d != nil && c.d.State != nil && c.d.State.Dir != "" {
		if data, err := os.ReadFile(filepath.Join(c.d.State.Dir, calicoRestartBreakerFile)); err == nil {
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				if ts, perr := strconv.ParseInt(line, 10, 64); perr == nil {
					raw = append(raw, ts)
				}
			}
		}
	}
	kept := pruneBreakerEpochs(raw, now)
	c.breakerEpochs = kept
	return kept
}

func (c *CalicoCheck) recordBreakerEpoch(now time.Time) {
	kept := append(c.loadBreakerEpochs(now), now.Unix())
	kept = pruneBreakerEpochs(kept, now)
	c.breakerEpochs = kept
	if c.d == nil || c.d.State == nil || c.d.State.Dir == "" {
		return
	}
	var b strings.Builder
	for _, ts := range kept {
		b.WriteString(strconv.FormatInt(ts, 10))
		b.WriteByte('\n')
	}
	path := filepath.Join(c.d.State.Dir, calicoRestartBreakerFile)
	tmp := filepath.Join(c.d.State.Dir, "."+calicoRestartBreakerFile+".tmp")
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err == nil {
		_ = os.Rename(tmp, path)
	}
}
