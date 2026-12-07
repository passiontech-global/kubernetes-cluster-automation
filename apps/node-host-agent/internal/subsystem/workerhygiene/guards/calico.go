// calico.go — the calico-hygiene calico-hygiene guard: orphan cali* veth
// leak detection + GC, and the felix :9099/readiness wedge detector
// with the calico-node pod restart remedy. Dormant on cilium nodes.
package guards

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	// Guard knobs: felix restart after the latch persisted this
	// many consecutive failed cycles, and the orphan-veth down-age
	// for the cali* GC.
	CalicoFelixRestartFails      = 3
	calicoRouteStallRestartFails = 2
	calicoRouteStallPodGrace     = 2 * time.Minute
	calicoRouteStallAgentMinAge  = 5 * time.Minute
	calicoVethGCMinAge           = 15 * time.Minute
	// calicoProbeTimeout is the felix readiness probe deadline (5s,
	// curl --max-time 5 parity with the other admin probes).
	calicoProbeTimeout = 5 * time.Second
)

var (
	// pod matchers — anchored like konnPodRe/dnsPodRe.
	calicoNodePodRe = regexp.MustCompile(`^calico-node-[a-z0-9]+$`) // H7 felix
)

// --- Check: calico-hygiene (calico-hygiene) ---
// The cicd cluster runs Calico, not Cilium — the cilium guard
// family above is all dormant there, while calico has its own leak
// modes: orphan cali* veth pairs left by failed CNI DELs (classic
// on high-churn CI nodes) and a wedged felix datapath whose
// :9099/readiness goes dark while the pod looks Running.
//   - Check 1 (veth leak): cali* iface count > node pod count +
//     CalicoOrphanVethThreshold for ConsecNeeded cycles →
//     state-calico-veth-leak (log-only — mass veth deletion is not
//     an unattended remedy).
//   - Check 2 (felix readiness): a Running calico-node pod whose
//     :9099/readiness fails ConsecNeeded cycles →
//     state-calico-felix-down for the NHC escalation path.
// The check is dormant everywhere cilium_host exists (cilium nodes)
// and on hosts with no cali* ifaces at all (non-calico, hub nodes).

// calicoIfaceCount counts cali* interfaces under SysClassNet; 0 when
// SysClassNet does not exist (non-Calico/absent sysfs), -1 when the
// sysfs root fails with a non-ENOENT error (inconclusive).
func calicoIfaceCount(d *wdeps.Deps) int {
	entries, err := os.ReadDir(d.Cfg.SysClassNet)
	if err != nil {
		if os.IsNotExist(err) {
			return 0
		}
		return -1
	}
	n := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "cali") {
			n++
		}
	}
	return n
}

// CalicoCheck is the calico-hygiene calico guard as a Check; it owns the
// veth-leak, felix readiness, wireguard.cali, node-IP drift, and
// silent datastore watch-stall (/32 route missing) streaks.
type CalicoCheck struct {
	d               *wdeps.Deps
	VethFails       int
	felixFails      int
	wgFails         int
	ipDriftFails    int
	routeStallFails int
}

// Name returns the check label / WD_SIG key.
func (c *CalicoCheck) Name() string { return wdeps.CheckCalico }

// Run executes one calico-hygiene round.
func (c *CalicoCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCalico) {
		return
	}
	if _, err := os.Stat(filepath.Join(c.d.Cfg.SysClassNet, "cilium_host")); err == nil {
		// Cilium node — every calico verdict belongs to the cilium
		// guard family; drop stale evidence like checkCiliumWGPeers.
		c.VethFails = 0
		c.felixFails = 0
		c.wgFails = 0
		c.ipDriftFails = 0
		c.routeStallFails = 0
		if c.d.CalicoRouteStalledPods != nil {
			c.d.CalicoRouteStalledPods.Set(0)
		}
		exitCalicoVethLeakLatch(c.d)
		c.d.State.Exit(latchdefs.LatchCalicoFelixDown, nil)
		c.d.CycleResult(wdeps.CheckCalico, "ok")
		return
	}
	cali := calicoIfaceCount(c.d)
	if cali < 0 {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: calico-hygiene read %s failed — scan inconclusive, keeping state",
			c.d.Cfg.SysClassNet))
		c.d.CycleResult(wdeps.CheckCalico, "abort")
		return
	}
	if cali == 0 {
		// No cali* veth at all — not a calico node.
		c.VethFails = 0
		c.felixFails = 0
		c.wgFails = 0
		c.ipDriftFails = 0
		c.routeStallFails = 0
		if c.d.CalicoRouteStalledPods != nil {
			c.d.CalicoRouteStalledPods.Set(0)
		}
		exitCalicoVethLeakLatch(c.d)
		c.d.State.Exit(latchdefs.LatchCalicoFelixDown, nil)
		c.d.CycleResult(wdeps.CheckCalico, "ok")
		return
	}
	if !e.APIOK {
		// Pod count is the leak baseline — an API flake makes the
		// comparison invalid. Keep streaks/latches (inconclusive).
		c.d.CycleResult(wdeps.CheckCalico, "abort")
		return
	}
	// Check 1 — orphan veth leak.
	if cali > len(e.Pods)+c.d.Cfg.Calico.OrphanVethThreshold {
		if !c.d.StreakPending(&c.VethFails, fmt.Sprintf(
			"suspect: calico-hygiene veth leak candidate cali=%d pods=%d",
			cali, len(e.Pods))) {
			if c.d.State.EnterFresh(latchdefs.LatchCalicoVethLeak,
				fmt.Sprintf("cali=%d pods=%d", cali, len(e.Pods))) {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: calico-hygiene orphan veth leak cali=%d pods=%d threshold=%d — CNI DEL cleanup is leaking veth pairs",
					cali, len(e.Pods), c.d.Cfg.Calico.OrphanVethThreshold))
			}
		}
	} else {
		c.VethFails = 0
		exitCalicoVethLeakLatch(c.d)
	}
	// Check 1b — orphan-veth GC (mesh-net-guards): while the leak latch is
	// set, reap cali* host veths that stayed DOWN (carrier 0) for
	// calicoVethGCMinAge. Live veths always answer carrier=1; a
	// leaked one from a failed CNI DEL is DOWN forever. The
	// veth-seen-<name> marker provides the 15m age — same
	// confirm-marker shape as wedged-seen-* (a veth must not be
	// deleted on a single read: an interface mid-creation can read
	// carrier 0 for a moment).
	if c.d.State.Exists(latchdefs.LatchCalicoVethLeak) {
		gcCalicoOrphanVeths(c.d, ctx, e)
	}
	// Check 2 — felix readiness, gated on a Running calico-node pod
	// on this node (no pod → nothing to probe).
	var felix *corev1.Pod
	for i := range e.Pods {
		p := &e.Pods[i]
		if (p.Namespace == "kube-system" || p.Namespace == "calico-system") &&
			calicoNodePodRe.MatchString(p.Name) &&
			p.DeletionTimestamp == nil && p.Status.Phase == corev1.PodRunning {
			felix = p
			break
		}
	}
	switch {
	case felix == nil || c.d.Cfg.Calico.FelixReadyURL == "":
		c.felixFails = 0
		c.d.State.Exit(latchdefs.LatchCalicoFelixDown, nil)
	default:
		code, err := c.d.Cfg.Seams.Probe.ProbeHTTPStatus(ctx,
			c.d.Cfg.Calico.FelixReadyURL, "", calicoProbeTimeout)
		if err == nil && code == http.StatusOK {
			c.felixFails = 0
			c.d.State.Exit(latchdefs.LatchCalicoFelixDown, nil)
			break
		}
		if c.d.StreakPending(&c.felixFails, fmt.Sprintf(
			"suspect: calico-felix-down readiness probe code=%d err=%v",
			code, err)) {
			break
		}
		c.d.State.Enter(latchdefs.LatchCalicoFelixDown,
			fmt.Sprintf("readiness_probe_fails=%d", c.felixFails))
		// mesh-net-guards: a felix datapath whose readiness stayed dark
		// across CalicoFelixRestartFails consecutive cycles is a
		// real wedge, not a flap — delete the calico-node pod so
		// the DaemonSet rebuilds it (last-calico-restart budget).
		if c.felixFails >= CalicoFelixRestartFails {
			switch {
			case c.d.Cfg.Client == nil:
				c.d.State.AppendLog(
					"suspect: calico-felix-down pod delete skipped — kubernetes client nil")
			case c.d.State.Exists(latchdefs.LatchNodeOverloaded):
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: calico-felix-down %dx but node overloaded — skip pod restart", c.felixFails))
			case c.d.CycleHoldEmergencyHeal(ctx, e):
				c.d.State.AppendLog(
					"suspect: calico-felix-down pod delete held — cluster maintenance in progress")
			case !c.d.State.RateTrySpend("last-calico-restart", c.d.Cfg.MinRestartInterval):
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: calico-felix-down %dx but pod restart in cooldown (<30m), skip", c.felixFails))
			default:
				// Budget spent atomically BEFORE the delete.
				// Preconditions{UID} closes the listing→delete race:
				// DaemonSet churn recycling the pod name between the
				// CycleEnv list and this call must 409, not kill the
				// unrelated replacement pod. The heal stamp rides
				// BEFORE the delete so attribution survives a
				// mid-call crash.
				c.d.State.AppendLog(fmt.Sprintf(
					"ACTION: calico-hygiene deleted pod %s/%s - felix readiness down %dx",
					felix.Namespace, felix.Name, c.felixFails))
				if derr := c.d.DeletePodGraceful(ctx, felix); derr != nil {
					c.d.State.AppendLog(fmt.Sprintf(
						"suspect: calico-hygiene delete %s/%s failed: %v",
						felix.Namespace, felix.Name, derr))
				} else {
					c.felixFails = 0
					c.d.Actions.WithLabelValues(wdeps.CheckCalico, "pod_delete").Inc()
				}
			}
		}
	}
	// calico-wireguard-datapath-guard wireguard.cali datapath: Calico's WireGuard backend
	// iface exists in sysfs but reads operstate=down or carrier=0
	// across consecutive cycles — the encrypted datapath is dead
	// while every pod still looks Running (same invisible-wedge
	// class as the felix readiness probe). Diagnose via streak,
	// then rebuild calico-node under the same cooldown/overload
	// gates as the felix remedy.
	c.checkWireguardCali(ctx, felix)
	c.checkCalicoNodeIPDrift(ctx, felix)
	c.checkCalicoRouteStall(ctx, e, felix)
	c.d.CycleResult(wdeps.CheckCalico, "ok")
}

// checkCalicoRouteStall detects a silent Calico Felix K8s-datastore watch
// freeze: pods on this node have assigned PodIPs and existed past
// calicoRouteStallPodGrace (2m), yet their /32 dev cali* host route is
// absent from the kernel main routing table. After 2 consecutive failing
// sweeps (outside maintenance and subject to last-calico-restart cooldown
// and young calico-node guard), deletes the local calico-node pod so
// Kubernetes rebuilds Felix and restores all pending /32 routes.
func (c *CalicoCheck) checkCalicoRouteStall(ctx context.Context, e *wdeps.CycleEnv, felix *corev1.Pod) {
	now := c.d.Cfg.Seams.Host.Clock.Now()
	type routeCandidate struct {
		podKey string
		ip     string
	}
	var candidates []routeCandidate
	for i := range e.Pods {
		p := &e.Pods[i]
		if p.Spec.HostNetwork || p.DeletionTimestamp != nil ||
			p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed ||
			p.Status.PodIP == "" || podSandboxConditionFalse(p) {
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(p.Status.PodIP))
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		since := podRouteBaselineTime(p)
		if since.IsZero() || now.Sub(since) < calicoRouteStallPodGrace {
			continue
		}
		candidates = append(candidates, routeCandidate{
			podKey: p.Namespace + "/" + p.Name,
			ip:     ip4.String(),
		})
	}
	if len(candidates) == 0 {
		c.routeStallFails = 0
		if c.d.CalicoRouteStalledPods != nil {
			c.d.CalicoRouteStalledPods.Set(0)
		}
		return
	}
	if c.d.Cfg.Seams.Host.CalicoHostRoutesFn == nil {
		return
	}
	routes, err := c.d.Cfg.Seams.Host.CalicoHostRoutesFn(1)
	if err != nil {
		// Inconclusive route read — preserve streak.
		return
	}
	var missing []string
	for _, cand := range candidates {
		if ifName := routes[cand.ip]; !strings.HasPrefix(ifName, "cali") {
			missing = append(missing, cand.podKey+"="+cand.ip)
		}
	}
	if c.d.CalicoRouteStalledPods != nil {
		c.d.CalicoRouteStalledPods.Set(float64(len(missing)))
	}
	if len(missing) == 0 {
		c.routeStallFails = 0
		return
	}
	need := max(calicoRouteStallRestartFails, c.d.Cfg.ConsecNeeded)
	sample := strings.Join(missing[:min(3, len(missing))], ",")
	if subframe.Pending(need, &c.routeStallFails, fmt.Sprintf(
		"suspect: calico-hygiene missing /32 cali* host route(s) (count=%d sample=%s)",
		len(missing), sample), c.d.State.AppendLog) {
		return
	}
	switch {
	case felix == nil:
		c.d.State.AppendLog(
			"suspect: calico-hygiene route-stall detected but no Running calico-node pod — skip restart")
	case c.d.Cfg.Client == nil:
		c.d.State.AppendLog(
			"suspect: calico-hygiene route-stall pod delete skipped — kubernetes client nil")
	case podTooYoungForRestart(felix, now, calicoRouteStallAgentMinAge):
		c.d.State.AppendLog(
			"suspect: calico-hygiene route-stall detected but calico-node pod young (<5m) — skip restart")
	case c.d.CycleHoldEmergencyHeal(ctx, e):
		c.d.State.AppendLog(
			"suspect: calico-hygiene route-stall pod delete held — cluster maintenance in progress")
	case !c.d.State.RateTrySpend("last-calico-restart", c.d.Cfg.MinRestartInterval):
		c.d.State.AppendLog(
			"suspect: calico-hygiene route-stall but pod restart in cooldown — skip")
	default:
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: calico-hygiene deleted pod %s/%s - missing /32 cali* host routes (%d pod(s), sample=%s)",
			felix.Namespace, felix.Name, len(missing), sample))
		if derr := c.d.DeletePodGraceful(ctx, felix); derr != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: calico-hygiene delete %s/%s failed: %v",
				felix.Namespace, felix.Name, derr))
		} else {
			c.routeStallFails = 0
			c.d.Actions.WithLabelValues(wdeps.CheckCalico, "route_stall_pod_delete").Inc()
		}
	}
}

func podSandboxConditionFalse(p *corev1.Pod) bool {
	for _, cond := range p.Status.Conditions {
		if cond.Type == corev1.PodReadyToStartContainers && cond.Status == corev1.ConditionFalse {
			return true
		}
	}
	return false
}

func podRouteBaselineTime(p *corev1.Pod) time.Time {
	for _, cond := range p.Status.Conditions {
		if cond.Type == corev1.PodReadyToStartContainers && cond.Status == corev1.ConditionTrue && !cond.LastTransitionTime.IsZero() {
			return cond.LastTransitionTime.Time
		}
	}
	if p.Status.StartTime != nil && !p.Status.StartTime.IsZero() {
		return p.Status.StartTime.Time
	}
	return p.CreationTimestamp.Time
}

func podTooYoungForRestart(p *corev1.Pod, now time.Time, minAge time.Duration) bool {
	var start time.Time
	if p.Status.StartTime != nil && !p.Status.StartTime.IsZero() {
		start = p.Status.StartTime.Time
	} else {
		start = p.CreationTimestamp.Time
	}
	return !start.IsZero() && now.Sub(start) < minAge
}

// checkCalicoNodeIPDrift detects when calico-node auto-detected the wrong
// interface (e.g. neb1 overlay 172.29.0.x with MTU 1300 instead of the
// node's declared Kubernetes InternalIP — 2026-11-27 cicd incident):
// node.Annotations["projectcalico.org/IPv4Address"] host IP != Node InternalIP
// across ConsecNeeded cycles bounces the calico-node pod under the shared
// last-calico-restart budget.
func (c *CalicoCheck) checkCalicoNodeIPDrift(ctx context.Context, felix *corev1.Pod) {
	if felix == nil || c.d.Cfg.Client == nil || c.d.Cfg.NodeName == "" {
		c.ipDriftFails = 0
		return
	}
	node, err := c.d.Cfg.Client.CoreV1().Nodes().Get(ctx, c.d.Cfg.NodeName, metav1.GetOptions{ResourceVersion: "0"})
	if err != nil {
		// Transient API failure — inconclusive, keep streak.
		return
	}
	var internalIP string
	for _, addr := range node.Status.Addresses {
		if addr.Type == corev1.NodeInternalIP && addr.Address != "" {
			internalIP = addr.Address
			break
		}
	}
	calicoIP, _, _ := strings.Cut(strings.TrimSpace(node.Annotations["projectcalico.org/IPv4Address"]), "/")
	if internalIP == "" || calicoIP == "" || calicoIP == internalIP {
		c.ipDriftFails = 0
		return
	}
	if c.d.StreakPending(&c.ipDriftFails, fmt.Sprintf(
		"suspect: calico-hygiene IPv4Address=%s != node InternalIP=%s",
		calicoIP, internalIP)) {
		return
	}
	switch {
	case c.d.HoldEmergencyHeal(ctx):
		c.d.State.AppendLog(
			"suspect: calico-hygiene ip-drift pod delete held — cluster maintenance in progress")
	case c.d.State.Exists(latchdefs.LatchNodeOverloaded):
		c.d.State.AppendLog(
			"suspect: calico-hygiene ip-drift but node overloaded — skip pod restart")
	case !c.d.State.RateTrySpend("last-calico-restart", c.d.Cfg.MinRestartInterval):
		c.d.State.AppendLog(
			"suspect: calico-hygiene ip-drift but pod restart in cooldown (<30m), skip")
	default:
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: calico-hygiene deleted pod %s/%s - projectcalico.org/IPv4Address=%s != InternalIP=%s",
			felix.Namespace, felix.Name, calicoIP, internalIP))
		if derr := c.d.DeletePodGraceful(ctx, felix); derr != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: calico-hygiene delete %s/%s failed: %v",
				felix.Namespace, felix.Name, derr))
		} else {
			c.d.Actions.WithLabelValues(wdeps.CheckCalico, "ip_drift_pod_delete").Inc()
			c.ipDriftFails = 0
		}
	}
}

// checkWireguardCali is the calico-wireguard-datapath-guard WireGuard-backend wedge
// detector. wireguard.cali only exists on Calico nodes running the
// WireGuard datapath — its absence is not a fault. A present iface
// reporting down/no-carrier for ConsecNeeded consecutive cycles
// gets the same pod-rebuild remedy as a felix readiness wedge.
func (c *CalicoCheck) checkWireguardCali(ctx context.Context, felix *corev1.Pod) {
	wgDir := filepath.Join(c.d.Cfg.SysClassNet, "wireguard.cali")
	if _, err := os.Stat(wgDir); err != nil {
		if !os.IsNotExist(err) {
			return
		}
		c.wgFails = 0
		return
	}
	down := false
	readable := false
	if b, err := os.ReadFile(filepath.Join(wgDir, "operstate")); err == nil {
		readable = true
		if strings.TrimSpace(string(b)) == "down" {
			down = true
		}
	}
	if b, err := os.ReadFile(filepath.Join(wgDir, "carrier")); err == nil {
		readable = true
		if strings.TrimSpace(string(b)) == "0" {
			down = true
		}
	}
	if !readable {
		// Neither file readable — inconclusive, keep the streak.
		return
	}
	if !down {
		c.wgFails = 0
		return
	}
	if c.d.StreakPending(&c.wgFails,
		"suspect: calico-hygiene wireguard.cali down/no-carrier") {
		return
	}
	if felix == nil {
		c.d.State.AppendLog(
			"suspect: calico-hygiene wireguard.cali down but no Running calico-node pod — skip restart")
		return
	}
	switch {
	case c.d.Cfg.Client == nil:
		c.d.State.AppendLog(
			"suspect: calico-hygiene wireguard.cali pod delete skipped — kubernetes client nil")
	case c.d.HoldEmergencyHeal(ctx):
		c.d.State.AppendLog(
			"suspect: calico-hygiene wireguard.cali pod delete held — cluster maintenance in progress")
	case c.d.State.Exists(latchdefs.LatchNodeOverloaded):
		c.d.State.AppendLog(
			"suspect: calico-hygiene wireguard.cali down but node overloaded — skip pod restart")
	case !c.d.State.RateTrySpend("last-calico-restart", c.d.Cfg.MinRestartInterval):
		c.d.State.AppendLog(
			"suspect: calico-hygiene wireguard.cali down but pod restart in cooldown (<30m), skip")
	default:
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: calico-hygiene deleted pod %s/%s - wireguard.cali down/no-carrier",
			felix.Namespace, felix.Name))
		if derr := c.d.DeletePodGraceful(ctx, felix); derr != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: calico-hygiene delete %s/%s failed: %v",
				felix.Namespace, felix.Name, derr))
		} else {
			c.wgFails = 0
			c.d.Actions.WithLabelValues(wdeps.CheckCalico, "pod_delete").Inc()
		}
	}
}

// gcCalicoOrphanVeths reaps cali* host veths that have been DOWN
// (carrier 0) for calicoVethGCMinAge — the orphans a failed CNI
// DEL leaks: they still carry iptables routes and keep the leak
// count climbing even after the latch fired. Confirmation goes
// through a veth-seen-<name> marker in the state dir (the
// wedged-seen-* pattern — a single down read is not enough: an
// iface mid-creation reads carrier 0 briefly). Markers for ifaces
// that vanished or came back up are pruned.
func gcCalicoOrphanVeths(d *wdeps.Deps, ctx context.Context, env *wdeps.CycleEnv) {
	entries, err := os.ReadDir(d.Cfg.SysClassNet)
	if err != nil {
		return
	}
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasPrefix(name, "cali") {
			continue
		}
		carrier, err := os.ReadFile(filepath.Join(d.Cfg.SysClassNet, name, "carrier"))
		if err != nil {
			continue // racing an iface add/remove — neither up nor down
		}
		if strings.TrimSpace(string(carrier)) != "0" {
			// Live veth — a stale marker from an earlier leak
			// episode must not carry into this one. ClearBudget
			// also drops the lastSpent RAM mirror a bare
			// os.Remove would leave behind.
			d.State.ClearBudget("veth-seen-" + name)
			continue
		}
		firstSeen, confirmed := d.State.ConfirmMarker("veth-seen-"+name, calicoVethGCMinAge)
		if firstSeen {
			d.State.AppendLog(fmt.Sprintf(
				"calico-hygiene: orphan veth candidate %s - carrier down, confirm in %dm",
				name, int(calicoVethGCMinAge.Minutes())))
			continue
		}
		if !confirmed {
			continue
		}
		if d.Cfg.Seams.Host.LinkDelFn == nil {
			d.State.AppendLog(fmt.Sprintf(
				"suspect: calico-hygiene orphan veth %s down >%dm but no link-delete client — skip delete",
				name, int(calicoVethGCMinAge.Minutes())))
			continue
		}
		if d.CycleHoldLocalAction(ctx, env) {
			d.State.AppendLog("cleanup: calico-hygiene orphan veth delete held — cluster maintenance in progress")
			break
		}
		// netlinkx.LinkDel replaces the old `ip link delete` systemd
		// exec — same host-netns target (pid 1), no fork per delete.
		if derr := d.Cfg.Seams.Host.LinkDelFn(name); derr != nil {
			d.State.AppendLog(fmt.Sprintf(
				"suspect: calico-hygiene ip link delete %s failed: %v",
				name, derr))
			continue
		}
		d.State.ClearBudget("veth-seen-" + name)
		d.State.AppendLog(fmt.Sprintf(
			"ACTION: calico-hygiene deleted orphan veth %s - carrier down >%dm (CNI DEL leak)",
			name, int(calicoVethGCMinAge.Minutes())))
		d.Actions.WithLabelValues(wdeps.CheckCalico, "veth_delete").Inc()
	}
	// Prune markers for ifaces that no longer exist.
	d.State.PruneMarkers("veth-seen-", func(name string) bool {
		_, err := os.Stat(filepath.Join(d.Cfg.SysClassNet, name))
		return err == nil || !os.IsNotExist(err)
	})
}

func exitCalicoVethLeakLatch(d *wdeps.Deps) {
	d.State.Exit(latchdefs.LatchCalicoVethLeak, nil)
	d.State.PruneMarkers("veth-seen-", func(string) bool { return false })
}
