// cilium_ipcache.go — W17-P1-5 L1 Cilium BPF ipcache eviction detector:
// verifies ClusterCensus.HasSynced() first (fail-closed if unsynced), then
// cross-checks local Ready non-hostNetwork pod IPs from ClusterCensus against
// `cilium-dbg bpf ipcache list` across >=2 consecutive cycles.
//
// Observe + escalate (Warning Event + action counter) by default; strictly
// opt-in single-node cilium-agent bounce behind NODE_HOST_AGENT_CILIUM_IPCACHE_RECOVER_ENABLED
// (default false), 15% fleet cap (<15% of Cilium nodes), sole-VIP veto,
// CycleHoldLocalAction, and shared last-cilium-restart 30m cooldown.
package cilium

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	ipcacheConsecNeeded   = 2
	ipcacheMinPodReadyAge = 30 * time.Second
	ipcacheProbeInterval  = 10 * time.Minute
	ipcacheEventCooldown  = 30 * time.Minute
	ipcacheSuspectCadence = 15 * time.Minute
	ipcacheEventBudget    = "last-cilium-ipcache-event"
	ipcacheEventReason    = "CiliumIPCacheEviction"
	ipcacheMaxFleetPct    = 15
	ciliumL2LeasePrefix   = "cilium-l2announce-"
)

// CiliumIPCacheCheck detects local Ready pod IPs missing from Cilium's
// BPF ipcache map across consecutive cycles.
type CiliumIPCacheCheck struct {
	d           *wdeps.Deps
	seq         atomic.Uint64
	streaks     map[netip.Addr]int
	lastProbeAt time.Time
}

// Name returns the check label / WD_SIG key.
func (c *CiliumIPCacheCheck) Name() string { return wdeps.CheckCiliumIPCache }

// Run executes one cilium-ipcache check cycle.
func (c *CiliumIPCacheCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCiliumIPCache) {
		return
	}
	if ctx.Err() != nil {
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "abort")
		return
	}
	// Fail closed FIRST if ClusterCensus is nil or has not completed initial sync.
	if c.d.Cfg.Census == nil || !c.d.Cfg.Census.HasSynced() {
		c.d.State.SuspectLog(wdeps.CheckCiliumIPCache+"-unsynced",
			"suspect: cilium-ipcache ClusterCensus unsynced — failing closed",
			ipcacheSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "abort")
		return
	}

	tasks, reachable := ciliumAgentTasks(c.d, e)
	if !reachable {
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "abort")
		return
	}
	if len(tasks) == 0 {
		clear(c.streaks)
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "ok")
		return
	}

	pods, ok := c.d.Cfg.Census.Pods(ctx)
	if !ok {
		c.d.State.SuspectLog(wdeps.CheckCiliumIPCache+"-pods-unavailable",
			"suspect: cilium-ipcache ClusterCensus Pods unavailable — failing closed",
			ipcacheSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "abort")
		return
	}

	now := c.d.Cfg.Seams.Host.Clock.Now()
	// Avoid 2m `k0s ctr tasks exec` fork spam on healthy nodes: run on a 10m
	// cadence when idle (no active missing-IP streak), and probe immediately on
	// consecutive cycles once a suspect streak is open so confirmation stays fast.
	if !c.lastProbeAt.IsZero() && len(c.streaks) == 0 &&
		now.Sub(c.lastProbeAt) >= 0 && now.Sub(c.lastProbeAt) < ipcacheProbeInterval {
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "ok")
		return
	}
	localIPs := localReadyPodIPs(pods, c.d.Cfg.NodeName, now)
	if len(localIPs) == 0 {
		clear(c.streaks)
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "ok")
		return
	}

	containerID := resolveCiliumContainerID(e, c.d.Cfg.NodeName, tasks)
	if containerID == "" {
		c.d.State.SuspectLog(wdeps.CheckCiliumIPCache+"-nocontainer",
			"suspect: cilium-ipcache failed closed — running cilium-agent containerID not found",
			ipcacheSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "abort")
		return
	}
	if c.d.Cfg.Seams.Ctr.ExecOut == nil {
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "abort")
		return
	}

	execID := fmt.Sprintf("nha-ipcache-%d-%d", now.UnixNano(), c.seq.Add(1))
	out, err := c.d.Cfg.Seams.Ctr.ExecOut(ctx, c.d.Cfg.Seams.Ctr.CtrCLIArgv(
		"tasks", "exec", "--exec-id", execID, containerID,
		"cilium-dbg", "bpf", "ipcache", "list")...)
	if err != nil {
		c.d.State.SuspectLog(wdeps.CheckCiliumIPCache+"-exec-err",
			fmt.Sprintf("suspect: cilium-ipcache exec failed: %v", err),
			ipcacheSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "abort")
		return
	}

	ipcacheEntries, parsedOK := ParseCiliumIPCacheList(out)
	if !parsedOK {
		c.d.State.SuspectLog(wdeps.CheckCiliumIPCache+"-parse-err",
			"suspect: cilium-ipcache unparseable `cilium-dbg bpf ipcache list` output — failing closed",
			ipcacheSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "abort")
		return
	}
	c.lastProbeAt = now

	if c.streaks == nil {
		c.streaks = make(map[netip.Addr]int)
	}
	missingNow := make(map[netip.Addr]bool)
	var confirmed []netip.Addr
	for _, ip := range localIPs {
		if id, exists := ipcacheEntries[ip]; exists && id > 0 {
			continue
		}
		missingNow[ip] = true
		c.streaks[ip]++
		if c.streaks[ip] >= ipcacheConsecNeeded {
			confirmed = append(confirmed, ip)
		}
	}
	for ip := range c.streaks {
		if !missingNow[ip] {
			delete(c.streaks, ip)
		}
	}

	if len(missingNow) == 0 {
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "ok")
		return
	}
	if len(confirmed) == 0 {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: cilium-ipcache missing %d local Ready pod IP(s) (1/%d)",
			len(missingNow), ipcacheConsecNeeded))
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "ok")
		return
	}

	ipStrs := make([]string, len(confirmed))
	for i, ip := range confirmed {
		ipStrs[i] = ip.String()
	}
	slices.Sort(ipStrs)
	msg := fmt.Sprintf("Cilium BPF ipcache missing %d local Ready pod IP(s) across >=%d cycles: %s",
		len(confirmed), ipcacheConsecNeeded, strings.Join(ipStrs, ","))

	c.d.Actions.WithLabelValues(wdeps.CheckCiliumIPCache, "detect").Inc()
	c.d.State.SuspectLog(wdeps.CheckCiliumIPCache+"-evicted", "suspect: "+msg, ipcacheSuspectCadence)

	if c.d.Cfg.Client != nil && c.d.State.RateTrySpend(ipcacheEventBudget, ipcacheEventCooldown) {
		_ = c.d.EmitCheckEvent(ctx, wdeps.CheckEvent{
			Name:      fmt.Sprintf("%s.cilium-ipcache.%x", c.d.Cfg.NodeName, now.UnixNano()),
			Namespace: c.d.Cfg.Host.EventNamespace,
			Reason:    ipcacheEventReason,
			Note:      msg,
			When:      now,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Node",
				Name:       c.d.Cfg.NodeName,
			},
			Owner: "node " + c.d.Cfg.NodeName,
		})
	}

	if !c.d.Cfg.Cilium.IPCacheRecoverEnabled {
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "ok")
		return
	}

	// Opt-in single-node cilium-agent bounce behind CycleHoldLocalAction +
	// APIOK + 15% fleet cap + sole-VIP veto + shared 30m restart budget.
	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.SuspectLog(wdeps.CheckCiliumIPCache+"-hold",
			"suspect: cilium-ipcache bounce held — cluster maintenance in progress",
			ipcacheSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "ok")
		return
	}
	if e == nil || !e.APIOK {
		c.d.State.SuspectLog(wdeps.CheckCiliumIPCache+"-api",
			"suspect: cilium-ipcache bounce skipped — API unhealthy",
			ipcacheSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "ok")
		return
	}

	if vetoed, reason := c.vetoBounce(ctx, pods, now); vetoed {
		c.d.State.SuspectLog(wdeps.CheckCiliumIPCache+"-veto",
			"VETO: cilium-ipcache single-node bounce skipped: "+reason,
			ipcacheSuspectCadence)
		c.d.Actions.WithLabelValues(wdeps.CheckCiliumIPCache, "veto").Inc()
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "ok")
		return
	}

	if !c.d.State.RateTrySpend("last-cilium-restart", c.d.Cfg.MinRestartInterval) {
		c.d.State.SuspectLog(wdeps.CheckCiliumIPCache+"-cooldown",
			"suspect: cilium-ipcache bounce skipped — agent restart cooldown (<30m)",
			ipcacheSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumIPCache, "ok")
		return
	}

	c.d.StampLocalRemediation(ctx)
	if killCiliumAgent(c.d, tasks) {
		c.d.State.AppendLog(fmt.Sprintf(
			latchdefs.ActionCiliumAgentKill+" container - cilium-ipcache missing local Ready pod IP(s) (%s)",
			strings.Join(ipStrs, ",")))
		c.d.Actions.WithLabelValues(wdeps.CheckCiliumIPCache, "agent_kill").Inc()
		clear(c.streaks)
		restartEnvoyAfterAgentKill(c.d, e, wdeps.CheckCiliumIPCache, "cilium-agent restarted for ipcache eviction")
	}
	c.d.CycleResult(wdeps.CheckCiliumIPCache, "ok")
}

func (c *CiliumIPCacheCheck) vetoBounce(ctx context.Context, pods []kubeutil.CensusPod, now time.Time) (bool, string) {
	ciliumNodes := map[string]bool{}
	healthyNodes := map[string]bool{}
	for i := range pods {
		p := &pods[i]
		if p.NodeName == "" {
			continue
		}
		isAgent := p.K8sApp == "cilium" || ((p.Namespace == "kube-system" || p.Namespace == "cilium") && strings.HasPrefix(p.Name, "cilium-") && !strings.HasPrefix(p.Name, "cilium-operator-") && !strings.HasPrefix(p.Name, "cilium-envoy-"))
		if !isAgent {
			continue
		}
		ciliumNodes[p.NodeName] = true
		if !p.Deleting && p.Phase == corev1.PodRunning && p.Ready {
			healthyNodes[p.NodeName] = true
		}
	}
	totalCiliumNodes := len(ciliumNodes)
	unhealthyOtherNodes := 0
	for node := range ciliumNodes {
		if node != c.d.Cfg.NodeName && !healthyNodes[node] {
			unhealthyOtherNodes++
		}
	}
	maxAllowed := max(1, (totalCiliumNodes*ipcacheMaxFleetPct)/100)
	if totalCiliumNodes == 0 || unhealthyOtherNodes+1 > maxAllowed {
		return true, fmt.Sprintf("exceeds fleet blast-radius cap (unhealthyOther=%d totalCiliumNodes=%d maxAllowed=%d)", unhealthyOtherNodes, totalCiliumNodes, maxAllowed)
	}

	if c.d.Cfg.Client == nil {
		return true, "no kubernetes client for sole-VIP check (fail closed)"
	}
	leases, err := c.d.Cfg.Client.CoordinationV1().Leases("kube-system").List(ctx, metav1.ListOptions{})
	if err != nil {
		return true, fmt.Sprintf("l2 lease list failed (fail closed): %v", err)
	}
	for i := range leases.Items {
		l := &leases.Items[i]
		if l.DeletionTimestamp != nil || !strings.HasPrefix(l.Name, ciliumL2LeasePrefix) {
			continue
		}
		if l.Spec.HolderIdentity == nil || *l.Spec.HolderIdentity != c.d.Cfg.NodeName {
			continue
		}
		if l.Spec.RenewTime != nil && l.Spec.LeaseDurationSeconds != nil && *l.Spec.LeaseDurationSeconds > 0 {
			exp := l.Spec.RenewTime.Add(time.Duration(*l.Spec.LeaseDurationSeconds) * time.Second)
			if now.After(exp) {
				continue
			}
		}
		return true, "node holds sole active Cilium L2 VIP lease " + l.Name
	}
	return false, ""
}

func localReadyPodIPs(pods []kubeutil.CensusPod, nodeName string, now time.Time) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	addIP := func(raw string) {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() {
			return
		}
		addr = addr.Unmap()
		if !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	for i := range pods {
		p := &pods[i]
		if p.Deleting || p.HostNetwork || p.Phase != corev1.PodRunning || !p.Ready {
			continue
		}
		if nodeName != "" && p.NodeName != nodeName {
			continue
		}
		if !p.ReadySince.IsZero() && now.Sub(p.ReadySince) < ipcacheMinPodReadyAge {
			continue
		}
		if p.PodIP != "" {
			addIP(p.PodIP)
		}
		for _, ip := range p.PodIPs {
			addIP(ip)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

func resolveCiliumContainerID(e *wdeps.CycleEnv, nodeName string, tasks []wdeps.CtrTask) string {
	if e != nil {
		if id := findCiliumAgentContainerID(e.Pods, nodeName); id != "" {
			return id
		}
	}
	for _, t := range tasks {
		if t.Live && validContainerIDRe.MatchString(t.ID) {
			return t.ID
		}
	}
	return ""
}

// ParseCiliumIPCacheList parses `cilium-dbg bpf ipcache list` table output into
// a map of host-prefix IP (/32 or /128) -> security identity. ok=false when no
// valid header or prefix entry is recognized (fail closed on garbage output).
func ParseCiliumIPCacheList(out string) (map[netip.Addr]int64, bool) {
	entries := make(map[netip.Addr]int64)
	sawStructure := false
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		upper0 := strings.ToUpper(fields[0])
		if upper0 == "IP" || upper0 == "PREFIX" || strings.HasPrefix(upper0, "IP/") {
			sawStructure = true
			continue
		}
		pfx, err := netip.ParsePrefix(fields[0])
		if err != nil {
			continue
		}
		sawStructure = true
		if !pfx.IsSingleIP() {
			continue
		}
		id, hasID := parseIPCacheIdentity(fields[1:])
		if !hasID {
			continue
		}
		entries[pfx.Addr().Unmap()] = id
	}
	return entries, sawStructure
}

func parseIPCacheIdentity(fields []string) (int64, bool) {
	for _, f := range fields {
		if raw, ok := strings.CutPrefix(f, "identity="); ok {
			if id, err := strconv.ParseInt(raw, 10, 64); err == nil {
				return id, true
			}
		}
	}
	if len(fields) > 0 {
		if id, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
			return id, true
		}
	}
	return 0, false
}
