// dns_resolv.go — the 33-dns-resolv-drift guard (33-dns-resolv-
// drift.sh port): Running kube-system dns pods whose pause task sees
// a resolv.conf that drifted from the host's get their pause pid
// SIGKILLed (the sandbox — not the app container — owns the stale
// resolv.conf). ClusterFirst resolv.confs are skipped outright —
// see nameserverSet.
//
// Wave-5 P0: hostconfig T9 deliberately writes "nameserver 127.0.0.1"
// (plus real external upstreams) on EVERY node. Treating 127.0.0.1 as
// the same thing as the systemd-resolved stub 127.0.0.53 made the
// "both loopback" branch fire every 60s on every node, spamming a
// warning and hiding real upstream drift; worse, a loopback-only host
// could push the !equalNS branch into killing a healthy CoreDNS.
// The loopback verdict now compares ONLY the non-loopback upstream
// set, never kills when the host has no valid external upstream, and
// ignores hostNetwork / deleting pods.
package pods

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

// DaemonSet pod names only (anchored — unanchored ~= filters
// previously matched konnectivity-agent-patcher-* and coredns-* job
// pods → wrong pause killed, incident 2026-09-26).
var dnsPodRe = regexp.MustCompile(`^(node-local-dns-[a-z0-9]+|coredns-[a-z0-9]+-[a-z0-9]+)$`)

const (
	// systemdStubNS is the systemd-resolved stub — a DIFFERENT thing
	// from T9's intentional 127.0.0.1 local-CoreDNS stub. Only the
	// former means "resolved did not converge".
	systemdStubNS = "127.0.0.53"
	// resolvReadLimit caps a single resolv.conf read. A path under a
	// pause mount namespace is normally tiny; a pathological/bind-
	// mounted file must never let the 60s check hold an unbounded
	// read (O_NONBLOCK + LimitReader — Wave-5 P0).
	resolvReadLimit = 64 << 10
)

// readResolvLimited opens a resolv.conf non-blocking and caps the
// bytes consumed. A file that cannot be opened/read is inconclusive
// (ok=false), never a drift verdict. The regular-file check is
// essential: Go registers an O_NONBLOCK fd with the epoll netpoller,
// so io.ReadAll on a FIFO (an untrusted container can bind-mount one
// over resolv.conf) parks until CycleTimeout instead of returning.
func readResolvLimited(path string) ([]byte, bool) {
	data, ok, _ := readResolvLimitedErr(path)
	return data, ok
}

func readResolvLimitedErr(path string) ([]byte, bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !fi.Mode().IsRegular() {
		if fi.IsDir() {
			return nil, false, syscall.EISDIR
		}
		return nil, false, nil
	}
	data, err := io.ReadAll(io.LimitReader(f, resolvReadLimit))
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// nameserverSet returns the sorted-unique nameserver IPs of a
// resolv.conf file. clusterLocal=true when the file contains
// "svc.cluster.local" — a ClusterFirst resolv.conf is NOT a host
// snapshot and must be skipped (killing those pauses killed innocent
// job pods — incident 2026-09-26).
func nameserverSet(path string) (ns []string, clusterLocal bool) {
	ns, clusterLocal, _ = nameserverSetErr(path)
	return ns, clusterLocal
}

func nameserverSetErr(path string) (ns []string, clusterLocal bool, err error) {
	data, ok, err := readResolvLimitedErr(path)
	if !ok {
		return nil, false, err
	}
	if strings.Contains(string(data), "svc.cluster.local") {
		return nil, true, nil
	}
	seen := map[string]bool{}
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" && !seen[f[1]] {
			seen[f[1]] = true
			ns = append(ns, f[1])
		}
	}
	slices.Sort(ns)
	return ns, false, nil
}

func equalNS(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// dnsStale is one drifted DNS pod: the pause pid to SIGKILL and the
// pod name for logging.
type dnsStale struct {
	pod         string
	pid         int
	comm        string
	startTime   string
	containerID string
}

// pauseTaskOf finds the live pause (sandbox infra) task for a pod UID
// — container name "pause" (CRI) or "POD" (containerd internal name)
// in the task config.json annotations. Returning the full CtrTask
// preserves the (Comm, StartTime, ID) captured when BuildTaskMap read
// init.pid, closing the PID-reuse gap before reading resolv.conf or
// sending SIGKILL.
func pauseTaskOf(tasks []wdeps.CtrTask) (wdeps.CtrTask, bool) {
	for _, t := range tasks {
		if t.Live && (t.Name == "pause" || t.Name == "POD") {
			return t, true
		}
	}
	return wdeps.CtrTask{}, false
}

// resolvCacheKey includes the pause pid: a recreated sandbox with the
// same pod UID gets a NEW resolv.conf and must be re-inspected rather
// than inheriting the dead pause's overflow verdict.
type resolvCacheKey struct {
	uid string
	pid int
}

// DNSResolvCheck is the 33-dns-resolv-drift guard as a Check; it
// owns the stale-pause streak (ex-Hygiene.dnsFails), per-(UID,pausePID)
// resolv.conf overflow cache (Wave-3 #12a / Wave-5 P0), and loopback
// DNS event dedup.
type DNSResolvCheck struct {
	d                *wdeps.Deps
	fails            int
	resolvCache      map[resolvCacheKey]resolvInspect
	resolvCacheByUID map[string]resolvCacheKey
	loopbackEvented  map[string]bool
}

type resolvInspect struct {
	overflow  bool
	detail    string
	evented   bool
	comm      string
	startTime string
}

// isLoopbackNS uses the IP's semantic loopback flag, not a hardcoded
// list — a stub on 127.0.0.54 (or any other 127/8 address) is just
// as loopback as 127.0.0.1, 127.0.0.53 or ::1.
func isLoopbackNS(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	return err == nil && addr.IsLoopback()
}

// nonLoopbackNS keeps only the real upstreams. T9's 127.0.0.1 stub is
// expected in both host and pod; comparing it says nothing about
// drift. This is the set Wave-5 compares when CRI filters loopback.
func nonLoopbackNS(ns []string) []string {
	out := make([]string, 0, len(ns))
	for _, ip := range ns {
		if !isLoopbackNS(ip) {
			out = append(out, ip)
		}
	}
	return out
}

func checkResolvOverflow(path string) (overflow bool, detail string, ok bool) {
	data, ok := readResolvLimited(path)
	if !ok {
		return false, "", false
	}
	var nsCount, searchDomains, maxSearchLine int
	for rawLine := range strings.SplitSeq(string(data), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		f := strings.Fields(trimmed)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "nameserver":
			if len(f) >= 2 {
				nsCount++
			}
		case "search":
			if len(line) > maxSearchLine {
				maxSearchLine = len(line)
			}
			searchDomains += len(f) - 1
		}
	}
	var reasons []string
	if nsCount > 3 {
		reasons = append(reasons, fmt.Sprintf("nameservers=%d>3", nsCount))
	}
	if searchDomains > 6 {
		reasons = append(reasons, fmt.Sprintf("search_domains=%d>6", searchDomains))
	}
	if maxSearchLine > 256 {
		reasons = append(reasons, fmt.Sprintf("search_line_bytes=%d>256", maxSearchLine))
	}
	if len(reasons) > 0 {
		return true, strings.Join(reasons, ", "), true
	}
	return false, "", true
}

// Name returns the check label / WD_SIG key.
func (c *DNSResolvCheck) Name() string { return wdeps.CheckDNS }

// emitLoopbackSuspectEvent is the single per-pod emitter for loopback
// findings. The event name/reason and action label are the SAME as
// the original both-stub path — only the note text is situation-aware.
func (c *DNSResolvCheck) emitLoopbackSuspectEvent(ctx context.Context, p *corev1.Pod,
	uid, note string) {
	if c.loopbackEvented[uid] {
		return
	}
	if c.d.Cfg.Client == nil {
		c.loopbackEvented[uid] = true
		return
	}
	if err := c.d.EmitPodEvent(ctx, p, "dns-loopback", "DNSLoopbackNameserver", note); err == nil {
		c.loopbackEvented[uid] = true
		c.d.Actions.WithLabelValues(wdeps.CheckDNS, "loopback_event").Inc()
	}
}

const (
	dnsSuspectLogCadence = time.Hour
)

// suspectLoopback surfaces the one genuine loopback case — both sides
// on the systemd-resolved stub — once per pod. It never kills: a stub
// without an external upstream is not usable drift evidence.
func (c *DNSResolvCheck) suspectLoopback(ctx context.Context, p *corev1.Pod,
	uid string, podNS, hostNS []string) {
	c.d.State.SuspectLog("dns-resolv-loopback-"+uid, fmt.Sprintf(
		"suspect: dns-resolv loopback nameserver on both host and DNS pod %s (pod_ns=%v host_ns=%v)",
		p.Name, podNS, hostNS), dnsSuspectLogCadence)
	c.emitLoopbackSuspectEvent(ctx, p, uid, fmt.Sprintf(
		"DNS pod %s and host /etc/resolv.conf both contain the systemd-resolved stub (%s) — plugin/loop risk",
		p.Name, systemdStubNS))
}

// suspectPodStubOnly covers node T9: the host uses its OWN 127.0.0.1
// local stub plus external upstreams (hostStub == false, but
// hostHasLoopback == true), while the DNS pod sandbox is still pinned
// to the systemd-resolved stub. Every old case missed that shape.
// It is a plugin/loop SUSPECT (log + one event), never a kill — the
// host has a usable external upstream, so the upstream set remains a
// trustworthy drift signal and a loopback-only host is already
// stopped by the !hostHasExternal rail above.
func (c *DNSResolvCheck) suspectPodStubOnly(ctx context.Context, p *corev1.Pod,
	uid string, podNS, hostNS []string) {
	c.d.State.SuspectLog("dns-resolv-pod-stub-"+uid, fmt.Sprintf(
		"suspect: dns-resolv systemd stub in DNS pod %s but not on host (pod_ns=%v host_ns=%v)",
		p.Name, podNS, hostNS), dnsSuspectLogCadence)
	c.emitLoopbackSuspectEvent(ctx, p, uid, fmt.Sprintf(
		"DNS pod %s still contains the systemd-resolved stub (%s) while host /etc/resolv.conf uses a local stub with external upstreams — plugin/loop risk",
		p.Name, systemdStubNS))
}

// Run executes one dns-resolv round.
func (c *DNSResolvCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckDNS) {
		return
	}
	if !e.APIOK {
		// Same inconclusive rule as teardown: a failed LIST keeps
		// counters and the latch (no flap on API blip).
		c.d.CycleResult(wdeps.CheckDNS, "abort")
		return
	}
	if c.resolvCache == nil {
		c.resolvCache = map[resolvCacheKey]resolvInspect{}
	}
	if c.resolvCacheByUID == nil {
		c.resolvCacheByUID = map[string]resolvCacheKey{}
	}
	if c.loopbackEvented == nil {
		c.loopbackEvented = map[string]bool{}
	}

	hostNS, _, hostErr := nameserverSetErr(c.d.Cfg.HostResolvConf)
	if hostErr != nil && !os.IsNotExist(hostErr) {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: dns-resolv aborted — host %s unreadable: %v",
			c.d.Cfg.HostResolvConf, hostErr))
		c.d.CycleResult(wdeps.CheckDNS, "abort")
		return
	}
	hostStub := slices.Contains(hostNS, systemdStubNS)
	hostExt := nonLoopbackNS(hostNS)
	hostHasExternal := len(hostExt) > 0

	var tasks map[string][]wdeps.CtrTask
	tasksLoaded := false
	tasksComplete := true
	loadTasks := func() (map[string][]wdeps.CtrTask, bool) {
		if !tasksLoaded {
			tasksLoaded = true
			tasks, tasksComplete = c.d.CycleTasks(e)
		}
		return tasks, tasksComplete
	}

	liveUIDs := make(map[string]bool, len(e.Pods))
	liveCacheKeys := make(map[resolvCacheKey]bool, len(e.Pods))
	var overflowCount int64
	var stale []dnsStale
	podReadErr := false

	for i := range e.Pods {
		p := &e.Pods[i]
		uid := string(p.UID)
		liveUIDs[uid] = true

		pid := 0
		needDNS := p.Status.Phase != corev1.PodSucceeded &&
			p.Status.Phase != corev1.PodFailed &&
			p.Namespace == "kube-system" &&
			dnsPodRe.MatchString(p.Name) &&
			p.DeletionTimestamp == nil &&
			!p.Spec.HostNetwork

		// 1. Wave-3 #12a: inspect resolv.conf limits for every Running
		// pod (cached by UID + pausePID so a recreated sandbox is
		// re-inspected). Probe the UID cache + PID liveness before calling
		// loadTasks() so healthy cached workload pods never trigger a
		// containerd Tasks() RPC. DNS DaemonSet pods still consult
		// loadTasks() below so an unreadable task root aborts cleanly.
		if p.Status.Phase == corev1.PodRunning {
			var key resolvCacheKey
			var entry resolvInspect
			cached := false
			if !needDNS {
				if prev, ok := c.resolvCacheByUID[uid]; ok && c.d.PidLive(prev.pid) {
					if prevEntry, ok := c.resolvCache[prev]; ok {
						curComm, curStart, idOK := c.d.Proc.Identity(prev.pid)
						sameComm := prevEntry.comm == "" || (idOK && curComm == prevEntry.comm)
						sameStart := prevEntry.startTime == "" || (idOK && curStart == prevEntry.startTime)
						if sameComm && sameStart {
							key = prev
							entry = prevEntry
							cached = true
							pid = prev.pid
						}
					}
				}
			}
			if !cached {
				taskMap, ok := loadTasks()
				if !ok {
					c.d.State.AppendLog(
						"suspect: dns-resolv aborted — ctr task map incomplete, pause pids unverifiable")
					c.d.CycleResult(wdeps.CheckDNS, "abort")
					return
				}
				if pt, ok := pauseTaskOf(taskMap[uid]); ok {
					pid = pt.PID
				}
				if pid != 0 {
					key = resolvCacheKey{uid: uid, pid: pid}
					if prevEntry, ok := c.resolvCache[key]; ok {
						curComm, curStart, idOK := c.d.Proc.Identity(pid)
						sameComm := prevEntry.comm == "" || (idOK && curComm == prevEntry.comm)
						sameStart := prevEntry.startTime == "" || (idOK && curStart == prevEntry.startTime)
						if sameComm && sameStart {
							entry = prevEntry
							cached = true
						}
					}
					if !cached {
						if ov, det, ok := checkResolvOverflow(c.d.Proc.File(pid, "root/etc/resolv.conf")); ok {
							cm, st, _ := c.d.Proc.Identity(pid)
							entry = resolvInspect{overflow: ov, detail: det, comm: cm, startTime: st}
							c.resolvCache[key] = entry
							c.resolvCacheByUID[uid] = key
							cached = true
						}
					}
				}
			}
			if pid != 0 {
				liveCacheKeys[key] = true
				if cached && entry.overflow {
					overflowCount++
					if !entry.evented {
						if c.d.Cfg.Client == nil {
							entry.evented = true
							c.resolvCache[key] = entry
						} else if err := c.d.EmitPodEvent(ctx, p, "resolv-overflow", "PodDNSResolvOverflow",
							fmt.Sprintf("pod /etc/resolv.conf exceeds glibc limits (%s)", entry.detail)); err == nil {
							entry.evented = true
							c.resolvCache[key] = entry
							c.d.Actions.WithLabelValues(wdeps.CheckDNS, "resolv_overflow_event").Inc()
						}
					}
				}
			}
		}

		// 2. DNS DaemonSet pod drift + loopback guard (covers Running & CrashLoopBackOff).
		if !needDNS {
			continue
		}
		// Always resolve DNS pods via loadTasks() (memoized per cycle) so an
		// incomplete/unreadable containerd task root aborts rather than trusting
		// stale cache state.
		taskMap, ok := loadTasks()
		if !ok {
			c.d.State.AppendLog(
				"suspect: dns-resolv aborted — ctr task map incomplete, pause pids unverifiable")
			c.d.CycleResult(wdeps.CheckDNS, "abort")
			return
		}
		pauseTask, hasPause := pauseTaskOf(taskMap[uid])
		if !hasPause || pauseTask.PID == 0 {
			continue // no live pause task — can't see the pod's resolv.conf
		}
		pid = pauseTask.PID
		// Verify PID identity before reading /proc/<pid>/root/etc/resolv.conf
		// so a recycled PID cannot be misattributed as this sandbox's pause.
		preComm, preStart, preIDOK := c.d.Proc.Identity(pid)
		if pauseTask.StartTime != "" && (!preIDOK || preStart != pauseTask.StartTime || (pauseTask.Comm != "" && preComm != pauseTask.Comm)) {
			continue
		}
		if pauseTask.ID != "" {
			if _, cgErr := os.Stat(c.d.Proc.File(pid, "cgroup")); cgErr == nil && !c.d.Proc.CgroupContains(pid, pauseTask.ID) {
				continue
			}
		}
		// Read the POD's resolv.conf through the pause mount ns —
		// ProcRoot/<pid>/root is the task's filesystem view.
		podNS, clusterLocal, podErr := nameserverSetErr(
			c.d.Proc.File(pid, "root/etc/resolv.conf"))
		if podErr != nil && !os.IsNotExist(podErr) {
			podReadErr = true
			continue
		}
		if clusterLocal || len(podNS) == 0 {
			continue
		}
		// Re-check identity after reading resolv.conf to close TOCTOU PID reuse.
		postComm, postStart, postIDOK := c.d.Proc.Identity(pid)
		if preIDOK && (!postIDOK || postStart != preStart || postComm != preComm) {
			continue
		}
		podStub := slices.Contains(podNS, systemdStubNS)
		podExt := nonLoopbackNS(podNS)
		podHasLoopback := slices.ContainsFunc(podNS, isLoopbackNS)
		hostHasLoopback := slices.ContainsFunc(hostNS, isLoopbackNS)

		addStale := func() {
			comm, startTime := pauseTask.Comm, pauseTask.StartTime
			if startTime == "" {
				comm, startTime = preComm, preStart
			}
			stale = append(stale, dnsStale{
				pod:         p.Name,
				pid:         pid,
				comm:        comm,
				startTime:   startTime,
				containerID: pauseTask.ID,
			})
		}
		switch {
		case !hostHasExternal:
			// ABSOLUTE RAIL (Wave-5 P0): the host has no usable
			// upstream (bare stub / empty resolv.conf). Never
			// SIGKILL a healthy DNS pod on this evidence — the
			// drift verdict is not trustworthy. The genuine
			// "both systemd stubs" case is a one-shot suspect.
			if podStub && hostStub {
				c.suspectLoopback(ctx, p, uid, podNS, hostNS)
			} else {
				delete(c.loopbackEvented, uid)
			}
		case podStub && hostStub:
			// Both still carry the systemd-resolved stub, but T9's
			// external upstreams exist on the host. The stub is
			// expected here — do NOT spam the loopback warning;
			// only a real upstream drift or a loopback-only
			// sandbox justifies rebuilding the pause.
			if len(podExt) == 0 || (p.Status.Phase == corev1.PodRunning && !equalNS(podExt, hostExt)) {
				addStale()
			} else {
				delete(c.loopbackEvented, uid)
			}
		case podHasLoopback && !hostHasLoopback:
			// Host is clean (no loopback at all) while the DNS
			// pod sandbox still carries one — the stub never got
			// installed into the pod. Rebuild it.
			addStale()
		case podHasLoopback && len(podExt) == 0:
			// Pod carries only a loopback nameserver while the
			// host has usable upstreams: CRI may have filtered
			// the stub or the sandbox never converged. Rebuild.
			addStale()
		case p.Status.Phase == corev1.PodRunning && !equalNS(podExt, hostExt):
			// Real drift on the upstream set — the branch the
			// old 127.0.0.1/127.0.0.53 loopback spam used to hide.
			// This MUST precede the podStub-only suspect below: a
			// T9 pod can carry BOTH the systemd stub and a drifted
			// external upstream, and a suspect is not a rebuild —
			// the stale upstream would keep serving wrong answers.
			addStale()
		case podStub && !hostStub:
			// T9 (host 127.0.0.1 + external upstreams) with a DNS
			// pod still on 127.0.0.53 AND matching upstreams: only
			// now is it a pure plugin/loop suspect. Do NOT kill —
			// the host upstreams are still usable. A pod whose
			// upstreams also drifted was already caught above.
			c.suspectPodStubOnly(ctx, p, uid, podNS, hostNS)
		default:
			delete(c.loopbackEvented, uid)
		}
	}

	if tasksLoaded && !tasksComplete {
		c.d.CycleResult(wdeps.CheckDNS, "abort")
		return
	}

	c.d.Series.PodDNSResolvOverflow = overflowCount
	for key := range c.resolvCache {
		if !liveUIDs[key.uid] || !liveCacheKeys[key] {
			delete(c.resolvCache, key)
		}
	}
	for uid, key := range c.resolvCacheByUID {
		if !liveUIDs[uid] || !liveCacheKeys[key] {
			delete(c.resolvCacheByUID, uid)
		}
	}
	for uid := range c.loopbackEvented {
		if !liveUIDs[uid] {
			delete(c.loopbackEvented, uid)
		}
	}

	if len(stale) == 0 {
		if podReadErr {
			c.d.CycleResult(wdeps.CheckDNS, "abort")
			return
		}
		c.fails = 0
		c.d.State.Exit(latchdefs.LatchDNSResolvStale, nil)
		c.d.CycleResult(wdeps.CheckDNS, "ok")
		return
	}

	specs := make([]string, 0, len(stale))
	for _, s := range stale {
		specs = append(specs, fmt.Sprintf("%s:pid=%d", s.pod, s.pid))
	}
	staleStr := strings.Join(specs, " ")
	// Latch first — the state file is what NPD's permanent
	// DnsResolvStale condition checks; the counter gates the action.
	c.d.State.Enter(latchdefs.LatchDNSResolvStale, staleStr)
	c.fails++
	switch {
	case c.fails >= c.d.Cfg.ConsecNeeded && c.d.CycleHoldEmergencyHeal(ctx, e):
		c.d.State.AppendLog(fmt.Sprintf("suspect: dns-resolv-stale %s — emergency heal held by maintenance window",
			staleStr))
	case c.fails >= c.d.Cfg.ConsecNeeded &&
		c.d.State.RateTrySpend("last-dnsresolv-restart", c.d.Cfg.MinRestartInterval):
		c.d.StampLocalRemediation(ctx)
		// budget already spent atomically — spend BEFORE action (lib.sh)
		for _, s := range stale {
			if s.containerID != "" {
				if _, cgErr := os.Stat(c.d.Proc.File(s.pid, "cgroup")); cgErr == nil && !c.d.Proc.CgroupContains(s.pid, s.containerID) {
					c.d.State.AppendLog(fmt.Sprintf(
						"suspect: kill pause %d (%s) refused — pid no longer in sandbox cgroup %.12s (recycled pid?)",
						s.pid, s.pod, s.containerID))
					continue
				}
			}
			// SIGKILL on the PAUSE pid — NOT the app container
			// (restarting the app keeps the old sandbox +
			// resolv.conf; the pod object itself is fine).
			c.d.State.AppendLog(fmt.Sprintf(
				"DNS-RESOLV-RESTART: killing pause %d (%s) - dns-resolv-stale, resolv.conf pod stale vs host",
				s.pid, s.pod))
			if err := c.d.KillPIDVerified(s.pid, syscall.SIGKILL, s.comm, s.startTime); err != nil {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: kill pause %d (%s) failed: %v", s.pid, s.pod, err))
			} else {
				c.d.Actions.WithLabelValues(wdeps.CheckDNS, "pause_kill").Inc()
			}
		}
		c.fails = 0
	default:
		c.d.State.AppendLog(fmt.Sprintf("suspect: dns-resolv-stale %s%s",
			staleStr, subframe.Progress(c.fails, c.d.Cfg.ConsecNeeded)))
	}
	c.d.CycleResult(wdeps.CheckDNS, "ok")
}
