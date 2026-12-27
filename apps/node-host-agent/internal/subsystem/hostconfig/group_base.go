// group_base.go — groupBase orchestration: the T1/T2/A4/T16 sysctl
// converge (helpers in group_sysctl.go), k0s limits drop-ins, the
// coredump storm guard, the journald persistence + integrity probes
// (group_journald.go), the gomemlimit-sum guard (group_gomemlimit.go),
// the hostname /etc/hosts pin (group_hosts.go) and the agent
// self-stage.
package hostconfig

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	k0scontrollerKillModeDropIn = "/etc/systemd/system/k0scontroller.service.d/10-killmode.conf"
	managedDropInPrefix         = "# Managed by node-config-agent"
	sysctlApplyStateKey         = "hostconfig-sysctl-applied-sha256"
)

func (c *cyc) convergeLimitsDropIn(unit, varName, label string) {
	_ = c.r.ensureDir(fmt.Sprintf("/etc/systemd/system/%s.service.d", unit), 0o755)
	if nofile := c.v(varName); nofile != "" && c.cfgLimitNOFILE(varName, nofile) {
		if ch, _ := c.r.writeManaged(
			fmt.Sprintf("/etc/systemd/system/%s.service.d/10-limits.conf", unit),
			[]byte(fmt.Sprintf(`# Managed by node-config-agent - explicit fd/task limits for %s
[Service]
LimitNOFILE=%s
LimitNPROC=infinity
TasksMax=infinity
`, label, nofile)), 0o644); ch {
			c.r.daemonReload(c.ctx)
		}
	}
}

// hostUnitExists reports whether a host systemd unit file exists in any
// standard systemd unit directory under HostRoot.
func (c *cyc) hostUnitExists(unit string) bool {
	name := unit + ".service"
	for _, dir := range []string{
		"/etc/systemd/system",
		"/lib/systemd/system",
		"/usr/lib/systemd/system",
	} {
		if c.r.fileExists(dir + "/" + name) {
			return true
		}
	}
	return false
}

// convergeOOMScoreAdjDropIn declaratively converges OOMScoreAdjust=-999 for
// host systemd units (k0sworker.service, containerd.service) when the unit
// file exists on disk, and also converges live /proc/<pid>/oom_score_adj for
// the unit's MainPID (plus k0sworker's direct host containerd child) without
// requiring a restart. Never touches container PIDs, containerd-shim, or
// cilium-agent DaemonSet pods.
func (c *cyc) convergeOOMScoreAdjDropIn(unit, label string) {
	if !c.hostUnitExists(unit) {
		return
	}
	dir := fmt.Sprintf("/etc/systemd/system/%s.service.d", unit)
	_ = c.r.ensureDir(dir, 0o755)
	body := []byte(fmt.Sprintf(
		"%s - protect %s from host OOM killer\n[Service]\nOOMScoreAdjust=-999\n",
		managedDropInPrefix, label))
	if ch, _ := c.r.writeManaged(dir+"/10-oom-score-adj.conf", body, 0o644); ch {
		c.r.daemonReload(c.ctx)
	}
	c.convergeLiveOOMScoreAdj(unit, -999)
}

type oomScoreChange struct {
	PID    int
	Comm   string
	Before int
	After  int
}

func (c *cyc) convergeLiveOOMScoreAdj(unit string, target int) {
	if c.r.cfg.Systemd == nil {
		return
	}
	mainPID, err := c.r.cfg.Systemd.MainPID(c.ctx, unit+".service")
	if err != nil || mainPID == 0 {
		return
	}
	procRoot := c.r.cfg.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	for _, ch := range convergeLiveOOMScoreAdjProcs(procRoot, unit, int(mainPID), target) {
		logger().Info("base: converged live oom_score_adj",
			"unit", unit, "pid", ch.PID, "comm", ch.Comm,
			"before", ch.Before, "after", ch.After)
	}
}

func convergeLiveOOMScoreAdjProcs(procRoot, unit string, mainPID, target int) []oomScoreChange {
	if mainPID <= 1 || procRoot == "" {
		return nil
	}
	var changes []oomScoreChange
	trySet := func(pid int, comm string) {
		if pid <= 1 {
			return
		}
		adjPath := filepath.Join(procRoot, strconv.Itoa(pid), "oom_score_adj")
		raw, err := os.ReadFile(adjPath) // #nosec G304 -- procfs path rooted under configured ProcRoot
		if err != nil {
			return
		}
		cur, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil || cur == target {
			return
		}
		if err := os.WriteFile(adjPath, []byte(strconv.Itoa(target)+"\n"), 0o600); err != nil {
			logger().Warn("base: failed writing live oom_score_adj",
				"unit", unit, "pid", pid, "comm", comm, "error", err)
			return
		}
		changes = append(changes, oomScoreChange{
			PID: pid, Comm: comm, Before: cur, After: target,
		})
	}

	readArgv := func(pid int) []string {
		b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cmdline")) // #nosec G304 -- procfs path
		if err != nil || len(b) == 0 {
			return nil
		}
		return strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
	}
	isContainerCgroup := func(pid int) bool {
		b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup")) // #nosec G304 -- procfs path
		if err != nil {
			// Fail closed: never modify oom_score_adj when cgroup membership cannot be verified.
			return true
		}
		return strings.Contains(string(b), "kubepods")
	}
	isHostContainerdArgv := func(argv []string) bool {
		if len(argv) == 0 {
			return false
		}
		base := filepath.Base(argv[0])
		if base != "containerd" {
			return false
		}
		return strings.HasPrefix(argv[0], "/var/lib/k0s/bin/") ||
			argv[0] == "/usr/bin/containerd" ||
			argv[0] == "/usr/local/bin/containerd" ||
			argv[0] == "containerd"
	}

	argv := readArgv(mainPID)
	switch unit {
	case "k0sworker":
		if len(argv) >= 2 && filepath.Base(argv[0]) == "k0s" && argv[1] == "worker" && !isContainerCgroup(mainPID) {
			trySet(mainPID, "k0sworker")
			// Also converge direct child host containerd process spawned by k0s worker.
			entries, err := os.ReadDir(procRoot)
			if err != nil {
				return changes
			}
			for _, ent := range entries {
				if !ent.IsDir() {
					continue
				}
				pid, err := strconv.Atoi(ent.Name())
				if err != nil || pid <= 1 || pid == mainPID {
					continue
				}
				ppid, ok := readProcPPID(filepath.Join(procRoot, ent.Name(), "stat"))
				if !ok || ppid != mainPID {
					continue
				}
				if isContainerCgroup(pid) {
					continue
				}
				cArgv := readArgv(pid)
				if isHostContainerdArgv(cArgv) {
					trySet(pid, "containerd")
				}
			}
		}
	case "containerd":
		if isHostContainerdArgv(argv) && !isContainerCgroup(mainPID) {
			trySet(mainPID, "containerd")
		}
	}
	return changes
}

// readProcPPID extracts field 4 (ppid) from /proc/<pid>/stat, skipping the
// parenthesized comm field safely (comm may contain spaces or parentheses).
func readProcPPID(statPath string) (int, bool) {
	b, err := os.ReadFile(statPath) // #nosec G304 -- procfs path
	if err != nil {
		return 0, false
	}
	s := string(b)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return 0, false
	}
	fields := strings.Fields(s[idx+2:])
	// fields[0]=state, fields[1]=ppid
	if len(fields) < 2 {
		return 0, false
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, false
	}
	return ppid, true
}

// k0sKillModeDropIn manages <unit>.service.d/10-killmode.conf gated
// behind <prefix>_killmode_control_group (default false for canary
// rollout). When disabled, manually placed canary drop-ins (without
// the managed header) are preserved; only files created by this agent
// are removed.
//
// KillMode=process is k0s's shipped default and it is wrong for a
// unit whose children are long-lived daemons: `systemctl stop k0s*`.
// SIGTERMs only k0s itself, leaving containerd-shims and their
// containers running while the new generation starts. On the worker
// that surfaces as `ContainerStatusUnknown`/exit 255 on every pod of
// the node (kubelet lost the container state) and as a pod that the
// new kubelet cannot reap; on the controller it lets two apiservers
// race one kine socket (2026-12-12 postmortem). control-group kills
// the whole cgroup, which is what a drain-free restart of k0s
// actually needs.
func (c *cyc) k0sKillModeDropIn(unit, varName string) {
	r := c.r
	dir := "/etc/systemd/system/" + unit + ".service.d"
	path := dir + "/10-killmode.conf"
	if c.vb(varName) {
		_ = r.ensureDir(dir, 0o755)
		ch, _ := r.writeManaged(path,
			[]byte(managedDropInPrefix+" - "+unit+" KillMode=control-group\n[Service]\nKillMode=control-group\n"),
			0o644)
		if ch {
			r.daemonReload(c.ctx)
		}
		return
	}
	if b, err := os.ReadFile(r.hp(path)); err == nil &&
		strings.HasPrefix(string(b), managedDropInPrefix) {
		if ch, _ := r.removeManaged(path); ch {
			r.daemonReload(c.ctx)
		}
	}
}

func (c *cyc) k0scontrollerKillModeDropIn() {
	c.k0sKillModeDropIn("k0scontroller", "k0scontroller_killmode_control_group")
}

func (c *cyc) k0sworkerKillModeDropIn() {
	c.k0sKillModeDropIn("k0sworker", "k0sworker_killmode_control_group")
}

const (
	networkdCNIUnmanagedPath = "/etc/systemd/network/10-cni-unmanaged.network"
	networkdCNIUnmanagedBody = `# Managed by node-config-agent - keep CNI interfaces unmanaged by systemd-networkd.
[Match]
Name=cilium_* lxc* cali* veth* flannel*

[Link]
Unmanaged=yes
`
	nmCNIUnmanagedPath = "/etc/NetworkManager/conf.d/99-cni-unmanaged.conf"
	nmCNIUnmanagedBody = `# Managed by node-config-agent - keep CNI interfaces unmanaged by NetworkManager.
[keyfile]
unmanaged-devices=interface-name:cilium_*;interface-name:lxc*;interface-name:cali*;interface-name:veth*;interface-name:flannel*
`
)

// convergeCNIUnmanaged converges unmanaged-interface drop-ins for
// systemd-networkd and NetworkManager when either daemon is active or
// present on the host, preventing reload/reexec from reclaiming CNI
// interfaces such as cilium_host/cilium_net or pod veths.
func (c *cyc) convergeCNIUnmanaged() {
	r := c.r
	ctx := c.ctx
	if r.isActive(ctx, "systemd-networkd.service") ||
		r.fileExists("/etc/systemd/network") ||
		r.fileExists("/run/systemd/netif") {
		_ = r.ensureDir("/etc/systemd/network", 0o755)
		_, _ = r.writeManaged(networkdCNIUnmanagedPath, []byte(networkdCNIUnmanagedBody), 0o644)
	}
	if r.isActive(ctx, "NetworkManager.service") ||
		r.fileExists("/etc/NetworkManager") ||
		r.fileExists("/run/NetworkManager") {
		_ = r.ensureDir("/etc/NetworkManager/conf.d", 0o755)
		_, _ = r.writeManaged(nmCNIUnmanagedPath, []byte(nmCNIUnmanagedBody), 0o644)
	}
}

func (c *cyc) groupBase() {
	r := c.r
	ctx := c.ctx
	// T1 inotify + tcp keepalive (ansible.posix.sysctl per-key files).
	// Vars-derived values are charset-gated BEFORE the render — a
	// newline or metachar in a var would render as extra `key = value`
	// lines the next `sysctl --system` applies verbatim. A refused (or
	// unset) value drops its PAIR: the file converges with the
	// remaining pairs, the refusal is counted per dropped pair.
	var inotifyPairs [][2]string
	for _, kv := range []struct{ key, varName string }{
		{"fs.inotify.max_user_instances", "inotify_max_user_instances"},
		{"fs.inotify.max_user_watches", "inotify_max_user_watches"},
	} {
		v := c.v(kv.varName)
		if v == "" {
			continue // var absent — converge nothing rather than a valueless line
		}
		if !c.cfgSysctlVal(kv.varName, v) {
			continue // refused + already counted
		}
		inotifyPairs = append(inotifyPairs, [2]string{kv.key, v})
	}
	changed := false
	writeOK := true
	h := sha256.New()
	sysctlFiles := []sysctlFileSpec{
		{"/etc/sysctl.d/99-k8s-inotify.conf", inotifyPairs,
			"# Managed by node-config-agent - inotify limits\n"},
		{"/etc/sysctl.d/99-tcp-keepalive.conf", c.sysctlPairs("tcp_keepalive_sysctls"),
			"# Managed by node-config-agent - TCP keepalive (meta-conn zombie cleanup)\n"},
		{"/etc/sysctl.d/99-interdc-bbr.conf", c.sysctlPairs("bbr_sysctls"),
			"# Managed by node-config-agent - BBR+fq for the interdc trunk path\n"},
		{"/etc/sysctl.d/99-k8s-network-tuning.conf", c.t16Pairs(),
			"# Managed by node-config-agent - T16 network/sysctl tuning\n"},
	}
	for _, f := range sysctlFiles {
		body := sysctlFile(f.pairs, f.hdr)
		_, _ = h.Write([]byte(f.path))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(body)
		_, _ = h.Write([]byte{0})
		if ch, err := r.writeManaged(f.path, body, 0o644); err != nil {
			writeOK = false
		} else if ch {
			changed = true
		}
	}
	bbrModBody := []byte("# Managed by node-config-agent - BBR for the interdc trunk path\ntcp_bbr\n")
	_, _ = h.Write([]byte("/etc/modules-load.d/interdc-bbr.conf"))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(bbrModBody)
	_, _ = h.Write([]byte{0})
	if ch, err := r.writeManaged("/etc/modules-load.d/interdc-bbr.conf", bbrModBody, 0o644); err != nil {
		writeOK = false
	} else if ch {
		changed = true
	}
	sysctlHash := hex.EncodeToString(h.Sum(nil))
	// Load only modules not already present under /sys/module/*.
	var missingMods []string
	for _, mod := range []string{"tcp_bbr", "nf_conntrack"} {
		if !r.hostModuleLoaded(mod) {
			missingMods = append(missingMods, mod)
		}
	}
	modprobeOK := true
	if len(missingMods) > 0 {
		args := append([]string{"-a"}, missingMods...)
		if _, err := r.run(ctx, "modprobe", args...); err != nil {
			modprobeOK = false
			c.err("base: modprobe failed — BBR/conntrack may not apply",
				"modules", strings.Join(missingMods, ","), "error", err)
		}
	}
	applyNeeded := changed
	if r.state != nil && r.state.ReadString(sysctlApplyStateKey) != sysctlHash {
		applyNeeded = true
	}
	if !applyNeeded && r.sysctlPairsDrifted(effectiveSysctlPairs(sysctlFiles)) {
		applyNeeded = true
	}
	if applyNeeded {
		r.actions.WithLabelValues("sysctl --system").Inc()
		if _, err := r.run(ctx, "sysctl", "--system"); err != nil {
			c.err("base: sysctl --system failed — new sysctl files written but not applied",
				"error", err)
		} else if writeOK && modprobeOK && r.state != nil {
			_ = r.state.WriteString(sysctlApplyStateKey, sysctlHash)
		}
	}
	// G1: size the nf_conntrack hash table to the table itself — a
	// small default hashsize leaves long bucket chains that spin
	// ksoftirqd on every lookup under conntrack pressure.
	c.conntrackHashsize()
	// Wave-4 #9: converge transparent hugepage sysfs + tmpfiles.d drop-in.
	c.convergeTHP()
	// Weekly fstrim.timer drop-in + enablement (gated by fstrim_timer_enabled).
	c.convergeFstrimTimer()
	// P14 opt-in boot-time-safe NIC RX ring sizing (never live-flaps active pods).
	c.convergeNICRing()
	// Wave 3 (#4): opt-in systemd-logind InhibitDelayMaxSec drop-in for
	// kubelet GracefulNodeShutdown (never restarts systemd-logind).
	c.convergeLogindInhibit()
	// A4 assert: effective == expected (informational fail like
	// ansible) — best-effort verify; the apply failures above are
	// what count the group error. Skipped entirely when
	// bbr_sysctls converges nothing — an absent var is not an
	// error above, and asserting "" against the live values would
	// warn forever on nodes that simply don't set it.
	if pairs := c.sysctlPairs("bbr_sysctls"); len(pairs) > 0 {
		out, _ := r.readCCAndQdisc(ctx)
		lines := strings.Fields(out)
		want := []string{c.sysctlVal("bbr_sysctls", 0), c.sysctlVal("bbr_sysctls", 1)}
		if len(lines) < 2 || lines[0] != want[0] || lines[1] != want[1] {
			logger().Warn("BBR/fq not effective — kernel values differ from rendered sysctls",
				"got", out, "want", strings.Join(want, " "))
		}
	}

	// Coredump guard: disable host coredump storage — a crashing daemon
	// (or k0s child) dropping multi-hundred-MB cores into
	// /var/lib/systemd/coredump is the classic slow disk-filler;
	// Storage=none + ProcessSizeMax=0 keeps cores unprocessed and
	// unstored. A drop-in change needs the systemd daemon reload to
	// be visible to journald/coredumpctl.
	_ = r.ensureDir("/etc/systemd/coredump.conf.d", 0o755)
	if ch, _ := r.writeManaged("/etc/systemd/coredump.conf.d/99-node-ops.conf",
		[]byte(`# Managed by node-config-agent - coredump storm guard.
# Core dumps are neither stored nor processed; the disk-bloat
# guard no longer has to sweep /var/lib/systemd/coredump.
[Coredump]
Storage=none
ProcessSizeMax=0
`), 0o644); ch {
		// Best-effort reload — coredump.conf.d is read by
		// systemd-coredump on demand, so a failed reload must not
		// fail the whole base group (T10 set-property parity: warn
		// only, the declared state is already on disk).
		r.actions.WithLabelValues("daemon-reload").Inc()
		if err := r.sysd().DaemonReload(ctx); err != nil {
			logger().Warn("base: coredump.conf.d daemon-reload failed",
				"error", err)
		}
	}

	// T2 k0sworker limits drop-in.
	if c.worker() {
		c.convergeLimitsDropIn("k0sworker", "k0sworker_limit_nofile", "k0s worker")
		// Wave 19 (#6): protect host k0sworker.service from Linux OOM killer
		// via declarative systemd drop-in (when unit exists).
		c.convergeOOMScoreAdjDropIn("k0sworker", "k0s worker")
		// KillMode=control-group for the worker too: with k0s's shipped
		// KillMode=process a `systemctl restart k0sworker` leaves every
		// containerd-shim (and its container) alive while the new
		// kubelet starts with no knowledge of them — the containers
		// then show ContainerStatusUnknown/exit 255 and the dead shims
		// keep holding the pod's cgroup, so the replacement pod can
		// not bind its ports or its emptyDir.
		c.k0sworkerKillModeDropIn()
	}
	// Wave 19 (#6): protect host containerd.service when present (never
	// touches cilium-agent pods — managed by kubelet PriorityClass).
	c.convergeOOMScoreAdjDropIn("containerd", "containerd")

	// k0scontroller-limits k0scontroller limits drop-in — same fd/task headroom as
	// the worker unit so systemd never caps the controller's thread
	// count below kernel pid_max during reconcile bursts.
	if c.controller() {
		c.convergeLimitsDropIn("k0scontroller", "k0scontroller_limit_nofile", "k0s controller")
		c.k0scontrollerKillModeDropIn()
		// gomemlimit-sum: clamp GOMEMLIMIT so the per-child soft cap can
		// never leave the unit's sibling processes without room under
		// MemoryMax (the multi-child cgroup OOMKill shape).
		c.k0scontrollerGoMemlimitSumGuard()
	}

	// host-protection-drop-ins host-level protection drop-ins, written idempotently
	// (writeManaged is a sha256-gated atomic write; a no-diff cycle
	// rewrites nothing):
	//   - networkd: never manage the CNI's foreign routes/rules — a
	//     networkd restart wiping cilium/calico routes is the classic
	//     "node loses its pod network after an upgrade" outage.
	//   - logind: InhibitDelayMaxSec derives from the SAME
	//     kubelet_shutdown_grace_period var groupPulls renders into
	//     the kubelet's shutdownGracePeriod (+5s scheduling buffer,
	//     floor 65) — the kubelet's graceful-shutdown window must fit
	//     inside logind's inhibit delay or systemd kills the node
	//     mid-drain. logind only parses logind.conf at start/reload,
	//     so a changed drop-in triggers a unit RELOAD below (reload
	//     only — a restart tears down sessions).
	//   - apt: keep unattended-upgrades off the packages a k0s node
	//     depends on, and off automatic reboots.
	_ = r.ensureDir("/etc/systemd/networkd.conf.d", 0o755)
	_, _ = r.writeManaged("/etc/systemd/networkd.conf.d/99-preserve-cni-routes.conf",
		[]byte(`# Managed by node-config-agent - host-protection-drop-ins CNI route preservation.
# networkd must not flush routes/rules the CNI installed.
[Network]
ManageForeignRoutes=no
ManageForeignRoutingPolicyRules=no
`), 0o644)
	c.convergeCNIUnmanaged()
	_ = r.ensureDir("/etc/systemd/logind.conf.d", 0o755)
	// The rendered value is the numeric seconds — the raw var never
	// enters the file, so nothing can inject comment/section lines.
	grace := defStr(c.v("kubelet_shutdown_grace_period"), "60s")
	if ch, _ := r.writeManaged("/etc/systemd/logind.conf.d/99-k8s-shutdown.conf",
		[]byte(`# Managed by node-config-agent - host-protection-drop-ins graceful kubelet shutdown.
# InhibitDelayMaxSec tracks kubelet_shutdown_grace_period (the kubelet's
# shutdownGracePeriod) plus a 5s scheduling buffer.
[Login]
InhibitDelayMaxSec=`+strconv.FormatInt(logindInhibitDelaySecs(grace), 10)+`
`), 0o644); ch {
		// The drop-in is INERT until logind re-parses its config
		// (kubelet-graceful-shutdown: a written delay sat unloaded until the next
		// reboot). `systemctl reload systemd-logind.service` is the
		// safe apply — the unit is Type=notify-reload with
		// ReloadSignal=SIGHUP, no session teardown (a restart WOULD
		// drop sessions/inhibits mid-shutdown). Warn-only on failure,
		// coredump daemon-reload parity: the declared state is on
		// disk and lands at the next reload/reboot.
		r.actions.WithLabelValues("reload:systemd-logind.service").Inc()
		if err := r.sysd().ReloadService(ctx, "systemd-logind.service"); err != nil {
			logger().Warn("base: systemd-logind reload failed — drop-in inert until the next reload/reboot",
				"error", err)
		}
	}
	_ = r.ensureDir("/etc/apt/apt.conf.d", 0o755)
	_, _ = r.writeManaged("/etc/apt/apt.conf.d/99-k8s-unattended-safety",
		[]byte(`// Managed by node-config-agent - host-protection-drop-ins unattended-upgrade safety.
Unattended-Upgrade::Package-Blacklist {
    "containerd*";
    "runc";
    "k0s*";
    "iptables*";
    "nftables";
    "kmod";
    "systemd";
    "systemd-sysv";
    "udev";
};
Unattended-Upgrade::Automatic-Reboot "false";
`), 0o644)

	// needrestart safety: even with k0s*/containerd* blacklisted in
	// unattended-upgrades, upgrading shared libraries (libc/libssl/dbus)
	// invokes needrestart, which otherwise silently restarts
	// k0sworker.service / k0scontroller.service / nebula (cicd 05:24Z
	// full-cluster pod restart storm 2026-11-26). Only converged when
	// /etc/needrestart is present on the host.
	if r.fileExists("/etc/needrestart") {
		_ = r.ensureDir("/etc/needrestart/conf.d", 0o755)
		_, _ = r.writeManaged("/etc/needrestart/conf.d/90-k0s-no-restart.conf",
			[]byte(`# Managed by node-config-agent - host-protection-drop-ins needrestart safety.
# Prevent unattended-upgrades / needrestart from silently restarting k0s, containerd, or nebula.
$nrconf{override_rc}{qr(^k0s)} = 0;
$nrconf{override_rc}{qr(^containerd)} = 0;
$nrconf{override_rc}{qr(^nebula)} = 0;
`), 0o644)
	}

	// multipathd-mount-isolation multipathd isolation: on hosts where multipath-tools is
	// installed, multipathd claims every new block device it can see —
	// including /dev/longhorn/*, RBD images and plain sd*/vd*/nvme*
	// disks the kubelet/CSI layer owns — and wedges MountVolume.SetUp
	// with "device is already mounted or busy". Blacklist them all so
	// multipathd stays out of the CSI path. Only converged when
	// multipath is actually present on the host: an unconditional
	// drop-in would create /etc/multipath/conf.d on hosts that never
	// installed the daemon.
	if r.fileExists("/etc/multipath") || r.fileExists("/etc/multipath.conf") {
		_ = r.ensureDir("/etc/multipath/conf.d", 0o755)
		_, _ = r.writeManaged("/etc/multipath/conf.d/99-k8s-node-ops.conf",
			[]byte(`# Managed by node-config-agent - host-protection-drop-ins multipathd isolation.
# multipathd must not claim local disks or CSI/RBD/Longhorn block
# devices — a claimed device wedges kubelet MountVolume.SetUp with
# "device is already mounted or busy" (multipathd-mount-isolation).
blacklist {
    devnode "^(sd[a-z0-9]+|vd[a-z0-9]+|nvme[0-9]+n[0-9]+|longhorn/.*|rbd[0-9]+)$"
}
`), 0o644)
	}

	// hostname -> 127.0.1.1 in /etc/hosts (lineinfile parity).
	c.hostnamePin()

	// Journald persistence BEFORE the integrity probe: on standalone
	// hosts the drop-in converge below is what guarantees the probe's
	// silent-journald restart lands on Storage=persistent, and a
	// drop-in/dir change already bounced journald this cycle
	// (c.journaldRestarted) so the probe must not spend the restart
	// budget a second time.
	c.journaldPersistence()

	// A5 (lightweight hostconfig half — workerhygiene owns the
	// unit-scoped probe): journald integrity. A corrupt journal or an
	// abnormally empty read while journal files exist on disk (post
	// hard-reboot truncation) means logging is silently dead; rotate
	// + vacuum so journald recovers. A journald producing NO files at
	// all while a storage root exists (started before the dir
	// appeared, or lost them under it) is restarted instead — the
	// rotate remedy cannot create files.
	c.journaldIntegrity()

	// Self-stage the agent binary on the host for hostPath-mounted
	// consumers (concourse-worker-init Cach A mounts
	// /usr/local/bin/node-host-agent hostPath:File read-only). The
	// standalone systemd deployment ships the binary by other means.
	if !r.cfg.Standalone {
		c.selfStageBinary()
	}
}

type sysctlFileSpec struct {
	path  string
	pairs [][2]string
	hdr   string
}

// effectiveSysctlPairs resolves sysctl --system lexicographical filename order
// across /etc/sysctl.d/*.conf and collapses duplicate keys to last-writer-wins
// (stripping any optional leading '-' ignore-error prefix).
func effectiveSysctlPairs(files []sysctlFileSpec) [][2]string {
	ordered := slices.Clone(files)
	slices.SortFunc(ordered, func(a, b sysctlFileSpec) int {
		return cmp.Compare(filepath.Base(a.path), filepath.Base(b.path))
	})
	idxByKey := make(map[string]int)
	var out [][2]string
	for _, f := range ordered {
		for _, kv := range f.pairs {
			key := strings.TrimPrefix(kv[0], "-")
			if key == "" {
				continue
			}
			if idx, ok := idxByKey[key]; ok {
				out[idx][1] = kv[1]
			} else {
				idxByKey[key] = len(out)
				out = append(out, [2]string{key, kv[1]})
			}
		}
	}
	return out
}

func (r *Reconciler) readSysctlLive(procPath string) (string, bool) {
	if v, ok := r.readHostKernelFile(procPath); ok {
		return v, true
	}
	if r.cfg.ProcRoot != "" && strings.HasPrefix(procPath, "/proc/") {
		p := filepath.Join(r.cfg.ProcRoot, "1", "root", strings.TrimPrefix(procPath, "/"))
		if b, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(b)), true
		}
	}
	return "", false
}

func normalizeSysctlVal(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func (r *Reconciler) sysctlPairsDrifted(pairs [][2]string) bool {
	for _, kv := range pairs {
		procPath := "/proc/sys/" + strings.ReplaceAll(kv[0], ".", "/")
		live, ok := r.readSysctlLive(procPath)
		if !ok {
			continue
		}
		if normalizeSysctlVal(live) != normalizeSysctlVal(kv[1]) {
			return true
		}
	}
	return false
}

// logindInhibitDelaySecs derives logind's InhibitDelayMaxSec from the
// SAME kubelet_shutdown_grace_period var groupPulls renders into the
// kubelet's shutdownGracePeriod (group_kubelet.go) — the two must move
// together: if the kubelet's graceful-shutdown window outgrows
// logind's inhibit delay, systemd kills the node mid-drain. The kubelet
// window carries a 5s scheduling buffer, floored at 65s (the 60s
// default + buffer); an unparsable/zero var falls back to that 60s
// default rather than shrinking the protection below the floor.
func logindInhibitDelaySecs(grace string) int64 {
	d, err := time.ParseDuration(grace)
	if err != nil || d <= 0 {
		d = time.Minute
	}
	s := int64((d + 5*time.Second) / time.Second)
	if s < 65 {
		s = 65
	}
	return s
}

// selfStageBinary mirrors the RUNNING agent binary out to the host's
// /usr/local/bin/node-host-agent. The DS mounts /host/usr/local rw —
// the host copy lets concourse-worker-init run the exact same build
// inside the worker container without baking it into the concourse
// image. SHA256-compared every cycle; writeManaged does the atomic
// tmp + chmod 0755 + rename so a truncated binary can never be
// bind-mounted by the init container.
func (c *cyc) selfStageBinary() {
	r := c.r
	src := hostctx.ResolveLocalBinary(hostctx.DefaultLocalBinary)
	// Streamed sha + pagecache drop for BOTH sides of the compare:
	// hashing ~30 MB through os.ReadFile every cycle pinned ~60 MB
	// of page cache inside the pod cgroup permanently.
	srcSum, err := hostexec.Sha256FileNoCache(src)
	if err != nil && src != hostctx.DefaultLocalBinary {
		src = hostctx.DefaultLocalBinary
		srcSum, err = hostexec.Sha256FileNoCache(src)
	}
	if err != nil {
		c.err("self-stage: cannot read running binary", "path", src, "error", err)
		return
	}
	dst := "/usr/local/bin/node-host-agent"
	dstHost := r.hp(dst)
	if oldSum, err := hostexec.Sha256FileNoCache(dstHost); err == nil &&
		oldSum == srcSum {
		// host already carries this exact build — still re-tighten a
		// drifted mode: the hostPath consumer needs the exec bit.
		if fi, serr := os.Stat(dstHost); serr == nil && fi.Mode().Perm() != 0o755 {
			if cerr := os.Chmod(dstHost, 0o755); cerr != nil {
				c.err("self-stage: chmod 0755 failed", "path", dst, "error", cerr)
			}
		}
		return
	}
	if err := streamStageBinary(src, dstHost, srcSum); err != nil {
		var openErr *stageOpenError
		if errors.As(err, &openErr) {
			c.err("self-stage: cannot read running binary", "path", src, "error", openErr.err)
			return
		}
		r.noteErr(err)
		logger().Error("self-stage: install agent binary on host failed",
			"path", dst, "error", err)
		return
	}
	r.writes.WithLabelValues(dst).Inc()
	// fsx.Promote applies 0o755 before rename; keep a post-check in case
	// a bind-mount EBUSY direct-write fallback preserved prior permissions.
	if fi, serr := os.Stat(dstHost); serr == nil && fi.Mode().Perm() != 0o755 {
		if cerr := os.Chmod(dstHost, 0o755); cerr != nil {
			c.err("self-stage: chmod 0755 failed", "path", dst, "error", cerr)
		}
	}
}

type stageOpenError struct {
	err error
}

func (e *stageOpenError) Error() string { return e.err.Error() }

func (e *stageOpenError) Unwrap() error { return e.err }

// streamStageBinary streams src into a temporary staging file under
// filepath.Dir(dstHost) using a fixed 64 KiB buffer, verifies SHA-256 against
// wantSum during copy, drops source page cache via DropPageCacheFD, and
// atomically promotes to dstHost at 0755 with AfterSync page-cache drop.
func streamStageBinary(src, dstHost, wantSum string) error {
	sf, err := os.Open(src)
	if err != nil {
		return &stageOpenError{err: err}
	}
	defer func() {
		hostexec.DropPageCacheFD(int(sf.Fd()))
		_ = sf.Close()
	}()
	if err := os.MkdirAll(filepath.Dir(dstHost), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dstHost), filepath.Base(dstHost)+".converge.tmp-*")
	if err != nil {
		return err
	}
	h := sha256.New()
	buf := make([]byte, 64<<10)
	if _, err := io.CopyBuffer(io.MultiWriter(tmp, h), sf, buf); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if gotSum := hex.EncodeToString(h.Sum(nil)); gotSum != wantSum {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("self-stage: source sha256 mismatch (got %s, want %s)", gotSum, wantSum)
	}
	return fsx.Promote(tmp, dstHost, fsx.Opts{
		Stage:     fsx.StageTempPattern(filepath.Base(dstHost) + ".converge.tmp-*"),
		Mode:      0o755,
		DirSync:   true,
		AfterSync: hostexec.DropPageCache,
	})
}
