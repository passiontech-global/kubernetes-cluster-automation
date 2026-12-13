// kernel_drift.go — Wave-4 #9: Host Kernel Drift Guard (THP + rp_filter).
//
// Monitors transparent_hugepage/{enabled,defrag} under <HostRoot>/sys
// and net.ipv4.conf.{all,default,<neb*|cilium_*|lxc*>}.rp_filter under
// <ProcRoot>/sys/net/ipv4/conf:
//   - THP targets: enabled=madvise, defrag=defer+madvise by default
//     (precedence: Deps.THPEnabled/THPDefrag > VarsDir host_thp_* >
//     DefaultTHPEnabled/DefaultTHPDefrag).
//   - rp_filter targets: "0" on all, default, and overlay/CNI
//     interfaces (neb*, nebula*, cilium_*, lxc*). Linux computes
//     max(conf.all.rp_filter, conf.<dev>.rp_filter), so all must stay
//     "0" or it overrides per-interface CNI/overlay settings and breaks
//     Cilium eBPF/netkit traffic. Physical NICs are ignored.
//
// When KernelDriftHeal is true, drifted targets are healed via
// RunHostCmd (PID-1 mount/net namespaces — never direct os.WriteFile
// on /host/sys which is read-only in DaemonSet mode) and logged as
// ACTION: lines. A single transient drift cycle attempts heal without
// raising LatchHostKernelDrift; if drift persists for >= 2 consecutive
// cycles, ensureStateLatch sets state-host-kernel-drift and logs
// STATE-ENTER. When all readable targets converge, Store.Exit clears
// the latch cleanly. Zero readable targets is treated as inconclusive
// (never clears an existing latch or resets streak).
package kernelfail

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	// DefaultTHPEnabled / DefaultTHPDefrag are the compiled target
	// transparent_hugepage postures shared with hostconfig.
	DefaultTHPEnabled = "madvise"
	DefaultTHPDefrag  = "defer+madvise"

	// DefaultMaxMapCountFloor is the minimum vm.max_map_count enforced by
	// kernel_drift (raise-only — higher values on the host are never lowered).
	DefaultMaxMapCountFloor = int64(262144)

	kernelDriftConfirmTicks   = 2
	kernelDriftHealBudgetFile = "last-kernel-drift-heal"
	kernelDriftHealInterval   = 10 * time.Minute
	thpSysfsPrefix            = "/sys/kernel/mm/transparent_hugepage/"
)

type kernelDriftKind string

const (
	driftKindTHP               kernelDriftKind = "thp"
	driftKindRPFilter          kernelDriftKind = "rp_filter"
	driftKindConntrackHashsize kernelDriftKind = "conntrack"
	driftKindIPVSConnReuse     kernelDriftKind = "ipvs"
	driftKindIPv4Forward       kernelDriftKind = "ipv4_ip_forward"
	driftKindIPv6Forward       kernelDriftKind = "ipv6_forwarding"
	driftKindMaxMapCount       kernelDriftKind = "vm_max_map_count"
)

type kernelDriftItem struct {
	kind      kernelDriftKind
	key       string // "enabled"/"defrag" or iface name
	got       string
	want      string
	sysfsPath string // host PID-1 ns path for THP
}

// parseBracketedSysfs extracts the active [bracketed] option from a
// sysfs file (e.g. "always [madvise] never\n" -> "madvise"). Falls
// back to a single bare token when unbracketed; returns ("", false) on
// empty or ambiguous multi-token output.
func parseBracketedSysfs(data []byte) (string, bool) {
	fields := strings.Fields(string(data))
	for _, tok := range fields {
		if len(tok) > 2 && tok[0] == '[' && tok[len(tok)-1] == ']' {
			return tok[1 : len(tok)-1], true
		}
	}
	if len(fields) == 1 {
		return fields[0], true
	}
	return "", false
}

// isOverlayCNIIface reports whether name is an overlay or CNI
// interface whose rp_filter must stay 0 to avoid asymmetric-routing
// drops (neb* covers both neb1 and nebula*).
func isOverlayCNIIface(name string) bool {
	return strings.HasPrefix(name, "neb") ||
		strings.HasPrefix(name, "cilium_") ||
		strings.HasPrefix(name, "lxc")
}

// isSafeSysctlToken restricts target values and interface names before
// passing them to RunHostCmd (sh -c / sysctl -w).
func isSafeSysctlToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '+' || c == '-') {
			return false
		}
	}
	return true
}

// THPTargets resolves the active transparent_hugepage target posture
// using the same precedence as hostconfig: explicit Deps/env override
// > VarsDir (host_thp_enabled / host_thp_defrag) > compiled defaults
// (DefaultTHPEnabled / DefaultTHPDefrag). Safe for concurrent calls.
func (r *Runner) THPTargets() (enabled, defrag string) {
	wantEnabled := strings.TrimSpace(r.deps.THPEnabled)
	wantDefrag := strings.TrimSpace(r.deps.THPDefrag)
	if (wantEnabled == "" || wantDefrag == "") && r.deps.VarsDir != "" {
		varEnabled, varDefrag := r.thpVars.get(r.deps.VarsDir, r.deps.NodeName, r.deps.Clock)
		if wantEnabled == "" {
			wantEnabled = varEnabled
		}
		if wantDefrag == "" {
			wantDefrag = varDefrag
		}
	}
	if wantEnabled == "" {
		wantEnabled = DefaultTHPEnabled
	}
	if wantDefrag == "" {
		wantDefrag = DefaultTHPDefrag
	}
	return wantEnabled, wantDefrag
}

func (r *Runner) collectKernelDrift() (drifts []kernelDriftItem, readable int) {
	hostRoot := r.deps.HostRoot
	if hostRoot == "" {
		hostRoot = "/"
	}
	wantEnabled, wantDefrag := r.THPTargets()

	for _, knob := range []struct {
		name string
		want string
	}{
		{"enabled", wantEnabled},
		{"defrag", wantDefrag},
	} {
		p := filepath.Join(hostRoot, "sys", "kernel", "mm", "transparent_hugepage", knob.name)
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		cur, ok := parseBracketedSysfs(data)
		if !ok {
			continue
		}
		readable++
		if cur != knob.want {
			drifts = append(drifts, kernelDriftItem{
				kind:      driftKindTHP,
				key:       knob.name,
				got:       cur,
				want:      knob.want,
				sysfsPath: thpSysfsPrefix + knob.name,
			})
		}
	}

	procRoot := r.deps.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	confDir := filepath.Join(procRoot, "sys", "net", "ipv4", "conf")
	ents, err := os.ReadDir(confDir)
	if err == nil {
		for _, e := range ents {
			if !e.IsDir() && e.Type()&os.ModeSymlink == 0 {
				continue
			}
			name := e.Name()
			var want string
			switch {
			case name == "all" || name == "default" || isOverlayCNIIface(name):
				want = "0"
			default:
				continue
			}
			data, rerr := os.ReadFile(filepath.Join(confDir, name, "rp_filter"))
			if rerr != nil {
				continue
			}
			cur := strings.TrimSpace(string(data))
			if cur == "" {
				continue
			}
			readable++
			if cur != want {
				drifts = append(drifts, kernelDriftItem{
					kind: driftKindRPFilter,
					key:  name,
					got:  cur,
					want: want,
				})
			}
		}
	}

	if r.deps.ConntrackHashsizeGuardMode != envx.ModeOff {
		if limit, lok := fsx.ReadUintFile(r.deps.ConntrackMaxFile); lok {
			buckets, bok := fsx.ReadUintFile(r.deps.ConntrackHashsizeFile)
			if !bok {
				buckets, bok = fsx.ReadUintFile(r.deps.ConntrackBucketsFile)
			}
			if bok && buckets > 0 {
				readable++
				if ConntrackHashsizeDrifted(limit, buckets) {
					drifts = append(drifts, kernelDriftItem{
						kind: driftKindConntrackHashsize,
						key:  "hashsize_ratio",
						got:  fmt.Sprintf("%d/%d", limit, buckets),
						want: "<=8",
					})
				}
			}
		}
	}

	if r.deps.IPVSConnReuseGuardMode != envx.ModeOff && hasActiveIPVSServicesFile(r.deps.IPVSFile) {
		if mode, mok := fsx.ReadUintFile(r.deps.IPVSConnReuseModeFile); mok {
			readable++
			switch mode {
			case 0:
				drifts = append(drifts, kernelDriftItem{
					kind: driftKindIPVSConnReuse,
					key:  "conn_reuse_mode",
					got:  "0",
					want: "ipvs_conn_reuse_dead_pod_risk",
				})
			case 1:
				rel := r.readKernelReleaseString()
				if rel != "" && KernelVersionBelow(rel, 5, 9) {
					drifts = append(drifts, kernelDriftItem{
						kind: driftKindIPVSConnReuse,
						key:  "conn_reuse_mode",
						got:  "1@" + rel,
						want: "ipvs_conn_reuse_syn_drop_risk",
					})
				}
			}
		}
	}

	// W17-P2-1: net.ipv4.ip_forward must stay 1.
	ipFwdPath := filepath.Join(procRoot, "sys", "net", "ipv4", "ip_forward")
	if data, err := os.ReadFile(ipFwdPath); err == nil {
		if cur := strings.TrimSpace(string(data)); cur != "" {
			readable++
			if cur != "1" {
				drifts = append(drifts, kernelDriftItem{
					kind:      driftKindIPv4Forward,
					key:       "ip_forward",
					got:       cur,
					want:      "1",
					sysfsPath: ipFwdPath,
				})
			}
		}
	}

	// W17-P2-1: net.ipv6.conf.all.forwarding must stay 1 ONLY when IPv6 is
	// enabled on the host (disable_ipv6 == "0"). Skip gracefully when
	// disable_ipv6 is "1" or absent.
	ipv6DisablePath := filepath.Join(procRoot, "sys", "net", "ipv6", "conf", "all", "disable_ipv6")
	if disData, err := os.ReadFile(ipv6DisablePath); err == nil && strings.TrimSpace(string(disData)) == "0" {
		ipv6FwdPath := filepath.Join(procRoot, "sys", "net", "ipv6", "conf", "all", "forwarding")
		if fwdData, ferr := os.ReadFile(ipv6FwdPath); ferr == nil {
			if cur := strings.TrimSpace(string(fwdData)); cur != "" {
				readable++
				if cur != "1" {
					drifts = append(drifts, kernelDriftItem{
						kind:      driftKindIPv6Forward,
						key:       "forwarding",
						got:       cur,
						want:      "1",
						sysfsPath: ipv6FwdPath,
					})
				}
			}
		}
	}

	// W17-P2-1: vm.max_map_count raise-only floor (never lower a higher host value).
	maxMapPath := filepath.Join(procRoot, "sys", "vm", "max_map_count")
	if data, err := os.ReadFile(maxMapPath); err == nil {
		if cur, perr := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64); perr == nil && cur >= 0 {
			readable++
			floor := r.deps.MaxMapCountFloor
			if floor <= 0 {
				floor = DefaultMaxMapCountFloor
			}
			if cur < floor {
				drifts = append(drifts, kernelDriftItem{
					kind:      driftKindMaxMapCount,
					key:       "max_map_count",
					got:       strconv.FormatInt(cur, 10),
					want:      strconv.FormatInt(floor, 10),
					sysfsPath: maxMapPath,
				})
			}
		}
	}

	return drifts, readable
}

func (r *Runner) readKernelReleaseString() string {
	if r.deps.KernelReleaseFn != nil {
		if rel, err := r.deps.KernelReleaseFn(); err == nil && rel != "" {
			return strings.TrimSpace(rel)
		}
	}
	if r.deps.KernelOSReleaseFile != "" {
		if b, err := os.ReadFile(r.deps.KernelOSReleaseFile); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	rel, err := r.kernelRelease()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(rel)
}

// hasActiveIPVSServicesFile reports whether an IPVS virtual-server table
// contains at least one active service row (TCP/UDP/SCTP/FWM).
func hasActiveIPVSServicesFile(path string) bool {
	if path == "" {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		switch f[0] {
		case "TCP", "UDP", "SCTP", "FWM":
			return true
		}
	}
	return false
}

// ConntrackHashsizeDrifted reports whether limit/buckets > 8 without
// integer-division truncation (e.g. 262144/32000 = 8.192 > 8) or uint64
// multiplication overflow.
func ConntrackHashsizeDrifted(limit, buckets uint64) bool {
	return buckets > 0 && (limit/8 > buckets || (limit/8 == buckets && limit%8 != 0))
}

// KernelVersionBelow reports whether kernel release string rel has major.minor < wantMajor.wantMinor.
func KernelVersionBelow(rel string, wantMajor, wantMinor int) bool {
	majStr, rest, ok := strings.Cut(strings.TrimSpace(rel), ".")
	if !ok {
		return false
	}
	minStr := rest
	if i := strings.IndexAny(rest, ".-_+"); i >= 0 {
		minStr = rest[:i]
	}
	maj, err1 := strconvAtoiStrict(majStr)
	minV, err2 := strconvAtoiStrict(minStr)
	if err1 != nil || err2 != nil {
		return false
	}
	return maj < wantMajor || (maj == wantMajor && minV < wantMinor)
}

func strconvAtoiStrict(s string) (int, error) {
	if s == "" {
		return 0, errors.New("empty")
	}
	val := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-digit %q", s)
		}
		val = val*10 + int(s[i]-'0')
	}
	return val, nil
}

func (r *Runner) logKernelDriftAction(msg string) {
	if r.deps.Store != nil {
		r.deps.Store.AppendLog(latchdefs.ActionPrefix + msg)
		return
	}
	logger().Info(latchdefs.ActionPrefix + msg)
}

func formatKernelDriftEvidence(drifts []kernelDriftItem) string {
	parts := make([]string, 0, len(drifts))
	for _, d := range drifts {
		parts = append(parts, fmt.Sprintf("%s.%s=%s!=%s", d.kind, d.key, d.got, d.want))
	}
	ev := strings.Join(parts, ", ")
	const maxEvidenceLen = 200
	if len(ev) > maxEvidenceLen {
		return ev[:maxEvidenceLen]
	}
	return ev
}

func (r *Runner) updateKernelDrift(ctx context.Context) {
	drifts, readable := r.collectKernelDrift()
	if readable == 0 {
		// Inconclusive (missing sysfs/procfs): preserve streak and any held latch.
		return
	}
	if len(drifts) == 0 {
		r.kernelDriftStreak = 0
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchHostKernelDrift, nil)
		}
		return
	}

	if r.deps.KernelDriftHeal {
		safe := make([]kernelDriftItem, 0, len(drifts))
		for _, d := range drifts {
			switch d.kind {
			case driftKindTHP, driftKindRPFilter, driftKindIPv4Forward, driftKindIPv6Forward, driftKindMaxMapCount:
			default:
				continue
			}
			if !isSafeSysctlToken(d.want) || (d.kind == driftKindRPFilter && !isSafeSysctlToken(d.key)) {
				logger().Warn("hostmetrics: kernel drift heal skipped unsafe token",
					"kind", string(d.kind), "key", d.key, "want", d.want)
				continue
			}
			safe = append(safe, d)
		}
		if len(safe) > 0 && (r.deps.Store == nil || r.deps.Store.RateOK(kernelDriftHealBudgetFile, kernelDriftHealInterval)) {
			if r.deps.Coord != nil && r.deps.Coord.HoldLocalAction(ctx) {
				if r.deps.Store != nil {
					r.deps.Store.SuspectLog("kernel-drift-hold",
						"suspect: hostmetrics kernel-drift heal held — cluster maintenance in progress",
						time.Hour)
				}
			} else if r.deps.Store == nil || r.deps.Store.RateTrySpend(kernelDriftHealBudgetFile, kernelDriftHealInterval) {
				procRoot := r.deps.ProcRoot
				if procRoot == "" {
					procRoot = "/proc"
				}
				writer := hostexec.SysctlWriter{
					HostRoot:   r.deps.HostRoot,
					ProcRoot:   procRoot,
					RunHostCmd: r.deps.RunHostCmd,
				}
				for _, d := range safe {
					switch d.kind {
					case driftKindTHP:
						if err := writer.Write(ctx, d.sysfsPath, d.want); err != nil {
							logger().Warn("hostmetrics: THP drift heal failed",
								"key", d.key, "want", d.want, "error", err)
						} else {
							r.logKernelDriftAction(fmt.Sprintf("healed THP %s %s->%s", d.key, d.got, d.want))
						}
					case driftKindRPFilter:
						targetPath := filepath.Join(procRoot, "sys", "net", "ipv4", "conf", d.key, "rp_filter")
						kv := fmt.Sprintf("net.ipv4.conf.%s.rp_filter=%s", d.key, d.want)
						if err := writer.Write(ctx, targetPath, d.want); err != nil {
							logger().Warn("hostmetrics: rp_filter drift heal failed",
								"key", d.key, "want", d.want, "error", err)
						} else {
							r.logKernelDriftAction(fmt.Sprintf("healed %s (was %s)", kv, d.got))
						}
					case driftKindIPv4Forward:
						kv := "net.ipv4.ip_forward=" + d.want
						if err := writer.Write(ctx, d.sysfsPath, d.want); err != nil {
							logger().Warn("hostmetrics: ip_forward drift heal failed",
								"want", d.want, "error", err)
						} else {
							r.logKernelDriftAction(fmt.Sprintf("healed %s (was %s)", kv, d.got))
						}
					case driftKindIPv6Forward:
						kv := "net.ipv6.conf.all.forwarding=" + d.want
						if err := writer.Write(ctx, d.sysfsPath, d.want); err != nil {
							logger().Warn("hostmetrics: ipv6 forwarding drift heal failed",
								"want", d.want, "error", err)
						} else {
							r.logKernelDriftAction(fmt.Sprintf("healed %s (was %s)", kv, d.got))
						}
					case driftKindMaxMapCount:
						kv := "vm.max_map_count=" + d.want
						if err := writer.Write(ctx, d.sysfsPath, d.want); err != nil {
							logger().Warn("hostmetrics: vm.max_map_count drift heal failed",
								"want", d.want, "error", err)
						} else {
							r.logKernelDriftAction(fmt.Sprintf("healed %s (was %s)", kv, d.got))
						}
					}
				}
			}
		}
	}

	r.kernelDriftStreak++
	if r.kernelDriftStreak >= kernelDriftConfirmTicks && r.deps.Store != nil {
		latchName := latchdefs.LatchFilePrefix + latchdefs.LatchHostKernelDrift
		wasLatched := r.deps.Store.Exists(latchdefs.LatchHostKernelDrift)
		ev := formatKernelDriftEvidence(drifts)
		r.ensureStateLatch(r.statePath(latchName), latchName, ev)
		if !wasLatched {
			logger().Warn("hostmetrics: persistent kernel sysctl drift latched",
				"streak", r.kernelDriftStreak, "evidence", ev)
			if r.deps.Escalate != nil {
				r.deps.Escalate.ReportLatch("hostmetrics", latchdefs.LatchHostKernelDrift,
					r.deps.NodeName, "Persistent host kernel sysctl drift: "+ev,
					"Check for conflicting sysctl daemon or node-config-agent override on host")
			}
		}
	}
}
