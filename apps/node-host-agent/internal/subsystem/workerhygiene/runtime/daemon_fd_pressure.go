// daemon_fd_pressure.go — P0-5 per-daemon open-FD exhaustion & containerd
// meta.db bloat guard (wdeps.CheckDaemonFDPressure).
//
// Reuses the cycle-shared /proc PID list (CyclePIDs / e.PidsOnce) to check
// open_fds / RLIMIT_NOFILE(soft) for containerd, kubelet, cilium-agent,
// k0sworker, and k0scontroller, plus containerd meta.db size + CRI latency.
// Latches state-daemon-fd-pressure (NodeCondition DaemonFDPressure) after:
//   - 3 consecutive ticks >=85% FD utilization (clears <75% hysteresis), OR
//   - containerd meta.db > ceiling (default 1GiB) sustained >=15m alongside
//     elevated CRI latency.
//
// On latch entry, samples at most 1,024 entries of /proc/<pid>/fd to log the
// top FD leak categories (socket, pipe, anon_inode:inotify, (deleted), other).
// NEVER sends SIGKILL to containerd.
package runtime

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	daemonFDEnterRatio       = 0.85
	daemonFDClearRatio       = 0.75
	daemonFDConfirmTicks     = 3
	daemonFDMetaDBWindow     = 15 * time.Minute
	daemonFDSampleCap        = 1024
	daemonFDMetaProbeTimeout = 5 * time.Second
	daemonFDMetaDBRel        = "containerd/io.containerd.metadata.v1.bolt/meta.db"
)

var watchedFDsDaemons = []struct {
	name       string
	comm       string
	cmdlineArg string
}{
	{"containerd", "containerd", ""},
	{"kubelet", "kubelet", ""},
	{"cilium-agent", "cilium-agent", ""},
	{"k0sworker", "k0s", "worker"},
	{"k0scontroller", "k0s", "controller"},
}

// DaemonFDPressureCheck monitors critical daemon FD ratios and containerd meta.db bloat.
type DaemonFDPressureCheck struct {
	d              *wdeps.Deps
	fdHighStreak   int
	fdLatched      bool
	fdRehydrated   bool
	metaBloatSince time.Time
}

// NewDaemonFDPressure builds the P0-5 daemon-fd-pressure check.
func NewDaemonFDPressure(d *wdeps.Deps) *DaemonFDPressureCheck {
	return &DaemonFDPressureCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *DaemonFDPressureCheck) Name() string { return wdeps.CheckDaemonFDPressure }

type daemonFDSample struct {
	daemon string
	pid    int
	open   int
	soft   uint64
	ratio  float64
}

type fdCategoryCount struct {
	category string
	count    int
}

// Run executes one daemon-fd-pressure evaluation round.
func (c *DaemonFDPressureCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Cfg.Runtime.DaemonFDPressureMode == envx.ModeOff {
		c.d.CycleResult(wdeps.CheckDaemonFDPressure, subframe.ResultDisabled)
		return
	}
	if c.d.Gated(e, wdeps.CheckDaemonFDPressure) {
		return
	}

	apiOK := e != nil && e.APIOK
	now := c.d.Cfg.Seams.Host.Clock.Now()
	metaBytes, metaLatSec, metaLatched := c.evaluateMetaDB(ctx, now)
	worst, scanOK := c.scanWorstDaemonFD(e)
	if scanOK {
		rehydrating := !c.fdRehydrated
		c.fdRehydrated = true
		if worst.daemon != "" {
			// Rehydrate RAM hysteresis once on cold start from the persisted
			// state-daemon-fd-pressure latch only when the persisted latch
			// source marker was NOT "meta" (meta.db-only), because
			// metaBloatSince starts at zero on cold start and !metaLatched
			// alone cannot distinguish a meta.db-only latch from an FD latch.
			if rehydrating && !metaLatched && !c.fdLatched && c.d.State.Exists(latchdefs.LatchDaemonFDPressure) {
				if c.d.State.ReadString(daemonFDLatchSourceFile) != "meta" {
					c.fdLatched = true
				}
			}
			switch {
			case worst.ratio >= daemonFDEnterRatio:
				c.fdHighStreak++
				if c.fdHighStreak >= daemonFDConfirmTicks {
					c.fdLatched = true
				}
			case worst.ratio < daemonFDClearRatio:
				c.fdHighStreak = 0
				c.fdLatched = false
			default:
				// Between 75% and 85%: require 3 consecutive >=85% ticks to enter,
				// but hold an already-armed latch until utilization drops <75%.
				c.fdHighStreak = 0
			}
		} else if apiOK {
			// No watched daemons found on this scan (and API was reachable so
			// cilium-agent wasn't merely unverified) — clear FD pressure.
			c.fdHighStreak = 0
			c.fdLatched = false
		}
	}

	if c.fdLatched || metaLatched {
		var parts []string
		if c.fdLatched && worst.daemon != "" {
			parts = append(parts, fmt.Sprintf("%s(pid=%d) fds=%d/%d (%.1f%%)",
				worst.daemon, worst.pid, worst.open, worst.soft, worst.ratio*100))
		} else if c.fdLatched {
			parts = append(parts, "daemon fd hysteresis latched")
		}
		if metaLatched {
			parts = append(parts, fmt.Sprintf("meta.db=%dB cri_latency=%.3fs", metaBytes, metaLatSec))
		}
		wasLatched := c.d.State.Exists(latchdefs.LatchDaemonFDPressure)
		if !wasLatched && c.fdLatched && worst.pid > 0 {
			cats := c.sampleFDCategories(worst.pid, daemonFDSampleCap)
			if len(cats) > 0 {
				topStr := formatFDCategoryCounts(cats)
				parts = append(parts, "top_fds=["+topStr+"]")
				logger().Warn("daemon FD pressure latch entered",
					"daemon", worst.daemon, "pid", worst.pid,
					"open_fds", worst.open, "soft_limit", worst.soft,
					"ratio", worst.ratio, "top_categories", topStr)
			}
		} else if !wasLatched && metaLatched {
			logger().Warn("containerd meta.db bloat + CRI latency latch entered",
				"bytes", metaBytes, "ceiling", c.d.Cfg.Runtime.ContainerdMetaDBCeilingBytes,
				"cri_latency_s", metaLatSec)
		}
		c.d.State.Enter(latchdefs.LatchDaemonFDPressure, strings.Join(parts, "; "))
		switch {
		case c.fdLatched && metaLatched:
			_ = c.d.State.WriteString(daemonFDLatchSourceFile, "fd+meta")
		case c.fdLatched:
			_ = c.d.State.WriteString(daemonFDLatchSourceFile, "fd")
		default:
			_ = c.d.State.WriteString(daemonFDLatchSourceFile, "meta")
		}
		c.d.Actions.WithLabelValues(wdeps.CheckDaemonFDPressure, "detect").Inc()
		c.d.CycleResult(wdeps.CheckDaemonFDPressure, "ok")
		return
	}

	if !scanOK {
		c.d.CycleResult(wdeps.CheckDaemonFDPressure, "abort")
		return
	}
	c.d.State.Exit(latchdefs.LatchDaemonFDPressure, nil)
	c.d.State.ClearFile(daemonFDLatchSourceFile)
	c.d.CycleResult(wdeps.CheckDaemonFDPressure, "ok")
}

func (c *DaemonFDPressureCheck) scanWorstDaemonFD(e *wdeps.CycleEnv) (daemonFDSample, bool) {
	pids, ok := c.d.CyclePIDs(e)
	if !ok {
		return daemonFDSample{}, false
	}
	var stats map[int]procfs.Stat
	if e != nil && e.StatsOnce != nil {
		stats = e.StatsOnce()
	}
	kubeSystemUIDs := map[string]bool{}
	if e != nil && e.APIOK {
		for i := range e.Pods {
			if e.Pods[i].Namespace == "kube-system" && e.Pods[i].UID != "" {
				kubeSystemUIDs[string(e.Pods[i].UID)] = true
			}
		}
	}
	var worst daemonFDSample
	scanOK := true
	for _, pid := range pids {
		comm := ""
		st, hasStat := stats[pid]
		if hasStat && st.Comm != "" {
			comm = st.Comm
		} else if raw, err := os.ReadFile(c.d.Proc.File(pid, "comm")); err == nil {
			comm = strings.TrimSpace(string(raw))
		} else if !procfs.IsGone(err) {
			scanOK = false
			continue
		}
		if comm == "cilium-agent" && (e == nil || !e.APIOK) {
			// API unreachable: cannot verify whether cilium-agent belongs to
			// kube-system, so mark scan inconclusive and never clear a live latch.
			scanOK = false
			continue
		}
		daemon := c.matchWatchedDaemon(pid, comm, st, hasStat, kubeSystemUIDs)
		if daemon == "" {
			continue
		}
		soft, sok := readSoftNofileLimit(c.d.Proc.File(pid, "limits"))
		if !sok {
			continue
		}
		entries, err := os.ReadDir(c.d.Proc.File(pid, "fd"))
		if err != nil {
			if !procfs.IsGone(err) {
				scanOK = false
			}
			continue
		}
		ratio := float64(len(entries)) / float64(soft)
		if ratio > worst.ratio || worst.daemon == "" {
			worst = daemonFDSample{
				daemon: daemon,
				pid:    pid,
				open:   len(entries),
				soft:   soft,
				ratio:  ratio,
			}
		}
	}
	return worst, scanOK
}

func (c *DaemonFDPressureCheck) matchWatchedDaemon(pid int, comm string, st procfs.Stat, hasStat bool, kubeSystemUIDs map[string]bool) string {
	var (
		argv     []string
		readArgv bool
	)
	for _, d := range watchedFDsDaemons {
		if comm != d.comm {
			continue
		}
		if d.cmdlineArg != "" {
			if !readArgv {
				if !hasStat {
					st, hasStat = c.d.Proc.Stat(pid)
				}
				argv = c.d.Proc.CmdlineIfUnblocked(pid, st, hasStat)
				readArgv = true
			}
			if len(argv) <= 1 || argv[1] != d.cmdlineArg {
				continue
			}
		}
		if c.verifyWatchedDaemonIdentity(pid, d.name, kubeSystemUIDs) {
			return d.name
		}
		return ""
	}
	return ""
}

func (c *DaemonFDPressureCheck) verifyWatchedDaemonIdentity(pid int, daemon string, kubeSystemUIDs map[string]bool) bool {
	ruid, euid, err := c.d.Proc.StatusUIDs(pid)
	if err != nil || ruid != 0 || euid != 0 {
		return false
	}
	if daemon == "cilium-agent" {
		if len(kubeSystemUIDs) == 0 {
			return false
		}
		uid, ok := wdeps.PodUIDForPID(c.d, pid)
		return ok && kubeSystemUIDs[uid]
	}
	cg, err := os.ReadFile(c.d.Proc.File(pid, "cgroup"))
	if err != nil {
		return false
	}
	return !strings.Contains(string(cg), "kubepods")
}

func readSoftNofileLimit(path string) (uint64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if !strings.HasPrefix(line, "Max open files") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 5 {
			return 0, false
		}
		soft, err := strconv.ParseUint(f[3], 10, 64)
		if err != nil || soft == 0 {
			return 0, false
		}
		return soft, true
	}
	return 0, false
}

func (c *DaemonFDPressureCheck) evaluateMetaDB(ctx context.Context, now time.Time) (int64, float64, bool) {
	metaBytes := c.d.CtrMetaDBBytes
	if fi, err := os.Stat(filepath.Join(c.d.Cfg.K0sDataDir, daemonFDMetaDBRel)); err == nil {
		metaBytes = fi.Size()
	}
	ceiling := c.d.Cfg.Runtime.ContainerdMetaDBCeilingBytes
	if ceiling <= 0 || metaBytes <= ceiling {
		c.metaBloatSince = time.Time{}
		return metaBytes, 0, false
	}
	latSec := c.d.CtrMetaProbeLatencySec
	if latSec <= 0 && c.d.Cfg.Seams.Probe.ProbeUnixSock != nil {
		start := c.d.Cfg.Seams.Host.Clock.Now()
		if err := c.d.Cfg.Seams.Probe.ProbeUnixSock(ctx, c.d.Cfg.CtrSocket, daemonFDMetaProbeTimeout); err == nil {
			latSec = c.d.Cfg.Seams.Host.Clock.Now().Sub(start).Seconds()
		}
	}
	floorSec := c.d.Cfg.Runtime.ContainerdMetaDBLatencyFloor.Seconds()
	if latSec < floorSec {
		c.metaBloatSince = time.Time{}
		return metaBytes, latSec, false
	}
	if c.metaBloatSince.IsZero() {
		c.metaBloatSince = now
	}
	return metaBytes, latSec, now.Sub(c.metaBloatSince) >= daemonFDMetaDBWindow
}

func (c *DaemonFDPressureCheck) sampleFDCategories(pid, capEntries int) []fdCategoryCount {
	if capEntries <= 0 {
		return nil
	}
	fdDir := c.d.Proc.File(pid, "fd")
	f, err := os.Open(fdDir)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	names, err := f.Readdirnames(capEntries)
	if len(names) == 0 && err != nil && !errors.Is(err, io.EOF) {
		return nil
	}
	counts := map[string]int{}
	for _, name := range names {
		target, err := os.Readlink(filepath.Join(fdDir, name))
		if err != nil {
			continue
		}
		counts[classifyFDTarget(target)]++
	}
	out := make([]fdCategoryCount, 0, len(counts))
	for cat, cnt := range counts {
		out = append(out, fdCategoryCount{category: cat, count: cnt})
	}
	slices.SortFunc(out, func(a, b fdCategoryCount) int {
		if c := cmp.Compare(b.count, a.count); c != 0 {
			return c
		}
		return cmp.Compare(a.category, b.category)
	})
	return out
}

func classifyFDTarget(target string) string {
	switch {
	case strings.HasPrefix(target, "socket:["):
		return "socket"
	case strings.HasPrefix(target, "pipe:["):
		return "pipe"
	case strings.HasPrefix(target, "anon_inode:inotify"):
		return "anon_inode:inotify"
	case strings.HasSuffix(target, " (deleted)"):
		return "(deleted)"
	default:
		return "other"
	}
}

func formatFDCategoryCounts(cats []fdCategoryCount) string {
	parts := make([]string, 0, len(cats))
	for _, c := range cats {
		parts = append(parts, fmt.Sprintf("%s=%d", c.category, c.count))
	}
	return strings.Join(parts, ",")
}

const daemonFDLatchSourceFile = "daemon-fd-pressure-source"
