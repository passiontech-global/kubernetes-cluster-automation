// writeback_oom_drift.go — Wave 19 (#6) observe-only worker daemon
// oom_score_adj drift and Linux vm.dirty_ratio writeback-stall pressure check.
// Strictly observe-only: never runtime-writes /proc/<pid>/oom_score_adj on
// pods (cilium-agent is managed by kubelet PriorityClass) and never runs
// sync or drop_caches on writeback stalls.
package kernelfail

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/promfile"
)

const (
	daemonOOMScoreWarnCeiling    = -500
	writebackPressureMinBytes    = uint64(2) << 30 // 2 GiB Dirty + Writeback
	writebackPressureIOFullAvg10 = 20.0            // 20% disk PSI io full avg10
	writebackPressureMinTicks    = 2               // >=2 consecutive ticks
	// 30 GiB cutoff matches real 32 GiB servers (~30.5-31.4 GiB usable MemTotal
	// after BIOS/crashkernel reservations).
	writebackPostureMinMemBytes = uint64(30) << 30
	writebackPostureDirtyRatio  = uint64(15)
	writebackSuspectCadence     = 15 * time.Minute
	writebackOOMPromFile        = "node-agent-writeback-oom.prom"
)

type writebackOOMState struct {
	pressureStreak int
}

// parsePSIIOFullAvg10 extracts "full avg10=<float>" from /proc/pressure/io.
func parsePSIIOFullAvg10(data []byte) (float64, bool) {
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "full" {
			continue
		}
		for _, tok := range fields[1:] {
			if val, ok := strings.CutPrefix(tok, "avg10="); ok {
				v, err := strconv.ParseFloat(val, 64)
				if err == nil {
					return v, true
				}
			}
		}
	}
	return 0, false
}

func readProcUint64File(path string) (uint64, bool) {
	b, err := os.ReadFile(path) // #nosec G304 -- procfs path rooted under configured ProcRoot
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// updateWritebackAndOOMDrift evaluates daemon oom_score_adj drift (> -500),
// vm.dirty_* posture drift on >=32 GiB hosts, and sustained Dirty+Writeback
// stall pressure (>2 GiB && PSI io full avg10 > 20% for >=2 ticks).
// Strictly observe-only: never modifies /proc/<pid>/oom_score_adj and never
// invokes sync or drop_caches.
func (r *Runner) updateWritebackAndOOMDrift() {
	// 1. Daemon oom_score_adj drift observation (includes cilium-agent observe-only).
	if r.deps.DaemonOOMScores != nil {
		scores := r.deps.DaemonOOMScores()
		if len(scores) > 0 {
			var drifted []string
			for comm, score := range scores {
				if score > daemonOOMScoreWarnCeiling {
					drifted = append(drifted, fmt.Sprintf("%s=%d", comm, score))
				}
			}
			if len(drifted) > 0 {
				slices.Sort(drifted)
				if r.deps.Store != nil {
					r.deps.Store.SuspectLog("daemon-oom-score-drift", fmt.Sprintf(
						"suspect: critical daemon oom_score_adj drifted above %d (observe-only): %s",
						daemonOOMScoreWarnCeiling, strings.Join(drifted, ", ")),
						writebackSuspectCadence)
				}
			}
		}
	}

	// 2. Linux vm.dirty_ratio posture & sustained writeback-stall pressure.
	mi := r.readProcMeminfo()
	if mi.readErr {
		return
	}
	var b promfile.Builder
	wroteAny := false

	if mi.hasMemTotal && r.deps.ProcRoot != "" {
		dirtyBytes, okB := readProcUint64File(filepath.Join(r.deps.ProcRoot, "sys", "vm", "dirty_bytes"))
		dirtyRatio, okR := readProcUint64File(filepath.Join(r.deps.ProcRoot, "sys", "vm", "dirty_ratio"))
		if okB && okR {
			if mi.memTotalKB*1024 >= writebackPostureMinMemBytes &&
				dirtyBytes == 0 && dirtyRatio >= writebackPostureDirtyRatio {
				if r.deps.Store != nil {
					r.deps.Store.SuspectLog("writeback-posture-drift", fmt.Sprintf(
						"suspect: unbounded writeback posture on >=32GiB host (MemTotal=%dMiB vm.dirty_bytes=0 vm.dirty_ratio=%d; observe-only)",
						mi.memTotalKB/1024, dirtyRatio),
						writebackSuspectCadence)
				}
			}
		}
	}

	if mi.hasDirty && mi.hasWriteback && r.deps.ProcRoot != "" {
		dirtyWBBytes := (mi.dirtyKB + mi.writebackKB) * 1024
		ioData, ioErr := os.ReadFile(filepath.Join(r.deps.ProcRoot, "pressure", "io")) // #nosec G304 -- procfs path under ProcRoot
		ioFullAvg10, ioOK := float64(0), false
		if ioErr == nil {
			ioFullAvg10, ioOK = parsePSIIOFullAvg10(ioData)
		}
		if dirtyWBBytes > writebackPressureMinBytes && ioOK && ioFullAvg10 > writebackPressureIOFullAvg10 {
			r.writebackOOM.pressureStreak++
			if r.writebackOOM.pressureStreak >= writebackPressureMinTicks && r.deps.Store != nil {
				r.deps.Store.SuspectLog("writeback-stall-pressure", fmt.Sprintf(
					"suspect: kernel page-cache writeback stall pressure (observe-only, no sync/drop_caches) "+
						"dirty=%dMiB writeback=%dMiB io_full_avg10=%.1f%% streak=%d",
					mi.dirtyKB/1024, mi.writebackKB/1024, ioFullAvg10, r.writebackOOM.pressureStreak),
					writebackSuspectCadence)
			}
		} else {
			r.writebackOOM.pressureStreak = 0
		}
		pressureVal := 0.0
		if r.writebackOOM.pressureStreak >= writebackPressureMinTicks {
			pressureVal = 1
		}
		b.Gauge("node_host_agent_writeback_stall_pressure",
			"1 when Dirty+Writeback > 2GiB and PSI io full avg10 > 20% for >=2 consecutive ticks (observe-only).",
			pressureVal)
		wroteAny = true
	}

	if wroteAny && (r.deps.TextfileDir != "" || r.deps.HostRoot != "") {
		_ = promfile.WriteLogged(r.textfileDir(), writebackOOMPromFile, []byte(b.String()), nil)
	}
}
