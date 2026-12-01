// thinpool.go — W10-11b: LVM thin-pool and ZFS zpool capacity exhaustion guard.
//
// Polls at most once every 2m (rate-limited across hostmetrics' 30s ticks):
//   - LVM thin pools via `lvs --noheadings --units b --select 'lv_attr=~^t' -o vg_name,lv_name,lv_attr,data_percent,metadata_percent`,
//     ONLY when a thin-pool device (-tpool/_tdata/_tmeta) exists under /dev/mapper
//     or /sys/block/dm-*/dm/name (clean no-op otherwise).
//     Breach: data_percent >= 85% or metadata_percent >= 80%.
//   - ZFS pools via `zpool list -H -p -o name,cap`, ONLY when /sys/module/zfs exists
//     (clean no-op otherwise).
//     Breach: cap >= 85%.
//
// Sets/clears state-storage-thinpool-pressure (StorageThinPoolPressure) and caches
// the latest per-pool percentages for hostmetrics' Prometheus collector.
package kernelfail

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

const (
	// DefaultThinPoolDataPercentThreshold is the LVM thin-pool data% breach floor.
	DefaultThinPoolDataPercentThreshold = 85.0
	// DefaultThinPoolMetadataPercentThreshold is the LVM thin-pool metadata% breach floor.
	DefaultThinPoolMetadataPercentThreshold = 80.0
	// DefaultZFSZpoolCapacityThreshold is the ZFS pool cap% breach floor.
	DefaultZFSZpoolCapacityThreshold = 85.0

	thinPoolCheckInterval = 2 * time.Minute
)

// LVMThinPoolStat holds one LVM thin-pool's utilization percentages.
type LVMThinPoolStat struct {
	VG              string
	LV              string
	DataPercent     float64
	MetadataPercent float64
}

// ZPoolStat holds one ZFS pool's capacity percentage.
type ZPoolStat struct {
	Name            string
	CapacityPercent float64
}

// ThinPoolSnapshot is the cached storage thin-pool/zpool snapshot exposed to
// hostmetrics' Prometheus collector.
type ThinPoolSnapshot struct {
	Sampled  bool
	At       time.Time
	LVMPools []LVMThinPoolStat
	ZFSPools []ZPoolStat
}

type thinPoolState struct {
	mu         sync.Mutex
	lastCheck  time.Time
	hasChecked bool
	latest     ThinPoolSnapshot
}

// LatestThinPool returns the most recent thin-pool/zpool snapshot.
func (r *Runner) LatestThinPool() ThinPoolSnapshot {
	r.thinPool.mu.Lock()
	defer r.thinPool.mu.Unlock()
	out := r.thinPool.latest
	if len(out.LVMPools) > 0 {
		out.LVMPools = append([]LVMThinPoolStat(nil), out.LVMPools...)
	}
	if len(out.ZFSPools) > 0 {
		out.ZFSPools = append([]ZPoolStat(nil), out.ZFSPools...)
	}
	return out
}

func (r *Runner) setLatestThinPool(snap ThinPoolSnapshot) {
	r.thinPool.mu.Lock()
	defer r.thinPool.mu.Unlock()
	r.thinPool.latest = snap
}

func (r *Runner) updateStorageThinPoolPressure(ctx context.Context) {
	now := r.deps.Clock.Now()
	if r.thinPool.hasChecked && !now.Before(r.thinPool.lastCheck) &&
		now.Sub(r.thinPool.lastCheck) < thinPoolCheckInterval {
		return
	}
	r.thinPool.lastCheck = now
	r.thinPool.hasChecked = true

	hasLVM := hasLVMThinPoolDevice(r.deps.DevMapperDir, r.deps.SysBlockDir)
	hasZFS := hasZFSModule(r.deps.ZFSModuleDir)

	if !hasLVM && !hasZFS {
		r.setLatestThinPool(ThinPoolSnapshot{})
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchStorageThinPoolPressure, nil)
		}
		return
	}

	var (
		lvmPools        []LVMThinPoolStat
		zfsPools        []ZPoolStat
		breaches        []string
		lvmInconclusive bool
		zfsInconclusive bool
	)

	if hasLVM {
		out, err := r.deps.RunHostCmd(ctx,
			"lvs", "--noheadings", "--units", "b",
			"--select", "lv_attr=~^t",
			"-o", "vg_name,lv_name,lv_attr,data_percent,metadata_percent")
		if err != nil {
			lvmInconclusive = true
			logger().Debug("hostmetrics: lvs thin-pool probe failed", "error", err)
		} else {
			lvmPools = parseLVSThinPools(out)
			for _, p := range lvmPools {
				if p.DataPercent >= DefaultThinPoolDataPercentThreshold ||
					p.MetadataPercent >= DefaultThinPoolMetadataPercentThreshold {
					breaches = append(breaches, fmt.Sprintf(
						"lvm=%s/%s(data=%.1f%%,meta=%.1f%%)",
						p.VG, p.LV, p.DataPercent, p.MetadataPercent))
				}
			}
		}
	}

	if hasZFS {
		out, err := r.deps.RunHostCmd(ctx, "zpool", "list", "-H", "-p", "-o", "name,cap")
		if err != nil {
			zfsInconclusive = true
			logger().Debug("hostmetrics: zpool list probe failed", "error", err)
		} else {
			zfsPools = parseZPoolList(out)
			for _, p := range zfsPools {
				if p.CapacityPercent >= DefaultZFSZpoolCapacityThreshold {
					breaches = append(breaches, fmt.Sprintf(
						"zfs=%s(cap=%.0f%%)", p.Name, p.CapacityPercent))
				}
			}
		}
	}

	r.setLatestThinPool(ThinPoolSnapshot{
		Sampled:  len(lvmPools) > 0 || len(zfsPools) > 0,
		At:       now,
		LVMPools: lvmPools,
		ZFSPools: zfsPools,
	})

	if len(breaches) > 0 {
		if r.deps.Store != nil {
			latchName := latchdefs.LatchFilePrefix + latchdefs.LatchStorageThinPoolPressure
			latchPath := r.statePath(latchName)
			if r.deps.Store.Dir != "" {
				latchPath = r.deps.Store.Path(latchdefs.LatchStorageThinPoolPressure)
			}
			r.ensureStateLatch(latchPath, latchName, strings.Join(breaches, ", "))
		}
		return
	}
	if !lvmInconclusive && !zfsInconclusive {
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchStorageThinPoolPressure, nil)
		}
		return
	}
	r.touchHeldLatch(latchdefs.LatchStorageThinPoolPressure)
}

func hasLVMThinPoolDevice(devMapperDir, sysBlockDir string) bool {
	if devMapperDir != "" {
		if ents, err := os.ReadDir(devMapperDir); err == nil {
			for _, e := range ents {
				if isThinPoolDMName(e.Name()) {
					return true
				}
			}
		}
	}
	if sysBlockDir != "" {
		if ents, err := os.ReadDir(sysBlockDir); err == nil {
			for _, e := range ents {
				if !strings.HasPrefix(e.Name(), "dm-") {
					continue
				}
				b, rerr := os.ReadFile(filepath.Join(sysBlockDir, e.Name(), "dm", "name"))
				if rerr == nil && isThinPoolDMName(strings.TrimSpace(string(b))) {
					return true
				}
			}
		}
	}
	return false
}

func isThinPoolDMName(name string) bool {
	return strings.HasSuffix(name, "-tpool") ||
		strings.HasSuffix(name, "_tdata") ||
		strings.HasSuffix(name, "_tmeta")
}

func hasZFSModule(zfsModuleDir string) bool {
	if zfsModuleDir == "" {
		return false
	}
	_, err := os.Stat(zfsModuleDir)
	return err == nil
}

func parseLVSThinPools(out string) []LVMThinPoolStat {
	var pools []LVMThinPoolStat
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		if !strings.HasPrefix(f[2], "t") {
			continue
		}
		dataPct, ok := parsePercentField(f[3])
		if !ok {
			continue
		}
		metaPct, mok := parsePercentField(f[4])
		if !mok {
			continue
		}
		pools = append(pools, LVMThinPoolStat{
			VG:              f[0],
			LV:              f[1],
			DataPercent:     dataPct,
			MetadataPercent: metaPct,
		})
	}
	return pools
}

func parseZPoolList(out string) []ZPoolStat {
	var pools []ZPoolStat
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		capPct, ok := parsePercentField(f[1])
		if !ok {
			continue
		}
		pools = append(pools, ZPoolStat{
			Name:            f[0],
			CapacityPercent: capPct,
		})
	}
	return pools
}

func parsePercentField(raw string) (float64, bool) {
	s := strings.TrimSuffix(strings.TrimSpace(raw), "%")
	if s == "" || s == "-" {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}
