// storage_fabric.go — Wave 13A.4 block storage fabric (iSCSI / NVMe-oF) and
// software RAID (/proc/mdstat) detectors (LatchStorageFabricDegraded,
// LatchRAIDArrayDegraded). Pure /proc/mdstat & dmsetup parsers live in
// storage_fabric_parse.go.
//
// 100% pure /sys and /proc reads — zero subprocess forks.
// Strictly presence-gated: if no iSCSI sessions, no NVMe-oF (tcp/rdma)
// controllers, and no active md* arrays exist on the host, immediately
// no-ops (clearing any stale latches if previously held).
package kernelfail

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// DefaultOrphanRBDMinAge is how long an unmounted/unreferenced kernel RBD
	// device under /sys/bus/rbd/devices/* must persist before being flagged.
	DefaultOrphanRBDMinAge = 30 * time.Minute

	storageFabricDegradedWindow = 5 * time.Minute
	storageFabricClearTicks     = 2
)

type storageFabricState struct {
	degradedSince time.Time
	cleanTicks    int
}

// OrphanRBDSnapshot holds the latest presence-gated /sys/bus/rbd/devices scan.
type OrphanRBDSnapshot struct {
	Sampled bool
	Present bool
	Count   int
	At      time.Time
}

type orphanRBDState struct {
	firstSeen map[string]time.Time
	mu        sync.Mutex
	latest    OrphanRBDSnapshot
}

// LatestOrphanRBD returns the most recent orphan RBD scan snapshot.
func (r *Runner) LatestOrphanRBD() OrphanRBDSnapshot {
	r.orphanRBD.mu.Lock()
	defer r.orphanRBD.mu.Unlock()
	return r.orphanRBD.latest
}

func (r *Runner) updateStorageFabricAndRAID(ctx context.Context) {
	r.updateStorageFabric(ctx)
	r.updateOrphanRBD()
	r.updateRAIDArrays()
}

func (r *Runner) updateStorageFabric(ctx context.Context) {
	now := time.Now()
	if r.deps.Clock != nil {
		now = r.deps.Clock.Now()
	}

	iscsiCount, iscsiIssues, iscsiOK := scanISCSISessions(r.deps.SysISCSISessionDir)
	nvmeCount, nvmeIssues, nvmeOK := scanNVMeOFControllers(r.deps.SysNVMeDir)
	mpathCount, mpathIssues, mpathOK := r.scanDMMultipath(ctx)

	// Presence gate: no iSCSI sessions, no NVMe-oF (tcp/rdma) controllers,
	// and no dm-multipath devices -> clear any stale latch ONLY when all scans
	// succeeded (absent sysfs dirs count as ok=true; non-ENOENT errors preserve state).
	if iscsiCount == 0 && nvmeCount == 0 && mpathCount == 0 {
		if !iscsiOK || !nvmeOK || !mpathOK {
			r.touchHeldLatch(latchdefs.LatchStorageFabricDegraded)
			return
		}
		r.storageFabric.degradedSince = time.Time{}
		r.storageFabric.cleanTicks = 0
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchStorageFabricDegraded, nil)
		}
		return
	}

	issues := append(iscsiIssues, nvmeIssues...)
	issues = append(issues, mpathIssues...)
	latchName := latchdefs.LatchFilePrefix + latchdefs.LatchStorageFabricDegraded
	latchPath := r.statePath(latchName)

	if len(issues) > 0 {
		r.storageFabric.cleanTicks = 0
		if r.storageFabric.degradedSince.IsZero() || now.Before(r.storageFabric.degradedSince) {
			r.storageFabric.degradedSince = now
		}
		if now.Sub(r.storageFabric.degradedSince) >= storageFabricDegradedWindow {
			r.ensureStateLatch(latchPath, latchName, strings.Join(issues, "; "))
		} else {
			r.touchHeldLatch(latchdefs.LatchStorageFabricDegraded)
		}
		return
	}

	if !iscsiOK || !nvmeOK || !mpathOK {
		r.touchHeldLatch(latchdefs.LatchStorageFabricDegraded)
		return
	}

	r.storageFabric.degradedSince = time.Time{}
	r.storageFabric.cleanTicks++
	if r.storageFabric.cleanTicks >= storageFabricClearTicks {
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchStorageFabricDegraded, nil)
		}
		r.storageFabric.cleanTicks = 0
	} else {
		r.touchHeldLatch(latchdefs.LatchStorageFabricDegraded)
	}
}

func scanISCSISessions(dir string) (count int, issues []string, ok bool) {
	if dir == "" {
		return 0, nil, true
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0, nil, os.IsNotExist(err)
	}
	if len(ents) == 0 {
		return 0, nil, true
	}
	for _, e := range ents {
		if !e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "session") {
			continue
		}
		count++
		state := strings.ToUpper(readTrimmedSysfs(filepath.Join(dir, name, "state")))
		switch state {
		case "FAILED", "FREE", "RECOVERY":
			issues = append(issues, fmt.Sprintf("iscsi:%s=%s", name, state))
		}
	}
	return count, issues, true
}

func scanNVMeOFControllers(dir string) (count int, issues []string, ok bool) {
	if dir == "" {
		return 0, nil, true
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0, nil, os.IsNotExist(err)
	}
	if len(ents) == 0 {
		return 0, nil, true
	}
	for _, e := range ents {
		if !e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "nvme") {
			continue
		}
		transport := strings.ToLower(readTrimmedSysfs(filepath.Join(dir, name, "transport")))
		if transport != "tcp" && transport != "rdma" {
			// Ignore local PCIe / loop / unknown controllers.
			continue
		}
		count++
		state := strings.ToLower(readTrimmedSysfs(filepath.Join(dir, name, "state")))
		switch state {
		case "connecting", "resetting", "deleting", "deleting (no io)", "dead":
			issues = append(issues, fmt.Sprintf("nvme:%s(%s)=%s", name, transport, state))
		}
	}
	return count, issues, true
}

func (r *Runner) updateRAIDArrays() {
	mdPath := r.deps.ProcMDStatFile
	if mdPath == "" {
		return
	}
	data, err := os.ReadFile(mdPath)
	if err != nil {
		if os.IsNotExist(err) {
			if r.deps.Store != nil {
				r.deps.Store.Exit(latchdefs.LatchRAIDArrayDegraded, nil)
			}
			return
		}
		r.touchHeldLatch(latchdefs.LatchRAIDArrayDegraded)
		return
	}

	activeCount, issues := parseMDStat(string(data))
	if activeCount == 0 {
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchRAIDArrayDegraded, nil)
		}
		return
	}
	if len(issues) > 0 {
		latchName := latchdefs.LatchFilePrefix + latchdefs.LatchRAIDArrayDegraded
		r.ensureStateLatch(r.statePath(latchName), latchName, strings.Join(issues, "; "))
		return
	}
	if r.deps.Store != nil {
		r.deps.Store.Exit(latchdefs.LatchRAIDArrayDegraded, nil)
	}
}

// --- P1-3: Orphan kernel /sys/bus/rbd/devices/* detector (strictly detect-only) ---

func (r *Runner) updateOrphanRBD() {
	now := time.Now()
	if r.deps.Clock != nil {
		now = r.deps.Clock.Now()
	}
	if r.deps.OrphanRBDMode == envx.ModeOff || r.deps.SysRBDDevicesDir == "" {
		r.setOrphanRBDSnapshot(OrphanRBDSnapshot{Sampled: true, Present: false, At: now})
		return
	}
	devIDs, ok, _ := procfs.ListRBDDeviceIDs(r.deps.SysRBDDevicesDir)
	if !ok {
		return
	}
	if len(devIDs) == 0 {
		r.orphanRBD.firstSeen = nil
		r.setOrphanRBDSnapshot(OrphanRBDSnapshot{Sampled: true, Present: true, Count: 0, At: now})
		return
	}

	mountedOrReferenced := r.collectReferencedRBDDevices(devIDs)
	if mountedOrReferenced == nil {
		// Inconclusive mountinfo read — preserve existing tracking without flagging.
		return
	}

	if r.orphanRBD.firstSeen == nil {
		r.orphanRBD.firstSeen = map[string]time.Time{}
	}
	liveSet := make(map[string]bool, len(devIDs))
	orphans := 0
	minAge := r.deps.OrphanRBDMinAge
	if minAge <= 0 {
		minAge = DefaultOrphanRBDMinAge
	}
	for _, id := range devIDs {
		liveSet[id] = true
		if mountedOrReferenced[id] {
			delete(r.orphanRBD.firstSeen, id)
			continue
		}
		first, ok := r.orphanRBD.firstSeen[id]
		if !ok || now.Before(first) {
			r.orphanRBD.firstSeen[id] = now
			continue
		}
		if now.Sub(first) >= minAge {
			orphans++
		}
	}
	for id := range r.orphanRBD.firstSeen {
		if !liveSet[id] {
			delete(r.orphanRBD.firstSeen, id)
		}
	}

	if orphans > 0 {
		logger().Warn("orphan kernel RBD devices detected (detect-only)",
			"orphan_count", orphans, "min_age", minAge.String())
	}
	r.setOrphanRBDSnapshot(OrphanRBDSnapshot{
		Sampled: true,
		Present: true,
		Count:   orphans,
		At:      now,
	})
}

func (r *Runner) setOrphanRBDSnapshot(s OrphanRBDSnapshot) {
	r.orphanRBD.mu.Lock()
	r.orphanRBD.latest = s
	r.orphanRBD.mu.Unlock()
}

// collectReferencedRBDDevices cross-checks mapped RBD device IDs against
// MountinfoFile (/proc/1/mountinfo) and active pod volume directories. Returns
// nil when MountinfoFile fails with a non-ENOENT error (inconclusive).
func (r *Runner) collectReferencedRBDDevices(devIDs []string) map[string]bool {
	return procfs.CollectReferencedRBDDevices(
		r.deps.SysRBDDevicesDir, r.deps.MountinfoFile, r.deps.KubeletPodsDir, devIDs)
}

func matchesRBDDeviceRef(path, id string) bool {
	return procfs.MatchesRBDDeviceRef(path, id)
}
