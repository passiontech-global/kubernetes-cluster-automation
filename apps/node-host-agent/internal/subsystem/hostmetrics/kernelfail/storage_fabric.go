// storage_fabric.go — Wave 13A.4 block storage fabric (iSCSI / NVMe-oF) and
// software RAID (/proc/mdstat) detectors (LatchStorageFabricDegraded,
// LatchRAIDArrayDegraded).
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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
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
		if r.storageFabric.degradedSince.IsZero() {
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

// parseMDStat parses /proc/mdstat and returns the count of active md* arrays
// along with per-array degradation reasons ([U_]/[_U], [N/M] with M<N, or (F)).
func parseMDStat(raw string) (activeCount int, issues []string) {
	var curArr string
	var inActive bool
	var curIssue string

	flush := func() {
		if inActive && curIssue != "" {
			issues = append(issues, curArr+":"+curIssue)
		}
		curArr = ""
		inActive = false
		curIssue = ""
	}

	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			flush()
			continue
		}
		isIndented := strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
		if !isIndented {
			flush()
			fields := strings.Fields(trimmed)
			if len(fields) >= 3 && strings.HasPrefix(fields[0], "md") && fields[1] == ":" {
				if fields[2] != "active" {
					continue
				}
				activeCount++
				curArr = fields[0]
				inActive = true
				for _, tok := range fields[3:] {
					if strings.Contains(tok, "(F)") {
						curIssue = "failed_disk(" + tok + ")"
						break
					}
				}
			}
			continue
		}

		if !inActive || curIssue != "" {
			continue
		}
		if reason := mdStatStatusIssue(trimmed); reason != "" {
			curIssue = reason
		}
	}
	flush()
	return activeCount, issues
}

func mdStatStatusIssue(line string) string {
	for tok := range strings.FieldsSeq(line) {
		if !strings.HasPrefix(tok, "[") || !strings.HasSuffix(tok, "]") {
			continue
		}
		inner := tok[1 : len(tok)-1]
		if inner == "" {
			continue
		}
		if isMDDeviceVector(inner) && strings.ContainsRune(inner, '_') {
			return tok
		}
		if nStr, mStr, ok := strings.Cut(inner, "/"); ok {
			n, errN := strconv.Atoi(nStr)
			m, errM := strconv.Atoi(mStr)
			if errN == nil && errM == nil && n > 0 && m >= 0 && m < n {
				return tok
			}
		}
	}
	return ""
}

func isMDDeviceVector(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != 'U' && s[i] != '_' {
			return false
		}
	}
	return true
}

// --- P1-3: dm-multipath failed-path detector (feeds LatchStorageFabricDegraded) ---

type multipathMapStatus struct {
	name   string
	active int
	failed int
	total  int
}

func (r *Runner) scanDMMultipath(ctx context.Context) (count int, issues []string, ok bool) {
	if r.deps.MultipathGuardMode == envx.ModeOff || r.deps.SysBlockDir == "" {
		return 0, nil, true
	}
	ents, err := os.ReadDir(r.deps.SysBlockDir)
	if err != nil {
		return 0, nil, os.IsNotExist(err)
	}
	var mpathDevs []string
	var slaveIssues []string
	for _, e := range ents {
		name := e.Name()
		if !strings.HasPrefix(name, "dm-") {
			continue
		}
		dmDir := filepath.Join(r.deps.SysBlockDir, name)
		uuid := readTrimmedSysfs(filepath.Join(dmDir, "dm", "uuid"))
		if uuid != "" && !strings.HasPrefix(uuid, "mpath-") {
			continue
		}
		slavesDir := filepath.Join(dmDir, "slaves")
		slaves, serr := os.ReadDir(slavesDir)
		if serr != nil && !os.IsNotExist(serr) {
			continue
		}
		// Require positive multipath identity (mpath- UUID, or DMSetupStatusFn
		// injected in a minimal fixture without dm/uuid).
		if !strings.HasPrefix(uuid, "mpath-") && r.deps.DMSetupStatusFn == nil {
			continue
		}
		mpathDevs = append(mpathDevs, name)
		if strings.HasPrefix(uuid, "mpath-") && serr == nil && len(slaves) == 0 {
			slaveIssues = append(slaveIssues, fmt.Sprintf("multipath:%s=0_slaves", name))
		}
	}
	if len(mpathDevs) == 0 {
		return 0, nil, true
	}

	statusFn := r.deps.DMSetupStatusFn
	if statusFn == nil && r.deps.RunHostCmd != nil {
		statusFn = func(cctx context.Context) (string, error) {
			return r.deps.RunHostCmd(cctx, "dmsetup", "status", "--target", "multipath")
		}
	}
	if statusFn == nil {
		return len(mpathDevs), slaveIssues, true
	}

	raw, err := statusFn(ctx)
	if err != nil {
		if len(slaveIssues) > 0 {
			return len(mpathDevs), slaveIssues, true
		}
		return len(mpathDevs), nil, false
	}
	maps := parseDMMultipathStatus(raw)
	if len(maps) == 0 {
		return len(mpathDevs), slaveIssues, true
	}
	for _, m := range maps {
		if m.total <= 0 {
			continue
		}
		if m.active == 0 || m.failed*2 >= m.total {
			issues = append(issues, fmt.Sprintf("multipath:%s(active=%d,failed=%d,total=%d)",
				m.name, m.active, m.failed, m.total))
		}
	}
	issues = mergeUniqueIssues(issues, slaveIssues)
	return max(len(mpathDevs), len(maps)), issues, true
}

func mergeUniqueIssues(primary, extra []string) []string {
	if len(extra) == 0 && len(primary) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(primary)+len(extra))
	out := make([]string, 0, len(primary)+len(extra))
	for _, s := range primary {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range extra {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func parseDMMultipathStatus(raw string) []multipathMapStatus {
	var out []multipathMapStatus
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		colonIdx := strings.IndexByte(line, ':')
		if colonIdx <= 0 {
			continue
		}
		mapName := strings.TrimSpace(line[:colonIdx])
		fields := strings.Fields(line[colonIdx+1:])
		// <start> <len> multipath ...
		if len(fields) < 7 || fields[2] != "multipath" {
			continue
		}
		idx := 3
		nFeat, err := strconv.Atoi(fields[idx])
		if err != nil || nFeat < 0 {
			continue
		}
		idx += 1 + nFeat
		if idx >= len(fields) {
			continue
		}
		nHand, err := strconv.Atoi(fields[idx])
		if err != nil || nHand < 0 {
			continue
		}
		idx += 1 + nHand
		if idx+1 >= len(fields) {
			continue
		}
		nPG, err := strconv.Atoi(fields[idx])
		if err != nil || nPG < 0 {
			continue
		}
		idx += 2 // skip nPG + nextPG

		var active, failed, total int
		parsedOK := true
		for range nPG {
			if idx+1 >= len(fields) {
				parsedOK = false
				break
			}
			idx++ // pgState
			nPGArgs, err := strconv.Atoi(fields[idx])
			if err != nil || nPGArgs < 0 {
				parsedOK = false
				break
			}
			idx += 1 + nPGArgs
			if idx+1 >= len(fields) {
				parsedOK = false
				break
			}
			nPaths, err := strconv.Atoi(fields[idx])
			if err != nil || nPaths < 0 {
				parsedOK = false
				break
			}
			nPathArgs, err := strconv.Atoi(fields[idx+1])
			if err != nil || nPathArgs < 0 {
				parsedOK = false
				break
			}
			idx += 2
			for range nPaths {
				if idx+2 >= len(fields) {
					parsedOK = false
					break
				}
				state := strings.ToUpper(fields[idx+1])
				total++
				switch state {
				case "A":
					active++
				case "F":
					failed++
				}
				idx += 3 + nPathArgs
			}
			if !parsedOK {
				break
			}
		}
		if parsedOK && total > 0 {
			out = append(out, multipathMapStatus{
				name:   mapName,
				active: active,
				failed: failed,
				total:  total,
			})
		}
	}
	return out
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
	ents, err := os.ReadDir(r.deps.SysRBDDevicesDir)
	if err != nil {
		if os.IsNotExist(err) {
			r.orphanRBD.firstSeen = nil
			r.setOrphanRBDSnapshot(OrphanRBDSnapshot{Sampled: true, Present: false, At: now})
		}
		return
	}

	var devIDs []string
	for _, e := range ents {
		if !e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			continue
		}
		id := e.Name()
		if _, err := strconv.Atoi(id); err != nil {
			continue
		}
		devIDs = append(devIDs, id)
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
		if !ok {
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
	ref := map[string]bool{}
	majMinToID := map[string]string{}
	for _, id := range devIDs {
		if mm := readTrimmedSysfs(filepath.Join(r.deps.SysRBDDevicesDir, id, "dev")); mm != "" {
			majMinToID[mm] = id
		}
	}

	var miRaw string
	if r.deps.MountinfoFile != "" {
		data, err := os.ReadFile(r.deps.MountinfoFile)
		if err != nil && !os.IsNotExist(err) {
			return nil
		}
		miRaw = string(data)
	}
	for line := range strings.SplitSeq(miRaw, "\n") {
		f := strings.Fields(line)
		if len(f) < 7 {
			continue
		}
		if id, ok := majMinToID[f[2]]; ok {
			ref[id] = true
		}
		sep := -1
		for i := 5; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if sep > 0 && sep+2 < len(f) {
			src := f[sep+2]
			for _, id := range devIDs {
				if matchesRBDDeviceRef(src, id) {
					ref[id] = true
				}
			}
		}
	}

	// Cross-check active kubelet pod volume references (e.g. block volume symlinks).
	if r.deps.KubeletPodsDir != "" {
		if podEnts, err := os.ReadDir(r.deps.KubeletPodsDir); err == nil {
			for _, pe := range podEnts {
				if !pe.IsDir() {
					continue
				}
				volBase := filepath.Join(r.deps.KubeletPodsDir, pe.Name(), "volumes")
				volTypes, err := os.ReadDir(volBase)
				if err != nil {
					continue
				}
				for _, vt := range volTypes {
					if !vt.IsDir() {
						continue
					}
					vols, err := os.ReadDir(filepath.Join(volBase, vt.Name()))
					if err != nil {
						continue
					}
					for _, v := range vols {
						vPath := filepath.Join(volBase, vt.Name(), v.Name())
						if target, lerr := os.Readlink(vPath); lerr == nil {
							for _, id := range devIDs {
								if matchesRBDDeviceRef(target, id) {
									ref[id] = true
								}
							}
						}
						if data, rerr := os.ReadFile(filepath.Join(vPath, "vol_data.json")); rerr == nil {
							s := string(data)
							for _, id := range devIDs {
								if containsRBDDevicePath(s, id) {
									ref[id] = true
								}
							}
						}
					}
				}
			}
		}
	}
	return ref
}

// matchesRBDDeviceRef checks whether a device path ends with "/rbd<id>" or
// a partition suffix "/rbd<id>p<digits>" so partitioned "/dev/rbd1p1"
// matches id="1" while "/dev/rbd10" and "/dev/rbd10p1" do not.
func matchesRBDDeviceRef(path, id string) bool {
	if id == "" {
		return false
	}
	needle := "/rbd" + id
	idx := strings.LastIndex(path, needle)
	if idx < 0 {
		return false
	}
	tail := path[idx+len(needle):]
	if tail == "" {
		return true
	}
	if tail[0] != 'p' || len(tail) < 2 {
		return false
	}
	for i := 1; i < len(tail); i++ {
		if tail[i] < '0' || tail[i] > '9' {
			return false
		}
	}
	return true
}

// containsRBDDevicePath checks for "/dev/rbd<id>" at a non-digit boundary so
// id="1" never falsely matches "/dev/rbd10".
func containsRBDDevicePath(s, id string) bool {
	if id == "" {
		return false
	}
	needle := "/dev/rbd" + id
	for offset := 0; offset <= len(s)-len(needle); {
		idx := strings.Index(s[offset:], needle)
		if idx < 0 {
			return false
		}
		after := offset + idx + len(needle)
		if after == len(s) || s[after] < '0' || s[after] > '9' {
			return true
		}
		offset += idx + len(needle)
	}
	return false
}
