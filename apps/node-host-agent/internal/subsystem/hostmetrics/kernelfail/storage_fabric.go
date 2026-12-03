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
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

const (
	storageFabricDegradedWindow = 5 * time.Minute
	storageFabricClearTicks     = 2
)

type storageFabricState struct {
	degradedSince time.Time
	cleanTicks    int
}

func (r *Runner) updateStorageFabricAndRAID() {
	r.updateStorageFabric()
	r.updateRAIDArrays()
}

func (r *Runner) updateStorageFabric() {
	now := time.Now()
	if r.deps.Clock != nil {
		now = r.deps.Clock.Now()
	}

	iscsiCount, iscsiIssues, iscsiOK := scanISCSISessions(r.deps.SysISCSISessionDir)
	nvmeCount, nvmeIssues, nvmeOK := scanNVMeOFControllers(r.deps.SysNVMeDir)

	// Presence gate: no iSCSI sessions and no NVMe-oF (tcp/rdma) controllers ->
	// clear any stale latch ONLY when both scans succeeded (absent sysfs dirs
	// count as ok=true; non-ENOENT ReadDir errors preserve state).
	if iscsiCount == 0 && nvmeCount == 0 {
		if !iscsiOK || !nvmeOK {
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

	if !iscsiOK || !nvmeOK {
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
