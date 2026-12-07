// storage_fabric_parse.go — pure /proc/mdstat, dmsetup multipath status
// parsers, and dm-multipath sysfs scanning for storage_fabric.go.
// Split out of storage_fabric.go.
package kernelfail

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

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
