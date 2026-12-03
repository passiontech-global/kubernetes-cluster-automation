// ssh_probe.go — batched host-directory preparation (PrepareHost) and
// single-session mirror/orphan/service-staleness probing (ProbeHost).
package hubsync

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

// PrepareHost batches mkdir -p and chmod for all target dirs into one SSH session.
func (c *sshConn) PrepareHost(ctx context.Context, dirs []remoteDir) error {
	var mkdirs []string
	var chmods []string
	for _, d := range dirs {
		if d.path == "" {
			continue
		}
		mkdirs = append(mkdirs, fsx.ShellQuote(d.path))
		if d.mode != "" {
			chmods = append(chmods, "chmod "+d.mode+" "+fsx.ShellQuote(d.path))
		}
	}
	if len(mkdirs) == 0 {
		return nil
	}
	script := "mkdir -p " + strings.Join(mkdirs, " ")
	if len(chmods) > 0 {
		script += " && " + strings.Join(chmods, " && ")
	}
	_, err := c.Run(ctx, "sh -c "+fsx.ShellQuote(script))
	return err
}

// ProbeDirs batches all mirror ls -1pA and orphan-tmp find listings into one SSH session.
func (c *sshConn) ProbeDirs(ctx context.Context, lsDirs, orphanDirs []string) (ls, orphans map[string][]string, err error) {
	ls, orphans, _, err = c.ProbeHost(ctx, lsDirs, orphanDirs, "", "", "")
	return ls, orphans, err
}

// ProbeHost batches all mirror ls -1pA listings, orphan-tmp find scans,
// and (when svc != "") the active service's running binary/unit
// freshness probe into a single SSH session.
func (c *sshConn) ProbeHost(ctx context.Context, lsDirs, orphanDirs []string, svc, remoteBin, unitPath string) (ls, orphans map[string][]string, stale bool, err error) {
	ls = make(map[string][]string, len(lsDirs))
	orphans = make(map[string][]string, len(orphanDirs))
	if len(lsDirs) == 0 && len(orphanDirs) == 0 && svc == "" {
		return ls, orphans, false, nil
	}
	tok := "__HS_" + c.nonce + "_" + nextStageNonce() + "__"
	script := buildProbeHostScript(tok, lsDirs, orphanDirs, svc, remoteBin, unitPath)
	out, err := c.Run(ctx, "sh -c "+fsx.ShellQuote(script))
	if err != nil {
		return nil, nil, false, err
	}
	stale, err = parseProbeHostOutput(tok, out, lsDirs, orphanDirs, svc, ls, orphans)
	if err != nil {
		return nil, nil, false, err
	}
	return ls, orphans, stale, nil
}

func buildProbeHostScript(tok string, lsDirs, orphanDirs []string, svc, remoteBin, unitPath string) string {
	var sb strings.Builder
	for i, d := range lsDirs {
		fmt.Fprintf(&sb, "printf '%%s\\n' %s; ls -1pA %s || exit $?; ",
			fsx.ShellQuote(fmt.Sprintf("%sLS:%d", tok, i)), fsx.ShellQuote(d))
	}
	for i, d := range orphanDirs {
		fmt.Fprintf(&sb, "printf '%%s\\n' %s; find %s -maxdepth 1 -type f -name '.*.tmp*' -mmin +%d -printf '%%f\\n' 2>/dev/null || true; ",
			fsx.ShellQuote(fmt.Sprintf("%sFIND:%d", tok, i)), fsx.ShellQuote(d), tmpOrphanMinAge)
	}
	if svc != "" {
		fmt.Fprintf(&sb, "printf '%%s\\n' %s; %s ",
			fsx.ShellQuote(tok+"SVC"), staleProcessProbeScript(svc, remoteBin, unitPath))
	}
	return sb.String()
}

func parseProbeHostOutput(tok, out string, lsDirs, orphanDirs []string, svc string, ls, orphans map[string][]string) (bool, error) {
	seenLS := make([]bool, len(lsDirs))
	seenFind := make([]bool, len(orphanDirs))
	seenSVC := false
	inSVC := false
	var svcLines []string
	var curMap map[string][]string
	var curKey string
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if rest, ok := strings.CutPrefix(line, tok); ok {
			inSVC = false
			if rest == "SVC" {
				seenSVC = true
				inSVC = true
				curMap = nil
				curKey = ""
				continue
			}
			if idxStr, isLS := strings.CutPrefix(rest, "LS:"); isLS {
				idx, perr := strconv.Atoi(idxStr)
				if perr != nil || idx < 0 || idx >= len(lsDirs) {
					return false, fmt.Errorf("probeDirs: invalid LS section index %q", idxStr)
				}
				seenLS[idx] = true
				curMap = ls
				curKey = lsDirs[idx]
				continue
			}
			if idxStr, isFind := strings.CutPrefix(rest, "FIND:"); isFind {
				idx, perr := strconv.Atoi(idxStr)
				if perr != nil || idx < 0 || idx >= len(orphanDirs) {
					return false, fmt.Errorf("probeDirs: invalid FIND section index %q", idxStr)
				}
				seenFind[idx] = true
				curMap = orphans
				curKey = orphanDirs[idx]
				continue
			}
		}
		if inSVC {
			svcLines = append(svcLines, line)
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && curMap != nil {
			curMap[curKey] = append(curMap[curKey], trimmed)
		}
	}
	for i, seen := range seenLS {
		if !seen {
			return false, fmt.Errorf("probeDirs: truncated output (missing LS section for %s)", lsDirs[i])
		}
	}
	for i, seen := range seenFind {
		if !seen {
			return false, fmt.Errorf("probeDirs: truncated output (missing FIND section for %s)", orphanDirs[i])
		}
	}
	if svc != "" {
		if !seenSVC {
			return false, fmt.Errorf("probeDirs: truncated output (missing SVC section for %s)", svc)
		}
		return parseStaleProcessProbe(strings.Join(svcLines, "\n")), nil
	}
	return false, nil
}
