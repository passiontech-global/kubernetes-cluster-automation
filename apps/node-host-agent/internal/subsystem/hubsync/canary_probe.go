// canary_probe.go — pure probe script builders, output parsers, target
// ordering, and vars fingerprinting for hubsync Canary-1 verification.
// Split out of canary.go.
package hubsync

import (
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const readyzProbeScript = `if command -v curl >/dev/null 2>&1; then code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:9117/readyz 2>/dev/null || true); elif command -v wget >/dev/null 2>&1; then out=$(wget -S -T 5 -O /dev/null http://127.0.0.1:9117/readyz 2>&1 || true); code=$(printf '%s\n' "$out" | awk '/HTTP\/[0-9]/{for(i=1;i<=NF;i++) if($i~/^HTTP\//){c=$(i+1)}} END{print c}'); if [ -z "$code" ]; then if wget -q -T 5 -O /dev/null http://127.0.0.1:9117/readyz >/dev/null 2>&1; then code=200; else code=$(wget -T 5 -O /dev/null http://127.0.0.1:9117/readyz 2>&1 | awk '/server returned error:/{for(i=1;i<=NF;i++) if($i~/^[0-9][0-9][0-9]$/){c=$i; break}} END{print c}'); fi; fi; else t=""; command -v timeout >/dev/null 2>&1 && t="timeout 5"; code=$($t bash -c 'exec 3<>/dev/tcp/127.0.0.1/9117 && printf "GET /readyz HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n" >&3 && IFS= read -r -t 5 line <&3 && printf "%s\n" "$line" | awk "{print \$2}"' 2>/dev/null || true); fi; printf '%s\n' "$code"`

func journalProbeScript(svc string) string {
	return journalProbeScriptSince(svc, "")
}

func validEpoch(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	n, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || n <= 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

func journalProbeScriptSince(svc, preSyncEpoch string) string {
	return buildJournalProbeScript(svc, preSyncEpoch, false)
}

func journalProbeScriptBounded(svc, preSyncEpoch string) string {
	return buildJournalProbeScript(svc, preSyncEpoch, true)
}

func buildJournalProbeScript(svc, preSyncEpoch string, requireSince bool) string {
	qSvc := fsx.ShellQuote(svc)
	sinceExpr := ""
	if sinceEpoch := validEpoch(preSyncEpoch); sinceEpoch != "" {
		sinceExpr = "@" + sinceEpoch
	} else if requireSince {
		// Non-restarted verification must NEVER run journalctl without --since,
		// even if remote epoch capture failed or returned empty.
		sinceExpr = "2 minutes ago"
	}
	if sinceExpr != "" {
		qSince := fsx.ShellQuote(sinceExpr)
		return fmt.Sprintf(
			`inv=$(systemctl show -p InvocationID --value %s 2>/dev/null || true); `+
				`{ if [ -n "$inv" ] && [ "$inv" != "00000000000000000000000000000000" ]; then `+
				`journalctl -u %s _SYSTEMD_INVOCATION_ID="$inv" --since %s --no-pager; `+
				`else journalctl -u %s --since %s --no-pager; fi; } | `+
				`grep -E 'panic:|fatal error:|level=FATAL|"level":"FATAL"|status=1/FAILURE|level=ERROR|"level":"ERROR"| ERROR |hostconfig: cycle done|starting node-host-agent' || true`,
			qSvc, qSvc, qSince, qSvc, qSince)
	}
	return fmt.Sprintf(
		`inv=$(systemctl show -p InvocationID --value %s 2>/dev/null || true); `+
			`{ if [ -n "$inv" ] && [ "$inv" != "00000000000000000000000000000000" ]; then `+
			`journalctl -u %s _SYSTEMD_INVOCATION_ID="$inv" --no-pager; `+
			`else since=$(systemctl show -p ExecMainStartTimestamp --value %s 2>/dev/null || true); `+
			`if [ -n "$since" ]; then journalctl -u %s --since "$since" --no-pager; `+
			`else journalctl -u %s --since '2 minutes ago' --no-pager; fi; fi; } | `+
			`grep -E 'panic:|fatal error:|level=FATAL|"level":"FATAL"|status=1/FAILURE|level=ERROR|"level":"ERROR"| ERROR |hostconfig: cycle done|starting node-host-agent' || true`,
		qSvc, qSvc, qSvc, qSvc, qSvc)
}

func cleanInvocationID(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" || v == "00000000000000000000000000000000" {
		return ""
	}
	return v
}

type canaryRuntimeProbe struct {
	nRestarts    int
	hasNRestarts bool
	invocationID string
	exe          string
	exeSum       string
	binSum       string
}

func canaryRuntimeProbeScript(svc, remoteBinary string) string {
	qSvc := fsx.ShellQuote(svc)
	qBin := fsx.ShellQuote(remoteBinary)
	return fmt.Sprintf(
		`nrestarts=$(systemctl show -p NRestarts --value %s 2>/dev/null || true); `+
			`inv=$(systemctl show -p InvocationID --value %s 2>/dev/null || true); `+
			`pid=$(systemctl show -p MainPID --value %s 2>/dev/null || true); `+
			`exe=""; exe_sum=""; `+
			`if [ -n "$pid" ] && [ "$pid" != "0" ]; then `+
			`exe=$(readlink "/proc/$pid/exe" 2>/dev/null || true); `+
			`exe_sum=$(sha256sum "/proc/$pid/exe" 2>/dev/null || true); `+
			`fi; `+
			`bin_sum=$(sha256sum %s 2>/dev/null || true); `+
			`printf 'nrestarts=%%s\ninv=%%s\nexe=%%s\nexe_sum=%%s\nbin_sum=%%s\n' "$nrestarts" "$inv" "$exe" "$exe_sum" "$bin_sum"`,
		qSvc, qSvc, qSvc, qBin)
}

func firstField(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

func parseCanaryRuntimeProbe(out string) (canaryRuntimeProbe, error) {
	var p canaryRuntimeProbe
	for line := range strings.SplitSeq(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "nrestarts":
			if v = strings.TrimSpace(v); v != "" {
				n, err := strconv.Atoi(v)
				if err != nil {
					return p, fmt.Errorf("parse canary NRestarts %q: %w", v, err)
				}
				p.nRestarts = n
				p.hasNRestarts = true
			}
		case "inv":
			p.invocationID = cleanInvocationID(v)
		case "exe":
			p.exe = strings.TrimSpace(v)
		case "exe_sum":
			p.exeSum = firstField(v)
		case "bin_sum":
			p.binSum = firstField(v)
		}
	}
	return p, nil
}

func parseHostconfigMode(val string) envx.Mode {
	switch strings.ToLower(strings.Trim(strings.TrimSpace(val), `"'`)) {
	case "1", "true", "yes", "on":
		return envx.ModeOn
	case "0", "false", "no", "off":
		return envx.ModeOff
	default:
		return envx.ModeAuto
	}
}

func planHasHostconfig(varsNames []string, unitOrEnv string) bool {
	prefix := envnames.EnvEnableHostconfig + "="
	mode := envx.ModeAuto
	for tok := range strings.FieldsSeq(unitOrEnv) {
		// Handle both raw systemd `Environment="KEY=VAL"` and `systemctl show -p Environment --value` output.
		cleaned := strings.TrimPrefix(tok, `Environment=`)
		cleaned = strings.Trim(cleaned, `"'`)
		if val, ok := strings.CutPrefix(cleaned, prefix); ok {
			mode = parseHostconfigMode(val)
		}
	}
	switch mode {
	case envx.ModeOn:
		return true
	case envx.ModeOff:
		return false
	default:
		return slices.Contains(varsNames, "defaults.yaml")
	}
}

func resolveHostconfigFromEnv(fallback bool, envOut string) bool {
	prefix := envnames.EnvEnableHostconfig + "="
	mode := envx.ModeAuto
	seen := false
	for tok := range strings.FieldsSeq(envOut) {
		cleaned := strings.Trim(tok, `"'`)
		if val, ok := strings.CutPrefix(cleaned, prefix); ok {
			mode = parseHostconfigMode(val)
			seen = true
		}
	}
	if !seen {
		return fallback
	}
	switch mode {
	case envx.ModeOn:
		return true
	case envx.ModeOff:
		return false
	default:
		return fallback
	}
}

// orderTargetsForCanary returns a copy of targets with the designated
// canary target first: explicit hubsync_canary: true target if present,
// else first controller/InterDC target, else targets[0], preserving
// relative order of all remaining targets.
func orderTargetsForCanary(targets []Target) []Target {
	if len(targets) <= 1 {
		return slices.Clone(targets)
	}
	canaryIdx := -1
	for i, t := range targets {
		if t.Canary {
			canaryIdx = i
			break
		}
	}
	if canaryIdx < 0 {
		for i, t := range targets {
			if t.InterDC {
				canaryIdx = i
				break
			}
		}
	}
	if canaryIdx < 0 {
		canaryIdx = 0
	}
	out := make([]Target, 0, len(targets))
	out = append(out, targets[canaryIdx])
	out = append(out, targets[:canaryIdx]...)
	out = append(out, targets[canaryIdx+1:]...)
	return out
}

// localVarsFingerprint hashes all non-hidden files under varsDir and
// certsDir in sorted order so managed-vars changes trigger Canary-1
// verification even when the binary SHA-256 is unchanged.
func localVarsFingerprint(varsDir, certsDir string) string {
	h := sha256.New()
	for _, dir := range []string{varsDir, certsDir} {
		if dir == "" {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		var names []string
		for _, e := range entries {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			names = append(names, e.Name())
		}
		slices.Sort(names)
		for _, name := range names {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(h, "%s/%s:%d\n", dir, name, len(data))
			_, _ = h.Write(data)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func journalShowsHostconfigOff(trimmed string) bool {
	if !strings.Contains(trimmed, "starting node-host-agent") {
		return false
	}
	for _, marker := range []string{`"off":[`, `off=[`} {
		_, rest, ok := strings.Cut(trimmed, marker)
		if !ok {
			continue
		}
		seg, _, ok := strings.Cut(rest, "]")
		if ok && strings.Contains(seg, "hostconfig") {
			return true
		}
	}
	return false
}

func isRolloutRelevantErrorLine(trimmed string) bool {
	if idx := strings.IndexByte(trimmed, '{'); idx >= 0 {
		var rec struct {
			Level  string `json:"level"`
			Logger string `json:"logger"`
			Msg    string `json:"msg"`
		}
		if err := json.Unmarshal([]byte(trimmed[idx:]), &rec); err == nil {
			if rec.Logger != "" {
				switch rec.Logger {
				case "hostconfig", "agent", "main", "hubsync":
					return true
				default:
					return false
				}
			}
			return !hasUnrelatedSubsystemPrefix(rec.Msg)
		}
	}
	for tok := range strings.FieldsSeq(trimmed) {
		if raw, ok := strings.CutPrefix(tok, "logger="); ok {
			val := strings.Trim(raw, `"'`)
			switch val {
			case "", "hostconfig", "agent", "main", "hubsync":
				return true
			default:
				return false
			}
		}
	}
	if strings.Contains(trimmed, "hostconfig") {
		return true
	}
	return !hasUnrelatedSubsystemPrefix(trimmed)
}

func hasUnrelatedSubsystemPrefix(s string) bool {
	lower := strings.ToLower(s)
	for _, sub := range []string{
		"nethealth:", "apiprober:", "kinedb:", "controllerhygiene:",
		"hostmetrics:", "janitor:", "nodereporter:", "workerhygiene:",
		"sweeper:", "concoursecache:", "escalate:",
	} {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func verifyCanaryJournal(journalOut string, hostconfigEnabled bool) error {
	errorLines := 0
	hostconfigClean := false
	for line := range strings.SplitSeq(journalOut, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if journalShowsHostconfigOff(trimmed) {
			hostconfigEnabled = false
		}
		if strings.Contains(trimmed, "panic:") ||
			strings.Contains(trimmed, "fatal error:") ||
			strings.Contains(trimmed, "level=FATAL") ||
			strings.Contains(trimmed, `"level":"FATAL"`) ||
			strings.Contains(trimmed, "status=1/FAILURE") {
			return fmt.Errorf("canary journal contains fatal failure: %s", trimmed)
		}
		if (strings.Contains(trimmed, "level=ERROR") ||
			strings.Contains(trimmed, `"level":"ERROR"`) ||
			strings.Contains(trimmed, " ERROR ")) &&
			isRolloutRelevantErrorLine(trimmed) {
			errorLines++
		}
		if isHostconfigCycleClean(trimmed) {
			hostconfigClean = true
		}
	}
	if errorLines >= 3 {
		return fmt.Errorf("canary journal contains %d error lines (fatal error loop)", errorLines)
	}
	if hostconfigEnabled && !hostconfigClean {
		return errHostconfigCyclePending
	}
	return nil
}

func isHostconfigCycleClean(trimmed string) bool {
	if !strings.Contains(trimmed, "hostconfig: cycle done") {
		return false
	}
	if idx := strings.IndexByte(trimmed, '{'); idx >= 0 {
		var rec struct {
			Msg    string `json:"msg"`
			Errors *int   `json:"errors"`
		}
		if err := json.Unmarshal([]byte(trimmed[idx:]), &rec); err == nil {
			return rec.Msg == "hostconfig: cycle done" && rec.Errors != nil && *rec.Errors == 0
		}
	}
	return slices.Contains(strings.Fields(trimmed), "errors=0")
}
