// filter.go — Alertmanager/Flux payload filtering, credential redaction, and
// read-only investigation prompt & fallback summary builders.
package bridge

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var severityRank = map[string]int{
	"info":     0,
	"warning":  1,
	"error":    2,
	"critical": 3,
}

// FilterAlertmanagerPayload keeps firing non-ignored alerts meeting MIN_SEVERITY.
func FilterAlertmanagerPayload(payload map[string]any, ignored map[string]bool, minSeverity string) []map[string]any {
	rawAlerts, ok := payload["alerts"].([]any)
	if !ok {
		return nil
	}
	topStatus, _ := payload["status"].(string)
	if topStatus == "" {
		topStatus = "firing"
	}
	var kept []map[string]any
	for _, item := range rawAlerts {
		alert, ok := item.(map[string]any)
		if !ok {
			continue
		}
		status, _ := alert["status"].(string)
		if status == "" {
			status = topStatus
		}
		if strings.EqualFold(status, "resolved") {
			continue
		}
		minSev := strings.ToLower(strings.TrimSpace(minSeverity))
		labels, _ := alert["labels"].(map[string]any)
		alertname := strings.TrimSpace(strVal(labels["alertname"]))
		severity := strings.ToLower(strings.TrimSpace(strVal(labels["severity"])))
		if alertname == "" || ignored[alertname] {
			continue
		}
		if minSev == "" && severity == "info" {
			continue
		}
		if minRank, hasMin := severityRank[minSev]; hasMin {
			if severityRank[severity] < minRank {
				continue
			}
		}
		kept = append(kept, alert)
	}
	return kept
}

// FilterFluxPayload drops severity=info or empty Flux Notification events.
func FilterFluxPayload(payload map[string]any) bool {
	if payload == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(strVal(payload["severity"])), "info") {
		return false
	}
	involved, _ := payload["involvedObject"].(map[string]any)
	kind := strings.TrimSpace(strVal(involved["kind"]))
	name := strings.TrimSpace(strVal(involved["name"]))
	msg := strings.TrimSpace(strVal(payload["message"]))
	return kind != "" || name != "" || msg != ""
}

var (
	privKeyRE  = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	authHdrRE  = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	dsnPassRE  = regexp.MustCompile(`(?i)(postgres(?:ql)?|mysql|redis|amqp|mongodb(?:\+srv)?)://([^:\s/@]+):([^@\s/]+)@`)
	jwtRE      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	awsKeyRE   = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	kvDoubleRE = regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?key|secret[_-]?key|bot[_-]?token|client[_-]?secret|auth[_-]?token)\b(\s*[:=]\s*)"[^"\s,;}{]{4,}"`)
	kvSingleRE = regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?key|secret[_-]?key|bot[_-]?token|client[_-]?secret|auth[_-]?token)\b(\s*[:=]\s*)'[^'\s,;}{]{4,}'`)
	kvBareRE   = regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?key|secret[_-]?key|bot[_-]?token|client[_-]?secret|auth[_-]?token)\b(\s*[:=]\s*)[^\s'",;}{]{4,}`)
)

// RedactSensitiveText scrubs credentials, tokens, private keys, and DSN passwords.
func RedactSensitiveText(text string) string {
	s := privKeyRE.ReplaceAllString(text, "[REDACTED_PRIVATE_KEY]")
	s = authHdrRE.ReplaceAllString(s, "$1 [REDACTED]")
	s = dsnPassRE.ReplaceAllString(s, "$1://$2:[REDACTED]@")
	s = jwtRE.ReplaceAllString(s, "[REDACTED_JWT]")
	s = awsKeyRE.ReplaceAllString(s, "[REDACTED_AWS_KEY]")
	s = kvDoubleRE.ReplaceAllString(s, `$1$2"[REDACTED]"`)
	s = kvSingleRE.ReplaceAllString(s, `$1$2'[REDACTED]'`)
	s = kvBareRE.ReplaceAllString(s, `$1$2[REDACTED]`)
	return s
}

var responseFormatInstructions = []string{
	"",
	"Format your response concisely (< 2500 chars, NO Markdown tables) with these 4 exact sections:",
	"1. Root Cause Analysis (RCA) (include 6-layer taxonomy classification)",
	"2. Suspected Commit / Live Drift",
	"3. Matched Runbook Section",
	"4. Suggested Manual Rollback Commands (use fenced code blocks; e.g., flux suspend, helm rollback, kubectl rollout undo, git revert)",
}

// BuildAlertmanagerPrompt builds the read-only investigation prompt for Alertmanager alerts.
func BuildAlertmanagerPrompt(alerts []map[string]any, cluster string) string {
	lines := []string{
		"Cluster: " + cluster,
		"Source: Alertmanager Firing Alert(s)",
		"",
		"Investigate the firing alert(s) below using strictly READ-ONLY tools:",
		"1) Lookup the alert(s) in `passiontech/runbook` (`lookup_alert_runbook` / `search_runbook`).",
		"2) Query `passiontech/drift_sentinel` (`/drift` and `/diff-twin`) for live 3-way GitOps drift and recent commits.",
		"3) Inspect relevant Kubernetes events, pod status/logs (`kubernetes/core`, `kubernetes/logs`) and Prometheus metrics (`prometheus/metrics`).",
		"4) NEVER execute or propose autonomous mutations. Provide human-in-the-loop manual rollback commands only.",
		"",
		"Alerts:",
	}
	for i, a := range alerts[:min(5, len(alerts))] {
		labels, _ := a["labels"].(map[string]any)
		ann, _ := a["annotations"].(map[string]any)
		lines = append(lines, fmt.Sprintf(
			"- [%d] alertname=%s severity=%s namespace=%s pod=%s node=%s summary=%s description=%s",
			i+1,
			strOr(labels["alertname"], "?"),
			strOr(labels["severity"], "?"),
			strOr(labels["namespace"], "-"),
			strOr(labels["pod"], "-"),
			strOr(labels["node"], "-"),
			strVal(ann["summary"]),
			strVal(ann["description"]),
		))
	}
	lines = append(lines, responseFormatInstructions...)
	return strings.Join(lines, "\n")
}

// BuildFluxPrompt builds the read-only investigation prompt for Flux events.
func BuildFluxPrompt(ev map[string]any, cluster string) string {
	involved, _ := ev["involvedObject"].(map[string]any)
	meta, _ := ev["metadata"].(map[string]any)
	rev := strings.TrimSpace(strVal(meta["revision"]))
	if rev == "" {
		rev = strings.TrimSpace(strVal(ev["revision"]))
	}
	if rev == "" {
		rev = "unknown"
	}
	lines := []string{
		"Cluster: " + cluster,
		"Source: Flux Notification Controller Event",
		fmt.Sprintf("Resource: %s/%s/%s", strOr(involved["kind"], "?"), strOr(involved["namespace"], "-"), strOr(involved["name"], "?")),
		"Severity: " + strOr(ev["severity"], "error"),
		"Reason: " + strOr(ev["reason"], "?"),
		"Revision: " + rev,
		"Message: " + strings.TrimSpace(strVal(ev["message"])),
		"",
		"Investigate this Flux reconciliation failure using strictly READ-ONLY tools:",
		"1) Search `passiontech/runbook` (`search_runbook` / `lookup_alert_runbook`).",
		"2) Query `passiontech/drift_sentinel` (`/drift` and `/diff-twin`) for live 3-way GitOps drift and recent commit blast-radius.",
		"3) Inspect Kustomization/HelmRelease events, controller logs, and affected workloads (`kubernetes/core`, `kubernetes/logs`).",
		"4) NEVER execute or propose autonomous mutations. Provide human-in-the-loop manual rollback commands only.",
	}
	lines = append(lines, responseFormatInstructions...)
	return strings.Join(lines, "\n")
}

// BuildAlertmanagerFallbackSummary formats raw Alertmanager labels/summary for fallback notifications.
func BuildAlertmanagerFallbackSummary(alerts []map[string]any) string {
	var lines []string
	for i, a := range alerts[:min(5, len(alerts))] {
		labels, _ := a["labels"].(map[string]any)
		ann, _ := a["annotations"].(map[string]any)
		parts := []string{
			"alertname=" + strOr(labels["alertname"], "?"),
			"severity=" + strOr(labels["severity"], "?"),
		}
		extraKeys := make([]string, 0, len(labels))
		for k := range labels {
			if k == "alertname" || k == "severity" {
				continue
			}
			extraKeys = append(extraKeys, k)
		}
		sort.Strings(extraKeys)
		for _, k := range extraKeys {
			if v := strings.TrimSpace(strVal(labels[k])); v != "" {
				parts = append(parts, k+"="+v)
			}
		}
		if s := strings.TrimSpace(strVal(ann["summary"])); s != "" {
			parts = append(parts, "summary="+s)
		}
		if d := strings.TrimSpace(strVal(ann["description"])); d != "" {
			parts = append(parts, "description="+d)
		}
		lines = append(lines, fmt.Sprintf("- [%d] %s", i+1, strings.Join(parts, " ")))
	}
	return strings.Join(lines, "\n")
}

// BuildFluxFallbackSummary formats raw Flux event metadata/message for fallback notifications.
func BuildFluxFallbackSummary(ev map[string]any) string {
	involved, _ := ev["involvedObject"].(map[string]any)
	meta, _ := ev["metadata"].(map[string]any)
	rev := strings.TrimSpace(strVal(meta["revision"]))
	if rev == "" {
		rev = strings.TrimSpace(strVal(ev["revision"]))
	}
	if rev == "" {
		rev = "unknown"
	}
	lines := []string{
		fmt.Sprintf("- Resource: %s/%s/%s", strOr(involved["kind"], "?"), strOr(involved["namespace"], "-"), strOr(involved["name"], "?")),
		"- Severity: " + strOr(ev["severity"], "error"),
		"- Reason: " + strOr(ev["reason"], "?"),
		"- Revision: " + rev,
	}
	if msg := strings.TrimSpace(strVal(ev["message"])); msg != "" {
		lines = append(lines, "- Message: "+msg)
	}
	return strings.Join(lines, "\n")
}

func highestAlertSeverity(alerts []map[string]any) string {
	best := ""
	bestRank := -1
	for _, a := range alerts {
		labels, _ := a["labels"].(map[string]any)
		sev := strings.ToLower(strings.TrimSpace(strVal(labels["severity"])))
		if rank, ok := severityRank[sev]; ok {
			if rank > bestRank {
				bestRank = rank
				best = sev
			}
		} else if best == "" && sev != "" {
			best = sev
		}
	}
	return best
}

func isCriticalOrErrorSeverity(sev string) bool {
	s := strings.ToLower(strings.TrimSpace(sev))
	return s == "critical" || s == "error"
}
