// externaldns_health_guard_logs.go — bounded pod log fetching, timestamp
// freshness gating, and log-line classification (401/403 auth, 429 rate-limit,
// TXT ownership conflicts, vs HTTP/DNS transport wedges) for
// externaldns-health-guard. Split from externaldns_health_guard.go.
package nethealth

import (
	"context"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const extDNSLogSinceSeconds = int64(900)

func (c *extDNSGuardCheck) classifyPodLogs(ctx context.Context, pod *corev1.Pod, now time.Time) (string, string) {
	if pod.Status.Phase != corev1.PodRunning {
		return "", ""
	}

	wmKey := string(pod.UID)
	prevScan, scanned := probefw.ReadLogScanAt(c.logWatermarks, wmKey)

	classified := ""
	detail := ""
	matchLine := func(rawLine string) bool {
		lineTS, msg := extDNSParseTimestampedLine(rawLine)
		if !probefw.LogLineFresh(scanned, lineTS, prevScan) {
			return false
		}
		cls, d := extDNSClassifyLine(msg)
		if cls == "" {
			return false
		}
		// Non-bounce reasons take precedence over transport wedge if both appear.
		if classified == "" || extDNSReasonPriority(cls) > extDNSReasonPriority(classified) {
			classified = cls
			detail = d
		}
		return true
	}

	var streamNewest time.Time
	var err error
	if c.readLogFn != nil {
		var text string
		text, err = c.readLogFn(ctx, pod)
		if err == nil {
			for rawLine := range strings.SplitSeq(text, "\n") {
				if lineTS, _ := extDNSParseTimestampedLine(rawLine); lineTS.After(streamNewest) {
					streamNewest = lineTS
				}
				matchLine(rawLine)
			}
		}
	} else {
		_, _, streamNewest, err = kube.ReadPodLogTailTimed(ctx, c.CS, pod, kube.PodLogOpts{
			TailLines:    probefw.DefaultTailLines,
			SinceSeconds: extDNSLogSinceSeconds,
			MaxBytes:     probefw.LogMaxBytes,
			Timeout:      probefw.LogTimeout,
			Timestamps:   true,
		}, matchLine)
	}
	if err != nil {
		return "", ""
	}

	probefw.AdvanceLogScanAt(&c.logWatermarks, wmKey, streamNewest, now)
	return classified, detail
}

func extDNSReasonPriority(reason string) int {
	switch reason {
	case extDNSReasonAuthError, extDNSReasonTXTConflict:
		return 3
	case extDNSReasonRateLimited:
		return 2
	case extDNSReasonTransportWedge:
		return 1
	default:
		return 0
	}
}

func extDNSParseTimestampedLine(line string) (time.Time, string) {
	if sp := strings.IndexByte(line, ' '); sp > 0 {
		if ts, err := time.Parse(time.RFC3339Nano, line[:sp]); err == nil {
			return ts, line[sp+1:]
		}
	}
	return time.Time{}, line
}

func extDNSClassifyLine(line string) (string, string) {
	low := strings.ToLower(line)
	switch {
	case strings.Contains(low, "txt record ownership") ||
		strings.Contains(low, "does not have txt") ||
		strings.Contains(low, "already owned by") ||
		(strings.Contains(low, "txt") && strings.Contains(low, "owner") &&
			(strings.Contains(low, "conflict") || strings.Contains(low, "mismatch") ||
				strings.Contains(low, "not owned") || strings.Contains(low, "wrong owner") ||
				strings.Contains(low, "cannot") || strings.Contains(low, "denied"))):
		return extDNSReasonTXTConflict, "TXT record ownership conflict"
	case extDNSHasHTTPStatus(low, "401") ||
		extDNSHasHTTPStatus(low, "403") ||
		strings.Contains(low, "unauthorized") ||
		strings.Contains(low, "forbidden") ||
		strings.Contains(low, "invalid token") ||
		strings.Contains(low, "authentication failed"):
		return extDNSReasonAuthError, "provider authentication/authorization error (401/403)"
	case extDNSHasHTTPStatus(low, "429") ||
		strings.Contains(low, "too many requests") ||
		strings.Contains(low, "rate limit"):
		return extDNSReasonRateLimited, "provider rate limit (429)"
	case strings.Contains(low, "i/o timeout") ||
		strings.Contains(low, "connection reset") ||
		strings.Contains(low, "tls handshake timeout") ||
		strings.Contains(low, "context deadline exceeded") ||
		strings.Contains(low, "dial tcp") ||
		strings.Contains(low, "unexpected eof"):
		return extDNSReasonTransportWedge, "HTTP/DNS transport wedge"
	default:
		return "", ""
	}
}

func extDNSHasHTTPStatus(low, code string) bool {
	for idx := 0; idx < len(low); {
		pos := strings.Index(low[idx:], code)
		if pos < 0 {
			return false
		}
		abs := idx + pos
		end := abs + len(code)
		prevOK := abs == 0 || !extDNSIsCodeBoundaryChar(low[abs-1])
		nextOK := end == len(low) || !extDNSIsCodeBoundaryChar(low[end])
		if prevOK && nextOK && extDNSHasHTTPContext(low, abs, end) {
			return true
		}
		idx = end
	}
	return false
}

func extDNSIsCodeBoundaryChar(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || b == '.'
}

func extDNSHasHTTPContext(low string, start, end int) bool {
	after := strings.TrimLeft(low[end:], " :=")
	for _, noun := range []string{"record", "change", "entr", "item", "zone", "dns", "host", "ip", "port", "ms", "sec"} {
		if strings.HasPrefix(after, noun) {
			return false
		}
	}

	prefixStart := max(0, start-32)
	prefix := low[prefixStart:start]
	for _, cue := range []string{
		"http", "status", "code", "returned", "response", "replied", "responded",
		"api error", "err:", "err=", "error:", "error=",
	} {
		if strings.Contains(prefix, cue) {
			return true
		}
	}

	suffixEnd := min(len(low), end+32)
	suffix := low[end:suffixEnd]
	for _, cue := range []string{
		"unauthorized", "forbidden", "too many requests", "rate limit",
		"ratelimit", "throttl", "access denied", "auth",
	} {
		if strings.Contains(suffix, cue) {
			return true
		}
	}
	return false
}
