// metrics_probe.go — layer 3 of coredns-stale-watchdog: scrape each
// coredns pod's :9153/metrics in a single streaming pass to collect:
//   - coredns_panics_total (> 0 marks the replica stale), and
//   - coredns_reload_failed_total (> 0 inhibits restart/eviction so pods
//     serving last-known-good Corefile config are not killed into a
//     broken ConfigMap CrashLoop).
package corednswatchdog

import (
	"bufio"
	"context"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

var metricsScanBufPool = sync.Pool{
	New: func() any {
		return make([]byte, 0, 64*1024)
	},
}

// metricsScanCap caps the /metrics document the panic-counter scan
// reads — the same bound the connection drain below applies, so a
// pathological body cannot pin the sweep either.
const metricsScanCap = 4 * 1024 * 1024

type podMetrics struct {
	panics       float64
	reloadFailed float64
}

// panics sums coredns_panics_total across label variants on the pod's
// :9153/metrics. ok=false = curl -sf equivalent (UNKNOWN).
func (w *coreDNSWatchdog) panics(ctx context.Context, podIP string) (float64, bool) {
	m, ok := w.scrapeMetrics(ctx, podIP)
	return m.panics, ok
}

// scrapeMetrics parses coredns_panics_total and coredns_reload_failed_total
// in a single streaming pass over the pod's :9153/metrics (zero extra RTT).
func (w *coreDNSWatchdog) scrapeMetrics(ctx context.Context, podIP string) (podMetrics, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://"+net.JoinHostPort(podIP, "9153")+"/metrics", nil)
	if err != nil {
		return podMetrics{}, false
	}
	resp, err := w.http.Do(req)
	if err != nil {
		return podMetrics{}, false
	}
	defer func() {
		// Drain before Close — an unread body makes the connection
		// unreusable, which silently defeats keep-alive on the
		// shared transport (same pattern as the apiserver endpoint
		// guard). Bounded to the same 4MiB as the scan so a
		// pathological body cannot pin the sweep either.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, metricsScanCap))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return podMetrics{}, false
	}
	// Stream line-by-line instead of ReadAll+Split: the body can be
	// megabytes and only the panic/reload counters matter, so materializing
	// it (4MiB []byte -> string -> thousands of substrings) every
	// minute per pod was pure heap churn. The 4MiB cap stays via
	// LimitReader.
	sc := bufio.NewScanner(io.LimitReader(resp.Body, metricsScanCap))
	// Metric lines are short, but one absurdly long line must not
	// silently truncate the scan (ErrTooLong reads as a failed
	// scrape below, which is the honest verdict anyway).
	buf := metricsScanBufPool.Get().([]byte)
	sc.Buffer(buf[:0], 1024*1024)
	defer func() {
		if cap(buf) <= 1024*1024 {
			metricsScanBufPool.Put(buf[:0]) //nolint:staticcheck // SA6002: []byte slice header alloc is negligible vs 64KiB buffer reuse
		}
	}()
	var out podMetrics
	for sc.Scan() {
		line := sc.Text()
		if v, ok := matchPromCounterLine(line, "coredns_panics_total"); ok {
			out.panics += v
		} else if v, ok := matchPromCounterLine(line, "coredns_reload_failed_total"); ok {
			out.reloadFailed += v
		}
	}
	if err := sc.Err(); err != nil {
		return podMetrics{}, false // same UNKNOWN verdict as a failed ReadAll
	}
	// The scan rode a 4MiB LimitReader: a body AT the cap ends the
	// scan cleanly at the cut (Scanner hits EOF, not an error), so a
	// truncated document would report a partial sum as known —
	// understating counters is the silent-stale/false-clear direction.
	// Probe one byte past the cap: any remainder proves the document
	// was cut -> invalid, same ok=false verdict as a failed read.
	var past [1]byte
	if n, _ := resp.Body.Read(past[:]); n > 0 {
		return podMetrics{}, false
	}
	return out, true
}

func matchPromCounterLine(line, metricName string) (float64, bool) {
	if !strings.HasPrefix(line, metricName) {
		return 0, false
	}
	// Metric-name boundary: the match must end at a space or an
	// opening label block — a naive HasPrefix also let
	// <metric>_something_else contribute to the sum.
	rest := line[len(metricName):]
	if rest != "" && rest[0] != ' ' && rest[0] != '{' {
		return 0, false
	}
	valStr, ok := parsePromCounterValue(rest)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseFloat(valStr, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false // NaN/Inf are not counts — never sum them
	}
	return v, true
}

func parsePromCounterValue(afterName string) (string, bool) {
	afterLabels := afterName
	if strings.HasPrefix(afterName, "{") {
		inQuote := false
		escaped := false
		end := -1
		for i := 1; i < len(afterName); i++ {
			ch := afterName[i]
			if inQuote {
				if escaped {
					escaped = false
					continue
				}
				if ch == '\\' {
					escaped = true
					continue
				}
				if ch == '"' {
					inQuote = false
				}
				continue
			}
			if ch == '"' {
				inQuote = true
				continue
			}
			if ch == '}' {
				end = i
				break
			}
		}
		if end < 0 {
			return "", false
		}
		afterLabels = afterName[end+1:]
	}
	fields := strings.Fields(afterLabels)
	if len(fields) == 0 {
		return "", false
	}
	return fields[0], true
}
