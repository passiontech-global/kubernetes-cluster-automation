// metrics.go — Prometheus exposition metrics for holmesgpt-bridge.
package bridge

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

var investigationDurationBuckets = [...]float64{0.5, 1, 2.5, 5, 10, 30, 60, 90, 120}

var promLabelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func promEscapeLabelValue(s string) string {
	return promLabelEscaper.Replace(s)
}

func (b *Bridge) recordTelegramDeliverySuccess() {
	b.mu.Lock()
	b.tgFailureStreakSince = time.Time{}
	b.mu.Unlock()
}

func (b *Bridge) recordTelegramDeliveryFailure() {
	now := b.now()
	b.mu.Lock()
	if b.tgFailureStreakSince.IsZero() {
		b.tgFailureStreakSince = now
	}
	b.mu.Unlock()
}

func (b *Bridge) observeInvestigationDuration(d time.Duration) {
	secs := max(0.0, d.Seconds())
	b.mu.Lock()
	for i, bound := range investigationDurationBuckets {
		if secs <= bound {
			b.invDurBuckets[i]++
		}
	}
	b.invDurSum += secs
	b.invDurCount++
	b.mu.Unlock()
}

func (b *Bridge) fastPathQueueDepth() int {
	b.fastPathMu.Lock()
	n := len(b.fastPathQueue)
	b.fastPathMu.Unlock()
	return n
}

func (b *Bridge) incWebhook(source, outcome string) {
	b.mu.Lock()
	b.webhooksReceived[[2]string{source, outcome}]++
	b.mu.Unlock()
}

func (b *Bridge) incInvestigation(source, status string) {
	b.mu.Lock()
	b.investigations[[2]string{source, status}]++
	b.mu.Unlock()
}

// RenderPrometheus renders the Prometheus exposition metrics text.
func (b *Bridge) RenderPrometheus() string {
	now := b.now()
	dedupSize := b.dedup.pruneAndLen(now)
	fastPathDedupSize := b.fastPathDedup.pruneAndLen(now)

	b.mu.Lock()
	wh := make(map[[2]string]int64, len(b.webhooksReceived))
	for k, v := range b.webhooksReceived {
		wh[k] = v
	}
	inv := make(map[[2]string]int64, len(b.investigations))
	for k, v := range b.investigations {
		inv[k] = v
	}
	var cooldownRem float64
	if b.rateLimitedUntil.After(now) {
		cooldownRem = b.rateLimitedUntil.Sub(now).Seconds()
	}
	var deliveryStreak float64
	if !b.tgFailureStreakSince.IsZero() && now.After(b.tgFailureStreakSince) {
		deliveryStreak = now.Sub(b.tgFailureStreakSince).Seconds()
	}
	durBuckets := b.invDurBuckets
	durSum := b.invDurSum
	durCount := b.invDurCount
	b.mu.Unlock()

	lines := []string{
		"# HELP holmes_bridge_up 1 if holmes-alert-bridge HTTP server is running.",
		"# TYPE holmes_bridge_up gauge",
		"holmes_bridge_up 1",
		"# HELP holmes_bridge_queue_depth Current number of queued webhook investigations.",
		"# TYPE holmes_bridge_queue_depth gauge",
		fmt.Sprintf("holmes_bridge_queue_depth %d", b.queueDepth()),
		"# HELP holmes_bridge_dedup_cache_size Number of active deduplication keys.",
		"# TYPE holmes_bridge_dedup_cache_size gauge",
		fmt.Sprintf("holmes_bridge_dedup_cache_size %d", dedupSize),
		"# HELP holmes_bridge_webhooks_received_total Total webhooks received by source and outcome.",
		"# TYPE holmes_bridge_webhooks_received_total counter",
	}

	whKeys := make([][2]string, 0, len(wh))
	for k := range wh {
		whKeys = append(whKeys, k)
	}
	sort.Slice(whKeys, func(i, j int) bool {
		if whKeys[i][0] != whKeys[j][0] {
			return whKeys[i][0] < whKeys[j][0]
		}
		return whKeys[i][1] < whKeys[j][1]
	})
	for _, k := range whKeys {
		lines = append(lines, fmt.Sprintf(`holmes_bridge_webhooks_received_total{source="%s",outcome="%s"} %d`, promEscapeLabelValue(k[0]), promEscapeLabelValue(k[1]), wh[k]))
	}

	lines = append(lines,
		"# HELP holmes_bridge_investigations_total Total HolmesGPT investigations by source and status.",
		"# TYPE holmes_bridge_investigations_total counter",
	)
	invKeys := make([][2]string, 0, len(inv))
	for k := range inv {
		invKeys = append(invKeys, k)
	}
	sort.Slice(invKeys, func(i, j int) bool {
		if invKeys[i][0] != invKeys[j][0] {
			return invKeys[i][0] < invKeys[j][0]
		}
		return invKeys[i][1] < invKeys[j][1]
	})
	for _, k := range invKeys {
		lines = append(lines, fmt.Sprintf(`holmes_bridge_investigations_total{source="%s",status="%s"} %d`, promEscapeLabelValue(k[0]), promEscapeLabelValue(k[1]), inv[k]))
	}

	lines = append(lines,
		"# HELP holmes_bridge_rate_limit_cooldown_remaining_seconds Remaining HolmesGPT 429 cooldown seconds.",
		"# TYPE holmes_bridge_rate_limit_cooldown_remaining_seconds gauge",
		fmt.Sprintf("holmes_bridge_rate_limit_cooldown_remaining_seconds %.3f", cooldownRem),
		"# HELP holmes_bridge_storm_coalesced_total Total storm-mode alert bursts coalesced into cascade investigations.",
		"# TYPE holmes_bridge_storm_coalesced_total counter",
		fmt.Sprintf("holmes_bridge_storm_coalesced_total %d", b.stormCoalescedTotal.Load()),
		"# HELP holmes_bridge_deprecated_defaults_active 1 when a deprecated fallback default is active (will be removed in a future release).",
		"# TYPE holmes_bridge_deprecated_defaults_active gauge",
		`holmes_bridge_deprecated_defaults_active{kind="unauthenticated_webhooks"} 0`,
		"# HELP holmes_bridge_fast_path_queue_depth Current number of queued fast-path critical self-heal alerts.",
		"# TYPE holmes_bridge_fast_path_queue_depth gauge",
		fmt.Sprintf("holmes_bridge_fast_path_queue_depth %d", b.fastPathQueueDepth()),
		"# HELP holmes_bridge_fast_path_dropped_total Total fast-path critical self-heal alerts dropped due to full queue.",
		"# TYPE holmes_bridge_fast_path_dropped_total counter",
		fmt.Sprintf("holmes_bridge_fast_path_dropped_total %d", b.fastPathDroppedTotal.Load()),
		"# HELP holmes_bridge_fast_path_dedup_cache_size Number of active fast-path deduplication keys.",
		"# TYPE holmes_bridge_fast_path_dedup_cache_size gauge",
		fmt.Sprintf("holmes_bridge_fast_path_dedup_cache_size %d", fastPathDedupSize),
		"# HELP holmesgpt_bridge_watchdog_last_received_timestamp_seconds Unix timestamp in seconds of the last firing Watchdog alert received on /webhook/alertmanager.",
		"# TYPE holmesgpt_bridge_watchdog_last_received_timestamp_seconds gauge",
		fmt.Sprintf("holmesgpt_bridge_watchdog_last_received_timestamp_seconds %d", b.watchdogLastReceived.Load()),
		"# HELP holmesgpt_bridge_delivery_failure_streak_seconds Duration in seconds of the current consecutive Telegram delivery failure streak (0 when healthy).",
		"# TYPE holmesgpt_bridge_delivery_failure_streak_seconds gauge",
		fmt.Sprintf("holmesgpt_bridge_delivery_failure_streak_seconds %.3f", deliveryStreak),
		"# HELP holmesgpt_bridge_dropped_total Total queued jobs dropped by priority lane due to full queue or shutdown drain expiry.",
		"# TYPE holmesgpt_bridge_dropped_total counter",
		fmt.Sprintf(`holmesgpt_bridge_dropped_total{priority="%s"} %d`, promEscapeLabelValue("high"), b.droppedTotal[priorityHigh].Load()),
		fmt.Sprintf(`holmesgpt_bridge_dropped_total{priority="%s"} %d`, promEscapeLabelValue("normal"), b.droppedTotal[priorityNormal].Load()),
		"# HELP holmes_bridge_investigation_duration_seconds Duration of HolmesGPT investigation HTTP calls in seconds.",
		"# TYPE holmes_bridge_investigation_duration_seconds histogram",
	)
	for i, bound := range investigationDurationBuckets {
		lines = append(lines, fmt.Sprintf(`holmes_bridge_investigation_duration_seconds_bucket{le="%s"} %d`, strconv.FormatFloat(bound, 'g', -1, 64), durBuckets[i]))
	}
	lines = append(lines,
		fmt.Sprintf(`holmes_bridge_investigation_duration_seconds_bucket{le="+Inf"} %d`, durCount),
		fmt.Sprintf("holmes_bridge_investigation_duration_seconds_sum %.6f", durSum),
		fmt.Sprintf("holmes_bridge_investigation_duration_seconds_count %d", durCount),
	)
	return strings.Join(lines, "\n") + "\n"
}

func (b *Bridge) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(b.RenderPrometheus()))
}
