// dedup.go — atomic bounded TTL alert/event deduplication backed by
// libs/hostkit/ledger.TimedSeenSet, with queue-full rollback and 429 cooldown
// TTL shortening.
package bridge

import (
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
)

const defaultMaxDedupEntries = ledger.DefaultMaxEntries

// dedupCache wraps ledger.TimedSeenSet to preserve atomic batch check-and-reserve,
// queue-full reservation rollback, bounded capacity, and per-key shortened TTLs
// when HolmesGPT returns HTTP 429 cooldowns.
type dedupCache struct {
	mu          sync.Mutex
	ttl         time.Duration
	seen        ledger.TimedSeenSet
	shortExpiry map[string]time.Time
}

func (d *dedupCache) configure(ttl time.Duration, maxEntries int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ttl = ttl
	d.seen.SetTTL(ttl)
	d.seen.SetMaxEntries(maxEntries)
}

func (d *dedupCache) setMaxEntries(n int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.seen.SetMaxEntries(n)
	d.gcShortMissingLocked()
}

func (d *dedupCache) len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ttl <= 0 {
		return 0
	}
	return d.seen.Len()
}

func (d *dedupCache) pruneAndLen(now time.Time) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ttl <= 0 {
		return 0
	}
	now = now.Round(0)
	d.pruneShortExpiredLocked(now)
	d.seen.PruneExpired(now, d.ttl)
	d.gcShortMissingLocked()
	return d.seen.Len()
}

func (d *dedupCache) pruneShortExpiredLocked(now time.Time) {
	for k, exp := range d.shortExpiry {
		if !exp.After(now) {
			d.seen.Forget(k)
			delete(d.shortExpiry, k)
		}
	}
}

func (d *dedupCache) gcShortMissingLocked() {
	for k := range d.shortExpiry {
		if !d.seen.Has(k) {
			delete(d.shortExpiry, k)
		}
	}
}

func (d *dedupCache) countFreshDistinct(keys []string, now time.Time) int {
	if len(keys) == 0 {
		return 0
	}
	now = now.Round(0)
	seenBatch := make(map[string]bool, len(keys))

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ttl <= 0 {
		for _, k := range keys {
			seenBatch[k] = true
		}
		return len(seenBatch)
	}
	d.pruneShortExpiredLocked(now)
	fresh := 0
	for _, k := range keys {
		if seenBatch[k] {
			continue
		}
		seenBatch[k] = true
		if !d.seen.HasFresh(k, now, d.ttl) {
			fresh++
		}
	}
	return fresh
}

func (d *dedupCache) reserveMany(keys []string, now time.Time) (freshIdx []int, reservedKeys []string, reservedAt time.Time) {
	freshIdx, _, reservedKeys, reservedAt = d.reserveManyLimit(keys, now, 0)
	return freshIdx, reservedKeys, reservedAt
}

func (d *dedupCache) reserveManyLimit(keys []string, now time.Time, limit int) (freshIdx []int, omitted int, reservedKeys []string, reservedAt time.Time) {
	if len(keys) == 0 {
		return nil, 0, nil, time.Time{}
	}
	now = now.Round(0)
	seenBatch := make(map[string]bool, len(keys))

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ttl <= 0 {
		return nil, 0, nil, time.Time{}
	}
	d.pruneShortExpiredLocked(now)
	for i, k := range keys {
		if seenBatch[k] {
			continue
		}
		seenBatch[k] = true
		if limit > 0 && len(freshIdx) >= limit {
			if !d.seen.HasFresh(k, now, d.ttl) {
				omitted++
			}
			continue
		}
		if d.seen.AddWithPrune(k, now) {
			freshIdx = append(freshIdx, i)
			reservedKeys = append(reservedKeys, k)
		}
	}
	d.gcShortMissingLocked()
	if len(reservedKeys) == 0 {
		return nil, 0, nil, time.Time{}
	}
	return freshIdx, omitted, reservedKeys, now
}

func (d *dedupCache) reserveOne(key string, now time.Time) (bool, time.Time) {
	now = now.Round(0)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ttl <= 0 {
		return true, time.Time{}
	}
	d.pruneShortExpiredLocked(now)
	added := d.seen.AddWithPrune(key, now)
	d.gcShortMissingLocked()
	if !added {
		return false, time.Time{}
	}
	return true, now
}

func (d *dedupCache) rollback(keys []string, reservedAt time.Time) {
	if len(keys) == 0 || reservedAt.IsZero() {
		return
	}
	reservedAt = reservedAt.Round(0)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ttl <= 0 {
		return
	}
	for _, k := range keys {
		if cur, ok := d.seen.At(k); ok && cur.Equal(reservedAt) {
			d.seen.Forget(k)
			delete(d.shortExpiry, k)
		}
	}
}

func (d *dedupCache) shorten(keys []string, reservedAt, cooldownUntil, now time.Time) {
	if len(keys) == 0 || reservedAt.IsZero() {
		return
	}
	reservedAt = reservedAt.Round(0)
	now = now.Round(0)
	cooldownUntil = cooldownUntil.Round(0)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ttl <= 0 {
		return
	}
	for _, k := range keys {
		addedAt, ok := d.seen.At(k)
		if !ok || !addedAt.Equal(reservedAt) {
			continue
		}
		if !cooldownUntil.After(now) {
			d.seen.Forget(k)
			delete(d.shortExpiry, k)
			continue
		}
		normalExp := addedAt.Add(d.ttl)
		if cooldownUntil.Before(normalExp) {
			if curShort, hasShort := d.shortExpiry[k]; !hasShort || curShort.After(cooldownUntil) {
				if d.shortExpiry == nil {
					d.shortExpiry = map[string]time.Time{}
				}
				d.shortExpiry[k] = cooldownUntil
			}
		}
	}
}

func (b *Bridge) reserveAlertmanagerAlerts(kept []map[string]any, limit int) (fresh []map[string]any, omitted int, reservedKeys []string, reservedAt time.Time) {
	if b.cfg.DedupTTL <= 0 {
		seenBatch := make(map[string]bool, len(kept))
		for _, a := range kept {
			k := AlertmanagerDedupKey(a)
			if seenBatch[k] {
				continue
			}
			seenBatch[k] = true
			if limit > 0 && len(fresh) >= limit {
				omitted++
				continue
			}
			fresh = append(fresh, a)
			reservedKeys = append(reservedKeys, k)
		}
		return fresh, omitted, reservedKeys, time.Time{}
	}

	keys := make([]string, len(kept))
	for i, a := range kept {
		keys[i] = AlertmanagerDedupKey(a)
	}
	freshIdx, omitted, reservedKeys, reservedAt := b.dedup.reserveManyLimit(keys, b.now(), limit)
	if len(freshIdx) == 0 {
		return nil, 0, nil, time.Time{}
	}
	fresh = make([]map[string]any, 0, len(freshIdx))
	for _, idx := range freshIdx {
		fresh = append(fresh, kept[idx])
	}
	return fresh, omitted, reservedKeys, reservedAt
}

func (b *Bridge) reserveDedupKey(key string) (reserved bool, reservedAt time.Time) {
	if b.cfg.DedupTTL <= 0 {
		return true, time.Time{}
	}
	return b.dedup.reserveOne(key, b.now())
}

func (b *Bridge) rollbackDedup(keys []string, reservedAt time.Time) {
	if b.cfg.DedupTTL <= 0 {
		return
	}
	b.dedup.rollback(keys, reservedAt)
}

func (b *Bridge) shortenDedupToCooldown(keys []string, reservedAt, cooldownUntil time.Time) {
	if b.cfg.DedupTTL <= 0 || len(keys) == 0 || reservedAt.IsZero() {
		return
	}
	b.dedup.shorten(keys, reservedAt, cooldownUntil, b.now())
}

func (b *Bridge) rollbackJobDedup(job Job) {
	if b.cfg.DedupTTL <= 0 {
		return
	}
	if len(job.DedupEntries) > 0 {
		for _, entry := range job.DedupEntries {
			b.dedup.rollback([]string{entry.Key}, entry.ReservedAt)
		}
		return
	}
	b.rollbackDedup(job.DedupKeys, job.ReservedAt)
}

func (b *Bridge) shortenJobDedup(job Job, cooldownUntil time.Time) {
	if b.cfg.DedupTTL <= 0 {
		return
	}
	if len(job.DedupEntries) > 0 {
		now := b.now()
		for _, entry := range job.DedupEntries {
			b.dedup.shorten([]string{entry.Key}, entry.ReservedAt, cooldownUntil, now)
		}
		return
	}
	b.shortenDedupToCooldown(job.DedupKeys, job.ReservedAt, cooldownUntil)
}

// AlertmanagerDedupKey returns fingerprint or canonical sorted-labels hash key.
func AlertmanagerDedupKey(alert map[string]any) string {
	if fp := strings.TrimSpace(strVal(alert["fingerprint"])); fp != "" {
		return "am:fp:" + fp
	}
	labels, _ := alert["labels"].(map[string]any)
	strMap := make(map[string]string, len(labels))
	for k, v := range labels {
		strMap[k] = strVal(v)
	}
	canon, _ := json.Marshal(strMap, json.Deterministic(true)) // sort map keys deterministically for stable hash
	sum := sha256.Sum256(canon)
	return fmt.Sprintf("am:labels:%s:%s", strVal(labels["alertname"]), hex.EncodeToString(sum[:])[:16])
}

// FluxDedupKey returns flux:<kind>:<ns>:<name>:<reason>.
func FluxDedupKey(ev map[string]any) string {
	involved, _ := ev["involvedObject"].(map[string]any)
	return fmt.Sprintf("flux:%s:%s:%s:%s",
		strVal(involved["kind"]),
		strVal(involved["namespace"]),
		strVal(involved["name"]),
		strVal(ev["reason"]),
	)
}

// SelfHealDedupKey returns selfheal:<source_module>:<target_kind>:<target_namespace>:<target_name>:<guardrail_reason>.
func SelfHealDedupKey(p SelfHealPayload) string {
	return fmt.Sprintf("selfheal:%s:%s:%s:%s:%s",
		strings.TrimSpace(p.SourceModule),
		strings.TrimSpace(p.TargetKind),
		strings.TrimSpace(p.TargetNamespace),
		strings.TrimSpace(p.TargetName),
		strings.TrimSpace(p.GuardrailReason),
	)
}
