// dedup.go — opt-in post-HMAC X-GitHub-Delivery deduplicator backed
// by libs/hostkit/ledger.TimedSeenSet (bounded capacity and TTL expiry).
package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
)

const maxDedupGUIDLen = 128

func normalizeDedupGUID(guid string) string {
	if len(guid) <= maxDedupGUIDLen {
		return guid
	}
	sum := sha256.Sum256([]byte(guid))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// DeliveryDeduper checks and records authenticated GitHub delivery GUIDs
// within a TTL window. SeenOrMark returns true if guid was already
// observed (duplicate) and false if guid is new (and now marked).
// HasFresh performs a read-only check without recording guid.
type DeliveryDeduper interface {
	SeenOrMark(guid string, now time.Time) bool
	HasFresh(guid string, now time.Time) bool
}

type ttlDeliveryDeduper struct {
	ttl time.Duration
	set ledger.TimedSeenSet
}

// NewDeliveryDeduper returns a bounded TTL DeliveryDeduper when ttl > 0,
// or nil when ttl <= 0 (disabling deduplication).
func NewDeliveryDeduper(ttl time.Duration) DeliveryDeduper {
	if ttl <= 0 {
		return nil
	}
	return newTTLDeliveryDeduper(ttl, ledger.DefaultMaxEntries)
}

func newTTLDeliveryDeduper(ttl time.Duration, maxEntries int) *ttlDeliveryDeduper {
	d := &ttlDeliveryDeduper{ttl: ttl}
	d.set.SetTTL(ttl)
	d.set.SetMaxEntries(maxEntries)
	return d
}

// SeenOrMark records guid at now and reports whether it was already
// seen within the configured TTL. Empty GUIDs are never suppressed.
func (d *ttlDeliveryDeduper) SeenOrMark(guid string, now time.Time) bool {
	if d == nil || guid == "" {
		return false
	}
	return !d.set.AddWithPrune(normalizeDedupGUID(guid), now)
}

// HasFresh reports whether guid was already seen within the configured
// TTL without recording guid if absent. Empty GUIDs always return false.
func (d *ttlDeliveryDeduper) HasFresh(guid string, now time.Time) bool {
	if d == nil || guid == "" || d.ttl <= 0 {
		return false
	}
	return d.set.HasFresh(normalizeDedupGUID(guid), now, d.ttl)
}

func (d *ttlDeliveryDeduper) len() int {
	return d.set.Len()
}
