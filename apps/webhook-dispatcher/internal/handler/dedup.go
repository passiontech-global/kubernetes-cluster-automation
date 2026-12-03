// dedup.go — opt-in post-HMAC X-GitHub-Delivery deduplicator backed
// by libs/hostkit/ledger.TimedSeenSet (bounded capacity and TTL expiry).
package handler

import (
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
)

// DeliveryDeduper checks and records authenticated GitHub delivery GUIDs
// within a TTL window. SeenOrMark returns true if guid was already
// observed (duplicate) and false if guid is new (and now marked).
type DeliveryDeduper interface {
	SeenOrMark(guid string, now time.Time) bool
}

type ttlDeliveryDeduper struct {
	mu        sync.Mutex
	ttl       time.Duration
	lastPrune time.Time
	set       ledger.TimedSeenSet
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
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.lastPrune.IsZero() {
		d.lastPrune = now
	} else if now.Sub(d.lastPrune) >= d.ttl || d.lastPrune.Sub(now) > time.Minute {
		d.set.PruneExpired(now, d.ttl)
		d.lastPrune = now
	}
	return !d.set.Add(guid, now)
}

func (d *ttlDeliveryDeduper) len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.set.Len()
}
