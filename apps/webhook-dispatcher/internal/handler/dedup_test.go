package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

type spyDeduper struct {
	mu    sync.Mutex
	calls []string
	inner DeliveryDeduper
}

func (s *spyDeduper) SeenOrMark(guid string, now time.Time) bool {
	s.mu.Lock()
	s.calls = append(s.calls, guid)
	s.mu.Unlock()
	if s.inner != nil {
		return s.inner.SeenOrMark(guid, now)
	}
	return false
}

func (s *spyDeduper) HasFresh(guid string, now time.Time) bool {
	if s.inner != nil {
		return s.inner.HasFresh(guid, now)
	}
	return false
}

func (s *spyDeduper) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func TestNewDeliveryDeduperDisabled(t *testing.T) {
	for _, ttl := range []time.Duration{0, -time.Second, -time.Minute} {
		if d := NewDeliveryDeduper(ttl); d != nil {
			t.Fatalf("NewDeliveryDeduper(%v) = %T, want nil", ttl, d)
		}
	}
	var nilConcrete *ttlDeliveryDeduper
	if nilConcrete.SeenOrMark("guid-1", time.Now()) {
		t.Fatal("nil *ttlDeliveryDeduper.SeenOrMark returned true, want false")
	}
	if nilConcrete.HasFresh("guid-1", time.Now()) {
		t.Fatal("nil *ttlDeliveryDeduper.HasFresh returned true, want false")
	}
}

func TestTTLDeliveryDeduperExpiryBoundsAndConcurrency(t *testing.T) {
	ttl := 5 * time.Minute
	d := newTTLDeliveryDeduper(ttl, 3)
	t0 := time.Unix(1_700_000_000, 0)

	// Empty GUID is never suppressed.
	if d.SeenOrMark("", t0) || d.SeenOrMark("", t0.Add(time.Second)) {
		t.Fatal("empty GUID must never be suppressed")
	}

	// First delivery marks; duplicate within TTL suppresses.
	if d.HasFresh("g1", t0) {
		t.Fatal("HasFresh before mark returned true, want false")
	}
	if d.SeenOrMark("g1", t0) {
		t.Fatal("first g1 returned true (duplicate), want false")
	}
	if !d.HasFresh("g1", t0.Add(time.Minute)) {
		t.Fatal("HasFresh within TTL returned false, want true")
	}
	if !d.SeenOrMark("g1", t0.Add(time.Minute)) {
		t.Fatal("second g1 within TTL returned false, want true")
	}
	if d.HasFresh("g1", t0.Add(ttl+time.Second)) {
		t.Fatal("HasFresh past TTL returned true, want false")
	}

	// Distinct GUIDs do not collide; cap bounds to maxEntries.
	if d.SeenOrMark("g2", t0.Add(2*time.Minute)) {
		t.Fatal("first g2 returned true, want false")
	}
	if d.SeenOrMark("g3", t0.Add(3*time.Minute)) {
		t.Fatal("first g3 returned true, want false")
	}
	if d.SeenOrMark("g4", t0.Add(4*time.Minute)) {
		t.Fatal("first g4 returned true, want false")
	}
	if got := d.len(); got > 3 {
		t.Fatalf("len = %d, want <= 3", got)
	}

	// Advance past TTL: expired entries are pruned and g2/g4 can be redelivered.
	afterTTL := t0.Add(ttl + 4*time.Minute + time.Second)
	if d.SeenOrMark("g4", afterTTL) {
		t.Fatal("g4 after TTL returned true, want false")
	}
	if got := d.len(); got != 1 {
		t.Fatalf("len after expired prune = %d, want 1", got)
	}

	// Default constructor uses ledger.DefaultMaxEntries and stays race-free.
	prod := NewDeliveryDeduper(time.Minute).(*ttlDeliveryDeduper)
	var wg sync.WaitGroup
	var firstHits atomic.Int64
	const workers = 16
	for w := range workers {
		wg.Go(func() {
			for i := range 200 {
				guid := fmt.Sprintf("guid-%d", i%50)
				ts := t0.Add(time.Duration(w) * time.Millisecond)
				if !prod.SeenOrMark(guid, ts) {
					firstHits.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if got := firstHits.Load(); got != 50 {
		t.Fatalf("unique hits = %d, want 50", got)
	}
	if got := prod.len(); got > ledger.DefaultMaxEntries {
		t.Fatalf("prod len = %d exceeds DefaultMaxEntries (%d)", got, ledger.DefaultMaxEntries)
	}
}

func TestHandlerDedupDisabledByDefault(t *testing.T) {
	b := &fakeBackend{resources: testIndex(), status: http.StatusOK}
	h := New(testSecret, b)
	if h.deduper != nil {
		t.Fatalf("New() deduper = %T, want nil", h.deduper)
	}

	for range 2 {
		req := signedRequest(t, "push", pushBody)
		req.Header.Set("X-GitHub-Delivery", "same-guid-default")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status = %d, want 202 when dedup disabled", rec.Code)
		}
	}
	if got := h.Wait(t.Context()); got != 0 {
		t.Fatalf("Wait dropped = %d", got)
	}
	if calls := len(b.checkList()); calls != 4 {
		t.Fatalf("CheckWebhook calls = %d, want 4 (2 deliveries * 2 git targets)", calls)
	}
}

func TestHandlerPostHMACDedupAndBadHMACIsolation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	curNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	spy := &spyDeduper{inner: NewDeliveryDeduper(5 * time.Minute)}
	b := &fakeBackend{resources: testIndex(), status: http.StatusOK}
	h := NewWithOptions(testSecret, b, Options{Deduper: spy})
	h.now = timex.Clock(curNow)

	dispatchedBefore := testutil.ToFloat64(deliveriesTotal.WithLabelValues("push", "dispatched"))
	ignoredBefore := testutil.ToFloat64(deliveriesTotal.WithLabelValues("push", "ignored"))
	dedupBefore := testutil.ToFloat64(deliveriesDeduplicatedTotal)

	const targetGUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

	// 1. Unauthenticated / bad-HMAC requests (malformed, SignatureTee mismatch,
	//    and SignatureReader mismatch) MUST NOT call SeenOrMark or poison GUID.
	malformedReq := signedRequest(t, "push", pushBody)
	malformedReq.Header.Set("X-GitHub-Delivery", targetGUID)
	malformedReq.Header.Set("X-Hub-Signature-256", "not-sha256")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, malformedReq)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("malformed sig status = %d, want 401", rec.Code)
	}

	badHandled := signedRequest(t, "push", pushBody)
	badHandled.Header.Set("X-GitHub-Delivery", targetGUID)
	badHandled.Header.Set("X-Hub-Signature-256", "sha256="+strings.Repeat("0", 64))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, badHandled)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad handled sig status = %d, want 401", rec.Code)
	}

	badUnhandled := signedRequest(t, "ping", `{"zen":"keep it logically awesome"}`)
	badUnhandled.Header.Set("X-GitHub-Delivery", targetGUID)
	badUnhandled.Header.Set("X-Hub-Signature-256", "sha256="+strings.Repeat("f", 64))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, badUnhandled)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad unhandled sig status = %d, want 401", rec.Code)
	}

	if calls := spy.callCount(); calls != 0 {
		t.Fatalf("SeenOrMark called %d times on unauthenticated requests, want 0", calls)
	}

	// 2. First valid delivery with targetGUID succeeds and fans out once.
	req1 := signedRequest(t, "push", pushBody)
	req1.Header.Set("X-GitHub-Delivery", targetGUID)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req1)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("first valid status = %d, want 202", rec.Code)
	}

	// 3. Duplicate valid delivery within TTL is suppressed before accept() / fan-out.
	advance(30 * time.Second)
	req2 := signedRequest(t, "push", pushBody)
	req2.Header.Set("X-GitHub-Delivery", targetGUID)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req2)
	if rec.Code != http.StatusOK {
		t.Fatalf("duplicate status = %d, want 200", rec.Code)
	}
	if got := strings.TrimSpace(rec.Body.String()); got != `{"matched":0,"skipped":"duplicate"}` {
		t.Fatalf("duplicate body = %q, want skipped:duplicate JSON", got)
	}

	// 4. Advance past TTL -> redelivery is allowed and fans out again.
	advance(5 * time.Minute)
	req3 := signedRequest(t, "push", pushBody)
	req3.Header.Set("X-GitHub-Delivery", targetGUID)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req3)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("post-TTL redelivery status = %d, want 202", rec.Code)
	}

	// 5. WD-1: Unhandled events (SignatureReader path) must NOT pollute the shared dedup set.
	const pingGUID = "11111111-2222-3333-4444-555555555555"
	ping1 := signedRequest(t, "ping", `{"zen":"ok"}`)
	ping1.Header.Set("X-GitHub-Delivery", pingGUID)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, ping1)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("first ping status = %d, want 202", rec.Code)
	}
	ping2 := signedRequest(t, "ping", `{"zen":"ok"}`)
	ping2.Header.Set("X-GitHub-Delivery", pingGUID)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, ping2)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("second ping status = %d, want 202 (unhandled events skip dedup)", rec.Code)
	}
	if calls := spy.callCount(); calls != 2 {
		t.Fatalf("SeenOrMark called %d times, want 2 (only the 2 non-duplicate pushes, never unhandled ping)", calls)
	}

	if got := h.Wait(t.Context()); got != 0 {
		t.Fatalf("Wait dropped = %d", got)
	}
	if calls := len(b.checkList()); calls != 4 {
		t.Fatalf("CheckWebhook calls = %d, want 4 (2 accepted pushes * 2 targets)", calls)
	}
	if got := testutil.ToFloat64(deliveriesTotal.WithLabelValues("push", "dispatched")); got != dispatchedBefore+2 {
		t.Fatalf("push dispatched = %v, want %v", got, dispatchedBefore+2)
	}
	if got := testutil.ToFloat64(deliveriesTotal.WithLabelValues("push", "ignored")); got != ignoredBefore+1 {
		t.Fatalf("push ignored = %v, want %v", got, ignoredBefore+1)
	}
	if got := testutil.ToFloat64(deliveriesDeduplicatedTotal); got != dedupBefore+1 {
		t.Fatalf("deduplicated metric = %v, want %v", got, dedupBefore+1)
	}
}

func TestHandlerUnhandledFloodDoesNotEvictHandledDedup(t *testing.T) {
	b := &fakeBackend{resources: testIndex(), status: http.StatusOK}
	deduper := newTTLDeliveryDeduper(5*time.Minute, 4)
	h := NewWithOptions(testSecret, b, Options{Deduper: deduper})

	const pushGUID = "push-guid-protected"
	req1 := signedRequest(t, "push", pushBody)
	req1.Header.Set("X-GitHub-Delivery", pushGUID)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req1)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("initial push status = %d, want 202", rec.Code)
	}

	// Flood more unhandled events than deduper capacity (4).
	for i := range 10 {
		req := signedRequest(t, "check_run", `{"action":"completed"}`)
		req.Header.Set("X-GitHub-Delivery", fmt.Sprintf("unhandled-guid-%d", i))
		r := httptest.NewRecorder()
		h.ServeHTTP(r, req)
		if r.Code != http.StatusAccepted {
			t.Fatalf("unhandled %d status = %d, want 202", i, r.Code)
		}
	}

	// Original push GUID must still be deduplicated.
	reqDup := signedRequest(t, "push", pushBody)
	reqDup.Header.Set("X-GitHub-Delivery", pushGUID)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqDup)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"skipped":"duplicate"`) {
		t.Fatalf("push redelivery = (%d, %q), want 200 skipped:duplicate", rec.Code, rec.Body.String())
	}
	_ = h.Wait(t.Context())
}

func TestHandlerConcurrentDuplicateDeliveriesRaceFree(t *testing.T) {
	b := &fakeBackend{resources: testIndex(), status: http.StatusOK}
	h := NewWithOptions(testSecret, b, Options{
		Deduper: NewDeliveryDeduper(time.Minute),
	})

	const n = 24
	var accepted, deduped atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range n {
		wg.Go(func() {
			<-start
			req := signedRequest(t, "push", pushBody)
			req.Header.Set("X-GitHub-Delivery", "concurrent-guid-1")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			switch rec.Code {
			case http.StatusAccepted:
				accepted.Add(1)
			case http.StatusOK:
				deduped.Add(1)
			default:
				t.Errorf("unexpected status %d", rec.Code)
			}
		})
	}
	close(start)
	wg.Wait()

	if got := h.Wait(t.Context()); got != 0 {
		t.Fatalf("Wait dropped = %d", got)
	}
	if accepted.Load() != 1 || deduped.Load() != n-1 {
		t.Fatalf("accepted=%d deduped=%d, want 1 and %d", accepted.Load(), deduped.Load(), n-1)
	}
	if calls := len(b.checkList()); calls != 2 {
		t.Fatalf("CheckWebhook calls = %d, want 2 (1 accepted delivery * 2 git targets)", calls)
	}
}

func TestHandlerDedupDoesNotPoisonOn502(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var nowMu sync.Mutex
	curNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	spy := &spyDeduper{inner: NewDeliveryDeduper(5 * time.Minute)}
	var errMu sync.Mutex
	indexErr := errors.New("atc down")
	b := &fakeBackend{
		resources: testIndex(),
		status:    http.StatusOK,
		ensureFn: func(context.Context) error {
			errMu.Lock()
			defer errMu.Unlock()
			return indexErr
		},
	}
	h := NewWithOptions(testSecret, b, Options{Deduper: spy})
	h.now = timex.Clock(curNow)

	dedupBefore := testutil.ToFloat64(deliveriesDeduplicatedTotal)
	const retryGUID = "50250250-2502-5025-0250-250250250250"

	// 1. Cold start / ATC outage -> 502 Bad Gateway; GUID must NOT be marked.
	req1 := signedRequest(t, "push", pushBody)
	req1.Header.Set("X-GitHub-Delivery", retryGUID)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req1)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("first status = %d, want 502", rec.Code)
	}
	if calls := spy.callCount(); calls != 0 {
		t.Fatalf("SeenOrMark called %d times on 502, want 0", calls)
	}

	// 2. Second retry while ATC is still down also returns 502 (not 200 duplicate).
	advance(5 * time.Second)
	req2 := signedRequest(t, "push", pushBody)
	req2.Header.Set("X-GitHub-Delivery", retryGUID)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req2)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("second status during outage = %d, want 502", rec.Code)
	}
	if got := testutil.ToFloat64(deliveriesDeduplicatedTotal); got != dedupBefore {
		t.Fatalf("deduplicated metric changed during 502 retries: got %v, want %v", got, dedupBefore)
	}

	// 3. ATC recovers -> redelivery with same GUID inside TTL succeeds (202) and fans out.
	errMu.Lock()
	indexErr = nil
	errMu.Unlock()
	advance(10 * time.Second)
	req3 := signedRequest(t, "push", pushBody)
	req3.Header.Set("X-GitHub-Delivery", retryGUID)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req3)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("redelivery after recovery status = %d, want 202", rec.Code)
	}
	if calls := spy.callCount(); calls != 1 {
		t.Fatalf("SeenOrMark calls = %d, want 1", calls)
	}

	// 4. Subsequent redelivery within TTL is deduplicated (200) via HasFresh
	//    without touching EnsureIndex even if ATC goes down again.
	errMu.Lock()
	indexErr = errors.New("atc down again")
	errMu.Unlock()
	advance(10 * time.Second)
	req4 := signedRequest(t, "push", pushBody)
	req4.Header.Set("X-GitHub-Delivery", retryGUID)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req4)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"skipped":"duplicate"`) {
		t.Fatalf("post-accept duplicate = (%d, %q), want 200 skipped:duplicate", rec.Code, rec.Body.String())
	}

	if got := h.Wait(t.Context()); got != 0 {
		t.Fatalf("Wait dropped = %d", got)
	}
	if checks := len(b.checkList()); checks != 2 {
		t.Fatalf("CheckWebhook calls = %d, want 2 (1 accepted delivery * 2 targets)", checks)
	}
	if got := testutil.ToFloat64(deliveriesDeduplicatedTotal); got != dedupBefore+1 {
		t.Fatalf("deduplicated metric = %v, want %v", got, dedupBefore+1)
	}
}
