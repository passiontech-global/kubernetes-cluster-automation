// index_test.go — the TTL/singleflight cache: index build and carry-
// over, TTL and backoff windows, cold-start waiters, forced refreshes
// and the freshness gauges, driven against fake ATC stubs. The clock
// seam (Client.now + fakeClock below) lets the TTL/backoff tests
// advance time deterministically instead of sleeping across real
// windows.
package concourse

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// fakeClock is the de-slept TTL tests' clock: tests Advance it past
// TTL/backoff windows instead of sleeping across them. It starts at
// the real wall clock so values derived from it (the freshness
// gauge's unix timestamp) stay in sane ranges.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Now()} }

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

// Advance moves the clock forward: every window measured against
// Client.now ages by d at once.
func (f *fakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
}

func TestResourcesBuildsIndex(t *testing.T) {
	stub := newATCStub(t, stubRoutes())
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", User: "u", Password: "p"})

	index, err := c.Resources(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := map[Resource]bool{
		{Team: "main", Pipeline: "p1", Name: "repo-git", Type: "git", Repo: "org/repo"}:      true,
		{Team: "main", Pipeline: "p1", Name: "repo-pr", Type: "github-pr", Repo: "org/repo"}: true,
		{Team: "main", Pipeline: "p1", Name: "other", Type: "git", Repo: "org/other"}:        true,
		{Team: "main", Pipeline: "p2", Name: "repo-https", Type: "git", Repo: "org/repo"}:    true,
	}
	if len(index) != len(want) {
		t.Fatalf("index=%+v want %d resources", index, len(want))
	}
	for _, r := range index {
		if !want[r] {
			t.Fatalf("unexpected resource in index: %+v", r)
		}
	}
}

func TestResourcesCachesUntilTTL(t *testing.T) {
	stub := newATCStub(t, stubRoutes())
	c := mustNewClient(t, Config{
		BaseURL:  stub.srv.URL,
		Team:     "main",
		IndexTTL: time.Hour,
	})
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatal(err)
	}
	// The second call within the TTL must not re-list pipelines.
	if got := stub.hitCount("/api/v1/teams/main/pipelines"); got != 1 {
		t.Fatalf("pipeline-list hits=%d want 1 (cache hit)", got)
	}
	// Even with the ATC now broken, the fresh cache wins.
	stub.fail("/api/v1/teams/main/pipelines", 500)
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatalf("cached Resources err=%v want nil (TTL)", err)
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines"); got != 1 {
		t.Fatalf("pipeline-list hits=%d want 1", got)
	}
}

func TestResourcesStaleFallback(t *testing.T) {
	stub := newATCStub(t, stubRoutes())
	clk := newFakeClock()
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", IndexTTL: time.Hour, now: clk.Now})

	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Hour) // expire the TTL
	stub.fail("/api/v1/teams/main/pipelines", 500)
	index, err := c.Resources(t.Context())
	if err != nil {
		t.Fatalf("stale fallback err=%v want nil", err)
	}
	if len(index) != 4 {
		t.Fatalf("stale index=%d resources want 4", len(index))
	}
}

func TestResourcesFailedRefreshBacksOff(t *testing.T) {
	stub := newATCStub(t, stubRoutes())
	clk := newFakeClock()
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", IndexTTL: time.Hour, now: clk.Now})

	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Expire the cache artificially — the last fetch attempt is as
	// old as the cache itself (it IS the fetch that populated it) —
	// then break the ATC: the first call re-fetches, fails, and
	// serves the stale index.
	clk.Advance(2 * c.ttl())
	stub.fail("/api/v1/teams/main/pipelines", 500)
	index, err := c.Resources(t.Context())
	if err != nil || len(index) != 4 {
		t.Fatalf("stale fallback index=%v err=%v want 4, nil", index, err)
	}
	hits := stub.hitCount("/api/v1/teams/main/pipelines")

	// Repeat calls inside the TTL window must NOT re-hit the ATC —
	// without the attempt backoff each one would block on a doomed
	// fetch, serializing webhook traffic behind a dead ATC.
	for i := range 3 {
		index, err := c.Resources(t.Context())
		if err != nil || len(index) != 4 {
			t.Fatalf("call %d: stale index=%v err=%v want 4, nil", i, index, err)
		}
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines"); got != hits {
		t.Fatalf("pipeline-list hits=%d want %d (failed fetch must back off)", got, hits)
	}
}

func TestFetchIndexRetainsResourcesForFailedPipeline(t *testing.T) {
	stub := newATCStub(t, stubRoutes())
	clk := newFakeClock()
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", IndexTTL: time.Hour, now: clk.Now})

	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatal(err)
	}
	clk.Advance(c.ttl()) // expire the TTL

	// p2's resource listing breaks while the pipeline still exists —
	// the refreshed index must carry p2's last-known resources over
	// instead of silently unregistering them (the fetch succeeds as
	// a whole, so a partial result would overwrite the cache).
	stub.fail("/api/v1/teams/main/pipelines/p2/config", 500)
	index, err := c.Resources(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(index) != 4 {
		t.Fatalf("index=%v want 4 resources (p2 retained)", index)
	}
	found := false
	for _, r := range index {
		if r.Pipeline == "p2" && r.Name == "repo-https" && r.Repo == "org/repo" {
			found = true
		}
	}
	if !found {
		t.Fatalf("index=%v missing p2's retained resource", index)
	}
}

func TestFetchIndexDropsPipelineGoneFromList(t *testing.T) {
	stub := newATCStub(t, stubRoutes())
	clk := newFakeClock()
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", IndexTTL: time.Hour, now: clk.Now})

	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatal(err)
	}
	clk.Advance(c.ttl()) // expire the TTL

	// p2 disappears from the pipeline list entirely — its stale
	// resources must NOT be retained (only a failed listing keeps
	// them; a truly deleted pipeline drops out).
	stub.setRoute("/api/v1/teams/main/pipelines", `[{"name":"p1"}]`)
	index, err := c.Resources(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range index {
		if r.Pipeline == "p2" {
			t.Fatalf("index=%v still carries deleted pipeline p2", index)
		}
	}
	if len(index) != 3 {
		t.Fatalf("index=%v want 3 resources", index)
	}
}

func TestRefreshBypassesTTL(t *testing.T) {
	stub := newATCStub(t, stubRoutes())
	clk := newFakeClock()
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", IndexTTL: time.Hour, now: clk.Now})

	index, err := c.Resources(t.Context())
	if err != nil || len(index) != 4 {
		t.Fatalf("index=%v err=%v want 4 resources", index, err)
	}
	// A resource set after the index was cached; the TTL would hide
	// it from Resources for an hour.
	stub.setRoute("/api/v1/teams/main/pipelines/p2/config",
		`{"config":{"resources":[{"name":"new","type":"git","source":{"uri":"org/new"}}]}}`)
	// Past BOTH throttle windows — lastForceRefreshAt (Refresh's own
	// clock) and fetchedAt (a successful fetch moments ago already
	// IS the fresh index Refresh exists to produce).
	clk.Advance(c.minRefreshInterval())

	fresh, err := c.Refresh(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range fresh {
		if r.Pipeline == "p2" && r.Name == "new" && r.Repo == "org/new" {
			found = true
		}
	}
	if !found {
		t.Fatalf("fresh index %v missing new resource", fresh)
	}

	// A failed refresh keeps the previous index.
	clk.Advance(c.minRefreshInterval())
	stub.fail("/api/v1/teams/main/pipelines", 500)
	if _, err := c.Refresh(t.Context()); err == nil {
		t.Fatal("Refresh(500) want error")
	}
	if cached, _ := c.Resources(t.Context()); len(cached) != len(fresh) {
		t.Fatalf("index after failed refresh=%d want %d", len(cached), len(fresh))
	}
}

func TestRefreshThrottleOwnsItsClock(t *testing.T) {
	// Refresh's throttle keys on lastForceRefreshAt, not lastAttemptAt:
	// a failed Resources refetch that just stamped its own backoff
	// attempt must not suppress a forced refresh — a zero-match
	// delivery needs the network, not the cached index.
	stub := newATCStub(t, stubRoutes())
	clk := newFakeClock()
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", IndexTTL: time.Hour, now: clk.Now})

	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Age the cache and break the ATC: the next Resources refetches,
	// fails, stamps lastAttemptAt, and falls back to the stale index.
	clk.Advance(2 * c.ttl())
	stub.fail("/api/v1/teams/main/pipelines", 500)
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatalf("stale fallback err=%v want nil", err)
	}

	// lastForceRefreshAt is still zero — long past any throttle
	// window — so Refresh must attempt its own fetch and surface the
	// ATC failure instead of silently serving the cached index.
	if _, err := c.Refresh(t.Context()); err == nil {
		t.Fatal("Refresh err=nil want error (throttled by Resources' attempt stamp)")
	}
}

func TestResourcesBackoffOwnsItsClock(t *testing.T) {
	// Symmetric: Resources' backoff keys on lastAttemptAt — a forced
	// Refresh stamping lastForceRefreshAt must not double as
	// Resources' backoff, or a recovering ATC would stay hidden behind
	// Refresh's stamp for a whole extra TTL window.
	stub := newATCStub(t, stubRoutes())
	clk := newFakeClock()
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", now: clk.Now})

	// Warm through Refresh: lastForceRefreshAt is fresh, lastAttemptAt
	// stays zero.
	if _, err := c.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Age the cache and break the ATC; Resources must attempt its own
	// (doomed) fetch rather than treat Refresh's stamp as its backoff.
	clk.Advance(2 * c.ttl())
	stub.fail("/api/v1/teams/main/pipelines", 500)
	hits := stub.hitCount("/api/v1/teams/main/pipelines")
	index, err := c.Resources(t.Context())
	if err != nil || len(index) != 4 {
		t.Fatalf("stale fallback index=%v err=%v want 4, nil", index, err)
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines"); got != hits+1 {
		t.Fatalf("pipeline-list hits=%d want %d (Resources must attempt its own fetch)",
			got, hits+1)
	}
}

func TestFetchIndexColdStartListingFailureErrors(t *testing.T) {
	// Cold start: the pipeline list succeeds but a per-pipeline
	// resource listing fails with nothing in the previous index to
	// carry over. The fetch must FAIL — caching the partial result
	// would stamp fetchedAt and answer 202/resources_matched:0 for
	// the TTL window, silently dropping build triggers.
	stub := newATCStub(t, stubRoutes())
	stub.fail("/api/v1/teams/main/pipelines/p1/config", 500)
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", IndexTTL: time.Hour})

	if _, err := c.Resources(t.Context()); err == nil {
		t.Fatal("Resources want error — the index is incomplete")
	}
	c.mu.RLock()
	cached := c.index
	c.mu.RUnlock()
	if cached != nil {
		t.Fatalf("c.index=%v want nil (incomplete index must not cache)", cached)
	}
	// Cold-start negative cache: an immediate retry — even with the
	// ATC recovered — shares the just-failed fetch's error inside
	// NegCacheTTL instead of stampeding a fresh rebuild (the
	// concurrent-first-delivery retry storm this cache exists for).
	stub.unfail("/api/v1/teams/main/pipelines/p1/config")
	if _, err := c.Resources(t.Context()); err == nil {
		t.Fatal("retry inside NegCacheTTL want shared error, got nil")
	}
	// Past the window the next call retries for real and builds the
	// index — there is no stale index to back off behind.
	c.mu.Lock()
	c.lastErrAt = time.Now().Add(-time.Hour)
	c.mu.Unlock()
	index, err := c.Resources(t.Context())
	if err != nil {
		t.Fatalf("retry after recovery: err=%v want nil", err)
	}
	if len(index) != 4 {
		t.Fatalf("index=%d resources want 4", len(index))
	}
}

func TestFetchIndexNewPipelineListingFailureServesStale(t *testing.T) {
	// Warm cache: a pipeline that appeared since the last fetch has
	// no last-known resources, so its failed listing makes the whole
	// fetch fail — Resources then falls back to the stale index
	// rather than caching an incomplete view.
	stub := newATCStub(t, stubRoutes())
	clk := newFakeClock()
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", IndexTTL: time.Hour, now: clk.Now})
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatal(err)
	}
	clk.Advance(c.ttl()) // expire the TTL

	// p3 is brand new (no prev data) and its listing 404s.
	stub.setRoute("/api/v1/teams/main/pipelines",
		`[{"name":"p1"},{"name":"p2"},{"name":"p3"}]`)
	index, err := c.Resources(t.Context())
	if err != nil {
		t.Fatalf("stale fallback err=%v want nil", err)
	}
	if len(index) != 4 {
		t.Fatalf("stale index=%d resources want 4", len(index))
	}
}

func TestRefreshThrottled(t *testing.T) {
	stub := newATCStub(t, stubRoutes())
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main"})

	// The first Refresh always fetches (index never built).
	if _, err := c.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	// An immediate second Refresh must not hit the ATC again —
	// zero-match deliveries throttle to MinRefreshInterval.
	index, err := c.Refresh(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines"); got != 1 {
		t.Fatalf("pipeline-list hits=%d want 1 (second Refresh throttled)", got)
	}
	if len(index) != 4 {
		t.Fatalf("throttled Refresh index=%d want 4", len(index))
	}
}

func TestRefreshFailedAttemptBacksOff(t *testing.T) {
	stub := newATCStub(t, stubRoutes())
	clk := newFakeClock()
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", now: clk.Now})

	// Warm the index, then age the last forced-refresh attempt AND the
	// fetch timestamp out of their throttle windows and break the ATC:
	// the next Refresh hits the network, fails, and stamps
	// lastForceRefreshAt.
	if _, err := c.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	clk.Advance(c.minRefreshInterval())
	stub.fail("/api/v1/teams/main/pipelines", 500)
	if _, err := c.Refresh(t.Context()); err == nil {
		t.Fatal("Refresh(500) want error")
	}
	hits := stub.hitCount("/api/v1/teams/main/pipelines")

	// Refreshes inside the throttle window must serve the cached
	// index without another doomed network call — fetchedAt only
	// moves on success, so without the lastForceRefreshAt throttle
	// every zero-match webhook would fire a doomed fetch at the dead
	// ATC and stall behind the HTTP timeout.
	for i := range 3 {
		index, err := c.Refresh(t.Context())
		if err != nil || len(index) != 4 {
			t.Fatalf("call %d: index=%v err=%v want 4, nil", i, index, err)
		}
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines"); got != hits {
		t.Fatalf("pipeline-list hits=%d want %d (failed Refresh must back off)", got, hits)
	}
}

func TestEmptyIndexIsCached(t *testing.T) {
	stub := newATCStub(t, map[string]string{
		"/api/v1/teams/main/pipelines":           `[{"name":"p1"}]`,
		"/api/v1/teams/main/pipelines/p1/config": `{"config":{"resources":[]}}`,
	})
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", IndexTTL: time.Hour})

	index, err := c.Resources(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if index == nil || len(index) != 0 {
		t.Fatalf("index=%v want non-nil empty", index)
	}
	// A healthy empty index still counts as fetched: the TTL holds
	// and a later expiry falls back to it instead of erroring.
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines"); got != 1 {
		t.Fatalf("pipeline-list hits=%d want 1 (cache hit)", got)
	}
	stub.fail("/api/v1/teams/main/pipelines", 500)
	c.mu.Lock()
	c.fetchedAt = time.Now().Add(-2 * c.ttl())
	c.mu.Unlock()
	if index, err := c.Resources(t.Context()); err != nil || index == nil {
		t.Fatalf("stale empty index=%v err=%v want non-nil, nil", index, err)
	}
}

func TestResourcesConcurrentCallerServedStaleMidFetch(t *testing.T) {
	release := make(chan struct{})
	// Closed exactly once, on every exit path: t.Fatal must not leave
	// the slow ATC handler blocking t.Cleanup(srv.Close).
	closeRelease := sync.OnceFunc(func() { close(release) })
	defer closeRelease()
	srv, entered, _ := slowATC(t, release, 2)
	c := mustNewClient(t, Config{BaseURL: srv.URL, Team: "main", IndexTTL: time.Hour})

	// Warm index, then age the stamps so the next Resources must
	// refetch (TTL expired) but the fetch itself blocks at the ATC.
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.fetchedAt = time.Now().Add(-2 * c.ttl())
	c.lastAttemptAt = c.fetchedAt
	c.mu.Unlock()

	// Start the slow refetch in the background.
	bgRes := make(chan error, 1)
	go func() {
		_, err := c.Resources(t.Context())
		bgRes <- err
	}()
	waitInFlight(t, entered)

	// A concurrent caller must be served the stale index immediately —
	// it must not block behind the in-flight fetch.
	concIdx := make(chan int, 1)
	concErr := make(chan error, 1)
	go func() {
		index, err := c.Resources(t.Context())
		concIdx <- len(index)
		concErr <- err
	}()
	select {
	case n := <-concIdx:
		if err := <-concErr; err != nil || n != 4 {
			t.Fatalf("concurrent Resources index=%d err=%v want 4, nil", n, err)
		}
	case <-time.After(time.Second):
		t.Fatal("concurrent Resources blocked behind in-flight fetch")
	}

	closeRelease() // unblock the background fetch before waiting on it
	if err := <-bgRes; err != nil {
		t.Fatalf("background Resources err=%v want nil", err)
	}
	c.mu.Lock()
	got := len(c.index)
	c.mu.Unlock()
	if got != 4 {
		t.Fatalf("published index=%d resources want 4", got)
	}
}

func TestResourcesColdStartCallersShareOneFetch(t *testing.T) {
	// Cold start: every concurrent Resources caller must share the
	// single in-flight fetch — no caller may stampede the ATC with a
	// duplicate full-index fetch, and none may error out while the
	// answer is one shared fetch away.
	release := make(chan struct{})
	// Closed exactly once, on every exit path: an early t.Fatal must
	// not leave the slow ATC handler blocking t.Cleanup(srv.Close).
	closeRelease := sync.OnceFunc(func() { close(release) })
	defer closeRelease()
	srv, entered, pipelinesHits := slowATC(t, release, 1)
	c := mustNewClient(t, Config{BaseURL: srv.URL, Team: "main"})

	const callers = 8
	errs := make(chan error, callers)
	sizes := make(chan int, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			index, err := c.Resources(t.Context())
			errs <- err
			sizes <- len(index)
		})
	}
	waitInFlight(t, entered)
	// The pipelines handler stays parked until closeRelease, so no
	// caller can miss the flight: whoever arrives before the fetch
	// settles joins it, whoever arrives after is served the published
	// index — either way no duplicate fetch can reach the ATC.
	closeRelease()
	wg.Wait()
	close(errs)
	close(sizes)
	for err := range errs {
		if err != nil {
			t.Fatalf("cold-start Resources err=%v want nil (shared fetch)", err)
		}
	}
	for size := range sizes {
		if size != 4 {
			t.Fatalf("cold-start Resources index=%d resources want 4", size)
		}
	}
	if got := pipelinesHits.Load(); got != 1 {
		t.Fatalf("pipelines-list hits=%d want 1 (cold start must not stampede)", got)
	}
	// The published cache now serves later callers.
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := pipelinesHits.Load(); got != 1 {
		t.Fatalf("pipelines-list hits=%d want 1 (cache hit)", got)
	}
}

func TestResourcesColdStartWaitRespectsContext(t *testing.T) {
	// A cold-start caller waiting on the in-flight fetch must bail out
	// when its own context dies, not hang behind a wedged ATC.
	release := make(chan struct{})
	defer close(release)
	srv, entered, _ := slowATC(t, release, 1)
	c := mustNewClient(t, Config{BaseURL: srv.URL, Team: "main"})

	go func() { _, _ = c.Resources(t.Context()) }()
	waitInFlight(t, entered)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Resources(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cold-start wait err=%v want context.Canceled", err)
	}
}

func TestRefreshConcurrentCallerJoinsInFlightFetch(t *testing.T) {
	release := make(chan struct{})
	closeRelease := sync.OnceFunc(func() { close(release) })
	defer closeRelease()
	srv, entered, pipelinesHits := slowATC(t, release, 1)
	c := mustNewClient(t, Config{BaseURL: srv.URL, Team: "main"})

	first := make(chan error, 1)
	go func() {
		_, err := c.Refresh(t.Context())
		first <- err
	}()
	waitInFlight(t, entered)

	// A second Refresh while the first is in flight JOINS it — single
	// flight: it must not return early with a stale/empty index, must
	// not fire a duplicate ATC fetch, and only settles once the
	// in-flight fetch does. The joined caller reports its index length,
	// so an early return on a cold start (empty index) fails the check
	// below deterministically — no timing window needed to catch it.
	secondIdx := make(chan int, 1)
	secondErr := make(chan error, 1)
	go func() {
		index, err := c.Refresh(t.Context())
		secondIdx <- len(index)
		secondErr <- err
	}()

	closeRelease()
	if err := <-first; err != nil {
		t.Fatalf("first Refresh err=%v", err)
	}
	if got := <-secondIdx; got != 4 {
		t.Fatalf("joined Refresh index=%d want 4 — it must wait for the in-flight fetch, not return early empty", got)
	}
	if err := <-secondErr; err != nil {
		t.Fatalf("joined Refresh err=%v want nil", err)
	}
	if got := pipelinesHits.Load(); got != 1 {
		t.Fatalf("pipelines fetches=%d want 1 (singleflight)", got)
	}
}

func TestRefreshManyConcurrentCallersSingleFetch(t *testing.T) {
	release := make(chan struct{})
	closeRelease := sync.OnceFunc(func() { close(release) })
	defer closeRelease()
	srv, entered, pipelinesHits := slowATC(t, release, 1)
	c := mustNewClient(t, Config{BaseURL: srv.URL, Team: "main"})

	const callers = 4
	errs := make(chan error, callers)
	for range callers {
		go func() {
			_, err := c.Refresh(t.Context())
			errs <- err
		}()
	}
	waitInFlight(t, entered)
	closeRelease()
	for range callers {
		if err := <-errs; err != nil {
			t.Fatalf("Refresh err=%v want nil", err)
		}
	}
	if got := pipelinesHits.Load(); got != 1 {
		t.Fatalf("pipelines fetches=%d want 1 (singleflight)", got)
	}
}

func TestFetchIndexPipeline404DropsGhosts(t *testing.T) {
	stub := newATCStub(t, stubRoutes())
	clk := newFakeClock()
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", now: clk.Now})
	// Seed the index so prevByPipeline carries p2's last-known
	// resources into the next fetch.
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatal(err)
	}
	// p2 is deleted between the pipeline listing and its config
	// fetch: the listing still returns it, but its config endpoint
	// 404s. The refreshed index must drop p2's ghost resources
	// entirely — not carry them over, and not fail the fetch.
	stub.fail("/api/v1/teams/main/pipelines/p2/config", http.StatusNotFound)
	// Age fetchedAt past the forced-refresh throttle — a fetch that
	// just succeeded would otherwise satisfy Refresh without a
	// network call.
	clk.Advance(c.minRefreshInterval())
	index, err := c.Refresh(t.Context())
	if err != nil {
		t.Fatalf("Refresh err=%v want nil (404 is not a fetch failure)", err)
	}
	for _, r := range index {
		if r.Pipeline == "p2" {
			t.Fatalf("index keeps ghost resource %+v from deleted pipeline", r)
		}
	}
	if len(index) != 3 {
		t.Fatalf("index=%d resources want 3 (p1 only)", len(index))
	}
}

func TestFetchIndexUsesCallerSnapshotForCarryover(t *testing.T) {
	// fetchIndex must carry over failed pipelines' resources from the
	// snapshot passed in, not from live client state — it now runs
	// outside the mutex.
	stub := newATCStub(t, stubRoutes())
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main"})
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatal(err)
	}
	stub.fail("/api/v1/teams/main/pipelines/p1/config", 500)
	c.mu.Lock()
	snap := append([]Resource(nil), c.index...)
	c.mu.Unlock()
	index, err := c.fetchIndex(t.Context(), snap)
	if err != nil {
		t.Fatalf("fetchIndex err=%v want nil (carryover)", err)
	}
	if len(index) != 4 {
		t.Fatalf("index=%d resources want 4 (p1 carried over)", len(index))
	}
}

func TestFetchIndexManyPipelinesErrorsDoNotDeadlock(t *testing.T) {
	// Regression: the per-pipeline listing workers used to `return`
	// on the first 404/5xx — with more failing pipelines than workers
	// (fetchIndexWorkers = 8) every worker retired early and the jobs
	// feed deadlocked. 16 pipelines, half 404 (deleted between the
	// listing and the fetch) and half 500 (unreadable, nothing to
	// carry over), must still settle: the fetch fails on the missing
	// data, but it must RETURN, not hang the feed.
	var list strings.Builder
	list.WriteByte('[')
	for i := range 16 {
		if i > 0 {
			list.WriteByte(',')
		}
		fmt.Fprintf(&list, `{"name":"p%02d"}`, i)
	}
	list.WriteByte(']')
	routes := map[string]string{
		"/api/v1/teams/main/pipelines": list.String(),
	}
	stub := newATCStub(t, routes)
	for i := range 16 {
		path := fmt.Sprintf("/api/v1/teams/main/pipelines/p%02d/config", i)
		if i%2 == 0 {
			stub.fail(path, http.StatusNotFound)
		} else {
			stub.fail(path, http.StatusInternalServerError)
		}
	}
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main"})

	done := make(chan error, 1)
	go func() {
		_, err := c.fetchIndex(t.Context(), nil)
		done <- err
	}()
	select {
	case err := <-done:
		// The eight 500s have no last-known resources to carry, so
		// the fetch must fail — the point is that it returned.
		if err == nil {
			t.Fatal("fetchIndex err=nil want error (8 unreadable pipelines, no prev data)")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("fetchIndex deadlocked feeding jobs to retired workers")
	}
	// Every pipeline's listing was attempted — no worker bailed early.
	for i := range 16 {
		path := fmt.Sprintf("/api/v1/teams/main/pipelines/p%02d/config", i)
		if got := stub.hitCount(path); got != 1 {
			t.Fatalf("%s hits=%d want 1", path, got)
		}
	}
}

func TestIndexFreshnessMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	RegisterMetrics(reg)
	stub := newATCStub(t, stubRoutes())
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", User: "u", Password: "p"})

	errBefore := testutil.ToFloat64(indexFetchErrorsTotal)

	// A successful fetch emits the freshness gauge at ~now.
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatal(err)
	}
	ts := testutil.ToFloat64(indexLastRefreshSeconds)
	if age := time.Since(time.Unix(int64(ts), 0)); age < 0 || age > 5*time.Second {
		t.Fatalf("refresh timestamp age=%v want ~now", age)
	}

	// A failed fetch whose stale index is served still counts the
	// error — deliveries keep flowing while it climbs.
	c.mu.Lock()
	c.fetchedAt = time.Now().Add(-2 * c.ttl())
	c.lastAttemptAt = c.fetchedAt
	c.mu.Unlock()
	stub.fail("/api/v1/teams/main/pipelines", 500)
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatalf("stale fallback err=%v want nil", err)
	}
	if got := testutil.ToFloat64(indexFetchErrorsTotal); got != errBefore+1 {
		t.Fatalf("fetch errors=%v want %v", got, errBefore+1)
	}

	// A failed forced Refresh counts too.
	stub.unfail("/api/v1/teams/main/pipelines")
	c.mu.Lock()
	c.lastForceRefreshAt = time.Now().Add(-c.minRefreshInterval())
	c.fetchedAt = time.Now().Add(-2 * c.ttl())
	c.lastFullFetchedAt = c.fetchedAt
	c.mu.Unlock()
	stub.fail("/api/v1/teams/main/pipelines", 503)
	if _, err := c.Refresh(t.Context()); err == nil {
		t.Fatal("Refresh(503) want error")
	}
	if got := testutil.ToFloat64(indexFetchErrorsTotal); got != errBefore+2 {
		t.Fatalf("fetch errors=%v want %v", got, errBefore+2)
	}

	// Recovery: the gauge moves again, the error counter holds.
	stub.unfail("/api/v1/teams/main/pipelines")
	c.mu.Lock()
	c.lastForceRefreshAt = time.Now().Add(-c.minRefreshInterval())
	c.fetchedAt = time.Now().Add(-2 * c.ttl())
	c.lastAttemptAt = c.fetchedAt
	c.mu.Unlock()
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatal(err)
	}
	if age := time.Since(time.Unix(int64(
		testutil.ToFloat64(indexLastRefreshSeconds)), 0)); age < 0 || age > 5*time.Second {
		t.Fatalf("post-recovery refresh timestamp age=%v want ~now", age)
	}
	if got := testutil.ToFloat64(indexFetchErrorsTotal); got != errBefore+2 {
		t.Fatalf("fetch errors=%v want %v (recovery must not count)", got, errBefore+2)
	}
}

// A caller-cancelled context (request shutdown, handler deadline)
// must not be recorded as an ATC failure: no negative-cache write
// (which would hand the caller's own unwind to every later cold-start
// caller) and no indexFetchErrorsTotal increment. The next caller
// with a live context fetches normally.
func TestResourcesCallerCancelNotAnATCFailure(t *testing.T) {
	// The gate parks every ATC request until the test opens it — the
	// deterministic stand-in for a sleeping handler: the fetch under
	// test must outlive its caller's patience, and later phases must
	// not race a still-parked fetch.
	var gate atomic.Value // chan struct{}; nil-able
	park := func() { gate.Store(make(chan struct{})) }
	unpark := func() {
		if g, ok := gate.Load().(chan struct{}); ok {
			close(g)
			gate.Store(chan struct{}(nil))
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/sky/") {
			// No token endpoint — auth latches basic so the fetch
			// under test exercises the API paths below.
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if g, ok := gate.Load().(chan struct{}); ok && g != nil {
			<-g
		}
		body := pipelinesBody
		if strings.HasSuffix(r.URL.Path, "/pipelines/p1/config") {
			body = p1Body
		} else if strings.HasSuffix(r.URL.Path, "/pipelines/p2/config") {
			body = p2Body
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	c := mustNewClient(t, Config{BaseURL: srv.URL, Team: "main"})

	errBefore := testutil.ToFloat64(indexFetchErrorsTotal)
	park()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	defer cancel()
	if _, err := c.Resources(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Resources err=%v want context.Canceled", err)
	}
	c.mu.Lock()
	lastErr := c.lastErr
	c.mu.Unlock()
	if lastErr != nil {
		t.Fatalf("cancelled fetch wrote lastErr=%v — caller unwind must not negative-cache", lastErr)
	}
	if got := testutil.ToFloat64(indexFetchErrorsTotal); got != errBefore {
		t.Fatalf("fetch errors=%v want %v (cancellation must not count)", got, errBefore)
	}
	// And the next caller with a live context fetches normally — the
	// cancellation left no negative cache or doomed backoff behind.
	// Opening the gate lets the still-detached first fetch settle and
	// publish, so this caller is answered by the cache.
	unpark()
	index, err := c.Resources(t.Context())
	if err != nil {
		t.Fatalf("post-cancel Resources err=%v want nil", err)
	}
	if len(index) != 4 {
		t.Fatalf("index=%d resources want 4", len(index))
	}
	// Refresh applies the same rule: no counter, no lastErr. Rewind
	// the throttle clocks so the cancelled Refresh really fetches,
	// and park the ATC again so its fetch outlives the caller.
	c.mu.Lock()
	c.fetchedAt = time.Time{}
	c.lastFullFetchedAt = time.Time{}
	c.lastForceRefreshAt = time.Time{}
	c.mu.Unlock()
	park()
	ctx2, cancel2 := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel2)
	defer cancel2()
	if _, err := c.Refresh(ctx2); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Refresh err=%v want context.Canceled", err)
	}
	c.mu.Lock()
	lastErr = c.lastErr
	c.mu.Unlock()
	if lastErr != nil {
		t.Fatalf("cancelled Refresh wrote lastErr=%v", lastErr)
	}
	if got := testutil.ToFloat64(indexFetchErrorsTotal); got != errBefore {
		t.Fatalf("fetch errors after cancelled Refresh=%v want %v", got, errBefore)
	}
	// The cancelled Refresh's fetch is DETACHED — it outlives the
	// caller on purpose. Drain it before the test ends: a joined
	// Refresh waits on the flight's done, so the stub server stays
	// up until the fetch settles instead of the fetch failing
	// against the closed listener and leaking an
	// indexFetchErrorsTotal increment into the next test.
	unpark()
	if _, err := c.Refresh(t.Context()); err != nil {
		t.Fatalf("drain Refresh err=%v want nil", err)
	}
}

// Cold-start waiters surface the flight's error: the first caller
// starts the only fetch, a second caller arriving mid-flight waits on
// done and re-loops into the negative cache — it must come back with
// the SAME failure instead of stamping a duplicate attempt at the
// ATC.
func TestColdStartWaiterSurfacesFlightError(t *testing.T) {
	var hits atomic.Int64
	// release holds the (single) ATC request open until both callers
	// are in play; entered signals a request reached the handler —
	// the deterministic flight-installed marker.
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/sky/") {
			// No token endpoint — auth latches basic; only API
			// fetches count as pipeline-list hits below.
			w.WriteHeader(http.StatusNotFound)
			return
		}
		hits.Add(1)
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release // hold the flight open for the joiner
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	c := mustNewClient(t, Config{BaseURL: srv.URL, Team: "main", NegCacheTTL: 5 * time.Second})

	errBefore := testutil.ToFloat64(indexFetchErrorsTotal)
	errs := make(chan error, 2)
	go func() {
		_, err := c.Resources(t.Context())
		errs <- err
	}()
	waitInFlight(t, entered) // flight installed, starter parked at the ATC
	go func() {
		_, err := c.Resources(t.Context())
		errs <- err
	}()
	close(release)
	e1, e2 := <-errs, <-errs
	if e1 == nil || e2 == nil {
		t.Fatalf("cold-start errors %v/%v want both failed", e1, e2)
	}
	if e1.Error() != e2.Error() {
		t.Fatalf("waiter err %v != flight err %v — flight failure must surface", e2, e1)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("pipeline-list hits=%d want 1 (waiter must join the flight)", got)
	}
	if got := testutil.ToFloat64(indexFetchErrorsTotal); got != errBefore+1 {
		t.Fatalf("fetch errors=%v want %v (one fetch, two callers)", got, errBefore+1)
	}
}

// TestFetchIndexInstancedPipeline: an instanced pipeline's
// /config fetch must carry the vars.<key>= fragment, the
// Resource must retain it, and the check webhook must re-append it —
// without it the ATC cannot resolve which instance to check.
func TestFetchIndexInstancedPipeline(t *testing.T) {
	var mu sync.Mutex
	var resQueries []string
	var checkQueries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/api/v1/teams/main/pipelines":
			fmt.Fprint(w, `[{"name":"p1","instance_vars":{"release":{"line":"1.2"},"channel":"stable"}}]`)
		case r.URL.Path == "/api/v1/teams/main/pipelines/p1/config":
			resQueries = append(resQueries, r.URL.RawQuery)
			fmt.Fprint(w, `{"config":{"resources":[{"name":"repo-git","type":"git","source":{"uri":"git@github.com:org/repo.git"}}]}}`)
		case strings.HasSuffix(r.URL.Path, "/check/webhook"):
			checkQueries = append(checkQueries, r.URL.RawQuery)
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	c := mustNewClient(t, Config{BaseURL: srv.URL, Team: "main", User: "u", Password: "p",
		WebhookToken: "tok"})
	index, err := c.Resources(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(index) != 1 {
		t.Fatalf("index=%v want 1 resource", index)
	}
	wantQuery := "vars.channel=%22stable%22&vars.release.line=%221.2%22"
	mu.Lock()
	gotQueries := append([]string(nil), resQueries...)
	mu.Unlock()
	if len(gotQueries) != 1 || gotQueries[0] != wantQuery {
		t.Fatalf("resources queries=%v want [%q]", gotQueries, wantQuery)
	}
	if index[0].InstanceVarsQuery != wantQuery {
		t.Fatalf("InstanceVarsQuery=%q want %q", index[0].InstanceVarsQuery, wantQuery)
	}

	code, err := c.CheckWebhook(t.Context(), index[0])
	if err != nil || code != http.StatusCreated {
		t.Fatalf("CheckWebhook=(%d,%v) want 201", code, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(checkQueries) != 1 {
		t.Fatalf("check webhook calls=%v want 1", checkQueries)
	}
	// webhook_token first, then the vars fragment — the ATC needs
	// both to resolve the instanced pipeline's check.
	if !strings.Contains(checkQueries[0], "webhook_token=tok") ||
		!strings.Contains(checkQueries[0], wantQuery) {
		t.Fatalf("check webhook query=%q want token + vars fragment %q",
			checkQueries[0], wantQuery)
	}
}

// TestFetchIndexSkipsArchived: archived pipelines are dropped before
// their /config is ever fetched — their entries are dead weight
// and their fetches can 404/hang.
func TestFetchIndexSkipsArchived(t *testing.T) {
	var mu sync.Mutex
	var listed []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/api/v1/teams/main/pipelines":
			fmt.Fprint(w, `[{"name":"live"},{"name":"dead","archived":true}]`)
		case strings.HasPrefix(r.URL.Path, "/api/v1/teams/main/pipelines/"):
			listed = append(listed, r.URL.Path)
			fmt.Fprint(w, `{"config":{"resources":[{"name":"repo-git","type":"git","source":{"uri":"git@github.com:org/repo.git"}}]}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	c := mustNewClient(t, Config{BaseURL: srv.URL, Team: "main", User: "u", Password: "p"})
	index, err := c.Resources(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(index) != 1 || index[0].Pipeline != "live" {
		t.Fatalf("index=%v want only live pipeline's resource", index)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range listed {
		if strings.Contains(p, "dead") {
			t.Fatalf("archived pipeline was listed: %v", listed)
		}
	}
}

// BenchmarkEnsureIndexFreshPath measures the per-delivery fast path:
// EnsureIndex against a TTL-fresh published index — one RLock, the
// freshness check and the error-only return, with no fetch and no
// index slice cloned out.
func BenchmarkEnsureIndexFreshPath(b *testing.B) {
	index := benchmarkIndex()
	c := benchmarkClient(index)
	c.fetchedAt = time.Now()
	b.ReportAllocs()
	for b.Loop() {
		if err := c.EnsureIndex(b.Context()); err != nil {
			b.Fatal(err)
		}
	}
}

func TestResourcesColdStartJoinerDeadlineFallback(t *testing.T) {
	// A JOINER (not the fetch starter) whose wait budget expires on
	// a cold start has no stale index to fall back to — it must get
	// its own ctx.Err(), not hang behind the wedged ATC and not be
	// served a fabricated success.
	release := make(chan struct{})
	closeRelease := sync.OnceFunc(func() { close(release) })
	defer closeRelease()
	srv, entered, _ := slowATC(t, release, 1)
	c := mustNewClient(t, Config{BaseURL: srv.URL, Team: "main"})

	go func() { _, _ = c.Resources(t.Context()) }()
	waitInFlight(t, entered)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.Resources(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cold-start joiner deadline err=%v want context.DeadlineExceeded", err)
	}
}

func TestEnsureIndexAndRefreshIndex(t *testing.T) {
	stub := newATCStub(t, stubRoutes())
	clk := newFakeClock()
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", IndexTTL: time.Hour, now: clk.Now})

	if err := c.EnsureIndex(t.Context()); err != nil {
		t.Fatalf("EnsureIndex: %v", err)
	}
	if matches := c.Match("git", []string{"org/repo"}); len(matches) == 0 {
		t.Fatal("expected Match to find org/repo after EnsureIndex")
	}

	// RefreshIndex inside throttle window succeeds without hitting ATC again.
	if err := c.RefreshIndex(t.Context()); err != nil {
		t.Fatalf("RefreshIndex throttled: %v", err)
	}

	// Advance past throttle window and make ATC fail -> RefreshIndex returns error.
	clk.Advance(c.minRefreshInterval() + time.Second)
	stub.fail("/api/v1/teams/main/pipelines", 500)
	if err := c.RefreshIndex(t.Context()); err == nil {
		t.Fatal("expected RefreshIndex error on 500")
	}
}

func TestRunFetchPanicRecoversAndUnblocksWaiters(t *testing.T) {
	clk := newFakeClock()
	started := make(chan struct{})
	release := make(chan struct{})
	var pipelineCalls atomic.Int32
	c := mustNewClient(t, Config{
		BaseURL: "http://atc.example",
		Team:    "main",
		now:     clk.Now,
		HTTP: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasPrefix(r.URL.Path, "/sky/") {
					return &http.Response{
						StatusCode: http.StatusNotFound,
						Body:       http.NoBody,
						Request:    r,
					}, nil
				}
				if r.URL.Path == "/api/v1/teams/main/pipelines" {
					if pipelineCalls.Add(1) == 1 {
						close(started)
						<-release
						panic("boom-fetch")
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`[{"name":"p1"}]`)),
						Request:    r,
					}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(p1Body)),
					Request:    r,
				}, nil
			}),
		},
	})

	leaderErr := make(chan error, 1)
	go func() {
		_, err := c.Resources(t.Context())
		leaderErr <- err
	}()
	<-started

	waiterErr := make(chan error, 1)
	go func() {
		_, err := c.Resources(t.Context())
		waiterErr <- err
	}()
	// Give the cold-start waiter a moment to block on <-f.done before releasing the panic.
	time.Sleep(15 * time.Millisecond)
	close(release)

	for _, tc := range []struct {
		name string
		ch   <-chan error
	}{
		{"leader", leaderErr},
		{"waiter", waiterErr},
	} {
		select {
		case err := <-tc.ch:
			if err == nil || !strings.Contains(err.Error(), "panicked") {
				t.Fatalf("%s err = %v, want panic error", tc.name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s deadlocked after runFetch panic", tc.name)
		}
	}

	// Immediate retry inside NegCacheTTL must return the cached panic
	// error without starting another fetch against the ATC.
	if _, err := c.Resources(t.Context()); err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("retry inside NegCacheTTL err = %v, want cached panic error", err)
	}
	if got := pipelineCalls.Load(); got != 1 {
		t.Fatalf("pipelineCalls inside NegCacheTTL = %d, want 1", got)
	}

	// Past NegCacheTTL, a subsequent call starts a fresh flight and succeeds.
	clk.Advance(c.negCacheTTL())
	idx, err := c.Resources(t.Context())
	if err != nil {
		t.Fatalf("post-panic Resources err = %v", err)
	}
	if len(idx) == 0 {
		t.Fatal("post-panic Resources returned empty index, want p1 resources")
	}
	if got := pipelineCalls.Load(); got != 2 {
		t.Fatalf("pipelineCalls after recovery = %d, want 2", got)
	}
}

func TestRefreshPanicRecovers(t *testing.T) {
	clk := newFakeClock()
	var pipelineCalls atomic.Int32
	c := mustNewClient(t, Config{
		BaseURL:  "http://atc.example",
		Team:     "main",
		IndexTTL: time.Hour,
		now:      clk.Now,
		HTTP: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasPrefix(r.URL.Path, "/sky/") {
					return &http.Response{
						StatusCode: http.StatusNotFound,
						Body:       http.NoBody,
						Request:    r,
					}, nil
				}
				if r.URL.Path == "/api/v1/teams/main/pipelines" {
					if pipelineCalls.Add(1) == 2 {
						panic("boom-refresh")
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`[{"name":"p1"}]`)),
						Request:    r,
					}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(p1Body)),
					Request:    r,
				}, nil
			}),
		},
	})

	if err := c.EnsureIndex(t.Context()); err != nil {
		t.Fatalf("initial EnsureIndex: %v", err)
	}
	clk.Advance(c.minRefreshInterval() + time.Second)
	if err := c.RefreshIndex(t.Context()); err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("RefreshIndex err = %v, want panic error", err)
	}
	clk.Advance(c.minRefreshInterval() + time.Second)
	if err := c.RefreshIndex(t.Context()); err != nil {
		t.Fatalf("post-panic RefreshIndex err = %v", err)
	}
}

func TestFetchIndexIncrementalRefreshByLastUpdated(t *testing.T) {
	stub := newATCStub(t, map[string]string{
		"/api/v1/teams/main/pipelines": `[
			{"name":"p1","last_updated":100},
			{"name":"p2","last_updated":200},
			{"name":"p3","instance_vars":{"env":"prod"},"last_updated":300},
			{"name":"p_empty","last_updated":400}
		]`,
		"/api/v1/teams/main/pipelines/p1/config":      p1Body,
		"/api/v1/teams/main/pipelines/p2/config":      p2Body,
		"/api/v1/teams/main/pipelines/p3/config":      `{"config":{"resources":[{"name":"inst-git","type":"git","source":{"uri":"https://github.com/org/inst"}}]}}`,
		"/api/v1/teams/main/pipelines/p_empty/config": `{"config":{"resources":[{"name":"tick","type":"time","source":{"interval":"1m"}}]}}`,
	})
	clk := newFakeClock()
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", IndexTTL: time.Minute, now: clk.Now})

	// 1. Cold start fetches /config for all 4 pipelines.
	idx1, err := c.Resources(t.Context())
	if err != nil {
		t.Fatalf("initial Resources err = %v", err)
	}
	if len(idx1) != 5 {
		t.Fatalf("initial index len = %d, want 5", len(idx1))
	}
	for _, p := range []string{"p1", "p2", "p3", "p_empty"} {
		if got := stub.hitCount("/api/v1/teams/main/pipelines/" + p + "/config"); got != 1 {
			t.Fatalf("initial %s/config hits = %d, want 1", p, got)
		}
	}

	// 2. TTL expiry with unchanged last_updated skips every /config GET.
	clk.Advance(c.ttl() + time.Second)
	idx2, err := c.Resources(t.Context())
	if err != nil {
		t.Fatalf("incremental Resources err = %v", err)
	}
	if len(idx2) != 5 {
		t.Fatalf("incremental index len = %d, want 5", len(idx2))
	}
	for _, p := range []string{"p1", "p2", "p3", "p_empty"} {
		if got := stub.hitCount("/api/v1/teams/main/pipelines/" + p + "/config"); got != 1 {
			t.Fatalf("unchanged %s/config hits = %d, want 1", p, got)
		}
	}

	// 3. Only p2's last_updated changes -> only p2/config is re-fetched.
	stub.setRoute("/api/v1/teams/main/pipelines", `[
		{"name":"p1","last_updated":100},
		{"name":"p2","last_updated":201},
		{"name":"p3","instance_vars":{"env":"prod"},"last_updated":300},
		{"name":"p_empty","last_updated":400}
	]`)
	stub.setRoute("/api/v1/teams/main/pipelines/p2/config",
		`{"config":{"resources":[{"name":"repo-updated","type":"git","source":{"uri":"https://github.com/org/updated"}}]}}`)
	clk.Advance(c.ttl() + time.Second)
	idx3, err := c.Resources(t.Context())
	if err != nil {
		t.Fatalf("p2-updated Resources err = %v", err)
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines/p2/config"); got != 2 {
		t.Fatalf("updated p2/config hits = %d, want 2", got)
	}
	for _, p := range []string{"p1", "p3", "p_empty"} {
		if got := stub.hitCount("/api/v1/teams/main/pipelines/" + p + "/config"); got != 1 {
			t.Fatalf("unchanged %s/config hits = %d, want 1", p, got)
		}
	}
	if matches := c.Match("git", []string{"org/updated"}); len(matches) != 1 || matches[0].Name != "repo-updated" {
		t.Fatalf("Match(org/updated) = %+v, want repo-updated", matches)
	}
	if len(idx3) != 5 {
		t.Fatalf("p2-updated index len = %d, want 5", len(idx3))
	}

	// 4. Changing instance_vars on p3 with same last_updated invalidates the key.
	stub.setRoute("/api/v1/teams/main/pipelines", `[
		{"name":"p1","last_updated":100},
		{"name":"p2","last_updated":201},
		{"name":"p3","instance_vars":{"env":"staging"},"last_updated":300},
		{"name":"p_empty","last_updated":400}
	]`)
	clk.Advance(c.ttl() + time.Second)
	idx4, err := c.Resources(t.Context())
	if err != nil {
		t.Fatalf("re-instanced p3 Resources err = %v", err)
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines/p3/config"); got != 2 {
		t.Fatalf("re-instanced p3/config hits = %d, want 2", got)
	}
	var p3Vars string
	for _, r := range idx4 {
		if r.Pipeline == "p3" {
			p3Vars = r.InstanceVarsQuery
		}
	}
	if !strings.Contains(p3Vars, "staging") {
		t.Fatalf("p3 InstanceVarsQuery = %q, want staging", p3Vars)
	}

	// 5. Failed /config fetch on a bumped last_updated carries old resources
	//    and preserves old last_updated (201, NOT 202), so recovery retries.
	stub.setRoute("/api/v1/teams/main/pipelines", `[
		{"name":"p1","last_updated":100},
		{"name":"p2","last_updated":202},
		{"name":"p3","instance_vars":{"env":"staging"},"last_updated":300},
		{"name":"p_empty","last_updated":400}
	]`)
	stub.fail("/api/v1/teams/main/pipelines/p2/config", http.StatusInternalServerError)
	clk.Advance(c.ttl() + time.Second)
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatalf("partial-fail Resources err = %v", err)
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines/p2/config"); got != 3 {
		t.Fatalf("failed p2/config hits = %d, want 3", got)
	}
	stub.unfail("/api/v1/teams/main/pipelines/p2/config")
	stub.setRoute("/api/v1/teams/main/pipelines/p2/config",
		`{"config":{"resources":[{"name":"repo-202","type":"git","source":{"uri":"https://github.com/org/v202"}}]}}`)
	clk.Advance(c.ttl() + time.Second)
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatalf("recovery Resources err = %v", err)
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines/p2/config"); got != 4 {
		t.Fatalf("recovery p2/config hits = %d, want 4", got)
	}
	if matches := c.Match("git", []string{"org/v202"}); len(matches) != 1 {
		t.Fatalf("Match(org/v202) = %+v, want 1 resource", matches)
	}

	// 6. Forced Refresh still re-fetches /config even when last_updated matches.
	clk.Advance(c.minRefreshInterval() + time.Second)
	if _, err := c.Refresh(t.Context()); err != nil {
		t.Fatalf("forced Refresh err = %v", err)
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines/p1/config"); got != 2 {
		t.Fatalf("forced Refresh p1/config hits = %d, want 2", got)
	}
}

func TestFetchIndexSameSecondLastUpdatedNotSkipped(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1000, 0)}
	stub := newATCStub(t, map[string]string{
		"/api/v1/teams/main/pipelines":           `[{"name":"p1","last_updated":1000}]`,
		"/api/v1/teams/main/pipelines/p1/config": p1Body,
	})
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", IndexTTL: time.Minute, now: clk.Now})

	// Cold start at t=1000 fetches p1/config (last_updated=1000).
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatalf("initial Resources err = %v", err)
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines/p1/config"); got != 1 {
		t.Fatalf("initial p1/config hits = %d, want 1", got)
	}

	// Pipeline updated within the SAME second (1000): last_updated stays 1000.
	stub.setRoute("/api/v1/teams/main/pipelines/p1/config",
		`{"config":{"resources":[{"name":"same-sec","type":"git","source":{"uri":"https://github.com/org/same-sec"}}]}}`)

	// Next TTL refresh at t=1061: prevFetchedAt.Unix()-1 == 999 <= 1000, so
	// p1/config MUST NOT be skipped despite matching last_updated.
	clk.Advance(c.ttl() + time.Second)
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatalf("same-second TTL Resources err = %v", err)
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines/p1/config"); got != 2 {
		t.Fatalf("same-second p1/config hits = %d, want 2", got)
	}
	if matches := c.Match("git", []string{"org/same-sec"}); len(matches) != 1 {
		t.Fatalf("Match(org/same-sec) = %+v, want 1 resource", matches)
	}

	// Following TTL refresh at t=1122: prevFetchedAt.Unix()-1 == 1060 > 1000,
	// so unchanged last_updated=1000 can now safely skip /config.
	clk.Advance(c.ttl() + time.Second)
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatalf("settled TTL Resources err = %v", err)
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines/p1/config"); got != 2 {
		t.Fatalf("settled p1/config hits = %d, want 2 (skipped)", got)
	}
}

func TestFetchIndexPeriodicFullSweep(t *testing.T) {
	clk := &fakeClock{now: time.Unix(2000, 0)}
	stub := newATCStub(t, map[string]string{
		"/api/v1/teams/main/pipelines":           `[{"name":"p1","last_updated":100}]`,
		"/api/v1/teams/main/pipelines/p1/config": p1Body,
	})
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", IndexTTL: time.Minute, now: clk.Now})

	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatalf("initial Resources err = %v", err)
	}
	// Simulate an update missed by last_updated (e.g. clock skew).
	stub.setRoute("/api/v1/teams/main/pipelines/p1/config",
		`{"config":{"resources":[{"name":"skew-fix","type":"git","source":{"uri":"https://github.com/org/skew-fix"}}]}}`)

	// Inside maxIncrementalAge, old last_updated is skipped.
	clk.Advance(c.ttl() + time.Second)
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatalf("incremental Resources err = %v", err)
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines/p1/config"); got != 1 {
		t.Fatalf("incremental p1/config hits = %d, want 1", got)
	}

	// Advancing past maxIncrementalAge triggers a full /config sweep.
	clk.Advance(c.maxIncrementalAge())
	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatalf("periodic full sweep Resources err = %v", err)
	}
	if got := stub.hitCount("/api/v1/teams/main/pipelines/p1/config"); got != 2 {
		t.Fatalf("full sweep p1/config hits = %d, want 2", got)
	}
	if matches := c.Match("git", []string{"org/skew-fix"}); len(matches) != 1 {
		t.Fatalf("Match(org/skew-fix) = %+v, want 1 resource", matches)
	}
}

func TestRefreshJoiningIncrementalFlightStillForcesConfigFetch(t *testing.T) {
	clk := &fakeClock{now: time.Unix(5000, 0)}
	var pipelinesHits atomic.Int32
	var p1ConfigHits atomic.Int32
	incStarted := make(chan struct{})
	releaseInc := make(chan struct{})
	var blockInc atomic.Bool

	c := mustNewClient(t, Config{
		BaseURL:            "http://atc.example",
		Team:               "main",
		IndexTTL:           time.Minute,
		MinRefreshInterval: 30 * time.Second,
		now:                clk.Now,
		HTTP: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasPrefix(r.URL.Path, "/sky/") {
					return &http.Response{
						StatusCode: http.StatusNotFound,
						Body:       http.NoBody,
						Request:    r,
					}, nil
				}
				if r.URL.Path == "/api/v1/teams/main/pipelines" {
					hit := pipelinesHits.Add(1)
					if hit == 2 && blockInc.Load() {
						close(incStarted)
						<-releaseInc
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`[{"name":"p1","last_updated":100}]`)),
						Request:    r,
					}, nil
				}
				if r.URL.Path == "/api/v1/teams/main/pipelines/p1/config" {
					hit := p1ConfigHits.Add(1)
					body := p1Body
					if hit >= 2 {
						body = `{"config":{"resources":[{"name":"forced-new","type":"git","source":{"uri":"https://github.com/org/forced-new"}}]}}`
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       io.NopCloser(strings.NewReader(body)),
						Request:    r,
					}, nil
				}
				return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Request: r}, nil
			}),
		},
	})

	// 1. Warm the index at t=5000 (cold start = full /config fetch).
	if err := c.EnsureIndex(t.Context()); err != nil {
		t.Fatalf("initial EnsureIndex: %v", err)
	}
	if got := p1ConfigHits.Load(); got != 1 {
		t.Fatalf("initial p1/config hits = %d, want 1", got)
	}

	// 2. Expire TTL -> start a slow incremental flight (forced=false).
	clk.Advance(c.ttl() + time.Second)
	blockInc.Store(true)
	incDone := make(chan error, 1)
	go func() {
		_, err := c.Resources(t.Context())
		incDone <- err
	}()
	<-incStarted

	// 3. While the incremental flight is running, RefreshIndex joins c.flight.
	//    When the incremental flight settles (skipping p1/config), RefreshIndex
	//    must NOT be throttled by the incremental flight's fetchedAt stamp and
	//    must fire a forced=true fetch to pick up the new resource.
	refDone := make(chan error, 1)
	go func() {
		refDone <- c.RefreshIndex(t.Context())
	}()
	time.Sleep(15 * time.Millisecond)
	close(releaseInc)

	if err := <-incDone; err != nil {
		t.Fatalf("incremental Resources err = %v", err)
	}
	if err := <-refDone; err != nil {
		t.Fatalf("RefreshIndex err = %v", err)
	}
	if got := pipelinesHits.Load(); got != 3 {
		t.Fatalf("pipelinesHits = %d, want 3 (cold + incremental + forced)", got)
	}
	if got := p1ConfigHits.Load(); got != 2 {
		t.Fatalf("p1ConfigHits = %d, want 2 (forced fetch after incremental join)", got)
	}
	if matches := c.Match("git", []string{"org/forced-new"}); len(matches) != 1 {
		t.Fatalf("Match(org/forced-new) = %+v, want 1 resource", matches)
	}
}

func TestFetchIndexAllToFetchFailedWithSkippedPipelineErrors(t *testing.T) {
	clk := &fakeClock{now: time.Unix(6000, 0)}
	stub := newATCStub(t, map[string]string{
		"/api/v1/teams/main/pipelines": `[
			{"name":"p1","last_updated":100},
			{"name":"p2","last_updated":200},
			{"name":"p3","last_updated":300}
		]`,
		"/api/v1/teams/main/pipelines/p1/config": p1Body,
		"/api/v1/teams/main/pipelines/p2/config": p2Body,
		"/api/v1/teams/main/pipelines/p3/config": `{"config":{"resources":[{"name":"r3","type":"git","source":{"uri":"https://github.com/org/p3"}}]}}`,
	})
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", IndexTTL: time.Minute, now: clk.Now})

	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatalf("initial Resources err = %v", err)
	}

	// p1 is unchanged (skipped), p2 has bumped last_updated and returns 500,
	// p3 has bumped last_updated and returns 404 (deleted, neither failure nor success).
	// Every pipeline in toFetch either failed or 404'd (0 succeeded), so
	// fetchIndexWithState must fail instead of masking the outage behind skipped p1.
	stub.setRoute("/api/v1/teams/main/pipelines", `[
		{"name":"p1","last_updated":100},
		{"name":"p2","last_updated":201},
		{"name":"p3","last_updated":301}
	]`)
	stub.fail("/api/v1/teams/main/pipelines/p2/config", http.StatusInternalServerError)
	stub.fail("/api/v1/teams/main/pipelines/p3/config", http.StatusNotFound)

	c.mu.RLock()
	snap := append([]Resource(nil), c.index...)
	prevUpdated := c.pipelineUpdated
	prevFetchedAt := c.fetchedAt
	c.mu.RUnlock()

	if _, _, _, err := c.fetchIndexWithState(t.Context(), snap, prevUpdated, prevFetchedAt, false); err == nil {
		t.Fatal("fetchIndexWithState err = nil, want error when all non-404 toFetch pipelines failed")
	}

	// When at least one toFetch pipeline succeeds (p3=200), partial failure on p2
	// carries over p2's prior resources and succeeds.
	stub.unfail("/api/v1/teams/main/pipelines/p3/config")
	idx, _, _, err := c.fetchIndexWithState(t.Context(), snap, prevUpdated, prevFetchedAt, false)
	if err != nil {
		t.Fatalf("partial-success fetchIndexWithState err = %v, want nil", err)
	}
	if len(idx) != 5 {
		t.Fatalf("partial-success index len = %d, want 5", len(idx))
	}
}

func TestZeroRepoPipelineWithPriorScan500DoesNotAbortRefresh(t *testing.T) {
	clk := &fakeClock{now: time.Unix(5000, 0)}
	stub := newATCStub(t, map[string]string{
		"/api/v1/teams/main/pipelines": `[
			{"name":"p-git","last_updated":100},
			{"name":"p-empty","last_updated":200}
		]`,
		"/api/v1/teams/main/pipelines/p-git/config":   p2Body,
		"/api/v1/teams/main/pipelines/p-empty/config": `{"config":{"resources":[{"name":"tick","type":"time","source":{"interval":"1h"}}]}}`,
	})
	c := mustNewClient(t, Config{BaseURL: stub.srv.URL, Team: "main", IndexTTL: time.Minute, now: clk.Now})

	if _, err := c.Resources(t.Context()); err != nil {
		t.Fatalf("initial Resources err = %v", err)
	}

	// Both pipelines update; p-git succeeds, p-empty (which had 0 repo
	// resources in prev index, but IS recorded in prevUpdated) returns 500.
	// Refresh must succeed without aborting on p-empty.
	stub.setRoute("/api/v1/teams/main/pipelines", `[
		{"name":"p-git","last_updated":101},
		{"name":"p-empty","last_updated":201}
	]`)
	stub.fail("/api/v1/teams/main/pipelines/p-empty/config", http.StatusInternalServerError)

	c.mu.RLock()
	snap := append([]Resource(nil), c.index...)
	prevUpdated := c.pipelineUpdated
	prevFetchedAt := c.fetchedAt
	c.mu.RUnlock()

	idx, updated, _, err := c.fetchIndexWithState(t.Context(), snap, prevUpdated, prevFetchedAt, false)
	if err != nil {
		t.Fatalf("fetchIndexWithState err = %v, want nil when 500 hits known zero-repo pipeline", err)
	}
	if len(idx) != 1 || idx[0].Pipeline != "p-git" {
		t.Fatalf("idx = %+v, want [p-git]", idx)
	}
	if updated[pipelineKey{team: "main", name: "p-empty"}] != 200 {
		t.Fatalf("carried updated ts for p-empty = %d, want 200", updated[pipelineKey{team: "main", name: "p-empty"}])
	}

	// A brand-new pipeline with no prior scan returning 500 MUST still fail.
	stub.setRoute("/api/v1/teams/main/pipelines", `[
		{"name":"p-git","last_updated":101},
		{"name":"p-brandnew","last_updated":300}
	]`)
	stub.fail("/api/v1/teams/main/pipelines/p-brandnew/config", http.StatusInternalServerError)
	if _, _, _, err := c.fetchIndexWithState(t.Context(), snap, prevUpdated, prevFetchedAt, false); err == nil {
		t.Fatal("fetchIndexWithState succeeded when brand-new pipeline had 500 and no prior scan")
	}
}

func TestFetchIndexWorkerPanicRecovers(t *testing.T) {
	// 1. Cold start with >fetchIndexWorkers pipelines all panicking must
	//    recover each panic as a pipeline fetch error without crashing or deadlocking.
	var list strings.Builder
	list.WriteByte('[')
	for i := range 12 {
		if i > 0 {
			list.WriteByte(',')
		}
		fmt.Fprintf(&list, `{"name":"p%02d"}`, i)
	}
	list.WriteByte(']')

	var panicAll atomic.Bool
	panicAll.Store(true)
	c := mustNewClient(t, Config{
		BaseURL: "http://atc.example",
		Team:    "main",
		HTTP: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasPrefix(r.URL.Path, "/sky/") {
					return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Request: r}, nil
				}
				if r.URL.Path == "/api/v1/teams/main/pipelines" {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       io.NopCloser(strings.NewReader(list.String())),
						Request:    r,
					}, nil
				}
				if panicAll.Load() || strings.Contains(r.URL.Path, "/p00/") {
					panic("boom-worker")
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(p1Body)),
					Request:    r,
				}, nil
			}),
		},
	})

	done := make(chan error, 1)
	go func() {
		_, err := c.fetchIndex(t.Context(), nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("fetchIndex err = nil, want error when workers panic")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("fetchIndex deadlocked after worker panics")
	}

	// 2. Partial worker panic with carry-over retains p00's prior resources
	//    while refreshing the remaining pipelines cleanly.
	panicAll.Store(false)
	prev := []Resource{{Pipeline: "p00", Name: "carried", Type: "git", Repo: "org/carried"}}
	idx, err := c.fetchIndex(t.Context(), prev)
	if err != nil {
		t.Fatalf("partial-panic fetchIndex err = %v, want nil (carryover)", err)
	}
	foundCarried := false
	for _, r := range idx {
		if r.Pipeline == "p00" && r.Name == "carried" {
			foundCarried = true
		}
	}
	if !foundCarried {
		t.Fatalf("partial-panic index missing carried resource for p00: %+v", idx)
	}
}
