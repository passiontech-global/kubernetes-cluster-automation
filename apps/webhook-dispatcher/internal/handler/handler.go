// Package handler serves POST /webhook: it verifies the GitHub HMAC
// signature, resolves the delivery's repo against the Concourse
// resource index, and fans out check webhooks to matching resources.
//
// Fan-out is asynchronous: once the delivery is verified and matched,
// the handler answers 202 and dispatches the resource checks on a
// detached context (worker semaphore, per-target timeout) — the
// response never waits on the ATC, so it cannot hit GitHub's ~10s
// webhook timeout.
//
// This file owns the Handler configuration, admission entrypoints and
// the ServeHTTP front half — headers, signature verification, payload
// parsing and the pre-index filters. Pre-auth admission and body
// buffering live in preauth.go, trusted-proxy client IP extraction
// uses hostkit's httpx.ClientIPResolver, and pre-auth rate/byte
// limiters live in preauth_limiter.go;
// the post-verification half (index ensure, repo match, zero-match
// refresh retry and detached fan-out) lives in dispatch.go; the shared
// response/log-safety helpers live in respond.go.
package handler

import (
	"context"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/webhook-dispatcher/internal/concourse"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/webhook-dispatcher/internal/verify"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// maxBodyBytes caps the webhook payload — GitHub deliveries are far
// below this; the bound keeps a hostile peer from forcing a large
// allocation before the HMAC check rejects it.
const maxBodyBytes = 8 << 20 // 8 MiB

const (
	// fanoutWorkers bounds concurrent check-webhook POSTs inside one
	// delivery — a large match set must not stampede the ATC.
	fanoutWorkers = 16
	// fanoutTimeout caps each check-webhook POST so one wedged
	// pipeline can't stall the rest of the fan-out.
	fanoutTimeout = 15 * time.Second
	// fanoutBudget bounds one whole dispatch — the semaphore queue
	// included. A target's 15s timeout starts only after it takes a
	// slot, so a target queued behind a full semaphore (16 slots held
	// by slow POSTs) would otherwise wait forever.
	fanoutBudget = 30 * time.Second
	// WaitBudget bounds the shutdown drain (Handler.Wait): with main's
	// 10s HTTP Shutdown in front, the total stays ~25s — under the
	// pod's 30s SIGKILL grace period, so the process still exits on
	// its own terms (dropped fan-outs are logged, see Wait). Exported
	// so main builds its wait context from the same constant it
	// documents.
	WaitBudget = 15 * time.Second
	// indexWaitBudget bounds the synchronous index fetch on the
	// request path — deliberately under GitHub's ~10s webhook
	// timeout so the handler always answers in time. The fetch
	// itself runs detached on the client's 30s flight budget; a
	// timeout here serves the stale index instead of 502ing.
	indexWaitBudget = 7 * time.Second
	// maxInflightRequests caps concurrent post-signature requests —
	// each one holds a body buffer (up to 8 MiB) plus goroutine
	// stack, so an unbounded flood is a memory/CPU exhaustion
	// vector. Over the cap the delivery gets an immediate 503
	// (GitHub retries) instead of queueing thousands of goroutines.
	maxInflightRequests = 128
	// DefaultMaxPreAuthPerIP caps concurrent unauthenticated pre-auth
	// reads per client IP when WEBHOOK_MAX_PREAUTH_PER_IP is unset.
	DefaultMaxPreAuthPerIP = 32
)

// Backend is the slice of the Concourse client the handler needs —
// an interface so tests can substitute a fake ATC. The index entry
// points are error-only: the handler goes straight to Match against
// the client's published lookup, so it never needed the index slice
// cloned out per delivery.
type Backend interface {
	// EnsureIndex runs the TTL/singleflight/backoff decision — the
	// index is populated (or a stale one kept) by the time it
	// returns nil.
	EnsureIndex(ctx context.Context) error
	// RefreshIndex forces an index refetch past the TTL — the
	// zero-match retry. Its error is warn-only for the handler.
	RefreshIndex(ctx context.Context) error
	// Match returns the current index's fan-out targets: resources of
	// wantType whose repo is one of repos. The concourse.Client
	// answers from the (type, repo) map built once per fetch publish;
	// fakes answer from their own slice — the lookup must be
	// equivalent either way.
	Match(wantType string, repos []string) []concourse.Resource
	CheckWebhook(ctx context.Context, r concourse.Resource) (int, error)
}

// resourceTypeForEvent maps GitHub events to the Concourse resource
// type they fan out to: pushes, releases, tag creations and merge_group
// checks check git resources, pull_request deliveries check github-pr
// resources. release, create and merge_group are refined by payload
// fields below — only a published release, a tag (not branch) create,
// and a checks_requested merge_group matter.
var resourceTypeForEvent = map[string]string{
	"push":         "git",
	"pull_request": "github-pr",
	"release":      "git",
	"create":       "git",
	"merge_group":  "git",
}

// payload is the slice of a GitHub webhook body the dispatcher reads.
type payload struct {
	Action     string `json:"action"`
	RefType    string `json:"ref_type"`
	Deleted    bool   `json:"deleted"`
	After      string `json:"after"`
	Repository struct {
		FullName string `json:"full_name"`
		SSHURL   string `json:"ssh_url"`
		CloneURL string `json:"clone_url"`
		HTMLURL  string `json:"html_url"`
	} `json:"repository"`
}

// actionablePRActions are the pull_request actions that can change
// what a github-pr resource checks out or what pr-sync reconciles for
// per-PR instanced pipelines (closed/merged teardown, draft conversion,
// and ci:run label toggles). Every other action (edited, assigned,
// review_requested, ...) is acknowledged without touching the index —
// they would only burn a forced-refresh slot against MinRefreshInterval.
var actionablePRActions = map[string]bool{
	"opened":             true,
	"synchronize":        true,
	"reopened":           true,
	"closed":             true,
	"converted_to_draft": true,
	"ready_for_review":   true,
	"labeled":            true,
	"unlabeled":          true,
	"unlocked":           true,
}

// summary is the JSON response body for accepted deliveries: how many
// resources matched and will be checked asynchronously.
type summary struct {
	ResourcesMatched int `json:"resources_matched"`
}

// Options configures optional Handler pre-auth, proxy-trust, and
// deduplication settings.
type Options struct {
	// TrustedProxyCIDRs lists peer CIDRs whose X-Forwarded-For or
	// CF-Connecting-IP headers are trusted for client IP extraction.
	// Empty (default) trusts r.RemoteAddr only.
	TrustedProxyCIDRs []netip.Prefix
	// MaxPreAuthPerIP caps concurrent unauthenticated pre-auth reads
	// per client IP. Non-positive values default to
	// DefaultMaxPreAuthPerIP (32).
	MaxPreAuthPerIP int
	// MaxPreAuthBytesPerIP caps aggregate unauthenticated buffered
	// body bytes per client IP. Non-positive values default to
	// DefaultMaxPreAuthBytesPerIP (16 MiB).
	MaxPreAuthBytesPerIP int64
	// Deduper optionally deduplicates post-HMAC deliveries by
	// X-GitHub-Delivery GUID. Nil (default) disables deduplication.
	Deduper DeliveryDeduper
}

// Handler verifies and dispatches webhook deliveries.
type Handler struct {
	secret   string
	verifier verify.Verifier
	backend  Backend
	// sem bounds concurrent check-webhook POSTs across ALL in-flight
	// fan-outs — allocated once here, not per dispatch: a per-request
	// semaphore would still let N concurrent deliveries fire
	// fanoutWorkers*N parallel requests at the ATC.
	sem chan struct{}
	// wg tracks in-flight background fan-outs so tests and the
	// graceful-shutdown path (Wait) can wait for the last check to
	// land.
	wg sync.WaitGroup
	// inFlight mirrors the outstanding FAN-OUT count only —
	// fanoutStart/fanoutDone are the sole mutators, so Wait's
	// budget-expiry report ("in_flight_fanouts") counts exactly the
	// detached check POSTs it abandoned, never requests still inside
	// ServeHTTP (those are covered by wg but aren't fan-outs).
	inFlight atomic.Int64
	// budget bounds one dispatch — the semaphore queue included
	// (fanoutBudget in production; tests shorten it so the budget
	// path stays deterministic).
	budget time.Duration
	// reqSem bounds concurrent admitted requests (maxInflightRequests).
	reqSem chan struct{}
	// ipResolver extracts trusted-proxy client IPs and preAuth bounds
	// concurrent pre-verification reads, per-IP counts, and body bytes.
	ipResolver *httpx.ClientIPResolver
	preAuth    *preAuthLimiter
	deduper    DeliveryDeduper
	now        timex.Clock
	// drainMu guards draining + the request-scope admission check: Wait
	// sets draining under this lock, and admit() takes the same lock to
	// register — so once draining flips, no new request can slip a
	// trackStart past Wait's observation of an idle counter.
	// waitMu guards activeCount + idleCh so Wait selects on drain
	// completion vs ctx.Done() without spawning a leaking waiter
	// goroutine. Lock order is strictly drainMu -> waitMu.
	drainMu     sync.Mutex
	draining    bool
	waitMu      sync.Mutex
	activeCount int
	idleCh      chan struct{}
	// onBodyPut, when non-nil (test seam), overrides bodyPool.Put in
	// releaseBuf so tests can deterministically observe buffer returns
	// under -race (where sync.Pool.Put drops ~25% of pooled items).
	onBodyPut func(*[]byte)
}

// New returns a Handler verifying signatures against secret and
// fanning out through b with default options.
func New(secret string, b Backend) *Handler {
	return NewWithOptions(secret, b, Options{})
}

// NewWithOptions returns a Handler verifying signatures against secret
// and fanning out through b with opts applied.
func NewWithOptions(secret string, b Backend, opts Options) *Handler {
	return &Handler{
		secret:     secret,
		verifier:   verify.NewVerifier(secret),
		backend:    b,
		sem:        make(chan struct{}, fanoutWorkers),
		budget:     fanoutBudget,
		reqSem:     make(chan struct{}, maxInflightRequests),
		ipResolver: httpx.NewClientIPResolver(opts.TrustedProxyCIDRs),
		preAuth:    newPreAuthLimiterWithBytes(opts.MaxPreAuthPerIP, opts.MaxPreAuthBytesPerIP),
		deduper:    opts.Deduper,
		now:        timex.SystemClock,
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Header values are attacker-controlled until the HMAC check
	// passes, and Go only rejects control characters in them — a
	// hostile peer can still forge/flood plausible-looking log fields.
	// The delivery GUID is length-capped and filtered to a safe
	// alphabet (GitHub's UUIDs are hex+hyphen) before any logging;
	// the signature header is never logged at all. Event values go
	// through the fixed metric label set pre-verification (below).
	rawGUID := r.Header.Get("X-GitHub-Delivery")
	delivery := logSafe(rawGUID)
	event := r.Header.Get("X-GitHub-Event")
	sig := r.Header.Get("X-Hub-Signature-256")
	// The event header is unauthenticated until the HMAC check passes
	// — normalize it onto the fixed metric label set so a flood of
	// random values can't grow deliveriesTotal's series without bound.
	// Logs written BEFORE verification carry the same normalized value:
	// raw header values must not be echoed into the log stream ahead of
	// the signature check. Post-verification logs (a peer that just
	// proved it holds the secret) keep the raw event for diagnostics.
	eventMetric := metricEventLabel(event)

	logger().Debug("webhook delivery received",
		"remote_addr", r.RemoteAddr, "path", r.URL.Path,
		"delivery", delivery, "event", eventMetric)

	// Reject missing/malformed signatures before touching the body:
	// port scanners and unauthenticated probes must not force a body
	// buffer allocation. The HMAC check below still runs on the full
	// body for well-formed headers.
	if !h.verifier.HasValidSignatureFormat(sig) {
		deliveriesTotal.WithLabelValues(eventMetric, "unauthorized").Inc()
		logger().Warn("webhook rejected: malformed signature",
			"remote_addr", r.RemoteAddr,
			"delivery", delivery, "event", eventMetric,
			"status", http.StatusUnauthorized)
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	// Reject declared-oversized payloads immediately after signature
	// format validation (preserving 401 for unsigned probes) and before
	// touching bodyPool, reqSem, or reading r.Body. Mark Connection:
	// close so net/http does not drain an oversized body on keep-alive.
	if r.ContentLength > maxBodyBytes {
		w.Header().Set("Connection", "close")
		h.failBodyRead(w, r, delivery, eventMetric,
			&http.MaxBytesError{Limit: maxBodyBytes})
		return
	}

	// Fast-reject draining servers before reading/hashing the body.
	if h.isDraining() {
		h.refuseAdmission(w, r, delivery, eventMetric, refusalDraining)
		return
	}

	wantType, handledEvent := resourceTypeForEvent[event]
	if !handledEvent {
		h.verifyUnhandled(w, r, delivery, rawGUID, event, eventMetric, sig)
		return
	}

	p, ok := h.readAndVerifyHandled(w, r, delivery, event, eventMetric, sig)
	if !ok {
		return
	}
	defer h.release()

	// release fires for many actions — only publishing one means a
	// new tag for git resources to see; create fires for branches and
	// tags alike, and only a tag warrants a check.
	switch {
	case event == "release" && p.Action != "published" && p.Action != "released":
		fallthrough
	case event == "create" && p.RefType != "tag":
		deliveriesTotal.WithLabelValues(eventMetric, "ignored").Inc()
		logger().Info("webhook delivery ignored: no-op for resource checks",
			"remote_addr", r.RemoteAddr,
			"delivery", delivery, "event", event,
			"action", p.Action, "ref_type", p.RefType)
		writeZeroMatchedAccepted(w)
		return
	}

	// Filter deliveries that can never match a resource check BEFORE
	// the index lookup: a non-actionable pull_request action or a
	// branch deletion would otherwise burn a forced Refresh slot
	// (MinRefreshInterval-throttled, so every skipped delivery delays
	// a real one behind it). payload.Action == "" keeps synthetic
	// test payloads (repository-only bodies) on the matching path.
	if event == "pull_request" && p.Action != "" && !actionablePRActions[p.Action] {
		deliveriesTotal.WithLabelValues(eventMetric, "ignored").Inc()
		logger().Info("webhook delivery ignored: non-actionable pull_request action",
			"remote_addr", r.RemoteAddr,
			"delivery", delivery, "event", event, "action", p.Action)
		writeSkipped(w, "action")
		return
	}
	// Only merge_group checks_requested warrants checking git resources
	// (repo-merge-queue); destroyed merge groups are skipped before the
	// index lookup.
	if event == "merge_group" && p.Action != "" && p.Action != "checks_requested" {
		deliveriesTotal.WithLabelValues(eventMetric, "ignored").Inc()
		logger().Info("webhook delivery ignored: non-actionable merge_group action",
			"remote_addr", r.RemoteAddr,
			"delivery", delivery, "event", event, "action", p.Action)
		writeSkipped(w, "action")
		return
	}
	// A deleted branch (or the all-zero "after" sha GitHub sends for
	// deletions) has no commit for git resources to check.
	if event == "push" &&
		(p.Deleted || p.After == "0000000000000000000000000000000000000000") {
		deliveriesTotal.WithLabelValues(eventMetric, "ignored").Inc()
		logger().Info("webhook delivery ignored: branch deletion",
			"remote_addr", r.RemoteAddr,
			"delivery", delivery, "event", event,
			"deleted", p.Deleted, "after", p.After)
		writeSkipped(w, "deleted")
		return
	}

	// Signature verified, payload parsed and actionable — fast-path
	// already-accepted duplicates (read-only HasFresh) before touching
	// the index. Marking rawGUID happens inside accept() only after
	// EnsureIndex succeeds so a 502 on cold-start/ATC outage does not
	// drop GitHub's retry as a duplicate.
	if h.isKnownDuplicateDelivery(w, r, delivery, rawGUID, event, eventMetric) {
		return
	}

	// Signature verified, payload parsed and actionable — hand the
	// delivery to the index/match/fan-out half (dispatch.go).
	h.accept(w, r, delivery, rawGUID, event, eventMetric, wantType, p)
}
