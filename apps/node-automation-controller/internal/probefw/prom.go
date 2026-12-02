// prom.go — Prometheus / VictoriaMetrics endpoint resolution, backend
// detection, and sweep-memoized instant query helpers for probefw.
// Split from helpers.go.
package probefw

import (
	"context"
	"errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

// PromEndpoint resolves the Prometheus /api/v1/query URL:
// HEALTH_PROMETHEUS_QUERY_URL (a full query URL) wins — the override
// was resolved ONCE at Deps construction (NewDeps), so mid-run env
// churn cannot flip it — else the endpoint derives from the
// http-content-check target's scheme://host, the same Prometheus
// that check health-probes. The derivation reads Cfg, not env, so a
// caller re-pointing Cfg (tests) keeps working.
func (d *Deps) PromEndpoint() (string, error) {
	return promq.ResolveEndpoint(
		d.promEndpointOverride, d.Cfg.HTTPContent.URL)
}

var (
	errObsBackendUnknown = errors.New("observability backend undetermined")
	errNoPromEndpoint    = errors.New("prometheus endpoint unconfigured")
)

// ObsTarget returns the active observability target for this sweep.
// When Cfg.HTTPContent.AutoDetect is true and HEALTH_HTTP_CONTENT_URL
// was not explicitly set, it probes candidate endpoints via
// promq.AutoDetectTarget (memoized per sweep — including negative
// detections — so concurrent checks in one sweep never amplify probes;
// promq.TargetDetector never caches negative detections across sweeps).
// Explicit configs and literal test Deps (probetest.NewDeps) return
// Cfg.HTTPContent verbatim with zero network probes.
func (d *Deps) ObsTarget(ctx context.Context) (promq.ObsTarget, bool) {
	if !d.Cfg.HTTPContent.AutoDetect || d.Cfg.HTTPContent.URLExplicit {
		endpoint, _ := d.PromEndpoint()
		return promq.ObsTarget{
			Backend:      promq.DetectBackendFromURL(endpoint),
			HealthURL:    d.Cfg.HTTPContent.URL,
			ExpectedBody: d.Cfg.HTTPContent.Expected,
			QueryURL:     endpoint,
		}, false
	}

	s := sweepSnap(ctx)
	res, _ := s.obsTarget.get(ctx, func(bool) (obsTargetMemo, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		target, detected := promq.AutoDetectTarget(lctx, d.HTTPClient, d.Cfg.ObsBackendMode)
		return obsTargetMemo{target: target, detected: detected}, nil
	})
	target := res.target
	if d.Cfg.HTTPContent.ExpectedExplicit {
		target.ExpectedBody = d.Cfg.HTTPContent.Expected
	}
	if d.promEndpointOverride != "" {
		target.QueryURL = d.promEndpointOverride
	}
	return target, res.detected
}

// PromEndpointCtx resolves the /api/v1/query URL for ctx: an explicit
// HEALTH_PROMETHEUS_QUERY_URL override wins verbatim, else when
// auto-detection is active it uses ObsTarget(ctx), otherwise it falls
// back to PromEndpoint() (returning errNoPromEndpoint when neither
// override, auto-detect, nor any URL is configured).
func (d *Deps) PromEndpointCtx(ctx context.Context) (string, error) {
	if d.promEndpointOverride != "" {
		return d.promEndpointOverride, nil
	}
	if d.Cfg.HTTPContent.AutoDetect && !d.Cfg.HTTPContent.URLExplicit {
		if sweepSnap(ctx).promCircuitOpen() {
			return "", errPromCircuitOpen
		}
		target, _ := d.ObsTarget(ctx)
		if target.QueryURL != "" {
			return target.QueryURL, nil
		}
		return promq.ResolveEndpoint("", target.HealthURL)
	}
	if !d.Cfg.HTTPContent.AutoDetect && !d.Cfg.HTTPContent.URLExplicit && d.Cfg.HTTPContent.URL == "" {
		return "", errNoPromEndpoint
	}
	return d.PromEndpoint()
}

// PromBackend returns the detected observability backend for the sweep,
// memoizing positive determinations in sweepSnapshot and leaving
// transient errors or undetermined results un-memoized.
func (d *Deps) PromBackend(ctx context.Context) promq.BackendKind {
	s := sweepSnap(ctx)
	backend, err := s.promBackend.getLive(ctx, func() (promq.BackendKind, error) {
		var endpoint string
		var err error
		if d.Cfg.HTTPContent.AutoDetect && !d.Cfg.HTTPContent.URLExplicit && d.promEndpointOverride == "" {
			target, detected := d.ObsTarget(ctx)
			if detected && target.Backend != promq.BackendUnknown {
				return target.Backend, nil
			}
			if s.promCircuitOpen() {
				return promq.BackendUnknown, errPromCircuitOpen
			}
			endpoint = target.QueryURL
			if endpoint == "" {
				endpoint, err = promq.ResolveEndpoint("", target.HealthURL)
			}
		} else {
			if s.promCircuitOpen() {
				return promq.BackendUnknown, errPromCircuitOpen
			}
			endpoint, err = d.PromEndpointCtx(ctx)
		}
		if err != nil {
			return promq.BackendUnknown, err
		}
		c := d.Prom
		c.HTTP = d.HTTPClient
		lctx, cancel := context.WithTimeout(ctx, snapshotListTimeout)
		defer cancel()
		kind, err := promq.DetectBackend(lctx, &c, endpoint)
		if err != nil {
			if ctx.Err() == nil {
				s.promNoteResult(err)
			}
			return promq.BackendUnknown, err
		}
		if kind == promq.BackendUnknown {
			return promq.BackendUnknown, errObsBackendUnknown
		}
		return kind, nil
	})
	if err != nil {
		return promq.BackendUnknown
	}
	return backend
}

// PromQuery runs an instant PromQL query against the resolved
// endpoint and returns the vector samples. d.Prom carries the client
// config; HTTP is re-read per call so the HTTPClient seam (tests
// swap it after construction) keeps working.
//
// Inside a sweep the query dedupes through the snapshot's promMemo:
// several checks issue byte-identical PromQL and each used to pay a
// full Prometheus round-trip — the first caller's (samples, err) is
// shared with every later identical query in the cycle. Outside a
// sweep the per-call snapshot means no dedup — the pre-cache
// semantics.
func (d *Deps) PromQuery(ctx context.Context, query string) ([]promq.Sample, error) {
	endpoint, err := d.PromEndpointCtx(ctx)
	if err != nil {
		return nil, err
	}
	c := d.Prom
	c.HTTP = d.HTTPClient
	s := sweepSnap(ctx)
	// Memo key is (endpoint, query): two checks pointing at
	// different Prometheus endpoints must never share a result,
	// and the same query text against a re-resolved endpoint is a
	// different question.
	m := s.promMemo(endpoint + "\x00" + query)
	// getLive, not get: a failed query must NOT be memoized — the
	// next identical query retries the wire. (The old get+reset
	// pair raced: a sibling get between the unlock and the reset
	// replayed the just-cached error to the whole sweep.)
	v, err := m.getLive(ctx, func() ([]promq.Sample, error) {
		// Per-sweep circuit breaker: once Prometheus has proven
		// unreachable (promCircuitThreshold consecutive transport
		// failures), every NEW query fast-fails for the rest of
		// the sweep instead of each of the ~40 Prom-backed checks
		// paying its own dial timeout. Already-memoized successes
		// still serve — the circuit only gates wire calls.
		if s.promCircuitOpen() {
			return nil, errPromCircuitOpen
		}
		// The query runs under the CALLING check's ctx bounded by
		// snapshotListTimeout — the PerCheck deadline is honored
		// (a check whose budget is nearly spent fails fast rather
		// than blocking the pool), and because failures are never
		// memoized an expiring check ctx cannot poison a later
		// identical query the way the old shared-ctx design could.
		lctx, cancel := context.WithTimeout(ctx, snapshotListTimeout)
		defer cancel()
		samples, queryErr := c.InstantQuery(lctx, endpoint, query)
		// Only feed the circuit when the CALLER's ctx is still
		// alive: a check whose own cctx deadline expired makes
		// lctx fail with a local timeout that promq wraps as
		// TransportError — counting those would let ONE slow
		// check's budget trip promOpen and blind the other ~54
		// checks for the rest of the sweep. With ctx alive, a
		// transport error is genuine endpoint evidence.
		if ctx.Err() == nil {
			s.promNoteResult(queryErr)
		}
		return samples, queryErr
	})
	return v, err
}

// errPromCircuitOpen is the fast-fail PromQuery returns once the
// sweep's Prometheus circuit has tripped — the endpoint produced
// promCircuitThreshold consecutive transport failures, so further
// queries this sweep skip the wire entirely. It is a plain error,
// not a sentinel callers match on: every Prom-backed check already
// treats a PromQuery error as inconclusive/infra, which is exactly
// the right verdict for "Prometheus is down".
var errPromCircuitOpen = errors.New(
	"prometheus circuit open: endpoint unreachable this sweep")
