// retry.go — bounded jittered transient HTTP retry helper shared across all
// fenceprobe read-only clients and fence-agents power-mutation wrappers.
//
// Retries ONLY on transport errors (while ctx is still live) or HTTP 429/502/503
// up to MaxRetryAttempts (3) total attempts, honoring Retry-After headers capped
// by remaining context deadline and never retrying 400/401/403/404.
package fenceprobe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

const (
	// MaxRetryAttempts is the maximum number of total HTTP attempts (initial
	// request plus up to 2 bounded retries) for transient errors.
	MaxRetryAttempts = 3

	defaultRetryBaseDelay = 200 * time.Millisecond
	maxRetryAfterWait     = 10 * time.Second
	minDeadlineRetrySlack = 20 * time.Millisecond
)

type httpResult struct {
	StatusCode int
	Header     http.Header
	Body       []byte
	TLS        *tls.ConnectionState
}

// isRetryableStatus reports whether an HTTP status code is eligible for bounded
// transient retry (strictly 429, 502, or 503 — never 400/401/403/404).
func isRetryableStatus(code int) bool {
	return code == http.StatusTooManyRequests ||
		code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable
}

// ParseRetryAfter parses an HTTP Retry-After header value (either delta-seconds
// or an HTTP-date relative to now). It returns the parsed duration (clamped to
// >= 0) and whether a valid Retry-After header was present.
func ParseRetryAfter(hdr http.Header, now time.Time) (time.Duration, bool) {
	if hdr == nil {
		return 0, false
	}
	raw := strings.TrimSpace(hdr.Get("Retry-After"))
	if raw == "" {
		return 0, false
	}
	if d, err := envx.ParseFloatSeconds(raw); err == nil {
		if d < 0 {
			return 0, false
		}
		return d, true
	}
	if t, err := http.ParseTime(raw); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}

func jitteredRetryDelay(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return base
	}
	// Uniform +0%..+25% jitter.
	maxExtra := max(int64(1), int64(base/4))
	extra := int64(binary.LittleEndian.Uint64(b[:]) % uint64(maxExtra)) //nolint:gosec // bounded by maxExtra >= 1
	return base + time.Duration(extra)
}

// computeRetryWait determines the bounded sleep duration before the next retry
// attempt. It returns (wait, true) when another attempt should run, or (0, false)
// when retrying would exceed the context deadline or ctx is already done.
func computeRetryWait(ctx context.Context, attempt int, hdr http.Header, clientTimeout time.Duration, now time.Time) (time.Duration, bool) {
	if ctx.Err() != nil {
		return 0, false
	}
	maxWait := maxRetryAfterWait
	if clientTimeout > 0 && clientTimeout < maxWait {
		maxWait = clientTimeout
	}

	retryAfter, hasRetryAfter := ParseRetryAfter(hdr, now)
	var wait time.Duration
	if hasRetryAfter {
		wait = min(retryAfter, maxWait)
	} else {
		base := defaultRetryBaseDelay << attempt
		wait = min(jitteredRetryDelay(base), maxWait)
	}

	if dl, ok := ctx.Deadline(); ok {
		rem := dl.Sub(now)
		if rem <= 0 {
			return 0, false
		}
		if hasRetryAfter {
			if wait >= rem {
				// Respecting Retry-After would exceed the caller's remaining
				// deadline; fail fast with the provider's 429/503 error instead
				// of sleeping until deadline expiry.
				return 0, false
			}
		} else if wait >= rem {
			if rem <= minDeadlineRetrySlack {
				return 0, false
			}
			wait = rem / 2
		}
	}
	return wait, true
}

func cloneRequestForAttempt(req *http.Request, attempt int) (*http.Request, bool, error) {
	if attempt == 0 {
		return req, true, nil
	}
	ctx := req.Context()
	cloned := req.Clone(ctx)
	if req.Body != nil {
		if req.GetBody == nil {
			return nil, false, nil
		}
		rc, err := req.GetBody()
		if err != nil {
			return nil, false, err
		}
		cloned.Body = rc
	}
	if cloned.Header.Get("x-request-id") != "" {
		cloned.Header.Set("x-request-id", NewRequestID())
	}
	return cloned, true, nil
}

// doHTTPWithRetry executes req via client with bounded jittered retries on
// transport errors or HTTP 429/502/503 (up to maxAttempts total attempts,
// strictly within req.Context() and client.Timeout budgets).
func doHTTPWithRetry(
	client *http.Client,
	req *http.Request,
	maxBodyBytes int64,
	includeErrBody bool,
	maxAttempts int,
) (httpResult, error) {
	return doHTTPWithRetryOpts(client, req, maxBodyBytes, includeErrBody, maxAttempts, true)
}

// doHTTPWithRetryOpts executes req via client with bounded jittered retries on
// HTTP 429/502/503 (and transport/read errors only when retryTransportErrors is
// true), up to maxAttempts total attempts strictly within req.Context() and
// client.Timeout budgets. Non-idempotent session-creation POSTs should pass
// retryTransportErrors=false so dropped responses never mint orphaned sessions.
func doHTTPWithRetryOpts(
	client *http.Client,
	req *http.Request,
	maxBodyBytes int64,
	includeErrBody bool,
	maxAttempts int,
	retryTransportErrors bool,
) (httpResult, error) {
	if client == nil {
		return httpResult{}, errors.New("fenceprobe: nil HTTP client")
	}
	if req == nil {
		return httpResult{}, errors.New("fenceprobe: nil HTTP request")
	}
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultMaxBodyBytes
	}
	if maxAttempts <= 0 {
		maxAttempts = 1
	}

	canReplayBody := req.Body == nil || req.GetBody != nil
	ctx := req.Context()

	var lastRes httpResult
	var lastErr error

	for attempt := range maxAttempts {
		attemptReq, ok, cloneErr := cloneRequestForAttempt(req, attempt)
		if cloneErr != nil {
			return lastRes, cloneErr
		}
		if !ok {
			return lastRes, lastErr
		}

		resp, err := client.Do(attemptReq) //nolint:bodyclose,gosec // closed via httpx.DrainAndClose; G704: executes caller-constructed provider request
		if err != nil {
			lastRes = httpResult{}
			lastErr = httpx.StripURLError(err)
			if retryTransportErrors && attempt < maxAttempts-1 && canReplayBody && ctx.Err() == nil {
				wait, shouldRetry := computeRetryWait(ctx, attempt, nil, client.Timeout, time.Now())
				if shouldRetry {
					if serr := timex.Sleep(ctx, wait); serr == nil {
						continue
					}
				}
			}
			return lastRes, lastErr
		}

		raw, truncated, readErr := httpx.ReadBounded(resp.Body, maxBodyBytes)
		httpx.DrainAndClose(resp.Body, maxDrainBytes)

		res := httpResult{
			StatusCode: resp.StatusCode,
			Header:     resp.Header.Clone(),
			Body:       raw,
			TLS:        resp.TLS,
		}
		if readErr != nil {
			lastRes = res
			lastErr = readErr
			if retryTransportErrors && attempt < maxAttempts-1 && canReplayBody && ctx.Err() == nil {
				wait, shouldRetry := computeRetryWait(ctx, attempt, nil, client.Timeout, time.Now())
				if shouldRetry {
					if serr := timex.Sleep(ctx, wait); serr == nil {
						continue
					}
				}
			}
			return lastRes, lastErr
		}
		if truncated {
			return res, &HTTPError{
				StatusCode: resp.StatusCode,
				Err:        fmt.Errorf("%w (%d bytes)", httpx.ErrBodyTooLarge, maxBodyBytes),
			}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			httpErr := &HTTPError{StatusCode: resp.StatusCode}
			if includeErrBody {
				httpErr.Body = truncateErrBody(raw)
			}
			lastErr = httpErr
			lastRes = res
			if isRetryableStatus(resp.StatusCode) && attempt < maxAttempts-1 && canReplayBody && ctx.Err() == nil {
				wait, shouldRetry := computeRetryWait(ctx, attempt, resp.Header, client.Timeout, time.Now())
				if shouldRetry {
					if serr := timex.Sleep(ctx, wait); serr == nil {
						continue
					}
				}
			}
			return lastRes, lastErr
		}
		return res, nil
	}

	return lastRes, lastErr
}
