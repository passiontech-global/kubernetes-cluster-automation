package httpx

import (
	"context"
	"errors"
	"net/http"
	"time"
)

const (
	defaultProbeDrainCap = 64 << 10
	defaultProbeTimeout  = 30 * time.Second
)

var defaultProbeClient = &http.Client{
	Transport: PooledTransport(4, nil),
	Timeout:   defaultProbeTimeout,
}

// Get issues a GET request to rawURL using client (defaulting to a
// bounded-timeout pooled client when nil), applies an optional per-call
// timeout when timeout > 0, runs any optional request mutators, and
// invokes verdict with the response before draining and closing the body.
func Get[V any](ctx context.Context, client *http.Client, rawURL string, timeout time.Duration, verdict func(*http.Response) (V, error), reqMutators ...func(*http.Request)) (V, error) {
	var zero V
	if verdict == nil {
		return zero, errors.New("httpx: nil verdict")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if client == nil {
		client = defaultProbeClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return zero, StripURLError(err)
	}
	for _, mutate := range reqMutators {
		if mutate != nil {
			mutate(req)
		}
	}
	resp, err := client.Do(req) //nolint:bodyclose // closed via DrainAndClose below
	if err != nil {
		return zero, StripURLError(err)
	}
	defer DrainAndClose(resp.Body, defaultProbeDrainCap)
	return verdict(resp)
}

// Probe2xx GETs rawURL and reports whether an HTTP 2xx status came back.
func Probe2xx(ctx context.Context, client *http.Client, rawURL string, timeout time.Duration) bool {
	ok, err := Get(ctx, client, rawURL, timeout, func(resp *http.Response) (bool, error) {
		return resp.StatusCode >= 200 && resp.StatusCode < 300, nil
	})
	return err == nil && ok
}

// ProbeAnyCode GETs rawURL and reports whether any HTTP response was
// received (including 4xx/5xx auth or error statuses).
func ProbeAnyCode(ctx context.Context, client *http.Client, rawURL string, timeout time.Duration) bool {
	ok, err := Get(ctx, client, rawURL, timeout, func(*http.Response) (bool, error) {
		return true, nil
	})
	return err == nil && ok
}

type boundedProbeResult struct {
	statusCode int
	body       []byte
	truncated  bool
}

// GetBounded GETs rawURL and reads at most maxBytes from the response
// body via ReadBounded, returning the HTTP status code, payload bytes,
// truncation indicator, and any request or read error.
func GetBounded(ctx context.Context, client *http.Client, rawURL string, timeout time.Duration, maxBytes int64, reqMutators ...func(*http.Request)) (statusCode int, body []byte, truncated bool, err error) {
	res, err := Get(ctx, client, rawURL, timeout, func(resp *http.Response) (boundedProbeResult, error) {
		data, trunc, rerr := ReadBounded(resp.Body, maxBytes)
		return boundedProbeResult{
			statusCode: resp.StatusCode,
			body:       data,
			truncated:  trunc,
		}, rerr
	}, reqMutators...)
	return res.statusCode, res.body, res.truncated, err
}
