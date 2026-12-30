// Package promq is the Prometheus instant-query seam: one small
// client for `GET /api/v1/query?query=...` plus the sample decoding
// every metrics-backed check needs. Extracted from
// clusterhealthprobes' promInstantQuery so any module can read a
// Prometheus vector without re-implementing the wire shape.
package promq

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

var defaultHTTPClient = &http.Client{
	Transport: httpx.PooledTransport(16, nil),
}

// maxResponseBytes caps one instant-query response. A vector larger
// than this is a runaway query, not data — and silently truncating
// it would decode a CORRUPT vector (the tail sample cut mid-JSON
// fails decode, but a cut landing exactly on a boundary would parse
// as a complete, wrong answer). Read limit+1 bytes and fail loudly
// instead.
const maxResponseBytes = 4 << 20

// drainOnClose is the leftover-body drain bound: reading the
// remaining bytes before Close lets Go's HTTP transport reuse the
// connection (keep-alive) — without the drain every query forces a
// fresh TCP/TLS handshake to the Prometheus endpoint.
const drainOnClose = 64 << 10

// Sample is one instant-vector result element: the series labels plus
// the scalar value at the query timestamp.
type Sample struct {
	Metric map[string]string
	Value  float64
}

// Label returns the first non-empty label value among keys — covers
// the "label renamed across metric versions" reads.
func (s Sample) Label(keys ...string) string {
	for _, k := range keys {
		if v := s.Metric[k]; v != "" {
			return v
		}
	}
	return ""
}

// Pod returns the pod label using common Kubernetes/Prometheus spellings.
func (s Sample) Pod() string {
	return s.Label("pod", "exported_pod", "pod_name")
}

// Container returns the container label using common spellings.
func (s Sample) Container() string {
	return s.Label("container", "exported_container", "container_name")
}

// Node returns the node label using common Kubernetes/exporter spellings.
func (s Sample) Node() string {
	return s.Label("node", "kubernetes_node", "Hostname", "hostname")
}

// Namespace returns the namespace label using common spellings.
func (s Sample) Namespace() string {
	return s.Label("namespace", "exported_namespace")
}

// Client issues instant queries. HTTP defaults to
// http.DefaultClient; Timeout bounds each query below the caller's
// ctx (0 = no extra deadline).
type Client struct {
	HTTP    *http.Client
	Timeout time.Duration
}

// ResolveEndpoint returns the /api/v1/query URL to query: override
// wins when non-empty, else the endpoint is derived from fallbackURL.
// An error means neither source produced a usable endpoint.
//
// The fallback URL is a HEALTH endpoint (…/-/healthy, …/-/ready,
// …/health, …/healthz, …/metrics), not the API root — but when
// Prometheus/VictoriaMetrics/Thanos sits behind a reverse-proxy SUBPATH
// mount (https://host/prometheus/-/healthy or https://host/vm/health)
// the mount prefix must survive into the derived endpoint or every
// query 404s at the proxy's bare root. Trailing slashes on the health
// path (e.g. …/vm/health/) are stripped first so path.Dir drops
// exactly the probe segment, and url.JoinPath (not string
// concatenation) rebuilds the API path under whatever mount prefix
// remains, so "/prometheus/-/healthy" derives
// "/prometheus/api/v1/query", "/vm/health" derives
// "/vm/api/v1/query", while "/-/healthy" or "/health" still derives
// the root "/api/v1/query".
func ResolveEndpoint(override, fallbackURL string) (string, error) {
	if override != "" {
		return override, nil
	}
	u, err := url.Parse(fallbackURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("cannot derive prometheus base from %q", fallbackURL)
	}
	trimmedPath := strings.TrimRight(u.EscapedPath(), "/")
	mount := path.Dir(trimmedPath)
	// Prometheus-family health endpoints live under the reserved
	// "/-/" namespace (…/-/healthy, …/-/ready) — the "-" segment is
	// part of the endpoint, not the proxy mount, so drop it too.
	if mount == "/-" || strings.HasSuffix(mount, "/-") {
		mount = path.Dir(mount)
	}
	if mount == "." || mount == "/" {
		mount = ""
	}
	return url.JoinPath(u.Scheme+"://"+u.Host+mount, "api", "v1", "query")
}

// TransportError marks a failure that never produced an HTTP
// response — dial/TLS/timeout errors from Do and mid-body read
// failures. Server-side outcomes (non-200 status, oversized or
// undecodable body, status!="success") are NOT transport errors:
// they prove Prometheus answered, so the per-sweep circuit breaker
// must not count them toward "Prometheus unreachable".
type TransportError struct{ err error }

func (e *TransportError) Error() string { return e.err.Error() }
func (e *TransportError) Unwrap() error { return e.err }

// HTTPStatusError marks a non-200 HTTP response from the Prometheus/VM
// query endpoint so callers can distinguish gateway blips (502/503/504)
// from query syntax or transport errors.
type HTTPStatusError struct {
	StatusCode int
	Body       string
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("prometheus query status %d: %.200s", e.StatusCode, e.Body)
}

// IsGatewayError reports whether err is an HTTP 502, 503, or 504
// response from a query endpoint (e.g. vmauth when vmsingle is down).
func IsGatewayError(err error) bool {
	var se *HTTPStatusError
	if !errors.As(err, &se) {
		return false
	}
	return se.StatusCode == http.StatusBadGateway ||
		se.StatusCode == http.StatusServiceUnavailable ||
		se.StatusCode == http.StatusGatewayTimeout
}

// InstantQuery runs query against endpoint (a full /api/v1/query
// URL — see ResolveEndpoint) and returns the vector samples. A
// non-200 status or a status!="success" envelope is an error;
// unparseable sample values are skipped, never fatal.
func (c *Client) InstantQuery(ctx context.Context, endpoint, query string) ([]Sample, error) {
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = defaultHTTPClient
	}
	// POST + form body, not GET ?query=: real PromQL strings run
	// hundreds of bytes and some checks issue queries with label
	// matchers full of quotes/braces — the GET form rides the URL
	// into access logs, proxy request lines and any middlebox with a
	// URL-length cap. The query API accepts both; POST keeps the
	// payload out of every hop's logs.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		endpoint, strings.NewReader(url.Values{"query": {query}}.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build prometheus query: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := httpClient.Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		return nil, fmt.Errorf("prometheus query: %w",
			&TransportError{err: err})
	}
	defer httpx.DrainAndClose(resp.Body, drainOnClose)
	body, truncated, err := httpx.ReadBounded(resp.Body, maxResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("read prometheus response: %w",
			&TransportError{err: err})
	}
	if truncated {
		return nil, fmt.Errorf("prometheus response exceeds %d MiB limit — "+
			"refusing to decode a truncated vector", maxResponseBytes>>20)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPStatusError{
			StatusCode: resp.StatusCode,
			Body:       string(body),
		}
	}
	var parsed struct {
		Status string `json:"status"`
		Error  string `json:"error"`
		Data   struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
				Value  []jsontext.Value  `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed,
		jsontext.AllowInvalidUTF8(true),
		jsontext.AllowDuplicateNames(true),
	); err != nil {
		return nil, fmt.Errorf("decode prometheus response: %w", err)
	}
	if parsed.Status != "success" {
		return nil, fmt.Errorf("prometheus query failed: status=%s error=%s",
			parsed.Status, parsed.Error)
	}
	var out []Sample
	for _, r := range parsed.Data.Result {
		if len(r.Value) < 2 {
			continue
		}
		var raw string
		if err := json.Unmarshal(r.Value[1], &raw,
			jsontext.AllowInvalidUTF8(true),
			jsontext.AllowDuplicateNames(true),
		); err != nil {
			continue
		}
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			continue
		}
		// ParseFloat happily accepts "NaN"/"+Inf"/"-Inf" — real
		// Prometheus values. A NaN poisons every downstream
		// comparison (v > threshold is false, v <= threshold is also
		// false), and an Inf reads as a permanent breach; skip them
		// like any other unparseable sample rather than feeding a
		// bogus verdict.
		if math.IsNaN(v) || math.IsInf(v, 0) {
			continue
		}
		out = append(out, Sample{Metric: r.Metric, Value: v})
	}
	return out, nil
}

// SumSamples totals the Sample values in a slice (returning 0 on empty).
func SumSamples(samples []Sample) float64 {
	total := 0.0
	for _, s := range samples {
		total += s.Value
	}
	return total
}
