// metrics_probe_test.go — unit tests for CoreDNS Prometheus exposition line parsing with quoted label spaces/braces.
package corednswatchdog

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPanicsParsesQuotedLabelSpacesAndBraces(t *testing.T) {
	body := strings.Join([]string{
		`# TYPE coredns_panics_total counter`,
		`coredns_panics_total{zone="foo bar",detail="a } b \"quoted\""} 3 1700000000`,
		`coredns_panics_total{zone="baz qux"} 2`,
		`coredns_panics_total_other{zone="x"} 99`,
	}, "\n") + "\n"

	w := &coreDNSWatchdog{
		http: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			}),
		},
	}
	sum, ok := w.panics(t.Context(), "10.0.0.5")
	if !ok {
		t.Fatal("panics scrape returned ok=false, want true")
	}
	if sum != 5 {
		t.Fatalf("panics sum = %v, want 5", sum)
	}
}
