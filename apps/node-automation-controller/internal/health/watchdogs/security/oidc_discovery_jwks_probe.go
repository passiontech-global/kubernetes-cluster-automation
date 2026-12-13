// oidc_discovery_jwks_probe.go — opt-in HeavyCadence external OIDC issuer
// discovery (/.well-known/openid-configuration) and jwks_uri health probe
// integrated into sa-token-cert-lifecycle-guard (W17-P2-4).
//
// Strictly observe-only: disabled with zero impact when
// NODE_AUTOMATION_OIDC_ISSUER_URLS is empty. All issuer and jwks_uri URLs
// are validated with libs/hostkit/httpx (HTTPS-only, no userinfo, no
// private/loopback/link-local IPs, dial-time NewSSRFSafeDialContext, and
// SameOriginRedirectPolicy) with a 3s bounded timeout and bounded body reads.
//
// SYMBOL HYGIENE: package-private symbols use the oidcProbe* prefix.
package security

import (
	"bytes"
	"cmp"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	envOIDCIssuerURLs = "NODE_AUTOMATION_OIDC_ISSUER_URLS"

	oidcProbeHTTPTimeout  = 3 * time.Second
	oidcProbeMaxBodyBytes = 512 * 1024 // 512 KiB cap on discovery/JWKS responses
	oidcProbeEventReason  = "OIDCIssuerProbeFailed"

	oidcProbeReasonInvalidURL       = "invalid_issuer_url"
	oidcProbeReasonDiscoveryHTTP    = "discovery_http_error"
	oidcProbeReasonDiscoveryInvalid = "discovery_invalid_json"
	oidcProbeReasonMissingJWKSURI   = "missing_jwks_uri"
	oidcProbeReasonInvalidJWKSURI   = "invalid_jwks_uri"
	oidcProbeReasonJWKSHTTP         = "jwks_http_error"
	oidcProbeReasonJWKSInvalid      = "jwks_invalid_keys"
	oidcProbeDiscoverySuffix        = "/.well-known/openid-configuration"
)

var oidcIssuerProbeFailedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_oidc_issuer_probe_failed",
	Help: "1 while an opt-in external OIDC issuer fails discovery (/.well-known/openid-configuration) or jwks_uri validation.",
}, []string{"issuer", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(oidcIssuerProbeFailedGauge)
}

type oidcProbeFinding struct {
	issuer string
	reason string
	detail string
}

type oidcProbeState struct {
	rawIssuers   string
	cadence      probefw.HeavyCadence
	emitted      state.GaugeLedger[string]
	lastFindings []oidcProbeFinding

	ssrfMu         sync.Mutex
	ssrfTransports map[*http.Transport]*http.Transport
}

var oidcProbeSharedSSRFTransport = newOIDCSSRFTransport(nil)

func newOIDCSSRFTransport(base *http.Transport) *http.Transport {
	var tr *http.Transport
	if base != nil {
		tr = base.Clone()
	} else {
		tr = httpx.PooledTransport(4, nil)
	}
	tr.DialContext = httpx.NewSSRFSafeDialContext(&net.Dialer{
		Timeout:   oidcProbeHTTPTimeout,
		KeepAlive: 30 * time.Second,
	}, nil)
	return tr
}

func (s *oidcProbeState) ssrfTransportFor(base *http.Transport) *http.Transport {
	s.ssrfMu.Lock()
	defer s.ssrfMu.Unlock()
	if s.ssrfTransports == nil {
		s.ssrfTransports = make(map[*http.Transport]*http.Transport)
	}
	if tr, ok := s.ssrfTransports[base]; ok {
		return tr
	}
	tr := newOIDCSSRFTransport(base)
	s.ssrfTransports[base] = tr
	return tr
}

func (s *oidcProbeState) httpClientFor(base *http.Client, parsed *url.URL) *http.Client {
	if base == nil {
		return &http.Client{
			Timeout:       oidcProbeHTTPTimeout,
			Transport:     oidcProbeSharedSSRFTransport,
			CheckRedirect: httpx.SameOriginRedirectPolicy(parsed),
		}
	}
	cloned := *base
	if cloned.Timeout <= 0 || cloned.Timeout > oidcProbeHTTPTimeout {
		cloned.Timeout = oidcProbeHTTPTimeout
	}
	if cloned.Transport == nil {
		cloned.Transport = oidcProbeSharedSSRFTransport
	} else if tr, ok := cloned.Transport.(*http.Transport); ok {
		cloned.Transport = s.ssrfTransportFor(tr)
	}
	if cloned.CheckRedirect == nil {
		cloned.CheckRedirect = httpx.SameOriginRedirectPolicy(parsed)
	}
	return &cloned
}

func parseOIDCIssuerList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

func (s *oidcProbeState) runDue(ctx context.Context, sc *probefw.SweepContext) {
	issuers := parseOIDCIssuerList(s.rawIssuers)
	if len(issuers) == 0 {
		s.emitted.Begin()
		s.emitted.Prune(oidcIssuerProbeFailedGauge.DeleteLabelValues)
		s.lastFindings = nil
		return
	}

	findings := s.lastFindings
	if due, _ := s.cadence.DueIn(ctx, sc.Now); due {
		findings = s.probeAll(ctx, sc.Deps.HTTPClient, issuers)
		s.lastFindings = findings
		s.cadence.Record(sc.Now, probefw.Result{Pass: len(findings) == 0})
	}

	s.emitted.Begin()
	for _, f := range findings {
		key := f.issuer + "\x00" + f.reason
		s.emitted.Set(oidcIssuerProbeFailedGauge, 1, key, f.issuer, f.reason)
		sc.Report.Find("oidc[" + f.issuer + "] " + f.reason + ": " + f.detail)
		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "oidc."+f.issuer+"."+f.reason, k8sevents.WarningEvent{
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       "kube-system",
				},
				Reason: oidcProbeEventReason,
				Note:   f.detail,
			})
		}
	}
	s.emitted.Prune(oidcIssuerProbeFailedGauge.DeleteLabelValues)
}

func (s *oidcProbeState) probeAll(ctx context.Context, baseClient *http.Client, rawIssuers []string) []oidcProbeFinding {
	var findings []oidcProbeFinding
	for _, raw := range rawIssuers {
		if f, failed := s.probeOne(ctx, baseClient, raw); failed {
			findings = append(findings, f)
		}
	}
	slices.SortFunc(findings, func(a, b oidcProbeFinding) int {
		if x := cmp.Compare(a.issuer, b.issuer); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})
	return findings
}

func redactOIDCURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if u, err := url.Parse(trimmed); err == nil {
		return u.Redacted()
	}
	// Fallback if url.Parse fails: strip any scheme://userinfo@ prefix before leaking raw text.
	if schemeIdx := strings.Index(trimmed, "://"); schemeIdx >= 0 {
		rest := trimmed[schemeIdx+3:]
		slashIdx := strings.IndexByte(rest, '/')
		authority := rest
		if slashIdx >= 0 {
			authority = rest[:slashIdx]
		}
		if atIdx := strings.LastIndexByte(authority, '@'); atIdx >= 0 {
			return trimmed[:schemeIdx+3] + "xxxxx@" + rest[atIdx+1:]
		}
	}
	return trimmed
}

func (s *oidcProbeState) probeOne(ctx context.Context, baseClient *http.Client, rawIssuer string) (oidcProbeFinding, bool) {
	issuerURL, err := httpx.ParseHTTPBaseURL(rawIssuer, httpx.WithHTTPSOnly(), httpx.WithRejectPrivateIPs())
	if err != nil {
		safeIssuer := redactOIDCURL(rawIssuer)
		return oidcProbeFinding{
			issuer: safeIssuer,
			reason: oidcProbeReasonInvalidURL,
			detail: fmt.Sprintf("OIDC issuer %q rejected by URL/SSRF guard: %v", safeIssuer, err),
		}, true
	}
	issuerLabel := issuerURL.String()
	discoveryURL := issuerLabel + oidcProbeDiscoverySuffix

	discClient := s.httpClientFor(baseClient, issuerURL)
	type discResult struct {
		status int
		body   []byte
	}
	dres, err := httpx.Get(ctx, discClient, discoveryURL, oidcProbeHTTPTimeout, func(resp *http.Response) (discResult, error) {
		body, trunc, rerr := httpx.ReadBounded(resp.Body, oidcProbeMaxBodyBytes)
		if rerr != nil {
			return discResult{status: resp.StatusCode}, rerr
		}
		if trunc {
			return discResult{status: resp.StatusCode}, fmt.Errorf("openid-configuration exceeds %d bytes", oidcProbeMaxBodyBytes)
		}
		return discResult{status: resp.StatusCode, body: body}, nil
	})
	if err != nil {
		return oidcProbeFinding{
			issuer: issuerLabel,
			reason: oidcProbeReasonDiscoveryHTTP,
			detail: fmt.Sprintf("OIDC discovery fetch %s failed: %v", discoveryURL, httpx.StripURLError(err)),
		}, true
	}
	if dres.status != http.StatusOK {
		return oidcProbeFinding{
			issuer: issuerLabel,
			reason: oidcProbeReasonDiscoveryHTTP,
			detail: fmt.Sprintf("OIDC discovery %s returned HTTP %d (want 200)", discoveryURL, dres.status),
		}, true
	}

	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(dres.body, &doc); err != nil {
		return oidcProbeFinding{
			issuer: issuerLabel,
			reason: oidcProbeReasonDiscoveryInvalid,
			detail: fmt.Sprintf("OIDC discovery %s returned invalid JSON: %v", discoveryURL, err),
		}, true
	}
	jwksRaw := strings.TrimSpace(doc.JWKSURI)
	if jwksRaw == "" {
		return oidcProbeFinding{
			issuer: issuerLabel,
			reason: oidcProbeReasonMissingJWKSURI,
			detail: fmt.Sprintf("OIDC discovery %s omitted jwks_uri", discoveryURL),
		}, true
	}

	jwksURL, err := httpx.ValidateHTTPURL(jwksRaw, httpx.WithHTTPSOnly(), httpx.WithRejectPrivateIPs(), httpx.WithRejectUserinfo())
	if err != nil {
		safeJWKS := redactOIDCURL(jwksRaw)
		return oidcProbeFinding{
			issuer: issuerLabel,
			reason: oidcProbeReasonInvalidJWKSURI,
			detail: fmt.Sprintf("OIDC jwks_uri %q for %s rejected by URL/SSRF guard: %v", safeJWKS, issuerLabel, err),
		}, true
	}

	jwksClient := s.httpClientFor(baseClient, jwksURL)
	jres, err := httpx.Get(ctx, jwksClient, jwksURL.String(), oidcProbeHTTPTimeout, func(resp *http.Response) (discResult, error) {
		body, trunc, rerr := httpx.ReadBounded(resp.Body, oidcProbeMaxBodyBytes)
		if rerr != nil {
			return discResult{status: resp.StatusCode}, rerr
		}
		if trunc {
			return discResult{status: resp.StatusCode}, fmt.Errorf("JWKS response exceeds %d bytes", oidcProbeMaxBodyBytes)
		}
		return discResult{status: resp.StatusCode, body: body}, nil
	})
	if err != nil {
		return oidcProbeFinding{
			issuer: issuerLabel,
			reason: oidcProbeReasonJWKSHTTP,
			detail: fmt.Sprintf("OIDC JWKS fetch %s failed: %v", jwksURL.Redacted(), httpx.StripURLError(err)),
		}, true
	}
	if jres.status != http.StatusOK {
		return oidcProbeFinding{
			issuer: issuerLabel,
			reason: oidcProbeReasonJWKSHTTP,
			detail: fmt.Sprintf("OIDC JWKS %s returned HTTP %d (want 200)", jwksURL.Redacted(), jres.status),
		}, true
	}
	if err := validateJWKSBody(jres.body); err != nil {
		return oidcProbeFinding{
			issuer: issuerLabel,
			reason: oidcProbeReasonJWKSInvalid,
			detail: fmt.Sprintf("OIDC JWKS %s invalid: %v", jwksURL.Redacted(), err),
		}, true
	}
	return oidcProbeFinding{}, false
}

func validateJWKSBody(body []byte) error {
	var jwks struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(body, &jwks); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if len(jwks.Keys) == 0 {
		return errors.New("empty keys array")
	}
	for i, k := range jwks.Keys {
		if len(k) == 0 {
			return fmt.Errorf("keys[%d] is empty or null", i)
		}
	}
	// Reject non-array keys explicitly if someone passed null vs empty; len(jwks.Keys)==0 already catches null/missing.
	if bytes.Contains(body, []byte(`"keys":null`)) {
		return errors.New("keys is null")
	}
	return nil
}
