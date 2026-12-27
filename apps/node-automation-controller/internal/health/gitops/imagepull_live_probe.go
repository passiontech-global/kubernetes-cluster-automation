// imagepull_live_probe.go — P06 opt-in live /v2/ registry probe (with
// Bearer token exchange, strict SSRF guard, credential redaction, and 30m
// per-(registry, sha256(authEntry)) cooldown) plus explicit-annotation
// refresher CronJob one-shot Job trigger for imagepull-secret-auditor.
package gitops

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	envImagePullLiveProbeEnabled        = "NODE_AUTOMATION_IMAGEPULL_LIVE_PROBE_ENABLED"
	envImagePullProbeAllowPrivateHosts  = "NODE_AUTOMATION_IMAGEPULL_PROBE_ALLOW_PRIVATE_HOSTS"
	annoAllowRefresherTrigger           = "passiontech.dev/allow-refresher-trigger"
	imagePullLiveProbeTimeout           = 5 * time.Second
	imagePullLiveProbeCooldown          = 30 * time.Minute
	imagePullRefresherCooldown          = 30 * time.Minute
	imagePullLiveProbeMaxTokenBodyBytes = 64 << 10
	imagePullLiveProbeMaxAuthBodyDrain  = 16 << 10
	imagePullLiveProbeMaxPerSweep       = 20
	maxK8sJobNameLen                    = 63
)

var errSSRFBlocked = errors.New("registry live probe blocked by SSRF guard")

var imagePullRefresherTriggersTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_imagepull_refresher_triggers_total",
	Help: "Total one-shot refresher Jobs created from passiontech.dev/refresher-cronjob for expired/expiring or auth-failed pull Secrets.",
}, []string{"namespace", "cronjob"})

func init() {
	ctrlmetrics.Registry.MustRegister(imagePullRefresherTriggersTotal)
}

type cachedLiveProbeResult struct {
	checkedAt  time.Time
	authReason string // "", "live_auth_401", or "live_auth_403"
}

type privateHostAllowlist struct {
	hosts    map[string]bool
	addrs    []netip.Addr
	prefixes []netip.Prefix
}

func parseAllowPrivateHosts(raw string) privateHostAllowlist {
	var out privateHostAllowlist
	for _, part := range strings.Split(raw, ",") {
		tok := strings.ToLower(strings.TrimSpace(part))
		if tok == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(tok); err == nil {
			out.prefixes = append(out.prefixes, pfx)
			continue
		}
		if addr, err := netip.ParseAddr(strings.Trim(tok, "[]")); err == nil {
			out.addrs = append(out.addrs, addr.Unmap())
			continue
		}
		if !strings.Contains(tok, ":") {
			tok = strings.TrimRight(tok, ".")
		}
		if tok == "" {
			continue
		}
		if out.hosts == nil {
			out.hosts = make(map[string]bool)
		}
		out.hosts[tok] = true
	}
	return out
}

func (a privateHostAllowlist) allowsHost(hostPort, host string) bool {
	if len(a.hosts) == 0 {
		return false
	}
	normHost := strings.TrimRight(strings.ToLower(host), ".")
	return a.hosts[strings.ToLower(hostPort)] || a.hosts[normHost]
}

func (a privateHostAllowlist) allowsAddr(addr netip.Addr) bool {
	u := addr.Unmap()
	for _, allowed := range a.addrs {
		if u == allowed {
			return true
		}
	}
	for _, pfx := range a.prefixes {
		if pfx.Contains(u) {
			return true
		}
	}
	return false
}

// probeSecretRegistries runs the opt-in live /v2/ probe for each auth entry in
// a valid kubernetes.io/dockerconfigjson Secret, deduplicated by
// (registry, sha256(authEntry)) with a 30m cooldown.
func (p *imagePullSecretAuditorCheck) probeSecretRegistries(
	ctx context.Context,
	log logr.Logger,
	sec *corev1.Secret,
	now time.Time,
	liveCacheKeys map[string]bool,
	probesUsed *int,
) []string {
	if !p.liveProbeEnabled || sec == nil || sec.Type != corev1.SecretTypeDockerConfigJson {
		return nil
	}
	raw, ok := sec.Data[corev1.DockerConfigJsonKey]
	if !ok || len(raw) == 0 {
		return nil
	}
	var cfg dockerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || len(cfg.Auths) == 0 {
		return nil
	}

	regKeys := make([]string, 0, len(cfg.Auths))
	for k := range cfg.Auths {
		regKeys = append(regKeys, k)
	}
	slices.Sort(regKeys)

	reasonSet := make(map[string]bool)
	for _, rawReg := range regKeys {
		entry := cfg.Auths[rawReg]
		hostPort, isHTTPExplicit := parseProbeRegistryHost(rawReg)
		if hostPort == "" {
			continue
		}
		if isHTTPExplicit && !p.allowPrivateHosts.allowsHost(hostPort, stripPort(hostPort)) {
			log.V(1).Info("SKIP: registry live probe rejected non-HTTPS auth entry", "registry", hostPort)
			continue
		}
		cacheKey := hostPort + "|" + hashDockerAuthEntry(entry)
		liveCacheKeys[cacheKey] = true

		var prevCached cachedLiveProbeResult
		var hasPrev bool
		if p.liveProbeCache != nil {
			if cached, hit := p.liveProbeCache[cacheKey]; hit {
				prevCached = cached
				hasPrev = true
				if now.Sub(cached.checkedAt) < imagePullLiveProbeCooldown {
					if cached.authReason != "" {
						reasonSet[cached.authReason] = true
					}
					continue
				}
			}
		}

		if probesUsed != nil && *probesUsed >= imagePullLiveProbeMaxPerSweep {
			log.V(1).Info("SKIP: registry live probe sweep cap reached",
				"secret", sec.Namespace+"/"+sec.Name, "registry", hostPort, "cap", imagePullLiveProbeMaxPerSweep)
			if hasPrev && prevCached.authReason != "" {
				reasonSet[prevCached.authReason] = true
			}
			continue
		}
		if probesUsed != nil {
			*probesUsed++
		}

		reason, err := p.probeSingleRegistryV2(ctx, hostPort, isHTTPExplicit, entry)
		if err != nil {
			safeErr := httpx.StripURLError(err)
			if errors.Is(safeErr, errSSRFBlocked) {
				log.V(1).Info("SKIP: registry live probe blocked by SSRF guard",
					"secret", sec.Namespace+"/"+sec.Name, "registry", hostPort, "error", safeErr)
			} else {
				log.V(1).Info("WARN: registry live probe failed without auth verdict",
					"secret", sec.Namespace+"/"+sec.Name, "registry", hostPort, "error", safeErr)
			}
			// Do not overwrite cache with "" on transient timeout/5xx/error —
			// preserve any prior 401/403 verdict until a definitive response arrives.
			if hasPrev && prevCached.authReason != "" {
				reasonSet[prevCached.authReason] = true
			}
			continue
		}
		if p.liveProbeCache == nil {
			p.liveProbeCache = make(map[string]cachedLiveProbeResult)
		}
		p.liveProbeCache[cacheKey] = cachedLiveProbeResult{
			checkedAt:  now,
			authReason: reason,
		}
		if reason != "" {
			reasonSet[reason] = true
		}
	}

	if len(reasonSet) == 0 {
		return nil
	}
	out := make([]string, 0, len(reasonSet))
	for r := range reasonSet {
		out = append(out, r)
	}
	slices.Sort(out)
	return out
}

func (p *imagePullSecretAuditorCheck) pruneLiveProbeCache(liveKeys map[string]bool, now time.Time) {
	for k, v := range p.liveProbeCache {
		if !liveKeys[k] && now.Sub(v.checkedAt) >= imagePullLiveProbeCooldown {
			delete(p.liveProbeCache, k)
		}
	}
}

func parseProbeRegistryHost(raw string) (hostPort string, isHTTPExplicit bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") {
		isHTTPExplicit = true
		s = s[len("http://"):]
	} else if strings.HasPrefix(lower, "https://") {
		s = s[len("https://"):]
	}
	if cut := strings.IndexAny(s, "/?#"); cut >= 0 {
		s = s[:cut]
	}
	// Strip any embedded userinfo from malformed registry keys.
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		s = s[at+1:]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "docker.io", "index.docker.io":
		return "registry-1.docker.io", isHTTPExplicit
	default:
		return s, isHTTPExplicit
	}
}

func stripPort(hostPort string) string {
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(hostPort, "[]")
}

func hashDockerAuthEntry(e dockerAuthEntry) string {
	h := sha256.New()
	_, _ = h.Write([]byte(e.Username))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(e.Password))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(e.Auth))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(e.IdentityToken))
	return hex.EncodeToString(h.Sum(nil))
}

func resolveBasicCredentials(e dockerAuthEntry) (user, pass string, hasBasic bool) {
	if e.Auth != "" {
		if decoded, err := base64.StdEncoding.DecodeString(e.Auth); err == nil {
			if u, p, ok := strings.Cut(string(decoded), ":"); ok {
				return u, p, true
			}
		}
	}
	if e.Username != "" || e.Password != "" {
		return e.Username, e.Password, true
	}
	return "", "", false
}

func (p *imagePullSecretAuditorCheck) probeSingleRegistryV2(
	ctx context.Context,
	hostPort string,
	isHTTPExplicit bool,
	entry dockerAuthEntry,
) (string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, imagePullLiveProbeTimeout)
	defer cancel()

	scheme := "https"
	if isHTTPExplicit {
		scheme = "http"
	}
	rawURL := scheme + "://" + hostPort + "/v2/"
	parsedURL, regIsPrivate, err := p.validateProbeURL(probeCtx, rawURL, false, true)
	if err != nil {
		return "", err
	}

	client := p.probeHTTPClient(parsedURL, regIsPrivate)
	user, pass, hasBasic := resolveBasicCredentials(entry)

	status, wwwAuth, err := doRegistryGet(probeCtx, client, parsedURL.String(), func(req *http.Request) {
		if hasBasic {
			req.SetBasicAuth(user, pass)
		} else if entry.IdentityToken != "" {
			req.Header.Set("Authorization", "Bearer "+entry.IdentityToken)
		}
	})
	if err != nil {
		return "", err
	}
	switch {
	case status >= 200 && status < 300:
		return "", nil
	case status == http.StatusForbidden:
		return "live_auth_403", nil
	case status != http.StatusUnauthorized:
		return "", fmt.Errorf("registry /v2/ returned HTTP %d", status)
	}

	realm, service, scope, isBearer := parseBearerAuthenticate(wwwAuth)
	if !isBearer || realm == "" {
		return "live_auth_401", nil
	}

	// Forbid pivoting from a public registry (or an unallowlisted realm host)
	// into allowPrivateHosts / private IPs, and enforce host-relation before
	// sending registry credentials to the realm.
	realmAllowPrivate := false
	if regIsPrivate {
		if ru, perr := url.Parse(strings.TrimSpace(realm)); perr == nil {
			rHostPort := strings.ToLower(ru.Host)
			rHost := strings.TrimRight(strings.ToLower(stripPort(rHostPort)), ".")
			regHost := strings.TrimRight(strings.ToLower(stripPort(parsedURL.Host)), ".")
			if p.allowPrivateHosts.allowsHost(rHostPort, rHost) || (rHost != "" && rHost == regHost) {
				realmAllowPrivate = true
			}
		}
	}
	realmURL, realmIsPrivate, err := p.validateProbeURL(probeCtx, realm, true, realmAllowPrivate)
	if err != nil {
		return "", err
	}
	if !isTrustedAuthRealm(parsedURL.Host, realmURL.Host) {
		return "", fmt.Errorf("%w: untrusted bearer realm %q for registry %q",
			errSSRFBlocked, realmURL.Host, parsedURL.Host)
	}
	q := realmURL.Query()
	if service != "" && q.Get("service") == "" {
		q.Set("service", service)
	}
	if scope != "" && q.Get("scope") == "" {
		q.Set("scope", scope)
	}
	realmURL.RawQuery = q.Encode()

	tokenClient := p.probeHTTPClientFor(realmURL, realmIsPrivate, true)
	tokStatus, tokBody, _, tokErr := httpx.GetBounded(probeCtx, tokenClient, realmURL.String(), 0,
		imagePullLiveProbeMaxTokenBodyBytes, func(req *http.Request) {
			if hasBasic {
				req.SetBasicAuth(user, pass)
			} else if entry.IdentityToken != "" {
				req.Header.Set("Authorization", "Bearer "+entry.IdentityToken)
			}
		})
	if tokErr != nil {
		return "", tokErr
	}
	if tokStatus == http.StatusUnauthorized {
		return "live_auth_401", nil
	}
	if tokStatus == http.StatusForbidden {
		return "live_auth_403", nil
	}
	if tokStatus < 200 || tokStatus >= 300 {
		return "", fmt.Errorf("bearer token endpoint returned HTTP %d", tokStatus)
	}

	var tokResp struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(tokBody, &tokResp); err != nil {
		return "", fmt.Errorf("decode bearer token response: %w", err)
	}
	bearer := cmp.Or(tokResp.Token, tokResp.AccessToken)
	if bearer == "" {
		return "live_auth_401", nil
	}

	finalStatus, _, err := doRegistryGet(probeCtx, client, parsedURL.String(), func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+bearer)
	})
	if err != nil {
		return "", err
	}
	switch {
	case finalStatus >= 200 && finalStatus < 300:
		return "", nil
	case finalStatus == http.StatusUnauthorized:
		return "live_auth_401", nil
	case finalStatus == http.StatusForbidden:
		return "live_auth_403", nil
	default:
		return "", fmt.Errorf("registry /v2/ after bearer auth returned HTTP %d", finalStatus)
	}
}

func doRegistryGet(
	ctx context.Context,
	client *http.Client,
	targetURL string,
	mutate func(*http.Request),
) (status int, wwwAuth string, err error) {
	type respInfo struct {
		status  int
		wwwAuth string
	}
	res, err := httpx.Get(ctx, client, targetURL, 0, func(resp *http.Response) (respInfo, error) {
		httpx.DrainAndClose(resp.Body, imagePullLiveProbeMaxAuthBodyDrain)
		return respInfo{
			status:  resp.StatusCode,
			wwwAuth: resp.Header.Get("WWW-Authenticate"),
		}, nil
	}, mutate)
	if err != nil {
		return 0, "", err
	}
	return res.status, res.wwwAuth, nil
}

func (p *imagePullSecretAuditorCheck) newSSRFTransport(base *http.Transport, allowPrivate bool) *http.Transport {
	var tr *http.Transport
	if base != nil {
		tr = base.Clone()
	} else {
		tr = httpx.PooledTransport(4, nil)
	}
	// Never route registry probes through ambient HTTP_PROXY/HTTPS_PROXY,
	// which would bypass the dial-time SSRF guard.
	tr.Proxy = nil
	dialer := &net.Dialer{
		Timeout:   imagePullLiveProbeTimeout,
		KeepAlive: 30 * time.Second,
		Resolver:  p.dialResolver,
	}
	var hostAllow func(string) bool
	var ipAllow func(netip.Addr) bool
	if allowPrivate {
		hostAllow = func(host string) bool {
			if p.allowPrivateHosts.allowsHost(host, host) {
				return true
			}
			if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
				return p.allowPrivateHosts.allowsAddr(ip)
			}
			return false
		}
		ipAllow = p.allowPrivateHosts.allowsAddr
	}
	ssrfDial := httpx.NewSSRFSafeDialContextWithIPAllow(dialer, hostAllow, ipAllow)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if allowPrivate {
			if host, _, err := net.SplitHostPort(addr); err == nil {
				if p.allowPrivateHosts.allowsHost(addr, host) {
					return dialer.DialContext(ctx, network, addr)
				}
			}
		}
		conn, err := ssrfDial(ctx, network, addr)
		if err != nil {
			if errors.Is(err, httpx.ErrSSRFBlocked) {
				return nil, fmt.Errorf("%w: %w", errSSRFBlocked, err)
			}
			return nil, err
		}
		return conn, nil
	}
	return tr
}

type ssrfTransportKey struct {
	base         *http.Transport
	allowPrivate bool
}

func (p *imagePullSecretAuditorCheck) ssrfTransportFor(base *http.Transport, allowPrivate bool) *http.Transport {
	p.ssrfMu.Lock()
	defer p.ssrfMu.Unlock()
	if p.ssrfTransports == nil {
		p.ssrfTransports = make(map[ssrfTransportKey]*http.Transport)
	}
	key := ssrfTransportKey{base: base, allowPrivate: allowPrivate}
	if tr, ok := p.ssrfTransports[key]; ok {
		return tr
	}
	tr := p.newSSRFTransport(base, allowPrivate)
	p.ssrfTransports[key] = tr
	return tr
}

type ssrfGuardRoundTripper struct {
	base         http.RoundTripper
	check        *imagePullSecretAuditorCheck
	allowPrivate bool
	isRealm      bool
}

func (s *ssrfGuardRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("%w: nil request URL", errSSRFBlocked)
	}
	if _, _, err := s.check.validateProbeURL(req.Context(), req.URL.String(), s.isRealm, s.allowPrivate); err != nil {
		return nil, err
	}
	return s.base.RoundTrip(req)
}

func noRedirectPolicy(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func (p *imagePullSecretAuditorCheck) probeHTTPClient(u *url.URL, allowPrivate bool) *http.Client {
	return p.probeHTTPClientFor(u, allowPrivate, false)
}

func (p *imagePullSecretAuditorCheck) probeHTTPClientFor(_ *url.URL, allowPrivate, isRealm bool) *http.Client {
	if p.HTTPClient == nil {
		return &http.Client{
			Timeout:       imagePullLiveProbeTimeout,
			Transport:     p.ssrfTransportFor(nil, allowPrivate),
			CheckRedirect: noRedirectPolicy,
		}
	}
	cloned := *p.HTTPClient
	if cloned.Timeout <= 0 {
		cloned.Timeout = imagePullLiveProbeTimeout
	}
	if cloned.Transport == nil {
		cloned.Transport = p.ssrfTransportFor(nil, allowPrivate)
	} else if tr, ok := cloned.Transport.(*http.Transport); ok {
		cloned.Transport = p.ssrfTransportFor(tr, allowPrivate)
	} else {
		cloned.Transport = &ssrfGuardRoundTripper{
			base:         cloned.Transport,
			check:        p,
			allowPrivate: allowPrivate,
			isRealm:      isRealm,
		}
	}
	cloned.CheckRedirect = noRedirectPolicy
	return &cloned
}

func (p *imagePullSecretAuditorCheck) validateProbeURL(ctx context.Context, rawURL string, requireHTTPS, allowPrivate bool) (*url.URL, bool, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, false, httpx.StripURLError(err)
	}
	if u.User != nil {
		return nil, false, fmt.Errorf("%w: embedded URL userinfo rejected", errSSRFBlocked)
	}
	if u.Fragment != "" {
		return nil, false, fmt.Errorf("%w: URL fragment rejected", errSSRFBlocked)
	}
	if !requireHTTPS && (u.RawQuery != "" || u.ForceQuery) {
		return nil, false, fmt.Errorf("%w: query string rejected on /v2/ probe URL", errSSRFBlocked)
	}
	hostPort := strings.ToLower(u.Host)
	host := strings.TrimRight(strings.ToLower(stripPort(hostPort)), ".")
	scheme := strings.ToLower(u.Scheme)
	hostAllowedPrivate := allowPrivate && p.allowPrivateHosts.allowsHost(hostPort, host)
	if scheme != "https" && (requireHTTPS || scheme != "http" || !hostAllowedPrivate) {
		return nil, false, fmt.Errorf("%w: unsupported scheme %q", errSSRFBlocked, scheme)
	}
	if host == "" {
		return nil, false, fmt.Errorf("%w: empty host", errSSRFBlocked)
	}
	if hostAllowedPrivate {
		return u, true, nil
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return nil, false, fmt.Errorf("%w: localhost target %q rejected", errSSRFBlocked, host)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if httpx.IsPrivateOrLinkLocalIP(ip) {
			if allowPrivate && p.allowPrivateHosts.allowsAddr(ip) {
				return u, true, nil
			}
			return nil, false, fmt.Errorf("%w: private/metadata IP %s rejected", errSSRFBlocked, ip)
		}
		return u, false, nil
	}

	lookup := p.LookupHost
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}
	ips, err := lookup(ctx, host)
	if err != nil {
		return nil, false, err
	}
	if len(ips) == 0 {
		return nil, false, fmt.Errorf("lookup %s returned no addresses", host)
	}
	sawPrivate := false
	sawPublic := false
	for _, raw := range ips {
		ip, perr := netip.ParseAddr(strings.Trim(raw, "[]"))
		if perr != nil {
			continue
		}
		if httpx.IsPrivateOrLinkLocalIP(ip) {
			if allowPrivate && p.allowPrivateHosts.allowsAddr(ip) {
				sawPrivate = true
				continue
			}
			return nil, false, fmt.Errorf("%w: host %s resolved to blocked IP %s", errSSRFBlocked, host, ip)
		}
		sawPublic = true
	}
	if sawPrivate && sawPublic {
		return nil, false, fmt.Errorf("%w: host %s resolved to mixed public and private IPs", errSSRFBlocked, host)
	}
	if !sawPrivate && !sawPublic {
		return nil, false, fmt.Errorf("lookup %s returned no valid IP addresses", host)
	}
	return u, sawPrivate, nil
}

// multiTenantDomainSuffixes are shared hosting/cloud suffixes where sibling
// subdomains belong to unrelated tenants and MUST NOT be treated as a shared
// auth-realm domain.
var multiTenantDomainSuffixes = map[string]bool{
	"amazonaws.com":         true,
	"azurecr.io":            true,
	"cloudfront.net":        true,
	"cluster.local":         true,
	"co.jp":                 true,
	"co.uk":                 true,
	"com.au":                true,
	"com.br":                true,
	"gcr.io":                true,
	"github.io":             true,
	"gitlab.io":             true,
	"googleapis.com":        true,
	"googleusercontent.com": true,
	"net.au":                true,
	"org.uk":                true,
	"pkg.dev":               true,
}

func isTrustedAuthRealm(registryHostPort, realmHostPort string) bool {
	regHost := strings.TrimRight(strings.ToLower(stripPort(registryHostPort)), ".")
	realmHost := strings.TrimRight(strings.ToLower(stripPort(realmHostPort)), ".")
	if regHost == "" || realmHost == "" {
		return false
	}
	if regHost == realmHost {
		return true
	}
	// IP targets only trust their own host.
	if _, err := netip.ParseAddr(regHost); err == nil {
		return false
	}
	if _, err := netip.ParseAddr(realmHost); err == nil {
		return false
	}
	// Well-known OCI registry -> auth realm pairs.
	switch {
	case (regHost == "registry-1.docker.io" || regHost == "docker.io" || regHost == "index.docker.io") && realmHost == "auth.docker.io":
		return true
	case (regHost == "gcr.io" || strings.HasSuffix(regHost, ".gcr.io")) && (realmHost == "gcr.io" || strings.HasSuffix(realmHost, ".gcr.io")):
		return true
	case strings.HasSuffix(regHost, ".pkg.dev") && strings.HasSuffix(realmHost, ".pkg.dev"):
		return true
	}
	regLabels := strings.Split(regHost, ".")
	realmLabels := strings.Split(realmHost, ".")
	if len(regLabels) < 2 || len(realmLabels) < 2 {
		return false
	}
	regSuffix2 := regLabels[len(regLabels)-2] + "." + regLabels[len(regLabels)-1]
	realmSuffix2 := realmLabels[len(realmLabels)-2] + "." + realmLabels[len(realmLabels)-1]
	if regSuffix2 != realmSuffix2 {
		return false
	}
	if multiTenantDomainSuffixes[regSuffix2] {
		// Require matching 3-label registrable domain for multi-tenant/ccTLD suffixes,
		// except cloud-managed registry suffixes like azurecr.io where each subdomain is a tenant.
		if regSuffix2 == "azurecr.io" || regSuffix2 == "amazonaws.com" || regSuffix2 == "cluster.local" {
			return false
		}
		if len(regLabels) < 3 || len(realmLabels) < 3 {
			return false
		}
		return regLabels[len(regLabels)-3] == realmLabels[len(realmLabels)-3]
	}
	return true
}

func parseBearerAuthenticate(hdr string) (realm, service, scope string, ok bool) {
	trimmed := strings.TrimSpace(hdr)
	if len(trimmed) < len("Bearer ") || !strings.EqualFold(trimmed[:len("Bearer ")], "Bearer ") {
		return "", "", "", false
	}
	rest := trimmed[len("Bearer "):]
	for rest != "" {
		rest = strings.TrimLeft(rest, " ,\t")
		if rest == "" {
			break
		}
		eq := strings.IndexByte(rest, '=')
		if eq < 0 {
			break
		}
		key := strings.ToLower(strings.TrimSpace(rest[:eq]))
		rest = strings.TrimSpace(rest[eq+1:])
		var val string
		if strings.HasPrefix(rest, `"`) {
			rest = rest[1:]
			end := strings.IndexByte(rest, '"')
			if end < 0 {
				val = rest
				rest = ""
			} else {
				val = rest[:end]
				rest = rest[end+1:]
			}
		} else {
			if comma := strings.IndexByte(rest, ','); comma >= 0 {
				val = strings.TrimSpace(rest[:comma])
				rest = rest[comma+1:]
			} else {
				val = strings.TrimSpace(rest)
				rest = ""
			}
		}
		switch key {
		case "realm":
			realm = val
		case "service":
			service = val
		case "scope":
			scope = val
		}
	}
	return realm, service, scope, realm != ""
}

func hasRefresherTriggerReason(reasons []string) bool {
	for _, r := range reasons {
		switch r {
		case "jwt_expired", "jwt_expiring", "live_auth_401", "live_auth_403":
			return true
		}
	}
	return false
}

// maybeTriggerRefresherCronJob triggers a rate-limited (1/30m) one-shot Job
// from the CronJob referenced by passiontech.dev/refresher-cronjob=<ns>/<name>
// whenever an unhealthy pull Secret has expired/expiring JWT or live 401/403.
func (p *imagePullSecretAuditorCheck) maybeTriggerRefresherCronJob(
	ctx context.Context,
	log logr.Logger,
	rep *probefw.SweepReport,
	sec *corev1.Secret,
	reasons []string,
	now time.Time,
) {
	if sec == nil || !hasRefresherTriggerReason(reasons) {
		return
	}
	rawAnno := strings.TrimSpace(kube.EffectiveAnno(ctx, sec, kube.AnnoImagePullRefresherCronJob))
	if rawAnno == "" {
		return
	}
	cjNS, cjName, ok := strings.Cut(rawAnno, "/")
	if !ok || cjNS == "" || cjName == "" || strings.Contains(cjName, "/") {
		log.V(1).Info("WARN: ignoring malformed refresher-cronjob annotation (want <ns>/<name>)",
			"secret", sec.Namespace+"/"+sec.Name, "value", rawAnno)
		return
	}

	ctx = heal.WithModuleIfUnset(ctx, cmp.Or(p.Name, CheckNameImagePullSecretAuditor))
	healKey := probefw.SelfHealKey(CheckNameImagePullSecretAuditor,
		"refresher/"+cjNS+"/"+cjName)

	proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{
		Heals:    &p.refresherHeals,
		Key:      healKey,
		Cooldown: imagePullRefresherCooldown,
		Now:      now,
	})
	if unverifiable {
		rep.InfraErr(fmt.Errorf("maintenance gate unverifiable for refresher %s/%s", cjNS, cjName))
		return
	}
	if !proceed {
		return
	}

	cj, err := p.CS.BatchV1().CronJobs(cjNS).Get(ctx, cjName, metav1.GetOptions{})
	if err != nil {
		p.RefundGrant(ctx, now)
		if apierrors.IsForbidden(err) || apierrors.IsNotFound(err) {
			log.V(1).Info("WARN: refresher CronJob unavailable",
				"secret", sec.Namespace+"/"+sec.Name, "cronjob", cjNS+"/"+cjName, "error", err)
			return
		}
		rep.InfraErr(fmt.Errorf("get refresher cronjob %s/%s: %w", cjNS, cjName, err))
		return
	}
	if cj.DeletionTimestamp != nil ||
		(cj.Spec.Suspend != nil && *cj.Spec.Suspend) ||
		(cj.Spec.ConcurrencyPolicy == batchv1.ForbidConcurrent && len(cj.Status.Active) > 0) {
		p.RefundGrant(ctx, now)
		log.V(1).Info("SKIP: refresher CronJob terminating, suspended, or active with ForbidConcurrent",
			"secret", sec.Namespace+"/"+sec.Name, "cronjob", cjNS+"/"+cjName)
		return
	}
	if cjNS != sec.Namespace && strings.TrimSpace(kube.EffectiveAnno(ctx, cj, annoAllowRefresherTrigger)) != "true" {
		p.RefundGrant(ctx, now)
		log.V(1).Info("WARN: cross-namespace refresher CronJob rejected without opt-in annotation",
			"secret", sec.Namespace+"/"+sec.Name, "cronjob", cjNS+"/"+cjName)
		return
	}

	job := buildOneShotRefresherJob(cj, now)
	dryObj := metav1.Object(sec)
	if heal.ObjectSelfHealMode(ctx, cj) != "" {
		dryObj = cj
	}

	executed, cerr := heal.CreateObject(ctx, heal.MutationOpts{
		CS:            p.CS,
		Obj:           dryObj,
		Action:        "trigger-pullsecret-refresher-job",
		Now:           now,
		BudgetGranted: true,
		Policy:        p.Policy,
	}, func(pctx context.Context) error {
		_, err := p.CS.BatchV1().Jobs(cj.Namespace).Create(pctx, job, metav1.CreateOptions{})
		return err
	})
	if cerr != nil {
		if !apierrors.IsForbidden(cerr) && !apierrors.IsNotFound(cerr) && !apierrors.IsAlreadyExists(cerr) {
			rep.InfraErr(fmt.Errorf("create refresher job for %s/%s: %w", cjNS, cjName, cerr))
		} else {
			log.V(1).Info("WARN: refresher job create skipped",
				"cronjob", cjNS+"/"+cjName, "error", cerr)
		}
		return
	}
	if !executed {
		return
	}

	p.refresherHeals.Stamp(healKey, now)
	p.InvalidateJobs(ctx)
	imagePullRefresherTriggersTotal.WithLabelValues(cj.Namespace, cj.Name).Inc()
	log.Info("ACTION: triggered one-shot pull-secret refresher Job from CronJob",
		"secret", sec.Namespace+"/"+sec.Name, "cronjob", cj.Namespace+"/"+cj.Name, "job", job.Name)
}

func buildOneShotRefresherJob(cj *batchv1.CronJob, now time.Time) *batchv1.Job {
	suffix := fmt.Sprintf("-refresh-%d", now.Unix())
	base := cj.Name
	if maxBase := maxK8sJobNameLen - len(suffix); len(base) > maxBase {
		base = strings.TrimRight(base[:maxBase], "-")
		if base == "" {
			base = "refresher"
		}
	}
	labels := make(map[string]string, len(cj.Spec.JobTemplate.Labels))
	for k, v := range cj.Spec.JobTemplate.Labels {
		labels[k] = v
	}
	annos := make(map[string]string, len(cj.Spec.JobTemplate.Annotations)+1)
	for k, v := range cj.Spec.JobTemplate.Annotations {
		annos[k] = v
	}
	annos["cronjob.kubernetes.io/instantiate"] = "manual"

	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:        base + suffix,
			Namespace:   cj.Namespace,
			Labels:      labels,
			Annotations: annos,
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion:         batchv1.SchemeGroupVersion.String(),
				Kind:               "CronJob",
				Name:               cj.Name,
				UID:                cj.UID,
				Controller:         ptr.To(true),
				BlockOwnerDeletion: ptr.To(true),
			}},
		},
		Spec: *cj.Spec.JobTemplate.Spec.DeepCopy(),
	}
}
