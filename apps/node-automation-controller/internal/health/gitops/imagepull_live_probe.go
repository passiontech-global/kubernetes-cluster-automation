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

		if p.liveProbeCache != nil {
			if cached, hit := p.liveProbeCache[cacheKey]; hit && now.Sub(cached.checkedAt) < imagePullLiveProbeCooldown {
				if cached.authReason != "" {
					reasonSet[cached.authReason] = true
				}
				continue
			}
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
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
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
	parsedURL, err := p.validateProbeURL(probeCtx, rawURL, false)
	if err != nil {
		return "", err
	}

	client := p.probeHTTPClient(parsedURL)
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

	realmURL, err := p.validateProbeURL(probeCtx, realm, true)
	if err != nil {
		return "", err
	}
	q := realmURL.Query()
	if service != "" && q.Get("service") == "" {
		q.Set("service", service)
	}
	if scope != "" && q.Get("scope") == "" {
		q.Set("scope", scope)
	}
	realmURL.RawQuery = q.Encode()

	tokenClient := p.probeHTTPClient(realmURL)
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

func (p *imagePullSecretAuditorCheck) newSSRFTransport(base *http.Transport) *http.Transport {
	var tr *http.Transport
	if base != nil {
		tr = base.Clone()
	} else {
		tr = httpx.PooledTransport(4, nil)
	}
	dialer := &net.Dialer{
		Timeout:   imagePullLiveProbeTimeout,
		KeepAlive: 30 * time.Second,
		Resolver:  p.dialResolver,
	}
	ssrfDial := httpx.NewSSRFSafeDialContextWithIPAllow(dialer, func(host string) bool {
		if p.allowPrivateHosts.allowsHost(host, host) {
			return true
		}
		if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			return p.allowPrivateHosts.allowsAddr(ip)
		}
		return false
	}, p.allowPrivateHosts.allowsAddr)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if host, _, err := net.SplitHostPort(addr); err == nil {
			if p.allowPrivateHosts.allowsHost(addr, host) {
				return dialer.DialContext(ctx, network, addr)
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

func (p *imagePullSecretAuditorCheck) ssrfTransportFor(base *http.Transport) *http.Transport {
	p.ssrfMu.Lock()
	defer p.ssrfMu.Unlock()
	if base == nil {
		if p.defaultSSRFTransport == nil {
			p.defaultSSRFTransport = p.newSSRFTransport(nil)
		}
		return p.defaultSSRFTransport
	}
	if p.ssrfTransports == nil {
		p.ssrfTransports = make(map[*http.Transport]*http.Transport)
	}
	if tr, ok := p.ssrfTransports[base]; ok {
		return tr
	}
	tr := p.newSSRFTransport(base)
	p.ssrfTransports[base] = tr
	return tr
}

func (p *imagePullSecretAuditorCheck) probeHTTPClient(base *url.URL) *http.Client {
	if p.HTTPClient == nil {
		return &http.Client{
			Timeout:       imagePullLiveProbeTimeout,
			Transport:     p.ssrfTransportFor(nil),
			CheckRedirect: httpx.SameOriginRedirectPolicy(base),
		}
	}
	cloned := *p.HTTPClient
	if cloned.Timeout <= 0 {
		cloned.Timeout = imagePullLiveProbeTimeout
	}
	if cloned.Transport == nil {
		cloned.Transport = p.ssrfTransportFor(nil)
	} else if tr, ok := cloned.Transport.(*http.Transport); ok {
		cloned.Transport = p.ssrfTransportFor(tr)
	}
	if cloned.CheckRedirect == nil {
		cloned.CheckRedirect = httpx.SameOriginRedirectPolicy(base)
	}
	return &cloned
}

func (p *imagePullSecretAuditorCheck) validateProbeURL(ctx context.Context, rawURL string, requireHTTPS bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, httpx.StripURLError(err)
	}
	hostPort := strings.ToLower(u.Host)
	host := strings.TrimRight(strings.ToLower(stripPort(hostPort)), ".")
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (requireHTTPS || scheme != "http" || !p.allowPrivateHosts.allowsHost(hostPort, host)) {
		return nil, fmt.Errorf("%w: unsupported scheme %q", errSSRFBlocked, scheme)
	}
	if host == "" {
		return nil, fmt.Errorf("%w: empty host", errSSRFBlocked)
	}
	if p.allowPrivateHosts.allowsHost(hostPort, host) {
		return u, nil
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return nil, fmt.Errorf("%w: localhost target %q rejected", errSSRFBlocked, host)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if httpx.IsPrivateOrLinkLocalIP(ip) && !p.allowPrivateHosts.allowsAddr(ip) {
			return nil, fmt.Errorf("%w: private/metadata IP %s rejected", errSSRFBlocked, ip)
		}
		return u, nil
	}

	lookup := p.LookupHost
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}
	ips, err := lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("lookup %s returned no addresses", host)
	}
	for _, raw := range ips {
		ip, perr := netip.ParseAddr(strings.Trim(raw, "[]"))
		if perr != nil {
			continue
		}
		if httpx.IsPrivateOrLinkLocalIP(ip) && !p.allowPrivateHosts.allowsAddr(ip) {
			return nil, fmt.Errorf("%w: host %s resolved to blocked IP %s", errSSRFBlocked, host, ip)
		}
	}
	return u, nil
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
		"refresher/"+sec.Namespace+"/"+sec.Name+"->"+cjNS+"/"+cjName)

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
