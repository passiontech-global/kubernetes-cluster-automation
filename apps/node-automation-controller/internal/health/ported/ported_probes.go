// ported_probes.go — the five in-process ports of the kuberhealthy
// passive HealthChecks (dns-status-internal, http-content-check,
// pod-restarts, pod-status-check, resource-quota-check): stateless
// probes over probefw.Deps plus their check-name consts.
package ported

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

// Check names — the exact HealthCheck metadata.name values the
// replaced kuberhealthy checks carried; they are the `check` label
// values alerts and dashboards key on.
const (
	CheckNameDNS           = "dns-status-internal"
	CheckNameHTTPContent   = "http-content-check"
	CheckNamePodRestarts   = "pod-restarts"
	CheckNamePodStatus     = "pod-status-check"
	CheckNameResourceQuota = "resource-quota-check"
)

// The five ported kuberhealthy checks — stateless probes wrapped by
// probefw.NewManagedCheck; config structs capture resolved HEALTH_* knobs.
type dnsStatusCheck struct {
	cfg DNSConfig
}

type podRestartsCheck struct {
	cfg PodsConfig
}

type podStatusCheck struct {
	cfg PodsConfig
}

type resourceQuotaCheck struct {
	cfg QuotaConfig
}

// The ported-check constructors — every check exposes a
// NewXxxCheck(d *probefw.Deps) probefw.Check factory so the
// registry's CheckReg rows can stay data-driven.
func NewDNSStatusCheck(d *probefw.Deps) probefw.Check {
	c := &dnsStatusCheck{cfg: DNSConfigFromEnv()}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name: CheckNameDNS,
		Run:  c.run,
	})
}

func NewHTTPContentCheck(d *probefw.Deps) probefw.Check {
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name: CheckNameHTTPContent,
		Run:  runHTTPContentCheck,
	})
}

func NewPodRestartsCheck(d *probefw.Deps) probefw.Check {
	c := &podRestartsCheck{cfg: PodsConfigFromEnv()}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name: CheckNamePodRestarts,
		Run:  c.run,
	})
}

func NewPodStatusCheck(d *probefw.Deps) probefw.Check {
	c := &podStatusCheck{cfg: PodsConfigFromEnv()}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name: CheckNamePodStatus,
		Run:  c.run,
	})
}

func NewResourceQuotaCheck(d *probefw.Deps) probefw.Check {
	c := &resourceQuotaCheck{cfg: QuotaConfigFromEnv()}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name: CheckNameResourceQuota,
		Run:  c.run,
	})
}

const defaultKubernetesDNSHost = "kubernetes.default.svc.cluster.local"

// probeDNS ports dns-resolution-check: every configured hostname must
// resolve. Per-check timeout comes from HEALTH_CHECK_TIMEOUT (the
// checker pod's TIMEOUT_DURATION was 30s).
func (p *dnsStatusCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	d := sc.Deps
	ctx, cancel := context.WithTimeout(ctx, d.Cfg.Timeouts.Check)
	defer cancel()
	hostnames := p.cfg.Hostnames
	if !p.cfg.Explicit {
		switch {
		case d.Cfg.HTTPContent.AutoDetect:
			target, detected := d.ObsTarget(ctx)
			if (detected || d.Cfg.ObsBackendMode == promq.ObsBackendVictoriaMetrics) && target.DNSHost != "" {
				hostnames = dedupDNSHosts(defaultKubernetesDNSHost, target.DNSHost)
			}
		case d.Cfg.HTTPContent.URLExplicit:
			if host := nonIPHostname(d.Cfg.HTTPContent.URL); host != "" {
				hostnames = dedupDNSHosts(defaultKubernetesDNSHost, host)
			} else if d.Cfg.ObsBackendMode == promq.ObsBackendVictoriaMetrics {
				hostnames = dedupDNSHosts(defaultKubernetesDNSHost,
					promq.DefaultTargetForMode(promq.ObsBackendVictoriaMetrics).DNSHost)
			}
		case d.Cfg.ObsBackendMode == promq.ObsBackendVictoriaMetrics:
			hostnames = dedupDNSHosts(defaultKubernetesDNSHost,
				promq.DefaultTargetForMode(promq.ObsBackendVictoriaMetrics).DNSHost)
		}
	}
	for _, host := range hostnames {
		if _, err := d.LookupHost(ctx, host); err != nil {
			return probefw.Result{Why: fmt.Sprintf("lookup %s: %v", host, err)}
		}
	}
	return probefw.Result{Pass: true}
}

func dedupDNSHosts(hosts ...string) []string {
	out := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		key := strings.ToLower(h)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, h)
	}
	return out
}

func nonIPHostname(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" || strings.EqualFold(host, "localhost") || net.ParseIP(host) != nil {
		return ""
	}
	return host
}

// httpBodyReadCap bounds how much of a 200 response body the content
// check reads before matching — a body that fills the cap without
// containing the expected string is inconclusive, not failed.
const httpBodyReadCap = 1 << 20

// probeHTTPContent ports http-content-check: GET must return 200 and
// a body containing the expected string (live check: prometheus
// /-/healthy answers "Prometheus Server is Healthy.", expected
// substring "Healthy", or VictoriaMetrics /health answers "OK").
func noRedirectHTTPClient(base *http.Client) *http.Client {
	if base == nil {
		return &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	cloned := *base
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cloned
}

func redactTargetURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "<invalid-url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func parseClusterServiceHost(rawURL string) (svcName, ns string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", "", false
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if host == "" {
		return "", "", false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", "", false
	}
	parts := strings.Split(host, ".")
	if len(parts) >= 3 && parts[2] == "svc" {
		if parts[0] == "" || parts[1] == "" {
			return "", "", false
		}
		return parts[0], parts[1], true
	}
	if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		return parts[0], parts[1], true
	}
	return "", "", false
}

func runHTTPContentCheck(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	d := sc.Deps
	ctx, cancel := context.WithTimeout(ctx, d.Cfg.Timeouts.Check)
	defer cancel()
	targetURL := d.Cfg.HTTPContent.URL
	expected := d.Cfg.HTTPContent.Expected
	if d.Cfg.HTTPContent.AutoDetect && !d.Cfg.HTTPContent.URLExplicit {
		target, _ := d.ObsTarget(ctx)
		if target.HealthURL != "" {
			targetURL = target.HealthURL
		}
		if !d.Cfg.HTTPContent.ExpectedExplicit && target.ExpectedBody != "" {
			expected = target.ExpectedBody
		}
	}
	safeURL := redactTargetURL(targetURL)
	if svcName, ns, ok := parseClusterServiceHost(targetURL); ok && d.CS != nil {
		svcs, err := d.AllServices(ctx)
		if err != nil {
			return probefw.Result{Infra: fmt.Errorf("list services to verify %s/%s: %w", ns, svcName, err)}
		}
		for i := range svcs {
			svc := &svcs[i]
			if svc.Namespace == ns && svc.Name == svcName && svc.Spec.Type == corev1.ServiceTypeExternalName {
				return probefw.Result{Why: fmt.Sprintf("GET %s: refusing ExternalName service %s/%s", safeURL, ns, svcName)}
			}
		}
	}
	res, err := httpx.Get(ctx, noRedirectHTTPClient(d.HTTPClient), targetURL, 0, func(resp *http.Response) (probefw.Result, error) {
		if resp.StatusCode != http.StatusOK {
			return probefw.Result{Why: fmt.Sprintf("GET %s: status %d, want 200",
				safeURL, resp.StatusCode)}, nil
		}
		body, truncated, err := httpx.ReadBounded(resp.Body, httpBodyReadCap)
		if err != nil {
			return probefw.Result{Why: fmt.Sprintf("read body: %v", err)}, nil
		}
		if !strings.Contains(string(body), expected) {
			// The read is capped: a miss on a truncated body is
			// inconclusive, not a clean FAIL — the expected string may
			// sit past the byte cap, and reading further is not an
			// option. Report infra so a huge healthy body never reads
			// as a false content failure.
			if truncated {
				return probefw.Result{Infra: fmt.Errorf(
					"body truncated at cap (%d bytes), match inconclusive",
					httpBodyReadCap)}, nil
			}
			return probefw.Result{Why: fmt.Sprintf("body missing %q", expected)}, nil
		}
		return probefw.Result{Pass: true}, nil
	})
	if err != nil {
		return probefw.Result{Why: fmt.Sprintf("GET %s: %v", safeURL, httpx.StripURLError(err))}
	}
	return res
}

// probePodRestarts ports pod-restarts-check: FAIL when any container
// status — app, init or ephemeral — in the target namespace has
// RestartCount over the limit (live check: kube-system, 10) AND the
// restarts are still live signal (pinned-volume-guard): a container that crossed
// the threshold weeks ago and has been stable since must not hold the
// check red forever — RestartCount is monotonic, so the raw count
// alone can never recover.
func (p *podRestartsCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	pods, err := sc.Deps.PodsIn(ctx, p.cfg.Namespace)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list pods in %s: %w",
			p.cfg.Namespace, err)}
	}
	now := sc.Now
	var offenders []string
	for i := range pods {
		pod := pods[i]
		for _, statuses := range [][]corev1.ContainerStatus{
			pod.Status.InitContainerStatuses,
			pod.Status.ContainerStatuses,
			pod.Status.EphemeralContainerStatuses,
		} {
			for j := range statuses {
				s := &statuses[j]
				if s.RestartCount > p.cfg.MaxRestarts &&
					restartRecentlyActive(s, now) {
					offenders = append(offenders,
						fmt.Sprintf("%s/%s=%d", pod.Name, s.Name, s.RestartCount))
				}
			}
		}
	}
	return probefw.WhyFold(probefw.Section("restarts>%d: %s",
		offenders, p.cfg.MaxRestarts))
}

// podRestartRecentWindow bounds how far back the last termination may
// sit before an over-threshold RestartCount reads as historical rather
// than live (pinned-volume-guard).
const podRestartRecentWindow = 24 * time.Hour

// restartRecentlyActive reports whether an over-threshold restart
// count still represents an ACTIVE failure: the last termination
// finished inside podRestartRecentWindow, or the container is
// currently Waiting (CrashLoopBackOff and friends — the kubelet only
// reports Waiting while the restart loop is live). A container that
// crossed the threshold and has run clean since reports neither and
// is ignored.
func restartRecentlyActive(s *corev1.ContainerStatus, now time.Time) bool {
	if t := s.LastTerminationState.Terminated; t != nil &&
		!t.FinishedAt.IsZero() &&
		now.Sub(t.FinishedAt.Time) < podRestartRecentWindow {
		return true
	}
	return s.State.Waiting != nil
}

// probePodStatus ports pod-status-check: pods younger than
// SKIP_DURATION are ignored (fresh pods legitimately sit Pending while
// images pull); any older pod whose Phase is not Running or Succeeded
// is a FAIL (Failed/Unknown/stuck Pending).
func (p *podStatusCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	pods, err := sc.Deps.PodsIn(ctx, p.cfg.Namespace)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list pods in %s: %w",
			p.cfg.Namespace, err)}
	}
	var bad []string
	for i := range pods {
		pod := pods[i]
		if age, ok := k8sevents.AgeSince(pod.CreationTimestamp.Time, sc.Now); !ok || age < p.cfg.SkipDuration {
			continue // too young — still allowed to be Pending
		}
		if pod.Status.Phase != corev1.PodRunning &&
			pod.Status.Phase != corev1.PodSucceeded {
			bad = append(bad, fmt.Sprintf("%s=%s", pod.Name, pod.Status.Phase))
		}
	}
	return probefw.WhyFold(probefw.Section("non-Running pods in %s: %s",
		bad, p.cfg.Namespace))
}

// probeResourceQuota ports resource-quota-check: FAIL when any quota
// resource's used/hard ratio exceeds the threshold (live check:
// THRESHOLD=0.9 — strictly greater, so exactly-at-threshold passes).
// A resource absent from Status.Used counts as 0.
func (p *resourceQuotaCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	quotas, err := sc.Deps.AllResourceQuotas(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list resourcequotas: %w", err)}
	}
	var over []string
	for i := range quotas {
		q := &quotas[i]
		for name, hard := range q.Status.Hard {
			used, ok := q.Status.Used[name]
			if !ok {
				continue // no usage recorded — 0/hard is a pass
			}
			// hard=0 + used>0 divides to +Inf -> over; 0/0 is NaN
			// which compares false -> pass. Only `>` fails: exactly
			// at threshold is still a pass.
			ratio := used.AsApproximateFloat64() / hard.AsApproximateFloat64()
			if ratio > p.cfg.Threshold {
				over = append(over, fmt.Sprintf("%s/%s %s=%s/%s",
					q.Namespace, q.Name, name, used.String(), hard.String()))
			}
		}
	}
	slices.Sort(over)
	return probefw.WhyFold(probefw.Section("quota used/hard>%.2g: %s",
		over, p.cfg.Threshold))
}
