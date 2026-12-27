// imagepull_live_probe_test.go — unit tests for P06 opt-in live /v2/
// registry probe (SSRF guard, Bearer token exchange, 30m sha256 dedup,
// credential-safe errors) and passiontech.dev/refresher-cronjob Job trigger.
package gitops

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func httpResp(status int, body string, headers ...string) *http.Response {
	h := make(http.Header)
	for i := 0; i+1 < len(headers); i += 2 {
		h.Set(headers[i], headers[i+1])
	}
	return &http.Response{
		StatusCode: status,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestImagePullLiveProbeOptInAndSSRFGuard(t *testing.T) {
	t.Cleanup(func() { imagePullSecretUnhealthyGauge.Reset() })

	t.Run("opt-in default false makes zero outbound requests", func(t *testing.T) {
		var calls atomic.Int32
		cs := fake.NewSimpleClientset(
			pullPod("apps", "web-1", "regcred"),
			dockerSecret("apps", "regcred", `{"auths":{"registry.example.com":{"auth":"dXNlcjpwYXNz"}}}`),
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.LookupHost = func(context.Context, string) ([]string, error) {
			return []string{"93.184.216.34"}, nil
		}
		p.HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return httpResp(http.StatusUnauthorized, ""), nil
		})}

		res := probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
		if !res.Pass {
			t.Fatalf("expected PASS with live probe default false, got %+v", res)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 HTTP calls when live probe disabled, got %d", calls.Load())
		}
	})

	t.Run("SSRF rejects loopback, metadata 169.254.169.254, RFC1918, localhost, and DNS private IP", func(t *testing.T) {
		t.Setenv(envImagePullLiveProbeEnabled, "true")

		var calls atomic.Int32
		blockedTargets := []string{
			"127.0.0.1:5000",
			"169.254.169.254",
			"10.0.0.5:5000",
			"192.168.1.10",
			"localhost:5000",
			"internal-dns.example.com",
		}
		for _, target := range blockedTargets {
			cs := fake.NewSimpleClientset(
				pullPod("apps", "web-1", "regcred"),
				dockerSecret("apps", "regcred", `{"auths":{"`+target+`":{"auth":"dXNlcjpwYXNz"}}}`),
			)
			p := probetest.NewDeps(cs, probetest.OpDyn())
			p.LookupHost = func(_ context.Context, host string) ([]string, error) {
				if host == "internal-dns.example.com" {
					return []string{"169.254.169.254"}, nil
				}
				return []string{"93.184.216.34"}, nil
			}
			p.HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls.Add(1)
				return httpResp(http.StatusOK, ""), nil
			})}

			res := probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
			if !res.Pass {
				t.Fatalf("SSRF-blocked target %q should not emit auth failure: %+v", target, res)
			}
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 HTTP calls for SSRF-blocked targets, got %d", calls.Load())
		}
	})

	t.Run("SSRF rejects private Bearer WWW-Authenticate realm", func(t *testing.T) {
		t.Setenv(envImagePullLiveProbeEnabled, "true")

		var realmCalls atomic.Int32
		cs := fake.NewSimpleClientset(
			pullPod("apps", "web-1", "regcred"),
			dockerSecret("apps", "regcred", `{"auths":{"registry.example.com":{"auth":"dXNlcjpwYXNz"}}}`),
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.LookupHost = func(context.Context, string) ([]string, error) {
			return []string{"93.184.216.34"}, nil
		}
		p.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "169.254.169.254" {
				realmCalls.Add(1)
				return httpResp(http.StatusOK, `{"token":"stolen"}`), nil
			}
			return httpResp(http.StatusUnauthorized, "",
				"WWW-Authenticate", `Bearer realm="http://169.254.169.254/latest/meta-data/",service="evil"`), nil
		})}

		res := probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
		if !res.Pass || realmCalls.Load() != 0 {
			t.Fatalf("private Bearer realm must be blocked by SSRF guard (realmCalls=%d, res=%+v)", realmCalls.Load(), res)
		}
	})

	t.Run("allowlist permits explicit private host", func(t *testing.T) {
		t.Setenv(envImagePullLiveProbeEnabled, "true")

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v2/" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		u, _ := url.Parse(srv.URL)
		t.Setenv(envImagePullProbeAllowPrivateHosts, u.Host)

		cs := fake.NewSimpleClientset(
			pullPod("apps", "web-1", "regcred"),
			dockerSecret("apps", "regcred", `{"auths":{"`+u.Host+`":{"auth":"dXNlcjpwYXNz"}}}`),
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.HTTPClient = srv.Client()

		res := probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
		if res.Pass {
			t.Fatal("expected FAIL on allowlisted private registry returning 401")
		}
		m := probetest.FindMetric(t, "node_automation_imagepull_secret_unhealthy",
			map[string]string{"namespace": "apps", "secret": "regcred", "reason": "live_auth_401"})
		if m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected live_auth_401 metric for allowlisted private host, got %v", m)
		}
	})

	t.Run("allowlist permits explicit http:// private registry", func(t *testing.T) {
		t.Setenv(envImagePullLiveProbeEnabled, "true")

		var gotScheme string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotScheme = "http"
			if r.URL.Path == "/v2/" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		u, _ := url.Parse(srv.URL)
		t.Setenv(envImagePullProbeAllowPrivateHosts, u.Host)

		cs := fake.NewSimpleClientset(
			pullPod("apps", "web-1", "regcred-http"),
			dockerSecret("apps", "regcred-http", `{"auths":{"http://`+u.Host+`":{"auth":"dXNlcjpwYXNz"}}}`),
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.HTTPClient = srv.Client()

		res := probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
		if res.Pass || gotScheme != "http" {
			t.Fatalf("expected explicit http:// private registry probe to fail with 401, got res=%+v scheme=%q", res, gotScheme)
		}
		m := probetest.FindMetric(t, "node_automation_imagepull_secret_unhealthy",
			map[string]string{"namespace": "apps", "secret": "regcred-http", "reason": "live_auth_401"})
		if m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected live_auth_401 metric for explicit http:// registry, got %v", m)
		}
	})

	t.Run("SSRF dial guard blocks private IP even when HTTPClient != nil with *http.Transport", func(t *testing.T) {
		t.Setenv(envImagePullProbeAllowPrivateHosts, "")
		var hits atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		u, _ := url.Parse(srv.URL)
		p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
		p.HTTPClient = srv.Client()
		chk := &imagePullSecretAuditorCheck{Deps: p}
		hc := chk.probeHTTPClient(u, true)
		req, reqErr := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		resp, err := hc.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if err == nil || hits.Load() != 0 {
			t.Fatalf("expected SSRF dial rejection with non-nil *http.Transport client, got err=%v hits=%d", err, hits.Load())
		}
		if !errors.Is(err, errSSRFBlocked) {
			t.Fatalf("expected dial-time SSRF rejection to wrap errSSRFBlocked, got %v", err)
		}
	})

	t.Run("DNS hostname resolving to allowlisted CIDR succeeds while non-allowlisted private IP is blocked with errSSRFBlocked", func(t *testing.T) {
		t.Setenv(envImagePullLiveProbeEnabled, "true")

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v2/" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		_, port, _ := net.SplitHostPort(u.Host)

		// Fake UDP DNS server responding with 127.0.0.1 for allowlisted CIDR test
		// and 192.168.1.10 for non-allowlisted test.
		var resolveIP atomic.Value
		resolveIP.Store([4]byte{127, 0, 0, 1})
		var lc net.ListenConfig
		pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket: %v", err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			buf := make([]byte, 512)
			for {
				n, addr, rerr := pc.ReadFrom(buf)
				if rerr != nil {
					return
				}
				q := buf[:n]
				pos := 12
				for pos < len(q) && q[pos] != 0 {
					pos += 1 + int(q[pos])
				}
				if pos+5 <= len(q) {
					pos += 5
				}
				ip4 := resolveIP.Load().([4]byte)
				resp := make([]byte, 0, len(q)+16)
				resp = append(resp, q[0], q[1], 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, q[12:pos]...)
				resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04)
				resp = append(resp, ip4[:]...)
				_, _ = pc.WriteTo(resp, addr)
			}
		}()
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "udp", pc.LocalAddr().String())
			},
		}

		// Clone srv.Client() transport with InsecureSkipVerify for the hostname URL.
		baseTr := srv.Client().Transport.(*http.Transport).Clone()
		baseTr.TLSClientConfig.InsecureSkipVerify = true
		testClient := &http.Client{Transport: baseTr}

		// 1. DNS hostname resolving into allowlisted 127.0.0.0/8 CIDR succeeds end-to-end.
		t.Setenv(envImagePullProbeAllowPrivateHosts, "127.0.0.0/8")
		cs := fake.NewSimpleClientset(
			pullPod("apps", "web-1", "regcred"),
			dockerSecret("apps", "regcred", `{"auths":{"harbor.internal:`+port+`":{"auth":"dXNlcjpwYXNz"}}}`),
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.HTTPClient = testClient
		p.LookupHost = func(context.Context, string) ([]string, error) {
			return []string{"127.0.0.1"}, nil
		}
		inner, chk := newImagePullSecretAuditorCheckForTest(p)
		inner.dialResolver = resolver
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected FAIL (live_auth_401) from allowlisted CIDR DNS registry")
		}
		if m := probetest.FindMetric(t, "node_automation_imagepull_secret_unhealthy",
			map[string]string{"namespace": "apps", "secret": "regcred", "reason": "live_auth_401"}); m == nil {
			t.Fatalf("expected live_auth_401 metric for CIDR-allowlisted DNS host, got res=%+v", res)
		}

		// 2. DNS hostname resolving to non-allowlisted private IP (192.168.1.10) is rejected at dial time with errSSRFBlocked.
		resolveIP.Store([4]byte{192, 168, 1, 10})
		req, reqErr := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://blocked.internal:"+port+"/v2/", nil)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		resp, dialErr := inner.probeHTTPClient(req.URL, true).Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(dialErr, errSSRFBlocked) {
			t.Fatalf("expected errSSRFBlocked when DNS resolves to non-allowlisted private IP, got %v", dialErr)
		}

		// 3. Trailing-dot localhost is rejected by validateProbeURL.
		if _, _, verr := inner.validateProbeURL(t.Context(), "https://localhost.:5000/v2/", false, true); !errors.Is(verr, errSSRFBlocked) {
			t.Fatalf("expected trailing-dot localhost rejected with errSSRFBlocked, got %v", verr)
		}
	})
}

func TestImagePullLiveProbeBearerFlowAndCooldownDedup(t *testing.T) {
	t.Cleanup(func() { imagePullSecretUnhealthyGauge.Reset() })
	t.Setenv(envImagePullLiveProbeEnabled, "true")

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	t.Run("Bearer token exchange detects 401 and passes on valid token", func(t *testing.T) {
		var tokenStatus atomic.Int32
		tokenStatus.Store(http.StatusUnauthorized)
		var v2Calls atomic.Int32
		var tokenCalls atomic.Int32

		cs := fake.NewSimpleClientset(
			pullPod("apps", "web-1", "regcred"),
			dockerSecret("apps", "regcred", `{"auths":{"registry.example.com":{"auth":"`+base64.StdEncoding.EncodeToString([]byte("robot:secret-pass"))+`"}}}`),
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Now = func() time.Time { return now }
		p.LookupHost = func(context.Context, string) ([]string, error) {
			return []string{"93.184.216.34"}, nil
		}
		p.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.String() {
			case "https://registry.example.com/v2/":
				v2Calls.Add(1)
				if r.Header.Get("Authorization") == "Bearer valid-jwt-token" {
					return httpResp(http.StatusOK, "{}"), nil
				}
				return httpResp(http.StatusUnauthorized, "",
					"WWW-Authenticate", `Bearer realm="https://auth.example.com/token",service="registry.example.com"`), nil
			default:
				if strings.HasPrefix(r.URL.String(), "https://auth.example.com/token") {
					tokenCalls.Add(1)
					if st := int(tokenStatus.Load()); st != http.StatusOK {
						return httpResp(st, `{"errors":[{"code":"UNAUTHORIZED"}]}`), nil
					}
					return httpResp(http.StatusOK, `{"token":"valid-jwt-token"}`), nil
				}
				return httpResp(http.StatusNotFound, ""), nil
			}
		})}

		inner, chk := newImagePullSecretAuditorCheckForTest(p)
		// Run cycle 1 -> probes and detects 401 from Bearer token endpoint.
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if res1.Pass {
			t.Fatal("expected FAIL on Bearer 401")
		}
		if m := probetest.FindMetric(t, "node_automation_imagepull_secret_unhealthy",
			map[string]string{"namespace": "apps", "secret": "regcred", "reason": "live_auth_401"}); m == nil {
			t.Fatal("expected live_auth_401 gauge")
		}
		firstV2, firstTok := v2Calls.Load(), tokenCalls.Load()
		if firstV2 != 1 || firstTok != 1 {
			t.Fatalf("expected 1 v2 + 1 token call on sweep 1, got v2=%d tok=%d", firstV2, firstTok)
		}

		// Flip token endpoint to 200 and advance 10m (<30m cooldown), skipping HeavyCadence
		// by driving Cycles=1 for deterministic cooldown testing.
		tokenStatus.Store(http.StatusOK)
		inner.cadence.Cycles = 1
		now = now.Add(10 * time.Minute)
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if res2.Pass {
			t.Fatal("expected cached live_auth_401 inside 30m cooldown")
		}
		if v2Calls.Load() != 1 || tokenCalls.Load() != 1 {
			t.Fatalf("expected 30m cooldown dedup to skip HTTP calls, got v2=%d tok=%d", v2Calls.Load(), tokenCalls.Load())
		}

		// Rotate secret (sha256(authEntry) changes) inside 30m -> immediately probes again and passes!
		sec, _ := cs.CoreV1().Secrets("apps").Get(t.Context(), "regcred", metav1.GetOptions{})
		sec.Data[corev1.DockerConfigJsonKey] = []byte(`{"auths":{"registry.example.com":{"auth":"` + base64.StdEncoding.EncodeToString([]byte("robot:rotated-pass")) + `"}}}`)
		sec.ResourceVersion = "2"
		_, _ = cs.CoreV1().Secrets("apps").Update(t.Context(), sec, metav1.UpdateOptions{})
		now = now.Add(time.Minute)
		res3 := probetest.Drive(t, t.Context(), p, chk)
		if !res3.Pass {
			t.Fatalf("expected PASS after secret rotation + Bearer 200 OK, got %+v", res3)
		}
		if v2Calls.Load() < 3 || tokenCalls.Load() != 2 {
			t.Fatalf("expected re-probe after authEntry hash change, got v2=%d tok=%d", v2Calls.Load(), tokenCalls.Load())
		}
	})

	t.Run("strips URL errors so credentials never leak", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			pullPod("apps", "web-1", "regcred"),
			dockerSecret("apps", "regcred", `{"auths":{"registry.example.com":{"auth":"dXNlcjpzdXBlcnNlY3JldA=="}}}`),
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.LookupHost = func(context.Context, string) ([]string, error) {
			return []string{"93.184.216.34"}, nil
		}
		p.HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, &url.Error{
				Op:  "Get",
				URL: "https://user:supersecret@registry.example.com/v2/",
				Err: errors.New("dial tcp: connection refused"),
			}
		})}
		res := probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
		if !res.Pass || strings.Contains(res.Why, "supersecret") {
			t.Fatalf("transport error must not fail audit or leak creds: %+v", res)
		}
	})
}

func TestImagePullRefresherCronJobTrigger(t *testing.T) {
	t.Cleanup(func() {
		imagePullSecretUnhealthyGauge.Reset()
		imagePullRefresherTriggersTotal.Reset()
	})

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	makeCronJob := func(ns, name string, selfHealDisabled bool) *batchv1.CronJob {
		cj := &batchv1.CronJob{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: ns,
				Name:      name,
				UID:       "cj-uid-1",
			},
			Spec: batchv1.CronJobSpec{
				JobTemplate: batchv1.JobTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{
						Labels: map[string]string{"app": "ecr-refresher"},
					},
					Spec: batchv1.JobSpec{
						Template: corev1.PodTemplateSpec{
							Spec: corev1.PodSpec{
								RestartPolicy: corev1.RestartPolicyOnFailure,
								Containers:    []corev1.Container{{Name: "refresh", Image: "alpine:3.20"}},
							},
						},
					},
				},
			},
		}
		if selfHealDisabled {
			cj.Annotations = map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled}
		}
		return cj
	}

	t.Run("triggers one-shot Job on expired JWT and enforces 30m cooldown", func(t *testing.T) {
		sec := dockerSecret("apps", "regcred", dockerDocWithAuth(jwtFor(now.Add(-time.Hour))))
		sec.Annotations = map[string]string{
			kube.AnnoImagePullRefresherCronJob: "ops/ecr-token-refresh",
		}
		cj := makeCronJob("ops", "ecr-token-refresh", false)
		cj.Annotations = map[string]string{annoAllowRefresherTrigger: "true"}
		cs := fake.NewSimpleClientset(pullPod("apps", "web-1", "regcred"), sec, cj)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Policy = heal.NewPolicy()
		p.Now = func() time.Time { return now }

		inner, chk := newImagePullSecretAuditorCheckForTest(p)
		inner.cadence.Cycles = 1

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected FAIL for expired JWT")
		}
		jobs1, err := cs.BatchV1().Jobs("ops").List(t.Context(), metav1.ListOptions{})
		if err != nil || len(jobs1.Items) != 1 {
			t.Fatalf("expected 1 refresher Job created, got %d (err=%v)", len(jobs1.Items), err)
		}
		if jobs1.Items[0].Annotations["cronjob.kubernetes.io/instantiate"] != "manual" {
			t.Fatalf("expected manual instantiate annotation, got %v", jobs1.Items[0].Annotations)
		}
		if m := probetest.FindMetric(t, "node_automation_imagepull_refresher_triggers_total",
			map[string]string{"namespace": "ops", "cronjob": "ecr-token-refresh"}); m == nil || m.GetCounter().GetValue() != 1 {
			t.Fatalf("expected refresher counter=1, got %v", m)
		}

		// Second sweep at +10m (<30m cooldown) -> rate-limited, still 1 Job.
		now = now.Add(10 * time.Minute)
		_ = probetest.Drive(t, t.Context(), p, chk)
		jobs2, _ := cs.BatchV1().Jobs("ops").List(t.Context(), metav1.ListOptions{})
		if len(jobs2.Items) != 1 {
			t.Fatalf("expected 30m rate limit to keep 1 Job, got %d", len(jobs2.Items))
		}

		// Third sweep at +31m (>30m cooldown) -> triggers second Job.
		now = now.Add(21 * time.Minute)
		_ = probetest.Drive(t, t.Context(), p, chk)
		jobs3, _ := cs.BatchV1().Jobs("ops").List(t.Context(), metav1.ListOptions{})
		if len(jobs3.Items) != 2 {
			t.Fatalf("expected 2 Jobs after 30m cooldown elapsed, got %d", len(jobs3.Items))
		}
	})

	t.Run("dry-run suppresses refresher Job creation", func(t *testing.T) {
		sec := dockerSecret("apps", "web-cred", dockerDocWithAuth(jwtFor(now.Add(24*time.Hour))))
		sec.Annotations = map[string]string{
			kube.AnnoImagePullRefresherCronJob: "ops/ecr-token-refresh",
		}
		cj := makeCronJob("ops", "ecr-token-refresh", false)
		cj.Annotations = map[string]string{annoAllowRefresherTrigger: "true"}
		cs := fake.NewSimpleClientset(pullPod("apps", "web-1", "web-cred"), sec, cj)
		pol := heal.NewPolicy()
		pol.ConfigureDryRun(true, nil)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Policy = pol
		p.Now = func() time.Time { return now }

		_ = probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
		jobs, _ := cs.BatchV1().Jobs("ops").List(t.Context(), metav1.ListOptions{})
		if len(jobs.Items) != 0 {
			t.Fatalf("dry-run must suppress refresher Job creation, got %d", len(jobs.Items))
		}
	})

	t.Run("live_auth_403 also triggers refresher CronJob when annotated", func(t *testing.T) {
		t.Setenv(envImagePullLiveProbeEnabled, "true")
		sec := dockerSecret("apps", "opaque-cred", `{"auths":{"registry.example.com":{"auth":"dXNlcjpwYXNz"}}}`)
		sec.Annotations = map[string]string{
			kube.AnnoImagePullRefresherCronJob: "ops/ecr-token-refresh",
		}
		cj := makeCronJob("ops", "ecr-token-refresh", false)
		cj.Annotations = map[string]string{annoAllowRefresherTrigger: "true"}
		cs := fake.NewSimpleClientset(pullPod("apps", "web-1", "opaque-cred"), sec, cj)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Policy = heal.NewPolicy()
		p.Now = func() time.Time { return now }
		p.LookupHost = func(context.Context, string) ([]string, error) {
			return []string{"93.184.216.34"}, nil
		}
		p.HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return httpResp(http.StatusForbidden, ""), nil
		})}

		res := probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
		if res.Pass {
			t.Fatal("expected FAIL on live_auth_403")
		}
		jobs, _ := cs.BatchV1().Jobs("ops").List(t.Context(), metav1.ListOptions{})
		if len(jobs.Items) != 1 {
			t.Fatalf("expected 1 refresher Job created on live_auth_403, got %d", len(jobs.Items))
		}
	})

	t.Run("rejects cross-namespace refresher CronJob without opt-in annotation and allows same-namespace", func(t *testing.T) {
		secCross := dockerSecret("apps", "cross-cred", dockerDocWithAuth(jwtFor(now.Add(-time.Hour))))
		secCross.Annotations = map[string]string{
			kube.AnnoImagePullRefresherCronJob: "kube-system/admin-cron",
		}
		cjCross := makeCronJob("kube-system", "admin-cron", false)

		secSame := dockerSecret("apps", "same-cred", dockerDocWithAuth(jwtFor(now.Add(-time.Hour))))
		secSame.Annotations = map[string]string{
			kube.AnnoImagePullRefresherCronJob: "apps/local-refresh",
		}
		cjSame := makeCronJob("apps", "local-refresh", false)

		cs := fake.NewSimpleClientset(
			pullPod("apps", "web-1", "cross-cred"),
			pullPod("apps", "web-2", "same-cred"),
			secCross, cjCross, secSame, cjSame,
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Policy = heal.NewPolicy()
		p.Now = func() time.Time { return now }

		res := probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
		if res.Pass {
			t.Fatal("expected FAIL for expired JWT")
		}
		crossJobs, _ := cs.BatchV1().Jobs("kube-system").List(t.Context(), metav1.ListOptions{})
		if len(crossJobs.Items) != 0 {
			t.Fatalf("expected 0 Jobs in kube-system without opt-in annotation, got %d", len(crossJobs.Items))
		}
		sameJobs, _ := cs.BatchV1().Jobs("apps").List(t.Context(), metav1.ListOptions{})
		if len(sameJobs.Items) != 1 {
			t.Fatalf("expected 1 Job for same-namespace CronJob without opt-in annotation, got %d", len(sameJobs.Items))
		}
	})

	_ = probefw.HeavyScanCycles
}

func TestImagePullLiveProbeRound2SecurityAndRefresherGuards(t *testing.T) {
	t.Cleanup(func() { imagePullSecretUnhealthyGauge.Reset() })
	t.Setenv(envImagePullLiveProbeEnabled, "true")
	now := time.Date(2026, 12, 27, 16, 0, 0, 0, time.UTC)

	t.Run("parseProbeRegistryHost strips query and fragment and validateProbeURL rejects userinfo/query/fragment", func(t *testing.T) {
		if h, _ := parseProbeRegistryHost("registry.internal:5000?admin=1"); h != "registry.internal:5000" {
			t.Fatalf("query host = %q, want registry.internal:5000", h)
		}
		if h, _ := parseProbeRegistryHost("registry.internal:5000#frag"); h != "registry.internal:5000" {
			t.Fatalf("fragment host = %q, want registry.internal:5000", h)
		}
		p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
		p.LookupHost = func(context.Context, string) ([]string, error) { return []string{"93.184.216.34"}, nil }
		inner, _ := newImagePullSecretAuditorCheckForTest(p)
		for _, bad := range []string{
			"https://user:pass@registry.example.com/v2/",
			"https://registry.example.com/v2/?admin=1",
			"https://registry.example.com/v2/#frag",
		} {
			if _, _, err := inner.validateProbeURL(t.Context(), bad, false, true); !errors.Is(err, errSSRFBlocked) {
				t.Fatalf("validateProbeURL(%q) = %v, want errSSRFBlocked", bad, err)
			}
		}
		if _, _, err := inner.validateProbeURL(t.Context(), "https://user:pass@auth.example.com/token", true, false); !errors.Is(err, errSSRFBlocked) {
			t.Fatalf("validateProbeURL realm userinfo = %v, want errSSRFBlocked", err)
		}
	})

	t.Run("rejects mixed public+private DNS and unallowlisted private realm pivot", func(t *testing.T) {
		t.Setenv(envImagePullProbeAllowPrivateHosts, "10.0.0.0/8")
		p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
		p.LookupHost = func(_ context.Context, host string) ([]string, error) {
			switch host {
			case "mixed.attacker.com":
				return []string{"93.184.216.34", "10.0.0.5"}, nil
			case "priv.attacker.com":
				return []string{"10.0.0.5"}, nil
			case "internal.attacker.com":
				return []string{"10.0.0.6"}, nil
			default:
				return []string{"93.184.216.34"}, nil
			}
		}
		var realmHits atomic.Int32
		p.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "priv.attacker.com" {
				return httpResp(http.StatusUnauthorized, "",
					"WWW-Authenticate", `Bearer realm="https://internal.attacker.com/secret?x=1"`), nil
			}
			realmHits.Add(1)
			return httpResp(http.StatusOK, `{"token":"ok"}`), nil
		})}
		inner, _ := newImagePullSecretAuditorCheckForTest(p)
		if _, _, err := inner.validateProbeURL(t.Context(), "https://mixed.attacker.com/v2/", false, true); !errors.Is(err, errSSRFBlocked) {
			t.Fatalf("mixed public+private DNS must fail closed with errSSRFBlocked, got %v", err)
		}
		if _, err := inner.probeSingleRegistryV2(t.Context(), "priv.attacker.com", false, dockerAuthEntry{Username: "u", Password: "p"}); !errors.Is(err, errSSRFBlocked) {
			t.Fatalf("unallowlisted private realm hop must fail with errSSRFBlocked, got %v", err)
		}
		if realmHits.Load() != 0 {
			t.Fatalf("realm pivot must not dial internal.attacker.com, got %d hits", realmHits.Load())
		}
	})

	t.Run("refresher CronJob cooldown keyed by CronJob and skips suspended/terminating/active ForbidConcurrent", func(t *testing.T) {
		pol := heal.NewPolicy()
		pol.ConfigureBudget(1, time.Hour)
		mkCJ := func(ns, name string, suspend bool) *batchv1.CronJob {
			cj := &batchv1.CronJob{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
				Spec: batchv1.CronJobSpec{
					JobTemplate: batchv1.JobTemplateSpec{
						Spec: batchv1.JobSpec{
							Template: corev1.PodTemplateSpec{
								Spec: corev1.PodSpec{
									Containers: []corev1.Container{{Name: "refresh", Image: "alpine"}},
								},
							},
						},
					},
				},
			}
			if suspend {
				cj.Spec.Suspend = &suspend
			}
			return cj
		}

		secA := dockerSecret("apps", "cred-a", dockerDocWithAuth(jwtFor(now.Add(-time.Hour))))
		secA.Annotations = map[string]string{kube.AnnoImagePullRefresherCronJob: "apps/shared-refresh"}
		secB := dockerSecret("apps", "cred-b", dockerDocWithAuth(jwtFor(now.Add(-time.Hour))))
		secB.Annotations = map[string]string{kube.AnnoImagePullRefresherCronJob: "apps/shared-refresh"}
		cjShared := mkCJ("apps", "shared-refresh", false)

		secSusp := dockerSecret("apps", "cred-susp", dockerDocWithAuth(jwtFor(now.Add(-time.Hour))))
		secSusp.Annotations = map[string]string{kube.AnnoImagePullRefresherCronJob: "apps/susp-refresh"}
		cjSusp := mkCJ("apps", "susp-refresh", true)

		secTerm := dockerSecret("apps", "cred-term", dockerDocWithAuth(jwtFor(now.Add(-time.Hour))))
		secTerm.Annotations = map[string]string{kube.AnnoImagePullRefresherCronJob: "apps/term-refresh"}
		cjTerm := mkCJ("apps", "term-refresh", false)
		ts := metav1.NewTime(now)
		cjTerm.DeletionTimestamp = &ts

		secForbid := dockerSecret("apps", "cred-forbid", dockerDocWithAuth(jwtFor(now.Add(-time.Hour))))
		secForbid.Annotations = map[string]string{kube.AnnoImagePullRefresherCronJob: "apps/forbid-refresh"}
		cjForbid := mkCJ("apps", "forbid-refresh", false)
		cjForbid.Spec.ConcurrencyPolicy = batchv1.ForbidConcurrent
		cjForbid.Status.Active = []corev1.ObjectReference{{Name: "running-job"}}

		cs := fake.NewSimpleClientset(
			pullPod("apps", "w-susp", "cred-susp"),
			pullPod("apps", "w-term", "cred-term"),
			pullPod("apps", "w-forbid", "cred-forbid"),
			pullPod("apps", "w-a", "cred-a"),
			pullPod("apps", "w-b", "cred-b"),
			secSusp, cjSusp, secTerm, cjTerm, secForbid, cjForbid, secA, secB, cjShared,
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Policy = pol
		p.Now = func() time.Time { return now }

		_ = probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
		jobs, _ := cs.BatchV1().Jobs("apps").List(t.Context(), metav1.ListOptions{})
		if len(jobs.Items) != 1 {
			t.Fatalf("expected exactly 1 refresher Job (suspended/terminating/forbid skipped & refunded, secA+secB deduped), got %d", len(jobs.Items))
		}
		if !strings.HasPrefix(jobs.Items[0].Name, "shared-refresh-") {
			t.Fatalf("unexpected refresher Job created: %s", jobs.Items[0].Name)
		}
	})
}
