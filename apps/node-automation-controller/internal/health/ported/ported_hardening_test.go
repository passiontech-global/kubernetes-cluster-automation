package ported

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
)

func TestHTTPContentCheckDisablesRedirectsRejectsExternalNameAndRedactsURL(t *testing.T) {
	t.Run("disables HTTP redirects", func(t *testing.T) {
		var hitTarget atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hitTarget.Add(1)
			_, _ = fmt.Fprint(w, "Healthy")
		}))
		t.Cleanup(target.Close)

		redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		t.Cleanup(redir.Close)

		p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
		p.Cfg.HTTPContent.URL = redir.URL
		p.Cfg.HTTPContent.URLExplicit = true
		p.HTTPClient = redir.Client()

		res := probetest.Drive(t, t.Context(), p, NewHTTPContentCheck(p))
		if res.Pass {
			t.Fatal("expected 302 redirect to fail without being followed")
		}
		if hitTarget.Load() != 0 {
			t.Fatalf("redirect target was contacted %d times, want 0", hitTarget.Load())
		}
	})

	t.Run("rejects ServiceTypeExternalName", func(t *testing.T) {
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "monitoring", Name: "prom-ext"},
			Spec: corev1.ServiceSpec{
				Type:         corev1.ServiceTypeExternalName,
				ExternalName: "169.254.169.254",
			},
		}
		p := probetest.NewDeps(fake.NewSimpleClientset(svc), probetest.OpDyn())
		p.Cfg.HTTPContent.URL = "http://prom-ext.monitoring.svc.cluster.local:9090/-/healthy"
		p.Cfg.HTTPContent.URLExplicit = true

		res := probetest.Drive(t, t.Context(), p, NewHTTPContentCheck(p))
		if res.Pass || !strings.Contains(res.Why, "ExternalName") {
			t.Fatalf("expected ExternalName refusal, got %+v", res)
		}
	})

	t.Run("redacts userinfo and query tokens from failure output", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		t.Cleanup(srv.Close)

		secretURL := strings.Replace(srv.URL, "http://", "http://alice:supersecretpass@", 1) + "/-/healthy?token=topsecrettoken"
		p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
		p.Cfg.HTTPContent.URL = secretURL
		p.Cfg.HTTPContent.URLExplicit = true
		p.HTTPClient = srv.Client()

		res := probetest.Drive(t, t.Context(), p, NewHTTPContentCheck(p))
		if res.Pass {
			t.Fatal("expected failure on 401")
		}
		if strings.Contains(res.Why, "supersecretpass") || strings.Contains(res.Why, "topsecrettoken") || strings.Contains(res.Why, "alice") {
			t.Fatalf("targetURL credentials/query leaked in Why: %q", res.Why)
		}
	})

	t.Run("rejects 2-label svc.ns ExternalName and fails closed on AllServices error", func(t *testing.T) {
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "monitoring", Name: "prom-ext"},
			Spec: corev1.ServiceSpec{
				Type:         corev1.ServiceTypeExternalName,
				ExternalName: "169.254.169.254",
			},
		}
		p := probetest.NewDeps(fake.NewSimpleClientset(svc), probetest.OpDyn())
		p.Cfg.HTTPContent.URL = "http://prom-ext.monitoring:9090/-/healthy"
		p.Cfg.HTTPContent.URLExplicit = true

		res := probetest.Drive(t, t.Context(), p, NewHTTPContentCheck(p))
		if res.Pass || !strings.Contains(res.Why, "ExternalName") {
			t.Fatalf("expected ExternalName refusal for 2-label svc.ns, got %+v", res)
		}

		csErr := fake.NewSimpleClientset()
		csErr.PrependReactor("list", "services", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver unavailable")
		})
		pErr := probetest.NewDeps(csErr, probetest.OpDyn())
		pErr.Cfg.HTTPContent.URL = "http://prom-ext.monitoring.svc.cluster.local:9090/-/healthy"
		pErr.Cfg.HTTPContent.URLExplicit = true

		resErr := probetest.Drive(t, t.Context(), pErr, NewHTTPContentCheck(pErr))
		if resErr.Infra == nil {
			t.Fatalf("expected Infra error when AllServices fails on cluster service host, got %+v", resErr)
		}
	})
}
