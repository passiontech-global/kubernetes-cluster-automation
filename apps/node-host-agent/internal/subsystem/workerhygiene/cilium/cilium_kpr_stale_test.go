package cilium_test

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/cilium"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func kprStaleRun(t *testing.T, e *env, cycle *wdeps.CycleEnv) {
	t.Helper()
	wdepstest.Check[*cilium.CiliumKPRStaleCheck](e.H, wdeps.CheckCiliumKPRStale).Run(context.Background(), cycle)
}

func makeCriticalSlice(ns, svc, sliceName string, readyIPs, notReadyIPs []string) *discoveryv1.EndpointSlice {
	tTrue, tFalse := true, false
	var eps []discoveryv1.Endpoint
	for _, ip := range readyIPs {
		eps = append(eps, discoveryv1.Endpoint{
			Addresses:  []string{ip},
			Conditions: discoveryv1.EndpointConditions{Ready: &tTrue},
		})
	}
	for _, ip := range notReadyIPs {
		eps = append(eps, discoveryv1.Endpoint{
			Addresses:  []string{ip},
			Conditions: discoveryv1.EndpointConditions{Ready: &tFalse},
		})
	}
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:      sliceName,
			Namespace: ns,
			Labels:    map[string]string{"kubernetes.io/service-name": svc},
		},
		Endpoints: eps,
	}
}

func TestCiliumKPRStaleBackendDetectsCriticalServicesAndPrunesRecovery(t *testing.T) {
	t.Run("detects_cnpg_rw_cnpg_r_and_kubedns_via_census_without_restarts", func(t *testing.T) {
		e := lrpFixture(t,
			makeCriticalSlice("db", "pg-rw", "pg-rw-1", []string{"10.244.2.5"}, []string{"10.244.1.9"}),
			makeCriticalSlice("db", "pg-r", "pg-r-1", []string{"10.244.2.6"}, nil),
			makeCriticalSlice("kube-system", "kube-dns", "kube-dns-1", []string{"10.244.3.7"}, nil),
			makeCriticalSlice("apps", "web-frontend", "web-1", []string{"10.244.4.8"}, nil),
		)
		if err := os.WriteFile(e.CiliumRt, []byte(`{"kube-proxy-replacement":"true"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		census := kubeutil.NewClusterCensus(e.CS, nil)
		census.Start(ctx)
		e.H.Cfg.Census = census

		// pg-rw still points to old NotReady/removed backend 10.244.1.9!
		// pg-r still points to deleted IP 10.244.9.9!
		// kube-dns points to deleted IP 10.244.3.99!
		// web-frontend is non-critical and should NOT trigger even with stale IP.
		e.SvcBackendIPs = map[string][]string{
			"db/pg-rw":             {"10.244.1.9", "10.244.2.5"},
			"db/pg-r":              {"10.244.9.9"},
			"kube-system/kube-dns": {"10.244.3.7", "10.244.3.99"},
			"apps/web-frontend":    {"10.244.99.99"},
		}

		kprStaleRun(t, e, &wdeps.CycleEnv{APIOK: true, WorkerActive: true})

		for _, pair := range [][2]string{{"db", "pg-rw"}, {"db", "pg-r"}, {"kube-system", "kube-dns"}} {
			if got := testutil.ToFloat64(e.H.CiliumKPRStaleBackend.WithLabelValues(pair[0], pair[1])); got != 1 {
				t.Fatalf("stale metric{%s/%s} = %v, want 1", pair[0], pair[1], got)
			}
		}
		if got := testutil.ToFloat64(e.H.CiliumKPRStaleBackend.WithLabelValues("apps", "web-frontend")); got != 0 {
			t.Fatalf("non-critical service triggered metric = %v, want 0", got)
		}
		if e.H.CiliumAgentKilled || len(e.Kills) > 0 || e.SDRan("restart") {
			t.Fatalf("P1-6 must be detect-only, saw kills/restarts: kills=%v cmds=%v", e.Kills, e.SDCmds)
		}
		evs, err := e.CS.EventsV1().Events(e.H.Cfg.Host.EventNamespace).List(context.Background(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		staleEvents := 0
		for _, ev := range evs.Items {
			if ev.Reason == "CiliumKPRStaleBackend" && ev.Type == corev1.EventTypeWarning {
				staleEvents++
			}
		}
		if staleEvents != 3 {
			t.Fatalf("expected 3 CiliumKPRStaleBackend Warning Events, got %d (%+v)", staleEvents, evs.Items)
		}

		// Recovery: Cilium KPR removes stale IPs -> metric series cleanly pruned!
		e.SvcBackendIPs = map[string][]string{
			"db/pg-rw":             {"10.244.2.5"},
			"db/pg-r":              {"10.244.2.6"},
			"kube-system/kube-dns": {"10.244.3.7"},
		}
		kprStaleRun(t, e, &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
		if n := testutil.CollectAndCount(e.H.CiliumKPRStaleBackend); n != 0 {
			t.Fatalf("expected all stale backend series pruned after recovery, got %d metrics", n)
		}
	})

	t.Run("api_unavailable_and_service_err_fail_closed", func(t *testing.T) {
		e := lrpFixture(t, makeCriticalSlice("db", "pg-rw", "pg-rw-1", []string{"10.244.2.5"}, nil))
		e.SvcBackendIPs = map[string][]string{"db/pg-rw": {"10.244.9.9"}}

		kprStaleRun(t, e, &wdeps.CycleEnv{APIOK: false, WorkerActive: true})
		if n := testutil.CollectAndCount(e.H.CiliumKPRStaleBackend); n != 0 {
			t.Fatalf("APIOK=false emitted stale series: %d", n)
		}

		e.SvcErr = errors.New("sock read error")
		kprStaleRun(t, e, &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
		if n := testutil.CollectAndCount(e.H.CiliumKPRStaleBackend); n != 0 {
			t.Fatalf("ServiceBackendIPs error emitted stale series: %d", n)
		}

		e.SvcErr = nil
		e.CS.PrependReactor("list", "endpointslices", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver timeout")
		})
		kprStaleRun(t, e, &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
		if n := testutil.CollectAndCount(e.H.CiliumKPRStaleBackend); n != 0 {
			t.Fatalf("EndpointSlice list error emitted stale series: %d", n)
		}
	})

	t.Run("kpr_disabled_in_runtime_config_gates_cleanly", func(t *testing.T) {
		e := lrpFixture(t, makeCriticalSlice("db", "pg-rw", "pg-rw-1", []string{"10.244.2.5"}, nil))
		if err := os.WriteFile(e.CiliumRt, []byte(`{"kube-proxy-replacement":"false"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		e.SvcBackendIPs = map[string][]string{"db/pg-rw": {"10.244.9.9"}}
		kprStaleRun(t, e, &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
		if n := testutil.CollectAndCount(e.H.CiliumKPRStaleBackend); n != 0 {
			t.Fatalf("expected 0 metrics when KPR=false, got %d", n)
		}
	})
}
