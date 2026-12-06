package registry

import (
	"maps"
	"sync/atomic"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestPeriodicModulesShareSharedCensus(t *testing.T) {
	t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", "")
	for _, m := range Modules {
		if m.GateEnv != "" {
			t.Setenv(m.GateEnv, "true")
		}
	}

	now := time.Now().UTC()
	cs := fake.NewSimpleClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes"}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-svc"}},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "apps",
				Name:              "web-0",
				UID:               "uid-web-0",
				CreationTimestamp: metav1.NewTime(now.Add(-time.Hour)),
			},
			Spec:   corev1.PodSpec{NodeName: "node-a"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		},
		&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "web-svc-1",
				Labels:    map[string]string{discoveryv1.LabelServiceName: "web-svc"},
			},
		},
		&admissionv1.ValidatingWebhookConfiguration{
			ObjectMeta: metav1.ObjectMeta{Name: "test-vwc"},
			Webhooks: []admissionv1.ValidatingWebhook{{
				Name: "test.webhook.io",
				ClientConfig: admissionv1.WebhookClientConfig{
					Service: &admissionv1.ServiceReference{Namespace: "apps", Name: "web-svc"},
				},
			}},
		},
	)

	var podLists, svcLists, sliceLists atomic.Int32
	var podFieldSelectors []string
	cs.PrependReactor("list", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		podLists.Add(1)
		if la, ok := a.(ktesting.ListAction); ok {
			fs := ""
			if la.GetListRestrictions().Fields != nil {
				fs = la.GetListRestrictions().Fields.String()
			}
			podFieldSelectors = append(podFieldSelectors, fs)
		}
		return false, nil, nil
	})
	cs.PrependReactor("list", "services", func(ktesting.Action) (bool, runtime.Object, error) {
		svcLists.Add(1)
		return false, nil, nil
	})
	cs.PrependReactor("list", "endpointslices", func(ktesting.Action) (bool, runtime.Object, error) {
		sliceLists.Add(1)
		return false, nil, nil
	})

	mgr := testutil.NewStubManager()
	census := kube.NewSharedCensus(30 * time.Second)
	census.Now = func() time.Time { return now }

	mods, err := FilterModules([]string{
		"admission-webhook-guard",
		"evicted-pod-janitor",
		"zombie-sidecar-reaper",
		"orphan-endpointslice-cleaner",
		"pdb-deadlock-watchdog",
		"partition-pod-evictor",
		"cilium-identity-auditor",
		"cert-drift-auditor",
	})
	if err != nil {
		t.Fatalf("FilterModules: %v", err)
	}
	dynKinds := maps.Clone(testutil.DynListKinds())
	dynKinds[k8smeta.GVRCustomResourceDefinition] = "CustomResourceDefinitionList"
	deps := shared.Deps{
		Mgr:    mgr,
		CS:     cs,
		Dyn:    testutil.NewFakeDyn(dynKinds),
		Census: census,
		Log:    mgr.GetLogger(),
	}
	if err := SetupModules(deps, mods); err != nil {
		t.Fatalf("SetupModules: %v", err)
	}

	ctx := t.Context()
	for _, r := range mgr.Added {
		p, ok := r.(*shared.Periodic)
		if !ok {
			continue
		}
		if err := p.Fn(ctx); err != nil {
			t.Fatalf("module %q run: %v", p.Name, err)
		}
	}

	// Pass 1 (cold census): filtered modules (admission-webhook-guard status.phase=Running,
	// evicted-pod-janitor status.phase=Failed, zombie-sidecar-reaper status.phase=Running +
	// job-name label selector) avoid warming SharedCensus with an unfiltered cluster Pod LIST;
	// the first unfiltered module (pdb-deadlock-watchdog) warms SharedCensus once for the
	// remaining modules (4 pod LISTs total, only 1 unfiltered).
	if got := podLists.Load(); got != 4 {
		t.Fatalf("cold shared census pod LISTs across 8 modules = %d, want 4 (selectors=%v)", got, podFieldSelectors)
	}
	if len(podFieldSelectors) != 4 ||
		podFieldSelectors[0] != "status.phase=Running" ||
		podFieldSelectors[1] != "status.phase=Failed" ||
		podFieldSelectors[2] != "status.phase=Running" ||
		podFieldSelectors[3] != "" {
		t.Fatalf("cold pod FieldSelectors = %v, want [status.phase=Running status.phase=Failed status.phase=Running \"\"]", podFieldSelectors)
	}
	if got := sliceLists.Load(); got != 1 {
		t.Fatalf("shared census endpointslice LISTs across 8 modules = %d, want 1", got)
	}
	if got := svcLists.Load(); got != 1 {
		t.Fatalf("shared census service LISTs across 8 modules = %d, want 1", got)
	}

	// Pass 2 (warm census within TTL): all 8 modules including filtered ones reuse
	// the warm SharedCensus with 0 extra LISTs.
	for _, r := range mgr.Added {
		p, ok := r.(*shared.Periodic)
		if !ok {
			continue
		}
		if err := p.Fn(ctx); err != nil {
			t.Fatalf("module %q warm run: %v", p.Name, err)
		}
	}
	if got := podLists.Load(); got != 4 {
		t.Fatalf("warm shared census pod LISTs = %d, want 4 (0 additional)", got)
	}
	if got := sliceLists.Load(); got != 1 {
		t.Fatalf("warm shared census endpointslice LISTs = %d, want 1 (0 additional)", got)
	}
	if got := svcLists.Load(); got != 1 {
		t.Fatalf("warm shared census service LISTs = %d, want 1 (0 additional)", got)
	}
}
