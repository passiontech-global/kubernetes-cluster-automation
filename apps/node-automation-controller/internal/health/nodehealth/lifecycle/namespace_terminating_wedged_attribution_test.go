package lifecycle

import (
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestNamespaceTerminatingWedgedOrphanedOperatorAttribution(t *testing.T) {
	base := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)

	nsOrphaned := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "stuck-orphan",
			DeletionTimestamp: new(metav1.NewTime(base.Add(-30 * time.Minute))),
		},
		Status: corev1.NamespaceStatus{
			Conditions: []corev1.NamespaceCondition{
				{
					Type:    corev1.NamespaceFinalizersRemaining,
					Status:  corev1.ConditionTrue,
					Message: "Some content in the namespace has finalizers remaining: widget-operator.widgethub.io/finalizer in 2 resource instances",
				},
			},
		},
	}

	nsLiveOp := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "stuck-live",
			DeletionTimestamp: new(metav1.NewTime(base.Add(-30 * time.Minute))),
		},
		Status: corev1.NamespaceStatus{
			Conditions: []corev1.NamespaceCondition{
				{
					Type:    corev1.NamespaceFinalizersRemaining,
					Status:  corev1.ConditionTrue,
					Message: "Some content in the namespace has finalizers remaining: gadget-operator.gadgetry.io/finalizer in 1 resource instances",
				},
			},
		},
	}

	crdGVR := apiextensionsv1.SchemeGroupVersion.WithResource("customresourcedefinitions")
	kinds := testutil.DynListKinds()
	kinds[crdGVR] = "CustomResourceDefinitionList"

	crdOrphan := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1",
		"kind":       "CustomResourceDefinition",
		"metadata":   map[string]any{"name": "widgets.widgethub.io"},
		"spec": map[string]any{
			"group": "widgethub.io",
			"names": map[string]any{"plural": "widgets", "kind": "Widget"},
		},
	}}
	crdLive := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1",
		"kind":       "CustomResourceDefinition",
		"metadata":   map[string]any{"name": "gadgets.gadgetry.io"},
		"spec": map[string]any{
			"group": "gadgetry.io",
			"names": map[string]any{"plural": "gadgets", "kind": "Gadget"},
		},
	}}

	liveOpDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "gadgetry-system", Name: "gadget-operator"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(1))},
		Status:     appsv1.DeploymentStatus{ReadyReplicas: 1, AvailableReplicas: 1},
	}

	var mu sync.Mutex
	var escalations []heal.EscalationEvent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if err := json.UnmarshalRead(r.Body, &ev); err == nil {
			mu.Lock()
			escalations = append(escalations, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL, Now: func() time.Time { return base }}); err != nil {
		t.Fatal(err)
	}
	defer pol.ShutdownEscalation(t.Context())

	cs := fake.NewSimpleClientset(nsOrphaned, nsLiveOp, liveOpDep)
	dyn := testutil.NewFakeDyn(kinds, crdOrphan, crdLive)
	p := probetest.NewDeps(cs, dyn)
	p.Policy = pol
	probetest.FreezeNow(p, base)
	chk := NewNamespaceTerminatingWedgedCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected wedged namespace failure without infra error, got %+v", res)
	}
	if !strings.Contains(res.Why, "orphaned_operator=widgethub.io") {
		t.Fatalf("expected orphaned_operator=widgethub.io in Why=%q", res.Why)
	}
	if strings.Contains(res.Why, "orphaned_operator=gadgetry.io") {
		t.Fatalf("must NOT mark live operator gadgetry.io as orphaned in Why=%q", res.Why)
	}

	pol.ShutdownEscalation(t.Context())
	mu.Lock()
	defer mu.Unlock()
	if len(escalations) != 1 || escalations[0].TargetName != "stuck-orphan" || !strings.Contains(escalations[0].EvidenceSummary, "orphaned_operator=widgethub.io") {
		t.Fatalf("expected 1 escalation for stuck-orphan with orphaned_operator=widgethub.io, got %+v", escalations)
	}
}

func TestNamespaceTerminatingWedgedAvoidsGenericCRDSubstringFalseNegatives(t *testing.T) {
	base := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)

	nsStuck := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "stuck-acme",
			DeletionTimestamp: new(metav1.NewTime(base.Add(-30 * time.Minute))),
		},
		Status: corev1.NamespaceStatus{
			Conditions: []corev1.NamespaceCondition{
				{
					Type:    corev1.NamespaceFinalizersRemaining,
					Status:  corev1.ConditionTrue,
					Message: "Some content in the namespace has finalizers remaining: acme-db.example.io/finalizer in 1 resource instances",
				},
			},
		},
	}

	crdGVR := apiextensionsv1.SchemeGroupVersion.WithResource("customresourcedefinitions")
	kinds := testutil.DynListKinds()
	kinds[crdGVR] = "CustomResourceDefinitionList"

	crdCluster := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1",
		"kind":       "CustomResourceDefinition",
		"metadata":   map[string]any{"name": "clusters.acme-db.example.io"},
		"spec": map[string]any{
			"group": "acme-db.example.io",
			"names": map[string]any{"plural": "clusters", "kind": "Cluster"},
		},
	}}
	crdBackup := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1",
		"kind":       "CustomResourceDefinition",
		"metadata":   map[string]any{"name": "backups.acme-db.example.io"},
		"spec": map[string]any{
			"group": "acme-db.example.io",
			"names": map[string]any{"plural": "backups", "kind": "Backup"},
		},
	}}

	// Unrelated running workloads whose names/images contain generic words "cluster",
	// "backup", and substring traps like "art" inside "start-worker" (for "acme-art" if any).
	unrelatedController := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "node-ops", Name: "node-automation-controller"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "ctrl", Image: "ghcr.io/passiontech/kubernetes-cluster-automation:v1.0.0"}},
				},
			},
		},
		Status: appsv1.DeploymentStatus{ReadyReplicas: 1, AvailableReplicas: 1},
	}
	unrelatedBackup := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ops", Name: "nightly-backup-runner"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(1))},
		Status:     appsv1.DeploymentStatus{ReadyReplicas: 1, AvailableReplicas: 1},
	}

	cs := fake.NewSimpleClientset(nsStuck, unrelatedController, unrelatedBackup)
	dyn := testutil.NewFakeDyn(kinds, crdCluster, crdBackup)
	p := probetest.NewDeps(cs, dyn)
	p.Policy = heal.NewPolicy()
	probetest.FreezeNow(p, base)

	res := probetest.Drive(t, t.Context(), p, NewNamespaceTerminatingWedgedCheck(p))
	if res.Pass {
		t.Fatal("expected wedged namespace failure")
	}
	if !strings.Contains(res.Why, "orphaned_operator=acme-db.example.io") {
		t.Fatalf("generic CRD Kind/Plural words must not suppress orphaned_operator=acme-db.example.io in Why=%q", res.Why)
	}
}
