// posture_audit_test.go — unit tests for webhook rolling-update posture audit.
package postureaudit

import (
	"context"
	"errors"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestPostureAuditFlagsDeploymentAndDaemonSetRisksAndPrunes(t *testing.T) {
	t.Cleanup(func() { metrics.WebhookPostureRisk.Reset() })

	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	vwc := &admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "cert-manager-webhook"},
		Webhooks: []admissionv1.ValidatingWebhook{
			{
				Name:          "webhook.cert-manager.io",
				FailurePolicy: ptr.To(admissionv1.Fail),
				ClientConfig: admissionv1.WebhookClientConfig{
					Service: &admissionv1.ServiceReference{Namespace: "cert-manager", Name: "cert-manager-webhook"},
				},
			},
			{
				Name:          "ignored.example.com",
				FailurePolicy: ptr.To(admissionv1.Ignore),
				ClientConfig: admissionv1.WebhookClientConfig{
					Service: &admissionv1.ServiceReference{Namespace: "cert-manager", Name: "ignored-svc"},
				},
			},
		},
	}
	mwc := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "ds-webhook"},
		Webhooks: []admissionv1.MutatingWebhook{{
			Name:          "ds.example.com",
			FailurePolicy: ptr.To(admissionv1.Fail),
			ClientConfig: admissionv1.WebhookClientConfig{
				Service: &admissionv1.ServiceReference{Namespace: "kube-system", Name: "ds-svc"},
			},
		}},
	}

	svcCM := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cert-manager", Name: "cert-manager-webhook"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "cm-webhook"}},
	}
	svcIgnored := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cert-manager", Name: "ignored-svc"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "ignored"}},
	}
	svcDS := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "ds-svc"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "ds-hook"}},
	}

	depCM := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cert-manager", Name: "cm-webhook", UID: "uid-cm"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "cm-webhook"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{Name: "webhook", Image: "cm:v1"},
						// Mesh sidecar having preStop must not mask missing preStop on webhook container.
						{Name: "linkerd-proxy", Image: "proxy:v1", Lifecycle: &corev1.Lifecycle{
							PreStop: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"sleep", "5"}}},
						}},
					},
				},
			},
		},
	}
	depIgnored := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cert-manager", Name: "ignored-dep"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "ignored"}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "w", Image: "w:v1"}}},
			},
		},
	}
	ds := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "ds-hook", UID: "uid-ds"},
		Spec: appsv1.DaemonSetSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "ds-hook"}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "hook", Image: "ds:v1"}}},
			},
		},
	}

	cs := fake.NewSimpleClientset(vwc, mwc, svcCM, svcIgnored, svcDS, depCM, depIgnored, ds)
	g := &guardstate.Guard{
		CS:    cs,
		Queue: "admission-webhook-guard",
		Now:   func() time.Time { return now },
	}
	var s Sweeper

	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep 1: %v", err)
	}

	for _, reason := range []string{reasonReplicasLT2, reasonMissingPreStop, reasonMissingPDB} {
		if v := ptestutil.ToFloat64(metrics.WebhookPostureRisk.WithLabelValues(
			"webhook.cert-manager.io", "cert-manager", "Deployment/cm-webhook", reason)); v != 1 {
			t.Fatalf("expected gauge=1 for cm-webhook %s, got %v", reason, v)
		}
	}
	if v := ptestutil.ToFloat64(metrics.WebhookPostureRisk.WithLabelValues(
		"ds.example.com", "kube-system", "DaemonSet/ds-hook", reasonMissingPreStop)); v != 1 {
		t.Fatalf("expected gauge=1 for ds-hook missing_prestop, got %v", v)
	}
	if n := ptestutil.CollectAndCount(metrics.WebhookPostureRisk); n != 4 {
		t.Fatalf("expected 4 gauge series (ignored hook excluded), got %d", n)
	}

	cmEvs, err := cs.EventsV1().Events("cert-manager").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cmEvs.Items) != 1 || cmEvs.Items[0].Reason != "WebhookRolloutPostureRisk" {
		t.Fatalf("unexpected cert-manager events: %+v", cmEvs.Items)
	}

	// Second sweep within 1h rate-limits Warning Event.
	now = now.Add(10 * time.Minute)
	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep 2: %v", err)
	}
	cmEvs, _ = cs.EventsV1().Events("cert-manager").List(ctx, metav1.ListOptions{})
	if len(cmEvs.Items) != 1 {
		t.Fatalf("expected Warning Event rate-limited to 1, got %d", len(cmEvs.Items))
	}

	// Upgrade cm-webhook to 2 replicas WITHOUT topologySpread/anti-affinity -> only missing_spread_or_anti_affinity + prestop + pdb.
	depCM.Spec.Replicas = ptr.To(int32(2))
	if _, err := cs.AppsV1().Deployments("cert-manager").Update(ctx, depCM, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Minute)
	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep 3: %v", err)
	}
	if v := ptestutil.ToFloat64(metrics.WebhookPostureRisk.WithLabelValues(
		"webhook.cert-manager.io", "cert-manager", "Deployment/cm-webhook", reasonMissingSpreadAA)); v != 1 {
		t.Fatalf("expected missing_spread_or_anti_affinity=1 for replicas=2, got %v", v)
	}

	// Harden everything -> all posture series must prune cleanly.
	depCM.Spec.Template.Spec.Containers[0].Lifecycle = &corev1.Lifecycle{
		PreStop: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"sleep", "5"}}},
	}
	depCM.Spec.Template.Spec.TopologySpreadConstraints = []corev1.TopologySpreadConstraint{{
		MaxSkew:           1,
		TopologyKey:       "kubernetes.io/hostname",
		WhenUnsatisfiable: corev1.DoNotSchedule,
	}}
	if _, err := cs.AppsV1().Deployments("cert-manager").Update(ctx, depCM, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	pdb := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cert-manager", Name: "cm-webhook"},
		Spec: policyv1.PodDisruptionBudgetSpec{
			MinAvailable: ptr.To(intstr.FromInt32(1)),
			Selector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app": "cm-webhook"}},
		},
	}
	if _, err := cs.PolicyV1().PodDisruptionBudgets("cert-manager").Create(ctx, pdb, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	ds.Spec.Template.Spec.Containers[0].Lifecycle = &corev1.Lifecycle{
		PreStop: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"sleep", "5"}}},
	}
	if _, err := cs.AppsV1().DaemonSets("kube-system").Update(ctx, ds, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Minute)
	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep 4: %v", err)
	}
	if n := ptestutil.CollectAndCount(metrics.WebhookPostureRisk); n != 0 {
		t.Fatalf("expected 0 gauge series after hardening, got %d", n)
	}
}

func TestPostureAuditCarriesForwardOnListError(t *testing.T) {
	t.Cleanup(func() { metrics.WebhookPostureRisk.Reset() })

	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	vwc := &admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "v"},
		Webhooks: []admissionv1.ValidatingWebhook{{
			Name: "hook.example.com",
			ClientConfig: admissionv1.WebhookClientConfig{
				Service: &admissionv1.ServiceReference{Namespace: "hooks", Name: "svc"},
			},
		}},
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "hooks", Name: "svc"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "hook"}},
	}
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "hooks", Name: "hook"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "hook"}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "hook", Image: "h:v1"}}},
			},
		},
	}
	cs := fake.NewSimpleClientset(vwc, svc, dep)
	g := &guardstate.Guard{CS: cs, Queue: "admission-webhook-guard", Now: func() time.Time { return now }}
	var s Sweeper
	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if n := ptestutil.CollectAndCount(metrics.WebhookPostureRisk); n != 3 {
		t.Fatalf("expected 3 series, got %d", n)
	}

	failList := true
	cs.PrependReactor("list", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
		if failList {
			return true, nil, errors.New("transient apiserver 500")
		}
		return false, nil, nil
	})
	now = now.Add(5 * time.Minute)
	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err == nil {
		t.Fatal("expected Sweep to return deployment list error")
	}
	if n := ptestutil.CollectAndCount(metrics.WebhookPostureRisk); n != 3 {
		t.Fatalf("expected 3 series carried forward on transient list error, got %d", n)
	}
}

func TestPostureAuditPrunesStaleWebhookKinds(t *testing.T) {
	t.Cleanup(func() { metrics.WebhookPostureRisk.Reset() })

	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	vwc := &admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "v1"},
		Webhooks: []admissionv1.ValidatingWebhook{{
			Name: "keep.example.com",
		}, {
			Name: "stale.example.com",
		}},
	}
	mwc := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "m1"},
		Webhooks: []admissionv1.MutatingWebhook{{
			Name: "mhook.example.com",
		}},
	}
	cs := fake.NewSimpleClientset(vwc, mwc)
	g := &guardstate.Guard{CS: cs, Queue: "admission-webhook-guard", Now: func() time.Time { return now }}
	var s Sweeper

	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep 1: %v", err)
	}
	if len(s.webhookKinds) != 3 {
		t.Fatalf("webhookKinds = %v, want 3 entries", s.webhookKinds)
	}

	// Remove stale.example.com and simulate transient MWC list failure:
	// stale.example.com must be pruned while mhook.example.com is retained
	// for carryKind because MWCErr != nil.
	vwc.Webhooks = vwc.Webhooks[:1]
	if _, err := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Update(ctx, vwc, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	cs.PrependReactor("list", "mutatingwebhookconfigurations", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("mwc list error")
	})
	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep 2: %v", err)
	}
	if _, ok := s.webhookKinds[webhookKindKey(guardstate.KindValidating, "v1", "stale.example.com")]; ok {
		t.Fatal("stale.example.com was not pruned from webhookKinds")
	}
	if _, ok := s.webhookKinds[webhookKindKey(guardstate.KindValidating, "v1", "keep.example.com")]; !ok {
		t.Fatal("keep.example.com missing from webhookKinds")
	}
	if _, ok := s.webhookKinds[webhookKindKey(guardstate.KindMutating, "m1", "mhook.example.com")]; !ok {
		t.Fatal("mhook.example.com should be retained while MWCErr != nil")
	}
}

func TestPostureAuditMWCVWCSameWebhookNameNoCollision(t *testing.T) {
	t.Cleanup(func() { metrics.WebhookPostureRisk.Reset() })

	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	const sharedHookName = "shared.example.com"

	mwc := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "shared-mwc"},
		Webhooks: []admissionv1.MutatingWebhook{{
			Name:          sharedHookName,
			FailurePolicy: ptr.To(admissionv1.Fail),
			ClientConfig: admissionv1.WebhookClientConfig{
				Service: &admissionv1.ServiceReference{Namespace: "hooks", Name: "m-svc"},
			},
		}},
	}
	vwc := &admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "shared-vwc"},
		Webhooks: []admissionv1.ValidatingWebhook{{
			Name:          sharedHookName,
			FailurePolicy: ptr.To(admissionv1.Fail),
			ClientConfig: admissionv1.WebhookClientConfig{
				Service: &admissionv1.ServiceReference{Namespace: "hooks", Name: "v-svc"},
			},
		}},
	}
	svcM := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "hooks", Name: "m-svc"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "m-hook"}},
	}
	svcV := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "hooks", Name: "v-svc"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "v-hook"}},
	}
	depM := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "hooks", Name: "m-hook"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "m-hook"}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "hook", Image: "h:v1"}}},
			},
		},
	}
	depV := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "hooks", Name: "v-hook"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "v-hook"}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "hook", Image: "h:v1"}}},
			},
		},
	}

	cs := fake.NewSimpleClientset(mwc, vwc, svcM, svcV, depM, depV)
	g := &guardstate.Guard{CS: cs, Queue: "admission-webhook-guard", Now: func() time.Time { return now }}
	var s Sweeper

	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep 1: %v", err)
	}
	if len(s.webhookKinds) != 2 {
		t.Fatalf("expected 2 distinct webhookKinds entries for MWC+VWC, got %v", s.webhookKinds)
	}

	// Simulate MWC list failure on sweep 2 while VWC stays healthy.
	// Before B24, VWC overwrote s.webhookKinds[sharedHookName], so carryKind(KindMutating)
	// dropped m-hook's posture risk series.
	cs.PrependReactor("list", "mutatingwebhookconfigurations", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("mwc list error")
	})
	now = now.Add(5 * time.Minute)
	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep 2: %v", err)
	}
	if v := ptestutil.ToFloat64(metrics.WebhookPostureRisk.WithLabelValues(
		sharedHookName, "hooks", "Deployment/m-hook", reasonReplicasLT2)); v != 1 {
		t.Fatalf("expected MWC m-hook series carried on MWCErr despite VWC sharing hook name, got %v", v)
	}
	if v := ptestutil.ToFloat64(metrics.WebhookPostureRisk.WithLabelValues(
		sharedHookName, "hooks", "Deployment/v-hook", reasonReplicasLT2)); v != 1 {
		t.Fatalf("expected VWC v-hook series intact, got %v", v)
	}
}

func TestM17PostureAuditSoleServiceGetErrorCarriesNamespace(t *testing.T) {
	t.Cleanup(func() { metrics.WebhookPostureRisk.Reset() })

	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	vwc := &admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "sole-vwc"},
		Webhooks: []admissionv1.ValidatingWebhook{{
			Name:          "sole.example.com",
			FailurePolicy: ptr.To(admissionv1.Fail),
			ClientConfig: admissionv1.WebhookClientConfig{
				Service: &admissionv1.ServiceReference{Namespace: "sole-ns", Name: "sole-svc"},
			},
		}},
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "sole-ns", Name: "sole-svc"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "sole"}},
	}
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "sole-ns", Name: "sole-dep"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "sole"}},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "sole"}}},
		},
	}

	cs := fake.NewSimpleClientset(vwc, svc, dep)
	var failSvcGet bool
	cs.PrependReactor("get", "services", func(ktesting.Action) (bool, runtime.Object, error) {
		if failSvcGet {
			return true, nil, errors.New("transient service get error")
		}
		return false, nil, nil
	})
	g := &guardstate.Guard{CS: cs, Queue: "admission-webhook-guard", Now: func() time.Time { return now }}
	var s Sweeper

	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep 1: %v", err)
	}
	if v := ptestutil.ToFloat64(metrics.WebhookPostureRisk.WithLabelValues(
		"sole.example.com", "sole-ns", "Deployment/sole-dep", reasonReplicasLT2)); v != 1 {
		t.Fatalf("Sweep 1 expected risk=1, got %v", v)
	}

	// Sweep 2: the sole webhook Service in sole-ns fails Get; series must carry forward.
	failSvcGet = true
	now = now.Add(5 * time.Minute)
	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err == nil {
		t.Fatal("expected error when sole Service Get fails")
	}
	if v := ptestutil.ToFloat64(metrics.WebhookPostureRisk.WithLabelValues(
		"sole.example.com", "sole-ns", "Deployment/sole-dep", reasonReplicasLT2)); v != 1 {
		t.Fatalf("expected sole-ns series carried on sole Service Get error, got %v", v)
	}
}

func TestPostureAuditReinvocationIfNeededOverlap(t *testing.T) {
	t.Cleanup(func() { metrics.WebhookPostureRisk.Reset() })

	ctx := context.Background()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	ifNeeded := admissionv1.IfNeededReinvocationPolicy
	never := admissionv1.NeverReinvocationPolicy

	mwcA := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "mwc-a", UID: "uid-mwc-a"},
		Webhooks: []admissionv1.MutatingWebhook{{
			Name:               "mutate-a.example.com",
			FailurePolicy:      ptr.To(admissionv1.Ignore),
			ReinvocationPolicy: &ifNeeded,
			NamespaceSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"env": "prod"},
			},
			Rules: []admissionv1.RuleWithOperations{{
				Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update},
				Rule: admissionv1.Rule{
					APIGroups: []string{""},
					Resources: []string{"pods"},
				},
			}},
			ClientConfig: admissionv1.WebhookClientConfig{
				Service: &admissionv1.ServiceReference{Namespace: "webhook-ns", Name: "svc-a"},
			},
		}},
	}
	mwcB := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "mwc-b", UID: "uid-mwc-b"},
		Webhooks: []admissionv1.MutatingWebhook{{
			Name:               "mutate-b.example.com",
			FailurePolicy:      ptr.To(admissionv1.Ignore),
			ReinvocationPolicy: &ifNeeded,
			NamespaceSelector: &metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{{
					Key:      "env",
					Operator: metav1.LabelSelectorOpIn,
					Values:   []string{"prod", "canary"},
				}},
			},
			Rules: []admissionv1.RuleWithOperations{{
				Operations: []admissionv1.OperationType{admissionv1.Create},
				Rule: admissionv1.Rule{
					APIGroups: []string{"*"},
					Resources: []string{"pods/*"},
				},
			}},
			ClientConfig: admissionv1.WebhookClientConfig{
				Service: &admissionv1.ServiceReference{Namespace: "webhook-ns", Name: "svc-b"},
			},
		}},
	}
	// Disjoint namespaceSelector (env=staging) and Never policy must NOT be flagged.
	mwcDisjoint := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "mwc-staging", UID: "uid-mwc-staging"},
		Webhooks: []admissionv1.MutatingWebhook{
			{
				Name:               "staging-only.example.com",
				FailurePolicy:      ptr.To(admissionv1.Ignore),
				ReinvocationPolicy: &ifNeeded,
				NamespaceSelector:  &metav1.LabelSelector{MatchLabels: map[string]string{"env": "staging"}},
				Rules: []admissionv1.RuleWithOperations{{
					Operations: []admissionv1.OperationType{admissionv1.Create},
					Rule:       admissionv1.Rule{APIGroups: []string{""}, Resources: []string{"pods"}},
				}},
			},
			{
				Name:               "never-reinvoke.example.com",
				FailurePolicy:      ptr.To(admissionv1.Ignore),
				ReinvocationPolicy: &never,
				Rules: []admissionv1.RuleWithOperations{{
					Operations: []admissionv1.OperationType{admissionv1.Create},
					Rule:       admissionv1.Rule{APIGroups: []string{""}, Resources: []string{"pods"}},
				}},
			},
		},
	}

	cs := fake.NewSimpleClientset(mwcA, mwcB, mwcDisjoint)
	testutil.EmulateEventsV1Validation(cs)
	g := &guardstate.Guard{CS: cs, Queue: "admission-webhook-guard", Now: func() time.Time { return now }}
	var s Sweeper

	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep 1: %v", err)
	}
	if v := ptestutil.ToFloat64(metrics.WebhookPostureRisk.WithLabelValues(
		"mutate-a.example.com", "webhook-ns", "MutatingWebhookConfiguration/mwc-a", reasonReinvocationIfNeededOverlap)); v != 1 {
		t.Fatalf("expected overlap gauge=1 for mutate-a, got %v", v)
	}
	if v := ptestutil.ToFloat64(metrics.WebhookPostureRisk.WithLabelValues(
		"mutate-b.example.com", "webhook-ns", "MutatingWebhookConfiguration/mwc-b", reasonReinvocationIfNeededOverlap)); v != 1 {
		t.Fatalf("expected overlap gauge=1 for mutate-b, got %v", v)
	}
	if n := ptestutil.CollectAndCount(metrics.WebhookPostureRisk); n != 2 {
		t.Fatalf("expected exactly 2 overlap gauge series, got %d", n)
	}
	evs, _ := cs.EventsV1().Events(metav1.NamespaceDefault).List(ctx, metav1.ListOptions{})
	if len(evs.Items) != 2 || evs.Items[0].Reason != reinvocationOverlapEventReason {
		t.Fatalf("expected 2 WebhookReinvocationOverlap events, got %+v", evs.Items)
	}
	for _, act := range cs.Actions() {
		if act.GetVerb() == "patch" || act.GetVerb() == "update" || act.GetVerb() == "delete" {
			t.Fatalf("reinvocation overlap audit must be detect-only, saw %s on %s", act.GetVerb(), act.GetResource())
		}
	}

	// Flip mwcB to Never -> overlap resolves and gauges prune cleanly.
	mwcB.Webhooks[0].ReinvocationPolicy = &never
	if _, err := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Update(ctx, mwcB, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Minute)
	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep 2: %v", err)
	}
	if n := ptestutil.CollectAndCount(metrics.WebhookPostureRisk); n != 0 {
		t.Fatalf("expected 0 gauges after overlap resolved, got %d", n)
	}
}

func TestPostureAuditReinvocationDisjointObjectSelectorAndMatchConditions(t *testing.T) {
	t.Cleanup(func() { metrics.WebhookPostureRisk.Reset() })

	ctx := context.Background()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	ifNeeded := admissionv1.IfNeededReinvocationPolicy
	podRules := []admissionv1.RuleWithOperations{{
		Operations: []admissionv1.OperationType{admissionv1.Create},
		Rule:       admissionv1.Rule{APIGroups: []string{""}, Resources: []string{"pods"}},
	}}

	// Disjoint ObjectSelectors -> MUST NOT flag overlap.
	mwcObjA := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "mwc-obj-a", UID: "uid-obj-a"},
		Webhooks: []admissionv1.MutatingWebhook{{
			Name:               "obj-a.example.com",
			FailurePolicy:      ptr.To(admissionv1.Ignore),
			ReinvocationPolicy: &ifNeeded,
			NamespaceSelector:  &metav1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}},
			ObjectSelector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app.kubernetes.io/part-of": "payments"}},
			Rules:              podRules,
			ClientConfig:       admissionv1.WebhookClientConfig{Service: &admissionv1.ServiceReference{Namespace: "webhook-ns", Name: "svc-a"}},
		}},
	}
	mwcObjB := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "mwc-obj-b", UID: "uid-obj-b"},
		Webhooks: []admissionv1.MutatingWebhook{{
			Name:               "obj-b.example.com",
			FailurePolicy:      ptr.To(admissionv1.Ignore),
			ReinvocationPolicy: &ifNeeded,
			NamespaceSelector:  &metav1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}},
			ObjectSelector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app.kubernetes.io/part-of": "telemetry"}},
			Rules:              podRules,
			ClientConfig:       admissionv1.WebhookClientConfig{Service: &admissionv1.ServiceReference{Namespace: "webhook-ns", Name: "svc-b"}},
		}},
	}
	// Disjoint MatchConditions (same ObjectSelector, disjoint CEL equality / negation) -> MUST NOT flag overlap.
	mwcCelA := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "mwc-cel-a", UID: "uid-cel-a"},
		Webhooks: []admissionv1.MutatingWebhook{{
			Name:               "cel-a.example.com",
			FailurePolicy:      ptr.To(admissionv1.Ignore),
			ReinvocationPolicy: &ifNeeded,
			NamespaceSelector:  &metav1.LabelSelector{MatchLabels: map[string]string{"env": "staging"}},
			ObjectSelector:     &metav1.LabelSelector{MatchLabels: map[string]string{"inject": "enabled"}},
			MatchConditions:    []admissionv1.MatchCondition{{Name: "op", Expression: "request.operation == 'CREATE'"}},
			Rules:              podRules,
			ClientConfig:       admissionv1.WebhookClientConfig{Service: &admissionv1.ServiceReference{Namespace: "webhook-ns", Name: "svc-c"}},
		}},
	}
	mwcCelB := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "mwc-cel-b", UID: "uid-cel-b"},
		Webhooks: []admissionv1.MutatingWebhook{{
			Name:               "cel-b.example.com",
			FailurePolicy:      ptr.To(admissionv1.Ignore),
			ReinvocationPolicy: &ifNeeded,
			NamespaceSelector:  &metav1.LabelSelector{MatchLabels: map[string]string{"env": "staging"}},
			ObjectSelector:     &metav1.LabelSelector{MatchLabels: map[string]string{"inject": "enabled"}},
			MatchConditions:    []admissionv1.MatchCondition{{Name: "op", Expression: "request.operation == 'UPDATE'"}},
			Rules:              podRules,
			ClientConfig:       admissionv1.WebhookClientConfig{Service: &admissionv1.ServiceReference{Namespace: "webhook-ns", Name: "svc-d"}},
		}},
	}

	cs := fake.NewSimpleClientset(mwcObjA, mwcObjB, mwcCelA, mwcCelB)
	g := &guardstate.Guard{CS: cs, Queue: "admission-webhook-guard", Now: func() time.Time { return now }}
	var s Sweeper
	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if n := ptestutil.CollectAndCount(metrics.WebhookPostureRisk); n != 0 {
		t.Fatalf("expected 0 overlap gauges for disjoint objectSelectors and matchConditions, got %d", n)
	}

	// Now make mwcObjB's ObjectSelector overlap mwcObjA -> MUST flag overlap!
	mwcObjB.Webhooks[0].ObjectSelector = &metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{{
			Key:      "app.kubernetes.io/part-of",
			Operator: metav1.LabelSelectorOpIn,
			Values:   []string{"payments", "billing"},
		}},
	}
	if _, err := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Update(ctx, mwcObjB, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Minute)
	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep 2: %v", err)
	}
	if n := ptestutil.CollectAndCount(metrics.WebhookPostureRisk); n != 2 {
		t.Fatalf("expected 2 overlap gauges when ObjectSelectors overlap, got %d", n)
	}
}

func TestH12PostureAuditReinvocationURLWebhookUsesDefaultEventNamespace(t *testing.T) {
	t.Cleanup(func() { metrics.WebhookPostureRisk.Reset() })

	ctx := context.Background()
	now := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)
	ifNeeded := admissionv1.IfNeededReinvocationPolicy
	podRules := []admissionv1.RuleWithOperations{{
		Operations: []admissionv1.OperationType{admissionv1.Create},
		Rule:       admissionv1.Rule{APIGroups: []string{""}, Resources: []string{"pods"}},
	}}
	urlA := "https://webhook-a.example.com/mutate"
	urlB := "https://webhook-b.example.com/mutate"

	mwcA := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "mwc-url-a", UID: "uid-url-a"},
		Webhooks: []admissionv1.MutatingWebhook{{
			Name:               "url-a.example.com",
			FailurePolicy:      ptr.To(admissionv1.Ignore),
			ReinvocationPolicy: &ifNeeded,
			Rules:              podRules,
			ClientConfig:       admissionv1.WebhookClientConfig{URL: &urlA},
		}},
	}
	mwcB := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "mwc-url-b", UID: "uid-url-b"},
		Webhooks: []admissionv1.MutatingWebhook{{
			Name:               "url-b.example.com",
			FailurePolicy:      ptr.To(admissionv1.Ignore),
			ReinvocationPolicy: &ifNeeded,
			Rules:              podRules,
			ClientConfig:       admissionv1.WebhookClientConfig{URL: &urlB},
		}},
	}

	cs := fake.NewSimpleClientset(mwcA, mwcB)
	var eventNamespaces []string
	cs.PrependReactor("create", "events", func(act ktesting.Action) (bool, runtime.Object, error) {
		eventNamespaces = append(eventNamespaces, act.GetNamespace())
		return false, nil, nil
	})

	g := &guardstate.Guard{CS: cs, Queue: "admission-webhook-guard", Now: func() time.Time { return now }}
	var s Sweeper
	if err := s.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if len(eventNamespaces) != 2 {
		t.Fatalf("expected 2 Warning Events for URL-based overlapping webhooks, got %d (%v)", len(eventNamespaces), eventNamespaces)
	}
	for _, ns := range eventNamespaces {
		if ns != metav1.NamespaceDefault {
			t.Fatalf("URL-based webhook Event emitted to namespace %q, want %q", ns, metav1.NamespaceDefault)
		}
	}
}
