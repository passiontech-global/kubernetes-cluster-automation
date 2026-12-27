// ownership_hardening_test.go — focused unit tests for P1 #6 cross-namespace
// and Helm/Flux ownership guards in stalled_deployment.go and immutable_job_healer.go.
package helmreleaseunlocker

import (
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	kfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestP1StalledDeploymentNamespaceAndHelmOwnershipGuards(t *testing.T) {
	t.Run("rejects cross-namespace Deployment token", func(t *testing.T) {
		victim := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "kube-system",
				Name:      "coredns",
				Labels:    map[string]string{"app.kubernetes.io/managed-by": "Helm"},
			},
		}
		cs := kfake.NewSimpleClientset(victim)
		u := newStallUnlocker(cs, newDynFake(), time.Hour, "")
		hr := hrWithStallMessage("failed early: [Deployment/kube-system/coredns status: 'Failed']")

		got, refuse, err := u.stalledDeployment(ctx, hr)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if got != nil || !strings.Contains(refuse, "outside release namespace") {
			t.Fatalf("stalledDeployment = (%v, %q), want nil + outside release namespace refusal", got, refuse)
		}
	})

	t.Run("rejects unowned or other-release Deployment on explicit token and fallback", func(t *testing.T) {
		unowned := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: "onepassword", Name: "manual-app"},
			Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
			Status: appsv1.DeploymentStatus{Conditions: []appsv1.DeploymentCondition{{
				Type:   appsv1.DeploymentProgressing,
				Status: corev1.ConditionFalse,
				Reason: "ProgressDeadlineExceeded",
			}}},
		}
		otherRelease := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "onepassword",
				Name:      "other-app",
				Labels:    map[string]string{"app.kubernetes.io/managed-by": "Helm"},
				Annotations: map[string]string{
					"meta.helm.sh/release-name":      "different-release",
					"meta.helm.sh/release-namespace": "onepassword",
				},
			},
			Spec: appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
			Status: appsv1.DeploymentStatus{Conditions: []appsv1.DeploymentCondition{{
				Type:   appsv1.DeploymentProgressing,
				Status: corev1.ConditionFalse,
				Reason: "ProgressDeadlineExceeded",
			}}},
		}
		cs := kfake.NewSimpleClientset(unowned, otherRelease)
		u := newStallUnlocker(cs, newDynFake(), time.Hour, "")

		// Explicit token naming unowned Deployment -> refused.
		if got, refuse, err := u.stalledDeployment(ctx, hrWithStallMessage("[Deployment/manual-app status: 'Failed']")); err != nil || got != nil || refuse == "" {
			t.Fatalf("unowned explicit token = (%v, %q, %v), want refusal", got, refuse, err)
		}
		// Explicit token naming other-release Deployment -> refused.
		if got, refuse, err := u.stalledDeployment(ctx, hrWithStallMessage("[Deployment/other-app status: 'Failed']")); err != nil || got != nil || refuse == "" {
			t.Fatalf("other-release explicit token = (%v, %q, %v), want refusal", got, refuse, err)
		}
		// Fallback list scan ignores unowned & other-release Deployments -> refused.
		if got, refuse, err := u.stalledDeployment(ctx, hrWithStallMessage("upgrade retries exhausted")); err != nil || got != nil || refuse == "" {
			t.Fatalf("fallback scan = (%v, %q, %v), want refusal", got, refuse, err)
		}
		// Bare managed-by=Helm without meta.helm.sh/release-* or matching app.kubernetes.io/instance -> refused!
		bareHelm := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "onepassword",
				Name:      "unrelated-helm",
				Labels:    map[string]string{"app.kubernetes.io/managed-by": "Helm"},
			},
		}
		if helmDeploymentOwnedByRelease(bareHelm, "onepassword-connect", "onepassword") {
			t.Fatal("bare managed-by=Helm without release metadata or matching instance must be rejected")
		}
		// Explicit managed-by=Helm + app.kubernetes.io/instance == releaseName -> accepted.
		bareHelm.Labels["app.kubernetes.io/instance"] = "onepassword-connect"
		if !helmDeploymentOwnedByRelease(bareHelm, "onepassword-connect", "onepassword") {
			t.Fatal("managed-by=Helm with matching app.kubernetes.io/instance must be accepted")
		}
	})
}

func TestP1ImmutableJobHealerNamespaceAndFluxOwnershipGuards(t *testing.T) {
	now := time.Now()
	makeKS := func(ns, name, targetNS, msg string) *unstructured.Unstructured {
		obj := map[string]any{
			"status": map[string]any{
				"conditions": []any{map[string]any{
					"type":               "Ready",
					"status":             "False",
					"reason":             "ApplyFailed",
					"message":            msg,
					"lastTransitionTime": now.Add(-20 * time.Minute).UTC().Format(time.RFC3339),
				}},
			},
		}
		if targetNS != "" {
			obj["spec"] = map[string]any{"targetNamespace": targetNS}
		}
		return testutil.Unstructured(fluxKustomizationGVR.GroupVersion().WithKind("Kustomization"), ns, name, obj)
	}

	t.Run("rejects cross-namespace Job reference outside Kustomization targetNamespace", func(t *testing.T) {
		victim := completedJob("kube-system", "sys-migrate")
		victim.Labels = map[string]string{
			fluxKustomizeNameLabel:    "web",
			fluxKustomizeNamespaceLbl: "apps",
		}
		ks := makeKS("apps", "web", "", `Job.batch "kube-system/sys-migrate" is invalid: spec.template: field is immutable`)
		cs := kfake.NewSimpleClientset(victim)
		u := newUnlocker(cs, newDynFake(ks), 0, "")
		if err := u.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !jobExists(t, cs, "kube-system", "sys-migrate") {
			t.Fatal("cross-namespace Job was deleted despite namespace mismatch")
		}
	})

	t.Run("rejects Job missing or mismatching Flux Kustomization ownership labels", func(t *testing.T) {
		unlabeled := plainFailedJob("apps", "unlabeled-job")
		wrongOwner := plainFailedJob("apps", "wrong-owner-job")
		wrongOwner.Labels = map[string]string{
			fluxKustomizeNameLabel:    "other-ks",
			fluxKustomizeNamespaceLbl: "apps",
		}
		ks1 := makeKS("apps", "web", "", `Job.batch "apps/unlabeled-job" is invalid: spec.template: field is immutable`)
		ks2 := makeKS("apps", "web2", "", `Job.batch "apps/wrong-owner-job" is invalid: spec.template: field is immutable`)
		cs := kfake.NewSimpleClientset(unlabeled, wrongOwner)
		u := newUnlocker(cs, newDynFake(ks1, ks2), 0, "")
		if err := u.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !jobExists(t, cs, "apps", "unlabeled-job") {
			t.Fatal("unlabeled Job was deleted without Flux Kustomization ownership labels")
		}
		if !jobExists(t, cs, "apps", "wrong-owner-job") {
			t.Fatal("Job owned by another Kustomization was deleted")
		}
	})

	t.Run("allows flux-system Kustomization without targetNamespace to heal owned workload Job, enforces explicit targetNamespace", func(t *testing.T) {
		owned := completedJob("workloads", "db-migrate")
		owned.Labels = map[string]string{
			fluxKustomizeNameLabel:    "apps-root",
			fluxKustomizeNamespaceLbl: "flux-system",
		}
		ksFlux := makeKS("flux-system", "apps-root", "", `Job.batch "workloads/db-migrate" is invalid: spec.template: field is immutable`)

		// Explicit targetNamespace="other-ns" must still reject Job in "workloads".
		pinnedJob := completedJob("workloads", "pinned-migrate")
		pinnedJob.Labels = map[string]string{
			fluxKustomizeNameLabel:    "pinned-root",
			fluxKustomizeNamespaceLbl: "flux-system",
		}
		ksPinned := makeKS("flux-system", "pinned-root", "other-ns", `Job.batch "workloads/pinned-migrate" is invalid: spec.template: field is immutable`)

		cs := kfake.NewSimpleClientset(owned, pinnedJob)
		u := newUnlocker(cs, newDynFake(ksFlux, ksPinned), 0, "")
		if err := u.run(ctx); err != nil {
			t.Fatal(err)
		}
		if jobExists(t, cs, "workloads", "db-migrate") {
			t.Fatal("expected flux-system Kustomization without targetNamespace to delete owned workload Job")
		}
		if !jobExists(t, cs, "workloads", "pinned-migrate") {
			t.Fatal("expected explicit spec.targetNamespace mismatch to block deletion")
		}
	})
}
