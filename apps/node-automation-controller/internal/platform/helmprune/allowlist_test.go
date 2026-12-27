package helmprune

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func TestAllowedNamespaces(t *testing.T) {
	t.Setenv("HELM_HEAL_NAMESPACES", "")
	if got := AllowedNamespaces(); got != nil {
		t.Fatalf("empty env -> %v, want nil", got)
	}
	if !NamespaceAllowed("anything") {
		t.Fatal("empty allowlist must allow all namespaces")
	}

	t.Setenv("HELM_HEAL_NAMESPACES", "flux-system, kube-system ,flux-system,velero")
	got := AllowedNamespaces()
	if len(got) != 3 || got[0] != "flux-system" || got[1] != "kube-system" || got[2] != "velero" {
		t.Fatalf("AllowedNamespaces() = %v, want [flux-system kube-system velero]", got)
	}
	if !NamespaceAllowed("kube-system") {
		t.Fatal("expected kube-system allowed")
	}
	if NamespaceAllowed("1password") || NamespaceAllowed("kmc-nonprod") {
		t.Fatal("expected 1password and kmc-nonprod excluded from allowlist")
	}
}

func TestListAndPruneHelmSecretsHonorAllowlist(t *testing.T) {
	t.Setenv("HELM_HEAL_NAMESPACES", "allowed-ns")
	makeHelmSec := func(ns, rel, status, ver string, uid types.UID) *corev1.Secret {
		return &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: ns,
				Name:      "sh.helm.release.v1." + rel + ".v" + ver,
				UID:       uid,
				Labels: map[string]string{
					"owner":   "helm",
					"name":    rel,
					"status":  status,
					"version": ver,
				},
			},
			Type: corev1.SecretType(helmReleaseSecretType),
		}
	}
	a1 := makeHelmSec("allowed-ns", "app", "superseded", "1", "u-a1")
	a2 := makeHelmSec("allowed-ns", "app", "superseded", "2", "u-a2")
	a3 := makeHelmSec("allowed-ns", "app", "deployed", "3", "u-a3")
	d1 := makeHelmSec("denied-ns", "secret-app", "superseded", "1", "u-d1")
	d2 := makeHelmSec("denied-ns", "secret-app", "superseded", "2", "u-d2")
	d3 := makeHelmSec("denied-ns", "secret-app", "deployed", "3", "u-d3")

	cs := fake.NewSimpleClientset(a1, a2, a3, d1, d2, d3)
	// Reject cluster-wide Secret LIST (403) as under namespace-scoped RBAC.
	cs.PrependReactor("list", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.GetNamespace() == metav1.NamespaceAll {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "", nil)
		}
		return false, nil, nil
	})

	listed, err := ListHelmSecretsMeta(t.Context(), nil, cs, nil)
	if err != nil {
		t.Fatalf("ListHelmSecretsMeta with HELM_HEAL_NAMESPACES must scope per-namespace: %v", err)
	}
	if len(listed) != 3 {
		t.Fatalf("expected 3 secrets from allowed-ns, got %d", len(listed))
	}

	// PruneSupersededHelmSecretsFromList must skip denied-ns even when passed a cluster-wide list.
	all := []corev1.Secret{*a1, *a2, *a3, *d1, *d2, *d3}
	PruneSupersededHelmSecretsFromList(t.Context(), cs, all, nil, 0, LargeSecretCap{}, HelmSecretPruneHooks{})
	if _, err := cs.CoreV1().Secrets("denied-ns").Get(t.Context(), d1.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("denied-ns secret must NOT be deleted: %v", err)
	}
	if _, err := cs.CoreV1().Secrets("allowed-ns").Get(t.Context(), a1.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("allowed-ns superseded secret should be deleted, got err=%v", err)
	}
}
