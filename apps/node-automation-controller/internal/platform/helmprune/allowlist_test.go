package helmprune

import (
	"testing"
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
