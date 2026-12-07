package registry

import "testing"

func TestResolveDryRunModules(t *testing.T) {
	t.Run("empty returns disabled", func(t *testing.T) {
		sel, err := ResolveDryRunModules("   ")
		if err != nil {
			t.Fatalf("ResolveDryRunModules: %v", err)
		}
		if sel.All || len(sel.Modules) != 0 {
			t.Fatalf("got %+v, want empty", sel)
		}
	})

	t.Run("wildcard selects all", func(t *testing.T) {
		sel, err := ResolveDryRunModules("*")
		if err != nil {
			t.Fatalf("ResolveDryRunModules(*): %v", err)
		}
		if !sel.All {
			t.Fatal("expected All=true for *")
		}
	})

	t.Run("expands @group and module names", func(t *testing.T) {
		sel, err := ResolveDryRunModules("node-labeler, @apiserver")
		if err != nil {
			t.Fatalf("ResolveDryRunModules: %v", err)
		}
		if sel.All {
			t.Fatal("expected All=false")
		}
		for _, want := range []string{"node-labeler", "admission-webhook-guard", "apiserver-endpoint-guard", "apiservice-guard"} {
			if !sel.Modules[want] {
				t.Fatalf("missing expanded module %q in %+v", want, sel.Modules)
			}
		}
	})

	t.Run("unknown entry returns error", func(t *testing.T) {
		if _, err := ResolveDryRunModules("no-such-module"); err == nil {
			t.Fatal("expected error for unknown module")
		}
	})

	t.Run("accepts sub-module dry-run key operator-workqueue-watchdog-flux-progressing", func(t *testing.T) {
		sel, err := ResolveDryRunModules(DryRunSubmoduleFluxProgressing)
		if err != nil {
			t.Fatalf("ResolveDryRunModules(%q): %v", DryRunSubmoduleFluxProgressing, err)
		}
		if sel.All || !sel.Modules[DryRunSubmoduleFluxProgressing] {
			t.Fatalf("unexpected selection %+v", sel)
		}
		if sel.Modules["operator-workqueue-watchdog"] {
			t.Fatal("sub-module dry-run key must not force parent operator-workqueue-watchdog into dry-run")
		}
	})
}
