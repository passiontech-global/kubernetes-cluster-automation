package registry

import (
	"testing"
)

func TestResolveModeModules_DisjointCompletePartition(t *testing.T) {
	allMods, err := ResolveModeModules(ModeAll)
	if err != nil || allMods != nil {
		t.Fatalf("ResolveModeModules(all) = (%v, %v), want (nil, nil)", allMods, err)
	}
	auditorNames, err := ResolveModeModules(ModeAuditor)
	if err != nil {
		t.Fatalf("ResolveModeModules(auditor): %v", err)
	}
	healerNames, err := ResolveModeModules(ModeHealer)
	if err != nil {
		t.Fatalf("ResolveModeModules(healer): %v", err)
	}
	if len(auditorNames) == 0 || len(healerNames) == 0 {
		t.Fatalf("expected non-empty auditor (%d) and healer (%d) slices", len(auditorNames), len(healerNames))
	}

	auditorMods, err := FilterModules(auditorNames)
	if err != nil {
		t.Fatalf("FilterModules(auditor): %v", err)
	}
	healerMods, err := FilterModules(healerNames)
	if err != nil {
		t.Fatalf("FilterModules(healer): %v", err)
	}

	seen := map[string]string{}
	for _, m := range auditorMods {
		if prev, dup := seen[m.Name]; dup {
			t.Fatalf("module %q duplicated in %s", m.Name, prev)
		}
		seen[m.Name] = ModeAuditor
	}
	for _, m := range healerMods {
		if prev, dup := seen[m.Name]; dup {
			t.Fatalf("module %q present in both %s and %s", m.Name, prev, ModeHealer)
		}
		seen[m.Name] = ModeHealer
	}
	if len(seen) != len(Modules) {
		t.Fatalf("partition covers %d modules, want %d", len(seen), len(Modules))
	}
	if seen["admission-webhook-guard"] != ModeAuditor {
		t.Fatalf("admission-webhook-guard must run in auditor, got %q", seen["admission-webhook-guard"])
	}
	if seen["helmrelease-unlocker"] != ModeHealer {
		t.Fatalf("helmrelease-unlocker must run in healer, got %q", seen["helmrelease-unlocker"])
	}
	if _, err := ResolveModeModules("bogus"); err == nil {
		t.Fatal("expected error for unknown -mode value")
	}
}
