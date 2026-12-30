// setup_test.go — registration coverage for the concourse-workdir-janitor module's
// Setup function.
package concoursejanitor

import (
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// The module must register its shell-operator queue name with the
// crontab-equivalent interval — the pairing is what keeps
// metrics/alerts compatible with the old hook names — and must
// register nothing when Deps.Disabled is stamped (the opt-in
// CONCOURSE_JANITOR_ENABLED gate is resolved by setupModules).
func TestSetupContract(t *testing.T) {
	testutil.PeriodicContract(t, Setup, shared.Deps{
		Name: "concourse-workdir-janitor",
		CS:   fake.NewSimpleClientset(),
		Dyn:  testutil.StubDyn(),
	}, "concourse-workdir-janitor", 30*time.Minute)

	m := testutil.NewStubManager()
	if err := Setup(shared.Deps{
		Name: "concourse-workdir-janitor",
		Mgr:  m,
		CS:   fake.NewSimpleClientset(),
		Dyn:  testutil.StubDyn(),
	}); err != nil {
		t.Fatalf("setup: %v", err)
	}
	p := m.Added[0].(*shared.Periodic)
	if p.RunTimeout != cjRunTimeout {
		t.Fatalf("RunTimeout = %s, want %s", p.RunTimeout, cjRunTimeout)
	}

	t.Run("configurable ATC URL and secret env vars", func(t *testing.T) {
		sc := loadCJSetupConfig()
		if sc.atcURL != cjATCBase || sc.secretNamespace != cjNamespace || sc.secretName != cjSecretName {
			t.Fatalf("defaults = (%q, %q, %q), want (%q, %q, %q)",
				sc.atcURL, sc.secretNamespace, sc.secretName, cjATCBase, cjNamespace, cjSecretName)
		}
		t.Setenv(cjATCURLEnv, "https://concourse.example.com")
		t.Setenv(cjSecretNamespaceEnv, "node-ops")
		t.Setenv(cjSecretNameEnv, "concourse-janitor-atc")
		sc = loadCJSetupConfig()
		if sc.atcURL != "https://concourse.example.com" ||
			sc.secretNamespace != "node-ops" ||
			sc.secretName != "concourse-janitor-atc" {
			t.Fatalf("overrides = (%q, %q, %q)", sc.atcURL, sc.secretNamespace, sc.secretName)
		}
	})

	t.Run("invalid ATC URL fails Setup", func(t *testing.T) {
		t.Setenv(cjATCURLEnv, "://not-a-url")
		if err := Setup(shared.Deps{
			Name: "concourse-workdir-janitor",
			Mgr:  testutil.NewStubManager(),
			CS:   fake.NewSimpleClientset(),
			Dyn:  testutil.StubDyn(),
		}); err == nil {
			t.Fatal("expected Setup error for invalid CONCOURSE_JANITOR_ATC_URL")
		}
	})
}
