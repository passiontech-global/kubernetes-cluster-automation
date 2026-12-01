// dryrun_test.go — regression coverage for dry-run and self-heal enforcement in ciliumidentityauditor.
package ciliumidentityauditor

import (
	"sync/atomic"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestCiliumIdentityAuditorDryRunAndSelfHealDisabled(t *testing.T) {
	t.Run("NODE_AUTOMATION_DRY_RUN_MODULES suppresses GC deletes and metrics", func(t *testing.T) {
		heal.ConfigureDryRun(false, map[string]bool{"cilium-identity-auditor": true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

		now := time.Now()
		dyn := testutil.NewDynamicClient(ciliumIdentityAged("8201", now.Add(-time.Hour)))
		var deletes atomic.Int32
		dyn.PrependReactor("delete", "*", func(clienttesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		cs := fake.NewSimpleClientset(readyNode("n1"))
		a := newGCAuditor(cs, dyn, now)
		a.orphanFirstSeen.Observe("8201", now.Add(-time.Hour))

		before := promtestutil.ToFloat64(metrics.CiliumIdentitiesCollectedTotal)
		if err := a.run(heal.WithModule(ctx, "cilium-identity-auditor")); err != nil {
			t.Fatalf("dry-run a.run: %v", err)
		}
		if deletes.Load() != 0 {
			t.Fatalf("expected 0 deletes under dry-run, got %d", deletes.Load())
		}
		if got := promtestutil.ToFloat64(metrics.CiliumIdentitiesCollectedTotal); got != before {
			t.Fatalf("CiliumIdentitiesCollectedTotal inflated under dry-run: %v -> %v", before, got)
		}
		if !identityExists(t, dyn, "8201") {
			t.Fatal("identity 8201 deleted despite dry-run")
		}
	})

	t.Run("passiontech.dev/self-heal disabled suppresses delete of that identity", func(t *testing.T) {
		now := time.Now()
		idDisabled := ciliumIdentityAged("8202", now.Add(-time.Hour))
		idDisabled.SetAnnotations(map[string]string{kube.AnnoSelfHeal: "disabled"})
		idEnabled := ciliumIdentityAged("8203", now.Add(-time.Hour))
		dyn := testutil.NewDynamicClient(idDisabled, idEnabled)
		cs := fake.NewSimpleClientset(readyNode("n1"))
		a := newGCAuditor(cs, dyn, now)
		a.orphanFirstSeen.Observe("8202", now.Add(-time.Hour))
		a.orphanFirstSeen.Observe("8203", now.Add(-time.Hour))

		if err := a.run(ctx); err != nil {
			t.Fatalf("a.run: %v", err)
		}
		if !identityExists(t, dyn, "8202") {
			t.Fatal("identity 8202 deleted despite passiontech.dev/self-heal=disabled")
		}
		if identityExists(t, dyn, "8203") {
			t.Fatal("identity 8203 should have been deleted")
		}
	})
}
