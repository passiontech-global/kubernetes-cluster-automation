// dryrun_test.go — regression coverage for dry-run / self-heal enforcement and
// budget refund in fluentbit-config-roller.
package fluentbitroller

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestFluentBitRollerDryRun(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	t.Run("dry-run module suppresses DS restart and Secret stamp and refunds budget", func(t *testing.T) {
		heal.ConfigureDryRun(false, map[string]bool{"fluent-bit-config-roller": true})
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() {
			heal.ConfigureDryRun(false, nil)
			heal.ConfigureBudget(0, 0)
		})

		sec := pipelineSecret(map[string]string{
			kube.AnnoFluentConfigHash: "new-hash",
		})
		ds := fluentBitDS(1, 1, 2, 2)
		cs := fake.NewSimpleClientset(sec, ds)
		dyn := testutil.NewDynamicClient()
		var patches atomic.Int32
		cs.PrependReactor("patch", "*", func(ktesting.Action) (bool, runtime.Object, error) {
			patches.Add(1)
			return false, nil, nil
		})

		r := &fluentBitRoller{
			cs:    cs,
			dyn:   dyn,
			queue: "fluent-bit-config-roller",
			now:   shared.NewClock(func() time.Time { return now }),
		}
		ctx := heal.WithModule(t.Context(), "fluent-bit-config-roller")
		if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if patches.Load() != 0 {
			t.Fatalf("expected 0 patches under dry-run, got %d", patches.Load())
		}
		if proceed, _ := heal.Gate(t.Context(), logr.Discard(), nil, cs, dyn, "after", now); !proceed {
			t.Fatal("expected budget grant to be refunded after dry-run suppression")
		}
	})

	t.Run("self-heal=audit on Secret suppresses idempotent secret stamp", func(t *testing.T) {
		sec := pipelineSecret(map[string]string{
			kube.AnnoFluentConfigHash: "same-hash",
			kube.AnnoSelfHeal:         "audit",
		})
		ds := fluentBitDS(1, 1, 2, 2)
		ds.Spec.Template.Annotations = map[string]string{kube.AnnoRolledConfigHash: "same-hash"}
		cs := fake.NewSimpleClientset(sec, ds)
		var patches atomic.Int32
		cs.PrependReactor("patch", "*", func(ktesting.Action) (bool, runtime.Object, error) {
			patches.Add(1)
			return false, nil, nil
		})

		r := &fluentBitRoller{
			cs:    cs,
			dyn:   testutil.StubDyn(),
			queue: "fluent-bit-config-roller",
			now:   shared.NewClock(func() time.Time { return now }),
		}
		if _, err := r.Reconcile(t.Context(), reconcile.Request{}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if patches.Load() != 0 {
			t.Fatalf("expected 0 patches under self-heal=audit, got %d", patches.Load())
		}
		got := getPipelineSecret(t, cs)
		if got.Annotations[kube.AnnoRolledConfigHash] != "" {
			t.Fatalf("secret stamped under self-heal=audit: %v", got.Annotations)
		}
		_ = metav1.GetOptions{}
	})
}
