package fluentbitroller

import (
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestH1AndH34FluentbitDryRunAndSecretSelfHeal(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	t.Run("dry_run_on_flux_daemonset_does_not_poison_flux_patch_gate", func(t *testing.T) {
		sec := pipelineSecret(map[string]string{kube.AnnoRolledConfigHash: "old"})
		sec.Data = map[string][]byte{"fluent-bit.conf": []byte("new-cfg")}
		ds := fluentBitDS(1, 1, 2, 2)
		ds.Labels = map[string]string{"kustomize.toolkit.fluxcd.io/name": "fluent"}
		ds.Annotations = map[string]string{kube.AnnoSelfHeal: "audit"}

		cs := fake.NewSimpleClientset(sec, ds)
		r := &fluentBitRoller{
			cs:    cs,
			dyn:   testutil.NewDynamicClient(),
			queue: "fluent-bit-config-roller",
			now:   shared.NewClock(func() time.Time { return now }),
		}
		beforeConflict := promtestutil.ToFloat64(metrics.HealGitOpsConflictTotal.WithLabelValues("daemonset"))
		for i := range 4 {
			r.now = shared.NewClock(func() time.Time { return now.Add(time.Duration(i) * time.Minute) })
			if _, err := r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: fluentNS, Name: pipelineName}}); err != nil {
				t.Fatalf("Reconcile %d: %v", i, err)
			}
		}
		if got := promtestutil.ToFloat64(metrics.HealGitOpsConflictTotal.WithLabelValues("daemonset")) - beforeConflict; got != 0 {
			t.Fatalf("dry-run Reconcile incremented HealGitOpsConflictTotal by %v, want 0", got)
		}
		if !heal.FluxPatchGate("daemonset", ds, "fluent-system/fluent-bit", now.Add(5*time.Minute)) {
			t.Fatal("FluxPatchGate was poisoned during dry-run Reconcile")
		}
	})

	t.Run("secret_self_heal_and_cached_vs_live_secret_assignment", func(t *testing.T) {
		cachedSec := pipelineSecret(map[string]string{kube.AnnoRolledConfigHash: "old"})
		cachedSec.Data = map[string][]byte{"fluent-bit.conf": []byte("new-cfg")}

		// Live Secret carries passiontech.dev/self-heal: audit while cached copy did not!
		liveSec := cachedSec.DeepCopy()
		liveSec.Annotations[kube.AnnoSelfHeal] = "audit"
		ds := fluentBitDS(1, 1, 2, 2)

		cs := fake.NewSimpleClientset(liveSec, ds)
		r := &fluentBitRoller{
			cs:           cs,
			dyn:          testutil.NewDynamicClient(),
			secretReader: &cacheReader{sec: cachedSec},
			queue:        "fluent-bit-config-roller",
			now:          shared.NewClock(func() time.Time { return now }),
		}
		if _, err := r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: fluentNS, Name: pipelineName}}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		gotDS, _ := cs.AppsV1().DaemonSets(fluentNS).Get(t.Context(), "fluent-bit", metav1.GetOptions{})
		if gotDS.Spec.Template.Annotations[kube.AnnoRolledConfigHash] != "" {
			t.Fatal("DaemonSet rolled despite live Secret carrying passiontech.dev/self-heal=audit")
		}
	})
}
