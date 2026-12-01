// dryrun_test.go — regression coverage for dry-run and self-heal enforcement in orphanendpointslicecleaner.
package orphanendpointslicecleaner

import (
	"sync/atomic"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestOrphanEndpointSliceCleanerDryRunAndSelfHealDisabled(t *testing.T) {
	t.Run("NODE_AUTOMATION_DRY_RUN_MODULES suppresses orphan delete, ghost patch, and metrics", func(t *testing.T) {
		heal.ConfigureDryRun(false, map[string]bool{"orphan-endpointslice-cleaner": true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
		testutil.CleanupMetric(t, metrics.OrphanEndpointSlicesCleanedTotal, "apps")

		now := time.Now()
		orphan := oescSlice("apps", "gone-abc", "gone", 30*time.Minute)
		ghost := oescSlice("apps", "live-ghost", "live-svc", 30*time.Minute)
		ghost.Endpoints = []discoveryv1.Endpoint{
			{
				Addresses: []string{"10.0.0.1"},
				TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "live-pod", UID: "pod-live"},
			},
			{
				Addresses: []string{"10.0.0.2"},
				TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "ghost-pod", UID: "pod-gone"},
			},
		}
		livePod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "live-pod", UID: "pod-live"}}

		cs := fake.NewSimpleClientset(
			oescService("default", "kubernetes"),
			oescService("apps", "live-svc"),
			livePod,
			orphan,
			ghost,
		)
		var writes atomic.Int32
		for _, verb := range []string{"delete", "patch"} {
			cs.PrependReactor(verb, "endpointslices", func(ktesting.Action) (bool, runtime.Object, error) {
				writes.Add(1)
				return false, nil, nil
			})
		}

		c := &orphanEndpointSliceCleaner{
			cs: cs, queue: "orphan-endpointslice-cleaner",
			now: shared.NewClock(func() time.Time { return now }),
		}
		c.absentStreak.Hit(oescStreakKey(orphan))
		c.ghostStreak.Hit("ghost:apps/live-ghost/" + string(ghost.UID) + "/pod-gone")

		if err := c.run(heal.WithModule(ctx, "orphan-endpointslice-cleaner")); err != nil {
			t.Fatalf("dry-run c.run: %v", err)
		}
		if writes.Load() != 0 {
			t.Fatalf("expected 0 writes under dry-run, got %d", writes.Load())
		}
		if got := ptestutil.ToFloat64(metrics.OrphanEndpointSlicesCleanedTotal.WithLabelValues("apps")); got != 0 {
			t.Fatalf("OrphanEndpointSlicesCleanedTotal = %v, want 0", got)
		}
		if !oescSliceExists(t, cs, "apps", "gone-abc") {
			t.Fatal("orphan slice deleted despite dry-run")
		}
	})

	t.Run("passiontech.dev/self-heal disabled on EndpointSlice suppresses delete", func(t *testing.T) {
		now := time.Now()
		orphan := oescSlice("apps", "gone-disabled", "gone", 30*time.Minute)
		orphan.Annotations = map[string]string{kube.AnnoSelfHeal: "disabled"}
		orphan.UID = types.UID("uid-dis")

		cs := fake.NewSimpleClientset(oescService("default", "kubernetes"), orphan)
		c := &orphanEndpointSliceCleaner{
			cs: cs, queue: "orphan-endpointslice-cleaner",
			now: shared.NewClock(func() time.Time { return now }),
		}
		c.absentStreak.Hit(oescStreakKey(orphan))
		if err := c.run(ctx); err != nil {
			t.Fatalf("c.run: %v", err)
		}
		if !oescSliceExists(t, cs, "apps", "gone-disabled") {
			t.Fatal("gone-disabled deleted despite passiontech.dev/self-heal=disabled")
		}
	})
}
