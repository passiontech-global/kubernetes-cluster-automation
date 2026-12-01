// dryrun_test.go — regression coverage for dry-run and self-heal enforcement in volumeattachmentcleaner.
package volumeattachmentcleaner

import (
	"sync/atomic"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestVolumeAttachmentCleanerDryRunAndSelfHealDisabled(t *testing.T) {
	t.Run("NODE_AUTOMATION_DRY_RUN_MODULES suppresses VA delete, finalizer strip, and metrics", func(t *testing.T) {
		heal.ConfigureDryRun(false, map[string]bool{"volumeattachment-cleaner": true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
		testutil.CleanupMetric(t, metrics.VolumeAttachmentsCleanedTotal, "missing_node")
		testutil.CleanupMetric(t, metrics.VolumeAttachmentFinalizersRemovedTotal, "gone-node")

		now := time.Now()
		vaDel := vacAttachment("va-del", "gone-node", now.Add(-2*time.Hour))
		vaStrip := vacAttachment("va-strip", "gone-node", now.Add(-2*time.Hour))
		vaStrip.DeletionTimestamp = &metav1.Time{Time: now.Add(-2 * time.Hour)}
		vaStrip.Finalizers = []string{"external-attacher/test-csi"}

		cs := fake.NewSimpleClientset(vacNode("live-node", corev1.ConditionTrue), vaDel, vaStrip)
		var writes atomic.Int32
		for _, verb := range []string{"delete", "patch"} {
			cs.PrependReactor(verb, "volumeattachments", func(ktesting.Action) (bool, runtime.Object, error) {
				writes.Add(1)
				return false, nil, nil
			})
		}

		c := newVACleaner(cs, shared.NewClock(func() time.Time { return now }))
		c.orphanFirstSeen.Observe(vaFirstSeenKey(vaDel), now.Add(-time.Hour))
		if err := c.run(heal.WithModule(ctx, "volumeattachment-cleaner")); err != nil {
			t.Fatalf("dry-run c.run: %v", err)
		}
		if writes.Load() != 0 {
			t.Fatalf("expected 0 writes under dry-run, got %d", writes.Load())
		}
		if got := promtestutil.ToFloat64(metrics.VolumeAttachmentsCleanedTotal.WithLabelValues("missing_node")); got != 0 {
			t.Fatalf("VolumeAttachmentsCleanedTotal = %v, want 0", got)
		}
		if got := promtestutil.ToFloat64(metrics.VolumeAttachmentFinalizersRemovedTotal.WithLabelValues("gone-node")); got != 0 {
			t.Fatalf("VolumeAttachmentFinalizersRemovedTotal = %v, want 0", got)
		}
		if !vaExists(t, cs, "va-del") || !vaExists(t, cs, "va-strip") {
			t.Fatal("VAs were mutated despite dry-run")
		}
	})

	t.Run("passiontech.dev/self-heal disabled suppresses delete of that VA only", func(t *testing.T) {
		now := time.Now()
		vaDisabled := vacAttachment("va-disabled", "gone-node", now.Add(-2*time.Hour))
		vaDisabled.Annotations = map[string]string{kube.AnnoSelfHeal: "disabled"}
		vaEnabled := vacAttachment("va-enabled", "gone-node", now.Add(-2*time.Hour))

		cs := fake.NewSimpleClientset(vacNode("live-node", corev1.ConditionTrue), vaDisabled, vaEnabled)
		c := newVACleaner(cs, shared.NewClock(func() time.Time { return now }))
		c.orphanFirstSeen.Observe(vaFirstSeenKey(vaDisabled), now.Add(-time.Hour))
		c.orphanFirstSeen.Observe(vaFirstSeenKey(vaEnabled), now.Add(-time.Hour))
		if err := c.run(ctx); err != nil {
			t.Fatalf("c.run: %v", err)
		}
		if !vaExists(t, cs, "va-disabled") {
			t.Fatal("va-disabled deleted despite passiontech.dev/self-heal=disabled")
		}
		if vaExists(t, cs, "va-enabled") {
			t.Fatal("va-enabled should have been deleted")
		}
	})
}
