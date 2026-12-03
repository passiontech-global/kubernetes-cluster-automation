// va_missing_node_test.go — the missing-node gate: the two-sighting
// grace window, the 5m age gate, node reappearances resetting the
// window and the Terminating skip.
package volumeattachmentcleaner

import (
	"context"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// ---------------------------------------------------------------------------
// missing_node
// ---------------------------------------------------------------------------

// A VA pointing at a deleted node is recorded on the first sighting
// and only reaped on the second — a one-off node List gap must never
// detach a volume.
func TestVACleanerMissingNodeTwoSightings(t *testing.T) {
	now := time.Now()
	cs := fake.NewSimpleClientset(
		vacNode("alive", corev1.ConditionTrue),
		vacAttachment("va-orphan", "gone-node", now.Add(-10*time.Minute)),
	)
	c := newVACleaner(cs, func() time.Time { return now })
	before := promtest.ToFloat64(
		metrics.VolumeAttachmentsCleanedTotal.WithLabelValues("missing_node"))

	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !vaExists(t, cs, "va-orphan") {
		t.Fatal("VA deleted on first orphan sighting")
	}
	if _, ok := c.orphanFirstSeen.Seen("va-orphan", time.Now()); !ok {
		t.Fatal("first sighting not recorded in orphanFirstSeen")
	}

	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if vaExists(t, cs, "va-orphan") {
		t.Fatal("VA not deleted on second consecutive sighting")
	}
	if got := promtest.ToFloat64(
		metrics.VolumeAttachmentsCleanedTotal.WithLabelValues("missing_node")) - before; got != 1 {
		t.Fatalf("missing_node counter delta = %v, want 1", got)
	}
	if _, ok := c.orphanFirstSeen.Seen("va-orphan", time.Now()); ok {
		t.Fatal("deleted VA still tracked in orphanFirstSeen")
	}
}

// The 5m age gate holds even on a second sighting — a fresh VA may
// still be racing its node create.
func TestVACleanerMissingNodeTooYoung(t *testing.T) {
	now := time.Now()
	cs := fake.NewSimpleClientset(
		vacNode("alive", corev1.ConditionTrue),
		vacAttachment("va-young", "gone-node", now.Add(-2*time.Minute)),
	)
	c := newVACleaner(cs, func() time.Time { return now })

	for range 2 {
		if err := c.run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if !vaExists(t, cs, "va-young") {
		t.Fatal("VA younger than 5m deleted despite second sighting")
	}
	// Past the age gate the next sighting reaps it.
	now = now.Add(4 * time.Minute)
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if vaExists(t, cs, "va-young") {
		t.Fatal("VA kept after both age gate and sightings passed")
	}
}

// A node that reappears resets the two-sighting window — the VA must
// be seen orphaned twice again before it is eligible.
func TestVACleanerNodeReappearsResetsGrace(t *testing.T) {
	now := time.Now()
	cs := fake.NewSimpleClientset(
		vacAttachment("va-flap", "flap-node", now.Add(-30*time.Minute)),
		vacNode("alive", corev1.ConditionTrue),
	)
	c := newVACleaner(cs, func() time.Time { return now })

	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	} // first sighting
	if _, err := cs.CoreV1().Nodes().Create(ctx,
		vacNode("flap-node", corev1.ConditionTrue), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.orphanFirstSeen.Seen("va-flap", time.Now()); ok {
		t.Fatal("orphan tracking not pruned when the node reappeared")
	}
	if err := cs.CoreV1().Nodes().Delete(ctx, "flap-node", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !vaExists(t, cs, "va-flap") {
		t.Fatal("VA deleted on first sighting after node re-flapped away")
	}
	if err := c.run(ctx); err != nil {
		t.Fatal(err)
	}
	if vaExists(t, cs, "va-flap") {
		t.Fatal("VA not deleted on second consecutive sighting")
	}
}

// A VA already in Terminating is never touched — a second delete
// cannot unstick its finalizer anyway.
func TestVACleanerSkipsTerminatingVA(t *testing.T) {
	now := time.Now()
	ts := metav1.NewTime(now.Add(-time.Hour))
	va := vacAttachment("va-terminating", "gone-node", now.Add(-30*time.Minute))
	va.DeletionTimestamp = &ts
	cs := fake.NewSimpleClientset(
		vacNode("alive", corev1.ConditionTrue), va)
	c := newVACleaner(cs, func() time.Time { return now })

	for range 3 {
		if err := c.run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if !vaExists(t, cs, "va-terminating") {
		t.Fatal("terminating VA touched")
	}
	if _, ok := c.orphanFirstSeen.Seen("va-terminating", time.Now()); ok {
		t.Fatal("terminating VA tracked as orphan")
	}
}

func TestVACleanerHardeningL13M27(t *testing.T) {
	t.Run("recreated VA prunes old-UID orphanFirstSeen entry instead of leaking (L13)", func(t *testing.T) {
		now := time.Now()
		vaOld := vacAttachment("va-reborn", "gone-node", now.Add(-10*time.Minute))
		vaOld.UID = types.UID("uid-old")
		cs := fake.NewSimpleClientset(vacNode("alive", corev1.ConditionTrue), vaOld)
		c := newVACleaner(cs, func() time.Time { return now })
		if err := c.run(ctx); err != nil {
			t.Fatal(err)
		}
		if _, ok := c.orphanFirstSeen.Seen("va-reborn/uid-old", now); !ok {
			t.Fatal("uid-old entry missing after cycle 1")
		}
		// Recreate same-named VA with new UID before cycle 2.
		_ = cs.StorageV1().VolumeAttachments().Delete(ctx, "va-reborn", metav1.DeleteOptions{})
		vaNew := vacAttachment("va-reborn", "gone-node", now.Add(-10*time.Minute))
		vaNew.UID = types.UID("uid-new")
		if _, err := cs.StorageV1().VolumeAttachments().Create(ctx, vaNew, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := c.run(ctx); err != nil {
			t.Fatal(err)
		}
		if _, ok := c.orphanFirstSeen.Seen("va-reborn/uid-old", now); ok {
			t.Fatal("stale uid-old entry leaked in orphanFirstSeen after VA recreation")
		}
		if !vaExists(t, cs, "va-reborn") {
			t.Fatal("uid-new VA was deleted on its first sighting")
		}
	})

	t.Run("context.Canceled on confirmLiveNode does not IncError (M27)", func(t *testing.T) {
		now := time.Now()
		va := vacAttachment("va-cancel", "gone-node", now.Add(-10*time.Minute))
		va.UID = types.UID("uid-cancel")
		cs := fake.NewSimpleClientset(vacNode("alive", corev1.ConditionTrue), va)
		c := newVACleaner(cs, func() time.Time { return now })
		c.queue = "vac-m27-cancel"
		c.orphanFirstSeen.Seed(vaFirstSeenKey(va), now.Add(-time.Minute))

		cs.PrependReactor("get", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, context.Canceled
		})
		before := testutil.QueueErrorCount(t, c.queue)
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if err := c.run(cctx); err != nil {
			t.Fatal(err)
		}
		if delta := testutil.QueueErrorCount(t, c.queue) - before; delta != 0 {
			t.Fatalf("IncError delta on context.Canceled = %v, want 0", delta)
		}
	})
}
