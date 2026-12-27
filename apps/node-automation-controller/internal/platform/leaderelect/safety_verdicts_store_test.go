package leaderelect

import (
	"testing"
	"time"

	"github.com/go-logr/logr"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func TestSafetyVerdictStoreWriterToReaderAndCollisionGuard(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset()

	// Collision with reserved leader Lease disables store cleanly.
	colliding := NewSafetyVerdictStore(cs, "node-ops", "node-ops-auditor.passiontech.dev",
		SafetyVerdictModeWriter, heal.NewPolicy(), logr.Discard(), "node-ops-auditor.passiontech.dev")
	if !colliding.isDisabled() {
		t.Fatal("safety verdict store colliding with leader Lease must be disabled")
	}

	auditorPol := heal.NewPolicy()
	auditorPol.ConfigurePartitionGuard(heal.PartitionGuardConfig{Enabled: true, Now: func() time.Time { return now }})
	auditorPol.SetStatefulDrainSafe(false, []string{"ceph nearfull"}, now)
	auditorPol.TripControlPlane("etcd_alarm_nospace", 15*time.Minute, now)

	writer := NewSafetyVerdictStore(cs, "node-ops", DefaultSafetyVerdictsLeaseName,
		SafetyVerdictModeWriter, auditorPol, logr.Discard(), "node-ops-auditor.passiontech.dev")
	writer.Now = func() time.Time { return now }
	writer.LocalStormsFn = func() []string { return []string{heal.StormSignalCoreDNSForwardSat} }
	if !writer.NeedLeaderElection() {
		t.Fatal("writer must require leader election")
	}
	if err := writer.SyncOnce(t.Context()); err != nil {
		t.Fatalf("writer SyncOnce: %v", err)
	}

	healerPol := heal.NewPolicy()
	healerPol.ConfigurePartitionGuard(heal.PartitionGuardConfig{Enabled: true, Now: func() time.Time { return now }})
	healerPol.RequireCrossProcessSafety(15 * time.Minute)

	reader := NewSafetyVerdictStore(cs, "node-ops", DefaultSafetyVerdictsLeaseName,
		SafetyVerdictModeReader, healerPol, logr.Discard(), "node-ops-healer.passiontech.dev")
	reader.Now = func() time.Time { return now }
	if reader.NeedLeaderElection() {
		t.Fatal("reader should not wait for leader election")
	}
	if err := reader.SyncOnce(t.Context()); err != nil {
		t.Fatalf("reader SyncOnce: %v", err)
	}
	if safe, reasons := healerPol.IsStatefulDrainSafeAt(now, 15*time.Minute); safe || len(reasons) == 0 {
		t.Fatalf("healer StatefulDrainSafe = (%v, %v), want false", safe, reasons)
	}
	if frozen, reason := healerPol.PartitionFrozen(); !frozen || reason != "etcd_alarm_nospace" {
		t.Fatalf("healer PartitionFrozen = (%v, %q), want (true, etcd_alarm_nospace)", frozen, reason)
	}
}

func TestHealStateStoreModeDefaultLeaderCollisionAnd409Merge(t *testing.T) {
	t.Parallel()

	if got := DefaultHealStateLeaseNameForMode("auditor"); got != "" {
		t.Fatalf("auditor default lease = %q, want empty", got)
	}
	if got := DefaultHealStateLeaseNameForMode("healer"); got != DefaultHealerStateLeaseName {
		t.Fatalf("healer default lease = %q, want %q", got, DefaultHealerStateLeaseName)
	}
	if got := DefaultHealStateLeaseNameForMode("all"); got != DefaultHealStateLeaseName {
		t.Fatalf("all default lease = %q, want %q", got, DefaultHealStateLeaseName)
	}

	now := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset()

	// Colliding with mode-suffixed effLeaderID must disable HealStateStore.
	colliding := NewHealStateStoreWithLeaderLease(cs, "node-ops", "node-ops-healer.passiontech.dev",
		"node-ops-healer.passiontech.dev", heal.NewPolicy(), logr.Discard())
	if !colliding.isDisabled() {
		t.Fatal("HealStateStore colliding with effLeaderID must be disabled")
	}

	// 409 Conflict retry must merge remote state rather than blindly overwriting it.
	remotePol := heal.NewPolicy()
	remotePol.ConfigureBudget(10, 5*time.Minute)
	remotePol.ConfigureTargetBreaker(3, time.Hour)
	_, _ = remotePol.TryAcquireTarget("mod-remote", "node-remote", now.Add(-time.Minute))
	remoteRaw, err := remotePol.MarshalState(now)
	if err != nil {
		t.Fatalf("MarshalState(remote): %v", err)
	}

	localPol := heal.NewPolicy()
	localPol.ConfigureBudget(10, 5*time.Minute)
	localPol.ConfigureTargetBreaker(3, time.Hour)

	cs2 := fake.NewSimpleClientset(&coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "node-ops",
			Name:      DefaultHealerStateLeaseName,
		},
	})

	store := NewHealStateStoreWithLeaderLease(cs2, "node-ops", DefaultHealerStateLeaseName,
		"node-ops-healer.passiontech.dev", localPol, logr.Discard())
	store.Now = func() time.Time { return now }
	if err := store.Hydrate(t.Context()); err != nil {
		t.Fatalf("initial Hydrate: %v", err)
	}

	// Record local mutation, then inject a 409 Conflict on first Update where
	// the remote Lease now carries mod-remote/node-remote.
	_, _ = localPol.TryAcquireTarget("mod-local", "node-local", now)
	conflictOnce := false
	cs2.PrependReactor("update", "leases", func(act ktesting.Action) (bool, runtime.Object, error) {
		if !conflictOnce {
			conflictOnce = true
			// Mutate backing Lease so retry GET sees remote state.
			l, _ := cs2.Tracker().Get(schema.GroupVersionResource{Group: "coordination.k8s.io", Version: "v1", Resource: "leases"}, "node-ops", DefaultHealerStateLeaseName)
			leaseObj := l.(*coordinationv1.Lease).DeepCopy()
			leaseObj.Annotations = map[string]string{kube.AnnoHealState: string(remoteRaw)}
			_ = cs2.Tracker().Update(schema.GroupVersionResource{Group: "coordination.k8s.io", Version: "v1", Resource: "leases"}, leaseObj, "node-ops")
			return true, nil, apierrors.NewConflict(schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"}, DefaultHealerStateLeaseName, nil)
		}
		return false, nil, nil
	})

	if err := store.Flush(t.Context()); err != nil {
		t.Fatalf("Flush with 409 merge: %v", err)
	}

	// Verify the persisted Lease now contains BOTH mod-local and mod-remote!
	saved, err := cs2.CoordinationV1().Leases("node-ops").Get(t.Context(), DefaultHealerStateLeaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get saved lease: %v", err)
	}
	verifyPol := heal.NewPolicy()
	verifyPol.ConfigureBudget(10, 5*time.Minute)
	verifyPol.ConfigureTargetBreaker(3, time.Hour)
	if err := verifyPol.HydrateState([]byte(saved.Annotations[kube.AnnoHealState]), now); err != nil {
		t.Fatalf("HydrateState(verify): %v", err)
	}
	// Each target had 1 hit; with limit=3, 2 more hits succeed and 3rd opens breaker if merged!
	for _, target := range [][2]string{{"mod-local", "node-local"}, {"mod-remote", "node-remote"}} {
		if ok, _ := verifyPol.TryAcquireTarget(target[0], target[1], now.Add(time.Second)); !ok {
			t.Fatalf("%s/%s 2nd hit should succeed", target[0], target[1])
		}
		if ok, _ := verifyPol.TryAcquireTarget(target[0], target[1], now.Add(2*time.Second)); !ok {
			t.Fatalf("%s/%s 3rd hit should succeed", target[0], target[1])
		}
		if ok, _ := verifyPol.TryAcquireTarget(target[0], target[1], now.Add(3*time.Second)); ok {
			t.Fatalf("%s/%s 4th hit must open breaker (proving 409 merge preserved both entries)", target[0], target[1])
		}
	}
}

func TestValidateSafetyVerdictsLeaseNameRejectsCollisions(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{
		"",
		DefaultLeaseName,
		"node-ops-healer.passiontech.dev",
		DefaultHealerStateLeaseName,
	} {
		if err := ValidateSafetyVerdictsLeaseName(bad, "node-ops-healer.passiontech.dev", DefaultHealerStateLeaseName); err == nil {
			t.Fatalf("ValidateSafetyVerdictsLeaseName(%q) = nil, want collision/empty error", bad)
		}
	}
	if err := ValidateSafetyVerdictsLeaseName(DefaultSafetyVerdictsLeaseName, "node-ops-healer.passiontech.dev", DefaultHealerStateLeaseName); err != nil {
		t.Fatalf("ValidateSafetyVerdictsLeaseName(default) = %v, want nil", err)
	}
}
