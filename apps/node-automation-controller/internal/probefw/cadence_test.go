// cadence_test.go — unit tests for HeavyCadence, ConditionAgeOrPersisted,
// per-sweep memoized GetConfigMap/GetSecret, and PatchWorkloadAndStamp.
package probefw

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

func TestHeavyCadenceIntervalAndCycles(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	t.Run("clock interval skips Record on Infra and carries Result", func(t *testing.T) {
		var c HeavyCadence
		runs := 0
		r1 := c.Run(now, func() Result {
			runs++
			return Result{Infra: errors.New("transient")}
		})
		if r1.Infra == nil || !c.LastScan().IsZero() {
			t.Fatalf("failed scan should not stamp LastScan: infra=%v last=%v", r1.Infra, c.LastScan())
		}
		r2 := c.Run(now.Add(time.Minute), func() Result {
			runs++
			return Result{Why: "finding-1"}
		})
		if runs != 2 || r2.Why != "finding-1" || !c.LastScan().Equal(now.Add(time.Minute)) {
			t.Fatalf("unexpected retry run: runs=%d r2=%+v last=%v", runs, r2, c.LastScan())
		}
		// Inside 30m: carries r2 without running.
		r3 := c.Run(now.Add(15*time.Minute), func() Result {
			runs++
			return Result{Pass: true}
		})
		if runs != 2 || r3.Why != "finding-1" {
			t.Fatalf("expected carried result at +15m: runs=%d r3=%+v", runs, r3)
		}
		// At +30m from lastScan: due again.
		r4 := c.Run(now.Add(31*time.Minute), func() Result {
			runs++
			return Result{Pass: true}
		})
		if runs != 3 || !r4.Pass {
			t.Fatalf("expected scan at +31m: runs=%d r4=%+v", runs, r4)
		}
	})

	t.Run("cycle divider runs 1 and HeavyScanCycles+1", func(t *testing.T) {
		c := HeavyCadence{Cycles: HeavyScanCycles}
		runs := 0
		for i := 1; i <= HeavyScanCycles+1; i++ {
			c.Run(now, func() Result {
				runs++
				return Result{Why: "carried"}
			})
			wantRuns := 1
			if i == HeavyScanCycles+1 {
				wantRuns = 2
			}
			if runs != wantRuns {
				t.Fatalf("cycle %d: runs=%d, want %d", i, runs, wantRuns)
			}
		}
	})
}

func TestConditionAgeOrPersisted(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	var ledger state.FirstSeenLedger
	live := map[string]bool{}

	// Non-zero timestamp uses wall-clock delta directly.
	if ConditionAgeOrPersisted(&ledger, "k1", now.Add(-5*time.Minute), now, 10*time.Minute, live, logr.Discard()) {
		t.Fatal("5m age should be false for 10m minAge")
	}
	if !ConditionAgeOrPersisted(&ledger, "k1", now.Add(-10*time.Minute), now, 10*time.Minute, live, logr.Discard()) {
		t.Fatal("10m age should be true for 10m minAge")
	}

	// Zero timestamp falls back to FirstSeenLedger and adds key to live.
	if ConditionAgeOrPersisted(&ledger, "k2", time.Time{}, now, 10*time.Minute, live, logr.Discard()) {
		t.Fatal("initial zero-timestamp sighting should be false")
	}
	if !live["k2"] {
		t.Fatal("expected k2 recorded in live map")
	}
	if !ConditionAgeOrPersisted(&ledger, "k2", time.Time{}, now.Add(10*time.Minute), 10*time.Minute, live, logr.Discard()) {
		t.Fatal("zero-timestamp key persisted >=10m should be true")
	}
}

func TestGetConfigMapAndGetSecretMemoizePerSweep(t *testing.T) {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "cfg"}}
	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "sec"}}
	cs := fake.NewSimpleClientset(cm, sec)
	var cmGets, secGets atomic.Int32
	cs.PrependReactor("get", "configmaps", func(ktesting.Action) (bool, runtime.Object, error) {
		cmGets.Add(1)
		return false, nil, nil
	})
	cs.PrependReactor("get", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		secGets.Add(1)
		return false, nil, nil
	})

	d := NewDeps("test", cs, nil, nil, Config{})
	ctx := WithSweepSnapshot(t.Context(), d)

	for range 3 {
		if got, err := d.GetConfigMap(ctx, "apps", "cfg"); err != nil || got.Name != "cfg" {
			t.Fatalf("GetConfigMap = (%v,%v)", got, err)
		}
		if got, err := d.GetSecret(ctx, "apps", "sec"); err != nil || got.Name != "sec" {
			t.Fatalf("GetSecret = (%v,%v)", got, err)
		}
	}
	if cmGets.Load() != 1 || secGets.Load() != 1 {
		t.Fatalf("expected 1 Get each per sweep, got cm=%d sec=%d", cmGets.Load(), secGets.Load())
	}
}

func TestPatchWorkloadAndStamp(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web"}}
	cs := fake.NewSimpleClientset(dep)
	d := NewDeps("test", cs, nil, nil, Config{})
	ctx := WithSweepSnapshot(t.Context(), d)

	var heals state.CooldownSet
	patched, attempted, err := d.PatchWorkloadAndStamp(ctx, logr.Discard(), WorkloadPatchOpts{
		Kind:        "Deployment",
		Namespace:   "apps",
		Name:        "web",
		Obj:         dep,
		Action:      "restart-template",
		PatchType:   types.StrategicMergePatchType,
		Payload:     kube.RestartTemplatePatch(now),
		Now:         now,
		WorkloadKey: "apps/Deployment/web",
		Heals:       &heals,
		HealKey:     "Deployment/apps/web",
		StampAnno:   kube.AnnoLastSubPathReload,
	})
	if err != nil || !patched || !attempted {
		t.Fatalf("PatchWorkloadAndStamp = (%v,%v,%v), want (true,true,nil)", patched, attempted, err)
	}
	got, _ := cs.AppsV1().Deployments("apps").Get(ctx, "web", metav1.GetOptions{})
	if got.Annotations[kube.AnnoLastSubPathReload] == "" {
		t.Fatal("expected StampPersisted annotation written on Deployment")
	}
}
