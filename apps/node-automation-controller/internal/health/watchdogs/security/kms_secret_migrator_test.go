package security

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func TestKMSSecretMigratorDisabledByDefaultNoOp(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_TARGET_KEY_ID", "")
	t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_HEAL_ENABLED", "false")

	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "s1"},
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewKMSSecretMigrator(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass when target key unset, got %+v", res)
	}
}

func TestKMSSecretMigratorAuditsAndThrottlesPatches(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_TARGET_KEY_ID", "kek-v2")
	t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_HEAL_ENABLED", "true")

	objs := make([]runtime.Object, 0, 14)
	objs = append(objs, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "app"}})
	for i := 0; i < 12; i++ {
		objs = append(objs, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "app",
				Name:      "sec-" + string(rune('a'+i)),
			},
		})
	}
	// Already migrated secret
	objs = append(objs, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "app",
			Name:        "sec-done",
			Annotations: map[string]string{kube.AnnoKMSKeyGeneration: "kek-v2"},
		},
	})

	cs := fake.NewSimpleClientset(objs...)
	var patches atomic.Int32
	cs.PrependReactor("patch", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
		patches.Add(1)
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, probetest.OpDyn())
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(p, base)
	chk := NewKMSSecretMigrator(p)

	// Sweep 1: detects 12 unmigrated, patches cap=10, emits progress 1/13.
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL with pending secrets, got %+v", res)
	}
	if patches.Load() != 10 {
		t.Fatalf("patches = %d, want 10 (cap per pass)", patches.Load())
	}
	prog := probetest.FindMetric(t, "node_automation_kms_secret_migration_progress", map[string]string{"target_key": "kek-v2"})
	if prog == nil || prog.GetGauge().GetValue() <= 0 || prog.GetGauge().GetValue() >= 0.2 {
		t.Fatalf("progress gauge = %v, want 1/13", prog)
	}
	pend := probetest.FindMetric(t, "node_automation_kms_secrets_unmigrated", map[string]string{"namespace": "app", "target_key": "kek-v2"})
	if pend == nil || pend.GetGauge().GetValue() != 12 {
		t.Fatalf("unmigrated gauge = %v, want 12", pend)
	}

	// Sweep 2 at +5m: HeavyCadence caches result and does not patch again.
	probetest.FreezeNow(p, base.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || patches.Load() != 10 {
		t.Fatalf("cadence must carry forward without re-patching: res=%+v patches=%d", res2, patches.Load())
	}

	// Sweep 3 at +31m: HeavyCadence due again; patches remaining 2 secrets.
	probetest.FreezeNow(p, base.Add(31*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if res3.Pass || patches.Load() != 12 {
		t.Fatalf("expected remaining 2 secrets patched (total 12), got patches=%d res=%+v", patches.Load(), res3)
	}

	// Sweep 4 at +62m: all 13 migrated -> clean Pass + progress=1.
	probetest.FreezeNow(p, base.Add(62*time.Minute))
	res4 := probetest.Drive(t, t.Context(), p, chk)
	if !res4.Pass || res4.Infra != nil {
		t.Fatalf("expected Pass once all secrets migrated, got %+v", res4)
	}
	prog4 := probetest.FindMetric(t, "node_automation_kms_secret_migration_progress", map[string]string{"target_key": "kek-v2"})
	if prog4 == nil || prog4.GetGauge().GetValue() != 1 {
		t.Fatalf("expected progress=1 after completion, got %v", prog4)
	}
}

func TestKMSSecretMigratorRespectsDryRunAndMaintenance(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_TARGET_KEY_ID", "kek-v3")
	t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_HEAL_ENABLED", "true")
	heal.ConfigureDryRun(false, map[string]bool{CheckNameKMSSecretMigrator: true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "default",
			Name:        "sec-a",
			Annotations: map[string]string{},
		},
	})
	var patches atomic.Int32
	cs.PrependReactor("patch", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
		patches.Add(1)
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewKMSSecretMigrator(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected FAIL finding for unmigrated secret, got %+v", res)
	}
	if patches.Load() != 0 {
		t.Fatalf("dry-run must suppress Secret patches, got %d", patches.Load())
	}

	// Verify list error returns Infra.
	csErr := fake.NewSimpleClientset()
	csErr.PrependReactor("list", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("etcd down")
	})
	pErr := probetest.NewDeps(csErr, probetest.OpDyn())
	chkErr := NewKMSSecretMigrator(pErr)
	if r := probetest.Drive(t, t.Context(), pErr, chkErr); r.Infra == nil || !strings.Contains(r.Infra.Error(), "etcd down") {
		t.Fatalf("expected Infra error on secret list failure, got %+v", r)
	}
}

func TestKMSSecretMigratorConflictRefundsBudgetAndSkipsIncError(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_TARGET_KEY_ID", "kek-v3")
	t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_HEAL_ENABLED", "true")
	heal.ConfigureBudget(1, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "sec-conflict"},
	})
	cs.PrependReactor("patch", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, "sec-conflict", errors.New("conflict"))
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewKMSSecretMigrator(p)

	beforeErrs := probetest.CounterSnapshot(t, p.Name)
	_ = probetest.Drive(t, t.Context(), p, chk)

	probetest.AssertCounterDelta(t, p.Name, beforeErrs, 0)
	if proceed, _ := p.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "verify-refund", Cooldown: time.Minute, Now: now}); !proceed {
		t.Fatal("409 Conflict on secret patch must refund fleet budget grant")
	}
}

func TestKMSSecretMigratorNoHeadOfLineStarvation(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_TARGET_KEY_ID", "kek-v3")
	t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_HEAL_ENABLED", "true")

	var objs []runtime.Object
	for i := range kmsMigMaxPatchesPerPass {
		objs = append(objs, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   "default",
				Name:        fmt.Sprintf("aaa-optout-%02d", i),
				Annotations: map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled},
			},
		})
	}
	eligible := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "zzz-eligible"},
	}
	objs = append(objs, eligible)
	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	chk := NewKMSSecretMigrator(p)
	_ = probetest.Drive(t, t.Context(), p, chk)

	got, err := cs.CoreV1().Secrets("default").Get(t.Context(), "zzz-eligible", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get eligible secret: %v", err)
	}
	if got.Annotations[kube.AnnoKMSKeyGeneration] != "kek-v3" {
		t.Fatalf("eligible secret starved behind leading self-heal=disabled secrets (M16): annos=%v", got.Annotations)
	}
}

func TestKMSSecretMigratorNamespaceList403CarriesActiveGauges(t *testing.T) {
	kmsMigProgressGauge.Reset()
	kmsMigUnmigratedGauge.Reset()
	t.Cleanup(func() {
		kmsMigProgressGauge.Reset()
		kmsMigUnmigratedGauge.Reset()
	})
	t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_TARGET_KEY_ID", "")
	t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_HEAL_ENABLED", "false")

	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "payments",
			Annotations: map[string]string{kube.AnnoKMSKeyGeneration: "kek-ns-v2"},
		},
	}
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "payments", Name: "db-cred"},
	}
	var denyNS atomic.Bool
	cs := fake.NewSimpleClientset(ns, sec)
	cs.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
		if denyNS.Load() {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, "", errors.New("forbidden"))
		}
		return false, nil, nil
	})
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewKMSSecretMigrator(p)

	probetest.FreezeNow(p, now)
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("sweep 1 expected unmigrated secret failure")
	}
	if m := probetest.FindMetric(t, "node_automation_kms_secrets_unmigrated", map[string]string{
		"namespace": "payments", "target_key": "kek-ns-v2",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("sweep 1 expected unmigrated gauge=1, got %v", m)
	}

	denyNS.Store(true)
	probetest.FreezeNow(p, now.Add(2*time.Hour))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || res2.Infra != nil {
		t.Fatalf("403 namespace list must carry pending failure without Infra error, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_kms_secrets_unmigrated", map[string]string{
		"namespace": "payments", "target_key": "kek-ns-v2",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("403 namespace list must carry unmigrated gauge=1, got %v", m)
	}
}

func TestKMSSecretMigratorHealthyCluster403PreservesProgressAndPass(t *testing.T) {
	kmsMigProgressGauge.Reset()
	kmsMigUnmigratedGauge.Reset()
	t.Cleanup(func() {
		kmsMigProgressGauge.Reset()
		kmsMigUnmigratedGauge.Reset()
	})
	t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_TARGET_KEY_ID", "")
	t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_HEAL_ENABLED", "false")

	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "payments",
			Annotations: map[string]string{kube.AnnoKMSKeyGeneration: "kek-ns-v2"},
		},
	}
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "payments",
			Name:        "db-cred",
			Annotations: map[string]string{kube.AnnoKMSKeyGeneration: "kek-ns-v2"},
		},
	}
	var denyNS, denySec atomic.Bool
	cs := fake.NewSimpleClientset(ns, sec)
	cs.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
		if denyNS.Load() {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, "", errors.New("forbidden"))
		}
		return false, nil, nil
	})
	cs.PrependReactor("list", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		if denySec.Load() {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "", errors.New("forbidden"))
		}
		return false, nil, nil
	})
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewKMSSecretMigrator(p)

	probetest.FreezeNow(p, now)
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("sweep 1 expected clean 100%%-migrated pass, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_kms_secret_migration_progress", map[string]string{
		"target_key": "kek-ns-v2",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("sweep 1 expected progress=1, got %v", m)
	}

	denyNS.Store(true)
	probetest.FreezeNow(p, now.Add(2*time.Hour))
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("100%%-migrated cluster must remain Pass=true on 403 namespaces, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_kms_secret_migration_progress", map[string]string{
		"target_key": "kek-ns-v2",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("403 namespaces must preserve progress=1, got %v", m)
	}

	denyNS.Store(false)
	denySec.Store(true)
	probetest.FreezeNow(p, now.Add(4*time.Hour))
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("100%%-migrated cluster must remain Pass=true on 403 secrets, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_kms_secret_migration_progress", map[string]string{
		"target_key": "kek-ns-v2",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("403 secrets must preserve progress=1, got %v", m)
	}
}

func TestKMSSecretMigratorH6ForbiddenBreakAndDryRunCap(t *testing.T) {
	t.Run("403 Forbidden breaks immediately without hitting subsequent secrets", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_TARGET_KEY_ID", "kek-v2")
		t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_HEAL_ENABLED", "true")
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

		s1 := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "s1", CreationTimestamp: metav1.NewTime(now.Add(-time.Hour))}}
		s2 := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "s2", CreationTimestamp: metav1.NewTime(now.Add(-time.Hour))}}
		cs := fake.NewSimpleClientset(s1, s2)
		var patched []string
		cs.PrependReactor("patch", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
			pa := a.(ktesting.PatchAction)
			patched = append(patched, pa.GetName())
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, pa.GetName(), errors.New("forbidden"))
		})

		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, now)
		chk := NewKMSSecretMigrator(p)
		beforeErr := probetest.CounterSnapshot(t, p.Name)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if len(patched) != 1 || patched[0] != "s1" {
			t.Fatalf("expected break after 1st 403 patch attempt, got %v", patched)
		}
		probetest.AssertCounterDelta(t, p.Name, beforeErr, 0)
	})

	t.Run("self-heal=audit does not starve trailing eligible Secrets while module dry-run bounds pass", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_TARGET_KEY_ID", "kek-v2")
		t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_HEAL_ENABLED", "true")
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

		objs := make([]runtime.Object, 0, kmsMigMaxPatchesPerPass+3)
		for i := range kmsMigMaxPatchesPerPass + 2 {
			objs = append(objs, &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:         "default",
					Name:              fmt.Sprintf("a-dry-%02d", i),
					CreationTimestamp: metav1.NewTime(now.Add(-time.Hour)),
					Annotations:       map[string]string{kube.AnnoSelfHeal: "audit"},
				},
			})
		}
		objs = append(objs, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "default",
				Name:              "z-live-after-cap",
				CreationTimestamp: metav1.NewTime(now.Add(-time.Hour)),
			},
		})
		cs := fake.NewSimpleClientset(objs...)
		var livePatched []string
		cs.PrependReactor("patch", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
			livePatched = append(livePatched, a.(ktesting.PatchAction).GetName())
			return false, nil, nil
		})

		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, now)
		chk := NewKMSSecretMigrator(p)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if len(livePatched) != 1 || livePatched[0] != "z-live-after-cap" {
			t.Fatalf("H10: expected trailing eligible Secret z-live-after-cap patched after %d audit Secrets, got %v",
				kmsMigMaxPatchesPerPass+2, livePatched)
		}
		evs, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list events: %v", err)
		}
		auditDryRunCount := 0
		for _, ev := range evs.Items {
			if ev.Reason == heal.EventReasonDryRun {
				auditDryRunCount++
			}
		}
		if auditDryRunCount != kmsMigMaxPatchesPerPass {
			t.Fatalf("H10: SelfHealDryRun events = %d, want exactly %d", auditDryRunCount, kmsMigMaxPatchesPerPass)
		}

		// Under module-wide dry-run (WithForceDryRun), attempted++ caps dry-run suppressions at kmsMigMaxPatchesPerPass.
		var dryPatched []string
		cs2 := fake.NewSimpleClientset(objs...)
		cs2.PrependReactor("patch", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
			dryPatched = append(dryPatched, a.(ktesting.PatchAction).GetName())
			return false, nil, nil
		})
		p2 := probetest.NewDeps(cs2, probetest.OpDyn())
		p2.Policy = heal.NewPolicy()
		probetest.FreezeNow(p2, now)
		chk2 := NewKMSSecretMigrator(p2)
		sctx := heal.WithForceDryRun(probetest.SweepCtx(t.Context(), p2))
		_ = chk2.Run(sctx)
		probetest.VerifySweep(sctx)
		if len(dryPatched) != 0 {
			t.Fatalf("expected 0 live patches under ForceDryRun, got %v", dryPatched)
		}
		evs2, err := cs2.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list events2: %v", err)
		}
		forceDryRunCount := 0
		for _, ev := range evs2.Items {
			if ev.Reason == heal.EventReasonDryRun {
				forceDryRunCount++
			}
		}
		if forceDryRunCount != kmsMigMaxPatchesPerPass {
			t.Fatalf("ForceDryRun events = %d, want %d", forceDryRunCount, kmsMigMaxPatchesPerPass)
		}
	})
}

func TestKMSSecretMigratorH10ConflictNotFoundAndDisabledCap(t *testing.T) {
	t.Run("409 Conflict and 404 NotFound increment attempted to bound pass and refund grant", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  func(name string) error
		}{
			{
				name: "409 Conflict",
				err: func(name string) error {
					return apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, name, errors.New("conflict"))
				},
			},
			{
				name: "404 NotFound",
				err: func(name string) error {
					return apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, name)
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_TARGET_KEY_ID", "kek-v2")
				t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_HEAL_ENABLED", "true")
				now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

				total := kmsMigMaxPatchesPerPass + 5
				objs := make([]runtime.Object, 0, total)
				for i := range total {
					objs = append(objs, &corev1.Secret{
						ObjectMeta: metav1.ObjectMeta{
							Namespace:         "default",
							Name:              fmt.Sprintf("sec-%02d", i),
							CreationTimestamp: metav1.NewTime(now.Add(-time.Hour)),
						},
					})
				}
				cs := fake.NewSimpleClientset(objs...)
				var patchCalls atomic.Int32
				cs.PrependReactor("patch", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
					patchCalls.Add(1)
					pa := a.(ktesting.PatchAction)
					return true, nil, tc.err(pa.GetName())
				})

				p := probetest.NewDeps(cs, probetest.OpDyn())
				pol := heal.NewPolicy()
				pol.ConfigureBudget(1, time.Hour)
				p.Policy = pol
				probetest.FreezeNow(p, now)
				chk := NewKMSSecretMigrator(p)

				beforeErr := probetest.CounterSnapshot(t, p.Name)
				_ = probetest.Drive(t, t.Context(), p, chk)
				if got := int(patchCalls.Load()); got != kmsMigMaxPatchesPerPass {
					t.Fatalf("%s patch calls = %d, want cap %d", tc.name, got, kmsMigMaxPatchesPerPass)
				}
				probetest.AssertCounterDelta(t, p.Name, beforeErr, 0)
				if proceed, _ := p.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "verify-refund", Now: now}); !proceed {
					t.Fatalf("%s must refund fleet budget grant when patched==0", tc.name)
				}
			})
		}
	})

	t.Run("self-heal=disabled dry-run event emission is bounded and refunds grant", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_TARGET_KEY_ID", "kek-v2")
		t.Setenv("NODE_AUTOMATION_KMS_MIGRATION_HEAL_ENABLED", "true")
		now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

		total := kmsMigMaxPatchesPerPass + 10
		objs := make([]runtime.Object, 0, total)
		for i := range total {
			objs = append(objs, &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:         "default",
					Name:              fmt.Sprintf("disabled-%02d", i),
					CreationTimestamp: metav1.NewTime(now.Add(-time.Hour)),
					Annotations:       map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled},
				},
			})
		}
		cs := fake.NewSimpleClientset(objs...)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		pol := heal.NewPolicy()
		pol.ConfigureBudget(1, time.Hour)
		p.Policy = pol
		probetest.FreezeNow(p, now)
		chk := NewKMSSecretMigrator(p)

		_ = probetest.Drive(t, t.Context(), p, chk)
		evs, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list events: %v", err)
		}
		dryRunCount := 0
		for _, ev := range evs.Items {
			if ev.Reason == heal.EventReasonDryRun {
				dryRunCount++
			}
		}
		if dryRunCount != kmsMigMaxPatchesPerPass {
			t.Fatalf("SelfHealDryRun events = %d, want %d", dryRunCount, kmsMigMaxPatchesPerPass)
		}
		if proceed, _ := p.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "verify-refund", Now: now}); !proceed {
			t.Fatal("self-heal=disabled sweep with patched==0 must refund fleet budget grant")
		}
	})
}
