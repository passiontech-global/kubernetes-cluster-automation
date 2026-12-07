// flux_suspend_watchdog_test.go — unit tests for P05 flux-suspend-watchdog.
package gitops

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func suspendedGitOpsObj(gvr schema.GroupVersionResource, kind, ns, name string, suspend bool, annos map[string]string) *unstructured.Unstructured {
	u := testutil.Unstructured(gvr.GroupVersion().WithKind(kind), ns, name, map[string]any{
		"spec": map[string]any{
			"suspend": suspend,
		},
	})
	if len(annos) > 0 {
		u.SetAnnotations(annos)
	}
	return u
}

func withSuspendedCondition(u *unstructured.Unstructured, since time.Time) *unstructured.Unstructured {
	_ = unstructured.SetNestedSlice(u.Object, []any{
		map[string]any{
			"type":               "Ready",
			"status":             "False",
			"reason":             "Suspended",
			"message":            "reconciliation suspended",
			"lastTransitionTime": since.UTC().Format(time.RFC3339),
		},
	}, "status", "conditions")
	return u
}

func withSuspendManagedField(u *unstructured.Unstructured, since time.Time) *unstructured.Unstructured {
	t := metav1.NewTime(since)
	u.SetManagedFields([]metav1.ManagedFieldsEntry{{
		Manager:    "flux",
		Operation:  metav1.ManagedFieldsOperationApply,
		Time:       &t,
		FieldsType: "FieldsV1",
		FieldsV1:   metav1.NewFieldsV1(`{"f:spec":{"f:suspend":{}}}`),
	}})
	return u
}

func TestFluxSuspendWatchdogWarnAndCriticalEscalate(t *testing.T) {
	t.Cleanup(func() { fluxSuspendWatchdogGauge.Reset() })

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	var escMu sync.Mutex
	var escalated []heal.EscalationEvent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var ev heal.EscalationEvent
		if err := json.Unmarshal(body, &ev); err == nil {
			escMu.Lock()
			escalated = append(escalated, ev)
			escMu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pol := heal.NewPolicy()
	pol.ConfigureEscalation(heal.EscalationConfig{
		WebhookURL: srv.URL,
		Now:        func() time.Time { return now },
	})
	t.Cleanup(func() { pol.ConfigureEscalation(heal.EscalationConfig{}) })

	// 1. Kustomization suspended 3h via status.conditions -> warn.
	ksWarn := withSuspendedCondition(
		suspendedGitOpsObj(k8smeta.GVRFluxKustomization, "Kustomization", "flux-system", "apps-warn", true, nil),
		now.Add(-3*time.Hour),
	)
	// 2. HelmRelease suspended 25h via managedFields -> critical + Escalate.
	hrCrit := withSuspendManagedField(
		suspendedGitOpsObj(k8smeta.GVRHelmReleaseV2, "HelmRelease", "apps", "payments", true, nil),
		now.Add(-25*time.Hour),
	)
	// 3. OCIRepository suspended 1h -> below 2h warn threshold -> ignored.
	ociYoung := withSuspendedCondition(
		suspendedGitOpsObj(k8smeta.GVRFluxOCIRepository, "OCIRepository", "flux-system", "oci-young", true, nil),
		now.Add(-1*time.Hour),
	)
	// 4. ArgoCD Application with disabled automated sync (spec.syncPolicy.automated == nil) -> warn after 2h via FirstSeenLedger.
	argoApp := testutil.Unstructured(k8smeta.GVRArgoCDApplication.GroupVersion().WithKind("Application"), "argocd", "web-app", map[string]any{
		"spec": map[string]any{
			"syncPolicy": map[string]any{},
		},
	})
	argoAppAuto := testutil.Unstructured(k8smeta.GVRArgoCDApplication.GroupVersion().WithKind("Application"), "argocd", "auto-app", map[string]any{
		"spec": map[string]any{
			"syncPolicy": map[string]any{
				"automated": map[string]any{"prune": true},
			},
		},
	})

	// 5. GitRepository & HelmRepository non-suspended -> ignored.
	gitOK := suspendedGitOpsObj(k8smeta.GVRFluxGitRepository, "GitRepository", "flux-system", "infra", false, nil)
	helmOK := suspendedGitOpsObj(k8smeta.GVRFluxHelmRepository, "HelmRepository", "flux-system", "charts", false, nil)

	dyn := probetest.OpDyn(ksWarn, hrCrit, ociYoung, argoApp, argoAppAuto, gitOK, helmOK)
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, dyn)
	p.Policy = pol
	p.Now = func() time.Time { return now }

	chk := NewFluxSuspendWatchdog(p)
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass || res1.Infra != nil {
		t.Fatalf("expected FAIL on warn/critical suspended objects, got %+v", res1)
	}

	if m := probetest.FindMetric(t, "node_automation_flux_suspend_watchdog",
		map[string]string{"kind": "Kustomization", "namespace": "flux-system", "name": "apps-warn", "severity": "warn"}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected warn gauge for Kustomization apps-warn: %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_flux_suspend_watchdog",
		map[string]string{"kind": "HelmRelease", "namespace": "apps", "name": "payments", "severity": "critical"}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected critical gauge for HelmRelease payments: %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_flux_suspend_watchdog",
		map[string]string{"kind": "OCIRepository", "namespace": "flux-system", "name": "oci-young", "severity": "warn"}); m != nil {
		t.Fatalf("oci-young (<2h) must not emit gauge: %v", m)
	}
	// argoApp uses FirstSeenLedger fallback, so sweep 1 (age=0) must not emit yet.
	if m := probetest.FindMetric(t, "node_automation_flux_suspend_watchdog",
		map[string]string{"kind": "Application", "namespace": "argocd", "name": "web-app", "severity": "warn"}); m != nil {
		t.Fatalf("argoApp at first sight must not emit gauge: %v", m)
	}

	// Verify Escalate was delivered for the >=24h critical HelmRelease only.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		escMu.Lock()
		n := len(escalated)
		escMu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	escMu.Lock()
	defer escMu.Unlock()
	if len(escalated) != 1 || escalated[0].TargetName != "payments" || escalated[0].Severity != "critical" {
		t.Fatalf("unexpected escalation events: %+v", escalated)
	}
	if escalated[0].SourceModule != CheckNameFluxSuspendWatchdog {
		t.Fatalf("SourceModule = %q, want %q", escalated[0].SourceModule, CheckNameFluxSuspendWatchdog)
	}

	// Advance +2h30m: argoApp passes 2h FirstSeenLedger fallback and emits warn;
	// unannotated objects are NEVER auto-resumed.
	now = now.Add(150 * time.Minute)
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatalf("expected FAIL on sweep 2, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_flux_suspend_watchdog",
		map[string]string{"kind": "Application", "namespace": "argocd", "name": "web-app", "severity": "warn"}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected warn gauge for ArgoCD Application via FirstSeenLedger fallback: %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_flux_suspend_watchdog",
		map[string]string{"kind": "Application", "namespace": "argocd", "name": "auto-app", "severity": "warn"}); m != nil {
		t.Fatalf("ArgoCD Application with automated sync enabled must not emit gauge: %v", m)
	}
	gotHR, _ := dyn.Resource(k8smeta.GVRHelmReleaseV2).Namespace("apps").Get(t.Context(), "payments", metav1.GetOptions{})
	if susp, _, _ := unstructured.NestedBool(gotHR.Object, "spec", "suspend"); !susp {
		t.Fatal("unannotated suspended object must NEVER be auto-resumed")
	}
}

func TestFluxSuspendWatchdogExemptionsAndCircuitBreakerSkip(t *testing.T) {
	t.Cleanup(func() { fluxSuspendWatchdogGauge.Reset() })

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	// 1. Valid future exempt-until -> skipped.
	validExempt := withSuspendedCondition(
		suspendedGitOpsObj(k8smeta.GVRFluxKustomization, "Kustomization", "apps", "exempt-ok", true, map[string]string{
			kube.AnnoFluxSuspendExemptUntil: now.Add(2 * time.Hour).Format(time.RFC3339),
		}),
		now.Add(-5*time.Hour),
	)
	// 2. Expired exempt-until -> ignored -> alerts warn.
	expiredExempt := withSuspendedCondition(
		suspendedGitOpsObj(k8smeta.GVRFluxKustomization, "Kustomization", "apps", "exempt-expired", true, map[string]string{
			kube.AnnoFluxSuspendExemptUntil: now.Add(-1 * time.Minute).Format(time.RFC3339),
		}),
		now.Add(-5*time.Hour),
	)
	// 3. Invalid exempt-until -> ignored -> alerts warn.
	invalidExempt := withSuspendedCondition(
		suspendedGitOpsObj(k8smeta.GVRFluxGitRepository, "GitRepository", "apps", "exempt-invalid", true, map[string]string{
			kube.AnnoFluxSuspendExemptUntil: "tomorrow-ish",
		}),
		now.Add(-3*time.Hour),
	)
	// 4. Suspended by gitops-mass-prune-guard -> skipped.
	massPruneGuarded := withSuspendedCondition(
		suspendedGitOpsObj(k8smeta.GVRFluxKustomization, "Kustomization", "apps", "mass-prune-guard", true, map[string]string{
			kube.AnnoMassPruneSuspendedBy: CheckNameGitOpsMassPruneGuard,
		}),
		now.Add(-30*time.Hour),
	)
	// 5. Suspended by apiserver-write-storm-breaker -> skipped.
	writeStormGuarded := withSuspendedCondition(
		suspendedGitOpsObj(k8smeta.GVRFluxHelmRepository, "HelmRepository", "apps", "write-storm-guard", true, map[string]string{
			kube.AnnoWriteStormSuspendedBy: now.Add(-30 * time.Hour).Format(time.RFC3339),
		}),
		now.Add(-30*time.Hour),
	)

	dyn := probetest.OpDyn(validExempt, expiredExempt, invalidExempt, massPruneGuarded, writeStormGuarded)
	p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	p.Policy = heal.NewPolicy()
	p.Now = func() time.Time { return now }

	res := probetest.Drive(t, t.Context(), p, NewFluxSuspendWatchdog(p))
	if res.Pass {
		t.Fatal("expected FAIL due to expired/invalid exempt objects")
	}
	if !strings.Contains(res.Why, "exempt-expired") || !strings.Contains(res.Why, "exempt-invalid") {
		t.Fatalf("expected expired and invalid exempt objects in Why, got %q", res.Why)
	}
	for _, skipped := range []string{"exempt-ok", "mass-prune-guard", "write-storm-guard"} {
		if strings.Contains(res.Why, skipped) {
			t.Fatalf("expected %s to be skipped, got Why=%q", skipped, res.Why)
		}
	}
}

func TestFluxSuspendWatchdogAutoResumeTTLAndGates(t *testing.T) {
	t.Cleanup(func() { fluxSuspendWatchdogGauge.Reset() })

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	t.Run("before resumeAt does not resume; after resumeAt resumes and clears annotation", func(t *testing.T) {
		ks := withSuspendedCondition(
			suspendedGitOpsObj(k8smeta.GVRFluxKustomization, "Kustomization", "apps", "ttl-ks", true, map[string]string{
				kube.AnnoFluxAutoResumeAt: now.Add(30 * time.Minute).Format(time.RFC3339),
			}),
			now.Add(-3*time.Hour),
		)
		dyn := probetest.OpDyn(ks)
		p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
		p.Policy = heal.NewPolicy()
		p.Now = func() time.Time { return now }
		chk := NewFluxSuspendWatchdog(p)

		// Before resumeAt: stays suspended and still warns (>2h).
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if res1.Pass {
			t.Fatal("expected FAIL while still suspended before resumeAt")
		}
		got1, _ := dyn.Resource(k8smeta.GVRFluxKustomization).Namespace("apps").Get(t.Context(), "ttl-ks", metav1.GetOptions{})
		if susp, _, _ := unstructured.NestedBool(got1.Object, "spec", "suspend"); !susp {
			t.Fatal("must not auto-resume before auto-resume-at")
		}

		// Advance past resumeAt: auto-resumes, clears annotation, passes!
		now = now.Add(35 * time.Minute)
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if !res2.Pass {
			t.Fatalf("expected Pass after auto-resume, got %+v", res2)
		}
		got2, _ := dyn.Resource(k8smeta.GVRFluxKustomization).Namespace("apps").Get(t.Context(), "ttl-ks", metav1.GetOptions{})
		if susp, _, _ := unstructured.NestedBool(got2.Object, "spec", "suspend"); susp {
			t.Fatal("expected spec.suspend=false after auto-resume")
		}
		if _, exists := got2.GetAnnotations()[kube.AnnoFluxAutoResumeAt]; exists {
			t.Fatalf("expected %s annotation cleared after auto-resume, got %v", kube.AnnoFluxAutoResumeAt, got2.GetAnnotations())
		}
		if m := probetest.FindMetric(t, "node_automation_flux_suspend_auto_resumes_total",
			map[string]string{"kind": "Kustomization", "namespace": "apps"}); m == nil || m.GetCounter().GetValue() < 1 {
			t.Fatalf("expected auto-resume counter >= 1, got %v", m)
		}
	})

	t.Run("dry-run and self-heal=false suppress auto-resume", func(t *testing.T) {
		ksDry := withSuspendedCondition(
			suspendedGitOpsObj(k8smeta.GVRFluxKustomization, "Kustomization", "apps", "dry-ks", true, map[string]string{
				kube.AnnoFluxAutoResumeAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
			}),
			now.Add(-3*time.Hour),
		)
		ksOptOut := withSuspendedCondition(
			suspendedGitOpsObj(k8smeta.GVRFluxKustomization, "Kustomization", "apps", "optout-ks", true, map[string]string{
				kube.AnnoFluxAutoResumeAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
				kube.AnnoSelfHeal:         heal.SelfHealModeDisabled,
			}),
			now.Add(-3*time.Hour),
		)

		// First test dry-run=true on policy.
		dynDry := probetest.OpDyn(ksDry.DeepCopy())
		polDry := heal.NewPolicy()
		polDry.ConfigureDryRun(true, nil)
		pDry := probetest.NewDeps(fake.NewSimpleClientset(), dynDry)
		pDry.Policy = polDry
		pDry.Now = func() time.Time { return now }
		resDry := probetest.Drive(t, t.Context(), pDry, NewFluxSuspendWatchdog(pDry))
		if resDry.Pass {
			t.Fatal("expected FAIL when dry-run suppresses auto-resume")
		}
		gotDry, _ := dynDry.Resource(k8smeta.GVRFluxKustomization).Namespace("apps").Get(t.Context(), "dry-ks", metav1.GetOptions{})
		if susp, _, _ := unstructured.NestedBool(gotDry.Object, "spec", "suspend"); !susp {
			t.Fatal("dry-run must suppress auto-resume patch")
		}

		// Second test self-heal=false on object.
		dynOpt := probetest.OpDyn(ksOptOut)
		pOpt := probetest.NewDeps(fake.NewSimpleClientset(), dynOpt)
		pOpt.Policy = heal.NewPolicy()
		pOpt.Now = func() time.Time { return now }
		resOpt := probetest.Drive(t, t.Context(), pOpt, NewFluxSuspendWatchdog(pOpt))
		if resOpt.Pass {
			t.Fatal("expected FAIL when self-heal=false suppresses auto-resume")
		}
		gotOpt, _ := dynOpt.Resource(k8smeta.GVRFluxKustomization).Namespace("apps").Get(t.Context(), "optout-ks", metav1.GetOptions{})
		if susp, _, _ := unstructured.NestedBool(gotOpt.Object, "spec", "suspend"); !susp {
			t.Fatal("passiontech.dev/self-heal=false must suppress auto-resume patch")
		}
	})

	t.Run("partition guard and cluster-wide maintenance mutex block auto-resume", func(t *testing.T) {
		ks := withSuspendedCondition(
			suspendedGitOpsObj(k8smeta.GVRFluxKustomization, "Kustomization", "apps", "gated-ks", true, map[string]string{
				kube.AnnoFluxAutoResumeAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
			}),
			now.Add(-3*time.Hour),
		)
		dyn := probetest.OpDyn(ks)

		// Cluster-wide maintenance active via kured lock ConfigMap.
		kuredCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "kube-system",
				Name:      "kured-lock",
				Annotations: map[string]string{
					"weave.works/kured-node-lock": `{"nodeID":"worker-1"}`,
				},
			},
		}
		cs := fake.NewSimpleClientset(kuredCM)
		pol := heal.NewPolicy()
		pgCfg := heal.DefaultPartitionGuardConfig()
		pgCfg.Now = func() time.Time { return now }
		pol.ConfigurePartitionGuard(pgCfg)
		nodes := []corev1.Node{
			{ObjectMeta: metav1.ObjectMeta{Name: "w1"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse, LastTransitionTime: metav1.NewTime(now.Add(-time.Minute))}}}},
			{ObjectMeta: metav1.ObjectMeta{Name: "w2"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse, LastTransitionTime: metav1.NewTime(now.Add(-time.Minute))}}}},
		}
		pol.ObserveClusterNodes(nodes, now)

		p := probetest.NewDeps(cs, dyn)
		p.Policy = pol
		p.Now = func() time.Time { return now }
		res := probetest.Drive(t, t.Context(), p, NewFluxSuspendWatchdog(p))
		if res.Pass {
			t.Fatal("expected FAIL when partition guard blocks auto-resume")
		}
		got, _ := dyn.Resource(k8smeta.GVRFluxKustomization).Namespace("apps").Get(t.Context(), "gated-ks", metav1.GetOptions{})
		if susp, _, _ := unstructured.NestedBool(got.Object, "spec", "suspend"); !susp {
			t.Fatal("partition guard must block auto-resume")
		}
		_ = runtime.Object(got)
	})

	t.Run("ArgoCD Application is strictly observe-only and never patches spec.suspend", func(t *testing.T) {
		argo := testutil.Unstructured(k8smeta.GVRArgoCDApplication.GroupVersion().WithKind("Application"), "argocd", "manual-app", map[string]any{
			"spec": map[string]any{"syncPolicy": map[string]any{}},
		})
		argo.SetAnnotations(map[string]string{
			kube.AnnoFluxAutoResumeAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
		})
		dyn := probetest.OpDyn(argo)
		var argoPatches int
		dyn.PrependReactor("patch", "applications", func(ktesting.Action) (bool, runtime.Object, error) {
			argoPatches++
			return false, nil, nil
		})
		p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
		p.Policy = heal.NewPolicy()
		p.Now = func() time.Time { return now }
		chk := NewFluxSuspendWatchdog(p)
		_ = probetest.Drive(t, t.Context(), p, chk)
		now = now.Add(3 * time.Hour)
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected observe-only warn FAIL for ArgoCD Application without automated sync")
		}
		if argoPatches != 0 {
			t.Fatalf("expected 0 patches to ArgoCD Application spec.suspend, got %d", argoPatches)
		}
	})
}
