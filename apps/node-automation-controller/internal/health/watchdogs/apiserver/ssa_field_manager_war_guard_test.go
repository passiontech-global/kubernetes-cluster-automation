package apiserver

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

type ssaWarTestHarness struct {
	*ssaWarCheck
	mc *probefw.ManagedCheck
}

func (h *ssaWarTestHarness) Run(ctx context.Context) probefw.Result {
	return h.mc.Run(ctx)
}

func newSSAWarTestHarness(d *probefw.Deps) *ssaWarTestHarness {
	c := &ssaWarCheck{
		pauseEnabled:  envx.Gate(ssaWarPauseEnv, false),
		tracks:        map[string]*ssaWarTrack{},
		flaggedSweeps: map[string]int{},
	}
	mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameSSAFieldManagerWarGuard,
		Gauge:         ssaWarGauge,
		EventCooldown: ssaWarEventCooldown,
		EventMaxSweep: ssaWarMaxEventsSweep,
		WhyPrefix:     "ssa field-manager war: ",
		JoinSep:       ", ",
		Run:           c.run,
	})
	return &ssaWarTestHarness{ssaWarCheck: c, mc: mc}
}

func ssaWarMakeDeployment(ns, name, rv string, gen int64, labels, annos map[string]string, mfs ...metav1.ManagedFieldsEntry) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       ns,
			Name:            name,
			UID:             types.UID("dep-" + ns + "-" + name),
			ResourceVersion: rv,
			Generation:      gen,
			Labels:          labels,
			Annotations:     annos,
			ManagedFields:   mfs,
		},
	}
}

func ssaWarMakeStatefulSet(ns, name, rv string, gen int64, labels, annos map[string]string, mfs ...metav1.ManagedFieldsEntry) *appsv1.StatefulSet {
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       ns,
			Name:            name,
			UID:             types.UID("sts-" + ns + "-" + name),
			ResourceVersion: rv,
			Generation:      gen,
			Labels:          labels,
			Annotations:     annos,
			ManagedFields:   mfs,
		},
	}
}

func ssaWarMF(mgr, subres string, ts time.Time, rawFields string) metav1.ManagedFieldsEntry {
	var fv1 *metav1.FieldsV1
	if rawFields != "" {
		fv1 = metav1.NewFieldsV1(rawFields)
	}
	return metav1.ManagedFieldsEntry{
		Manager:     mgr,
		Operation:   metav1.ManagedFieldsOperationApply,
		Subresource: subres,
		Time:        &metav1.Time{Time: ts},
		FieldsType:  "FieldsV1",
		FieldsV1:    fv1,
	}
}

func TestSSAWarGuardPresenceAndSingleManagerClean(t *testing.T) {
	ssaWarGauge.Reset()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("empty cluster passes with zero extra lists", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, fmt.Errorf("pods must not be listed")
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, base)
		chk := NewSSAFieldManagerWarGuardCheck(d)
		res := probetest.Drive(t, t.Context(), d, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("empty cluster Run = %+v, want Pass=true", res)
		}
	})

	t.Run("single non-status manager plus status subresource is clean", func(t *testing.T) {
		dep := ssaWarMakeDeployment("apps", "web", "10", 2, nil, nil,
			ssaWarMF("helm-controller", "", base.Add(-time.Minute), ""),
			ssaWarMF("kube-controller-manager", "status", base, ""),
		)
		cs := fake.NewSimpleClientset(dep)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, base)
		chk := NewSSAFieldManagerWarGuardCheck(d)

		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("sweep 1 got fail: %+v", res)
		}
		dep.ResourceVersion = "15"
		dep.Generation = 5
		dep.ManagedFields[1].Time = &metav1.Time{Time: base.Add(2 * time.Minute)}
		_, _ = cs.AppsV1().Deployments("apps").Update(t.Context(), dep, metav1.UpdateOptions{})
		probetest.FreezeNow(d, base.Add(5*time.Minute))
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("sweep 2 single non-status manager got fail: %+v", res)
		}
	})
}

func TestSSAWarGuardPingPongSprawlAndPruning(t *testing.T) {
	ssaWarGauge.Reset()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// Ping-pong Deployment: sweep 1 helm-controller, sweep 2 hpa-controller with high RV/Gen churn.
	dep := ssaWarMakeDeployment("apps", "api", "10", 1,
		map[string]string{ssaWarLabelKustomize: "apps"}, nil,
		ssaWarMF("kustomize-controller", "", base.Add(-2*time.Minute), `{"f:spec":{"f:replicas":{}}}`),
		ssaWarMF("kube-controller-manager", "status", base.Add(-1*time.Minute), ""),
	)

	// Overlapping managedFields sprawl (>=8 entries with shared field path) on StatefulSet.
	sts := ssaWarMakeStatefulSet("apps", "cache", "20", 3, nil, nil,
		ssaWarMF("mgr-1", "", base, `{"f:spec":{"f:replicas":{}}}`),
		ssaWarMF("mgr-2", "", base, `{"f:spec":{"f:replicas":{}}}`),
		ssaWarMF("mgr-3", "", base, `{"f:metadata":{"f:labels":{"f:a":{}}}}`),
		ssaWarMF("mgr-4", "", base, `{"f:metadata":{"f:labels":{"f:b":{}}}}`),
		ssaWarMF("mgr-5", "", base, `{"f:metadata":{"f:labels":{"f:c":{}}}}`),
		ssaWarMF("mgr-6", "", base, `{"f:metadata":{"f:labels":{"f:d":{}}}}`),
		ssaWarMF("mgr-7", "", base, `{"f:metadata":{"f:labels":{"f:e":{}}}}`),
		ssaWarMF("mgr-8", "", base, `{"f:metadata":{"f:labels":{"f:f":{}}}}`),
	)

	cs := fake.NewSimpleClientset(dep, sts)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)
	chk := newSSAWarTestHarness(d)

	// Sweep 1: sts sprawl flags immediately; dep records baseline.
	res1 := probetest.Drive(t, t.Context(), d, chk)
	if res1.Pass || !strings.Contains(res1.Why, "cache") {
		t.Fatalf("sweep 1 expected sts sprawl failure, got %+v", res1)
	}
	if strings.Contains(res1.Why, "api") {
		t.Fatalf("sweep 1 should not flag api on initial baseline: %s", res1.Why)
	}

	// Sweep 2: dep alternates to hpa-controller with RV/Gen churn; sts is removed.
	dep2 := dep.DeepCopy()
	dep2.ResourceVersion = "14"
	dep2.Generation = 4
	dep2.ManagedFields = append(dep2.ManagedFields, ssaWarMF("hpa-controller", "", base.Add(4*time.Minute), `{"f:spec":{"f:replicas":{}}}`))
	_, _ = cs.AppsV1().Deployments("apps").Update(t.Context(), dep2, metav1.UpdateOptions{})
	_ = cs.AppsV1().StatefulSets("apps").Delete(t.Context(), "cache", metav1.DeleteOptions{})

	t2 := base.Add(5 * time.Minute)
	probetest.FreezeNow(d, t2)
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if res2.Pass || !strings.Contains(res2.Why, "api") {
		t.Fatalf("sweep 2 expected api ping-pong failure, got %+v", res2)
	}
	if strings.Contains(res2.Why, "cache") {
		t.Fatalf("sweep 2 should prune deleted sts: %s", res2.Why)
	}
	if _, tracked := chk.tracks[ssaWarObjKey("StatefulSet", "apps", "cache")]; tracked {
		t.Fatalf("expected absent StatefulSet to be pruned from tracks")
	}
	if m := probetest.FindMetric(t, "node_automation_ssa_field_manager_war", map[string]string{
		"namespace": "apps", "kind": "Deployment", "name": "api", "managers": "hpa-controller,kustomize-controller",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected ssa war gauge=1, got %v", m)
	}

	evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) < 2 {
		t.Fatalf("expected SSAFieldManagerWar events, got %d err=%v", len(evs.Items), err)
	}
	for _, ev := range evs.Items {
		if ev.Reason != ssaWarEventReason {
			t.Fatalf("unexpected event reason %q", ev.Reason)
		}
	}

	// Sweep 3: churn stops -> clears gauge and passes, default pause disabled => zero patches.
	t3 := base.Add(10 * time.Minute)
	probetest.FreezeNow(d, t3)
	res3 := probetest.Drive(t, t.Context(), d, chk)
	if !res3.Pass {
		t.Fatalf("sweep 3 expected pass after churn stopped, got %+v", res3)
	}
	for _, act := range cs.Actions() {
		if act.GetVerb() == "patch" {
			t.Fatalf("unexpected patch when %s is false", ssaWarPauseEnv)
		}
	}
}

func TestSSAWarGuardOptInPauseBreakerAndTTLAndDryRun(t *testing.T) {
	ssaWarGauge.Reset()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	depFlux := ssaWarMakeDeployment("apps", "worker", "10", 1,
		map[string]string{ssaWarLabelKustomize: "apps"}, nil,
		ssaWarMF("kustomize-controller", "", base.Add(-2*time.Minute), ""),
		ssaWarMF("hpa-controller", "", base.Add(-3*time.Minute), ""),
	)
	depSys := ssaWarMakeDeployment("kube-system", "coredns", "10", 1,
		map[string]string{ssaWarLabelKustomize: "infra"}, nil,
		ssaWarMF("kustomize-controller", "", base.Add(-2*time.Minute), ""),
		ssaWarMF("hpa-controller", "", base.Add(-3*time.Minute), ""),
	)
	depNonFlux := ssaWarMakeDeployment("apps", "plain", "10", 1, nil, nil,
		ssaWarMF("kubectl", "", base.Add(-2*time.Minute), ""),
		ssaWarMF("terraform", "", base.Add(-3*time.Minute), ""),
	)

	t.Setenv(ssaWarPauseEnv, "true")
	cs := fake.NewSimpleClientset(depFlux, depSys, depNonFlux)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	chk := newSSAWarTestHarness(d)

	advanceChurn := func(rv string, gen int64, mgr string, at time.Time) {
		for _, pair := range []struct{ ns, name string }{{"apps", "worker"}, {"kube-system", "coredns"}, {"apps", "plain"}} {
			cur, _ := cs.AppsV1().Deployments(pair.ns).Get(t.Context(), pair.name, metav1.GetOptions{})
			cur.ResourceVersion = rv
			cur.Generation = gen
			if pair.name == "plain" && mgr == "kustomize-controller" {
				cur.ManagedFields[0].Time = &metav1.Time{Time: at}
			} else if pair.name == "plain" {
				cur.ManagedFields[1].Time = &metav1.Time{Time: at}
			} else if mgr == "kustomize-controller" {
				cur.ManagedFields[0].Time = &metav1.Time{Time: at}
			} else {
				cur.ManagedFields[1].Time = &metav1.Time{Time: at}
			}
			_, _ = cs.AppsV1().Deployments(pair.ns).Update(t.Context(), cur, metav1.UpdateOptions{})
		}
	}

	// Sweep 1: baseline.
	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, t.Context(), d, chk)

	// Sweep 2 (1st flagged sweep -> below sustained >=2 threshold, no pause yet).
	t2 := base.Add(5 * time.Minute)
	advanceChurn("13", 3, "hpa-controller", t2)
	probetest.FreezeNow(d, t2)
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if res2.Pass {
		t.Fatalf("sweep 2 expected failure")
	}
	gotW, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "worker", metav1.GetOptions{})
	if gotW.Annotations[ssaWarAnnoKustomize] == "disabled" {
		t.Fatalf("should not pause on first flagged sweep (need >=2 sustained)")
	}

	// Sweep 3 under dry-run -> suppresses pause, invokes dry-run hook + emits SelfHealDryRun event.
	t3 := base.Add(10 * time.Minute)
	advanceChurn("16", 5, "kustomize-controller", t3)
	probetest.FreezeNow(d, t3)
	var drSignals []heal.DryRunSignal
	heal.SetDryRunHook(func(sig heal.DryRunSignal) { drSignals = append(drSignals, sig) })
	t.Cleanup(func() { heal.SetDryRunHook(nil) })
	sctxDR := heal.WithForceDryRun(probetest.SweepCtx(t.Context(), d))
	_ = chk.Run(sctxDR)
	probetest.VerifySweep(sctxDR)
	if len(drSignals) != 1 || drSignals[0].Action != "ssa-war-flux-pause" {
		t.Fatalf("dry-run signals = %+v, want 1 ssa-war-flux-pause signal", drSignals)
	}
	gotW, _ = cs.AppsV1().Deployments("apps").Get(t.Context(), "worker", metav1.GetOptions{})
	if gotW.Annotations[ssaWarAnnoKustomize] == "disabled" {
		t.Fatalf("dry-run must not patch Deployment")
	}

	// Sweep 4 live -> patches Flux pause + TTL on apps/worker only (not kube-system, not plain).
	t4 := base.Add(15 * time.Minute)
	advanceChurn("19", 7, "hpa-controller", t4)
	probetest.FreezeNow(d, t4)
	_ = probetest.Drive(t, t.Context(), d, chk)

	gotW, _ = cs.AppsV1().Deployments("apps").Get(t.Context(), "worker", metav1.GetOptions{})
	if gotW.Annotations[ssaWarAnnoKustomize] != "disabled" || gotW.Annotations[ssaWarAnnoPausedBy] != CheckNameSSAFieldManagerWarGuard || gotW.Annotations[ssaWarAnnoPauseUntil] == "" {
		t.Fatalf("expected pause annotations on apps/worker, got %+v", gotW.Annotations)
	}
	gotSys, _ := cs.AppsV1().Deployments("kube-system").Get(t.Context(), "coredns", metav1.GetOptions{})
	if gotSys.Annotations[ssaWarAnnoKustomize] == "disabled" {
		t.Fatalf("must never pause protected system namespace")
	}
	gotPlain, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "plain", metav1.GetOptions{})
	if len(gotPlain.Annotations) > 0 {
		t.Fatalf("must not pause non-Flux workload, got %+v", gotPlain.Annotations)
	}

	// Sweep 5 past TTL expiry -> auto-clears pause annotations.
	t5 := t4.Add(ssaWarPauseTTL + time.Minute)
	probetest.FreezeNow(d, t5)
	_ = probetest.Drive(t, t.Context(), d, chk)
	gotW, _ = cs.AppsV1().Deployments("apps").Get(t.Context(), "worker", metav1.GetOptions{})
	if gotW.Annotations[ssaWarAnnoKustomize] != "" || gotW.Annotations[ssaWarAnnoPausedBy] != "" || gotW.Annotations[ssaWarAnnoPauseUntil] != "" {
		t.Fatalf("expected expired pause annotations to be auto-cleared, got %+v", gotW.Annotations)
	}
}

func TestSSAWarGuardSelfHealAuditAndMaintenanceHold(t *testing.T) {
	ssaWarGauge.Reset()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	depAudit := ssaWarMakeDeployment("apps", "audit-dep", "10", 1,
		map[string]string{ssaWarLabelHelm: "web"},
		map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeAudit},
		ssaWarMF("helm-controller", "", base.Add(-2*time.Minute), ""),
		ssaWarMF("hpa-controller", "", base.Add(-3*time.Minute), ""),
	)
	t.Setenv(ssaWarPauseEnv, "true")
	cs := fake.NewSimpleClientset(depAudit)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	chk := newSSAWarTestHarness(d)

	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, t.Context(), d, chk)

	for i := 1; i <= 2; i++ {
		at := base.Add(time.Duration(i*5) * time.Minute)
		cur, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "audit-dep", metav1.GetOptions{})
		cur.ResourceVersion = fmt.Sprintf("%d", 10+i*3)
		cur.Generation = int64(1 + i*2)
		cur.ManagedFields[i%2].Time = &metav1.Time{Time: at}
		_, _ = cs.AppsV1().Deployments("apps").Update(t.Context(), cur, metav1.UpdateOptions{})
		probetest.FreezeNow(d, at)
		_ = probetest.Drive(t, t.Context(), d, chk)
	}

	got, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "audit-dep", metav1.GetOptions{})
	if got.Annotations[ssaWarAnnoHelm] == "disabled" {
		t.Fatalf("passiontech.dev/self-heal=audit must suppress Flux pause patch")
	}

	// Verify maintenance hold also suppresses live patch.
	depHold := ssaWarMakeDeployment("apps", "hold-dep", "10", 1,
		map[string]string{ssaWarLabelHelm: "hold"}, nil,
		ssaWarMF("helm-controller", "", base.Add(-2*time.Minute), ""),
		ssaWarMF("hpa-controller", "", base.Add(-3*time.Minute), ""),
	)
	cs2 := fake.NewSimpleClientset(depHold, &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Spec:       corev1.NodeSpec{Unschedulable: true},
	})
	d2 := probetest.NewDeps(cs2, probetest.OpDyn())
	chk2 := newSSAWarTestHarness(d2)
	probetest.FreezeNow(d2, base)
	_ = probetest.Drive(t, t.Context(), d2, chk2)
	for i := 1; i <= 2; i++ {
		at := base.Add(time.Duration(i*5) * time.Minute)
		cur, _ := cs2.AppsV1().Deployments("apps").Get(t.Context(), "hold-dep", metav1.GetOptions{})
		cur.ResourceVersion = fmt.Sprintf("%d", 10+i*3)
		cur.Generation = int64(1 + i*2)
		cur.ManagedFields[i%2].Time = &metav1.Time{Time: at}
		_, _ = cs2.AppsV1().Deployments("apps").Update(t.Context(), cur, metav1.UpdateOptions{})
		probetest.FreezeNow(d2, at)
		_ = probetest.Drive(t, t.Context(), d2, chk2)
	}
	gotHold, _ := cs2.AppsV1().Deployments("apps").Get(t.Context(), "hold-dep", metav1.GetOptions{})
	if gotHold.Annotations[ssaWarAnnoHelm] == "disabled" {
		t.Fatalf("maintenance hold must suppress Flux pause patch")
	}
	_ = probefw.Result{}
}

func TestSSAWarGuardNoFalsePositiveOnNormalHPAOrTiedTimestamps(t *testing.T) {
	ssaWarGauge.Reset()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// 1. Normal Flux deploy (gen=1) followed by single HPA scale (gen=2, genDelta=1)
	// with large cluster-global RV jump (10 -> 500) must NOT trigger ping-pong.
	depHPA := ssaWarMakeDeployment("apps", "hpa-app", "10", 1,
		map[string]string{ssaWarLabelKustomize: "apps"}, nil,
		ssaWarMF("kustomize-controller", "", base.Add(-2*time.Minute), `{"f:spec":{"f:template":{}}}`),
	)
	// 2. Two managers sharing identical 1s Time in managedFields with repeated .status RV bumps
	// must preserve prevLatest and never oscillate A -> B -> A.
	tiedTime := base.Add(-1 * time.Minute)
	depTied := ssaWarMakeDeployment("apps", "tied-app", "10", 1,
		map[string]string{ssaWarLabelHelm: "apps"}, nil,
		ssaWarMF("helm-controller", "", tiedTime, `{"f:spec":{"f:template":{}}}`),
		ssaWarMF("hpa-controller", "", tiedTime, `{"f:spec":{"f:replicas":{}}}`),
		ssaWarMF("kube-controller-manager", "status", base, ""),
	)

	cs := fake.NewSimpleClientset(depHPA, depTied)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	chk := newSSAWarTestHarness(d)

	// Sweep 1: baseline.
	probetest.FreezeNow(d, base)
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
		t.Fatalf("sweep 1 expected pass, got %+v", res)
	}

	// Sweep 2: single HPA scale on hpa-app (genDelta=1, rvDelta=490) + status-only RV bump on tied-app.
	curHPA, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "hpa-app", metav1.GetOptions{})
	curHPA.ResourceVersion = "500"
	curHPA.Generation = 2
	curHPA.ManagedFields = append(curHPA.ManagedFields, ssaWarMF("hpa-controller", "", base.Add(time.Minute), `{"f:spec":{"f:replicas":{}}}`))
	_, _ = cs.AppsV1().Deployments("apps").Update(t.Context(), curHPA, metav1.UpdateOptions{})

	for i := 1; i <= 3; i++ {
		at := base.Add(time.Duration(i*5) * time.Minute)
		curTied, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "tied-app", metav1.GetOptions{})
		curTied.ResourceVersion = fmt.Sprintf("%d", 100*i)
		curTied.ManagedFields[2].Time = &metav1.Time{Time: at}
		_, _ = cs.AppsV1().Deployments("apps").Update(t.Context(), curTied, metav1.UpdateOptions{})

		probetest.FreezeNow(d, at)
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("sweep %d expected Pass (no false war on single HPA scale or tied timestamps), got %+v", i+1, res)
		}
		if tr := chk.tracks[ssaWarObjKey("Deployment", "apps", "tied-app")]; tr != nil && tr.switches != 0 {
			t.Fatalf("tied-app switches = %d, want 0", tr.switches)
		}
	}
}

func TestSSAWarGuardClearExpiredPausesBypassesTargetBreakerAndNodeDrain(t *testing.T) {
	ssaWarGauge.Reset()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	heal.ConfigureTargetBreaker(1, 3*time.Hour)
	heal.ConfigureBudget(1, 3*time.Hour)
	t.Cleanup(func() {
		heal.ConfigureTargetBreaker(0, 0)
		heal.ConfigureBudget(0, 0)
	})

	// Exhaust TargetBreaker for apps/Deployment/paused-app (simulate prior maybeApplyPause).
	targetKey := "apps/Deployment/paused-app"
	if allowed, _ := heal.TryAcquireTarget(CheckNameSSAFieldManagerWarGuard, targetKey, base); !allowed {
		t.Fatal("expected initial target breaker acquire to succeed")
	}
	if allowed, _ := heal.TryAcquireTarget(CheckNameSSAFieldManagerWarGuard, targetKey, base); allowed {
		t.Fatal("expected target breaker to now be open")
	}

	depPaused := ssaWarMakeDeployment("apps", "paused-app", "10", 1,
		map[string]string{ssaWarLabelKustomize: "apps"},
		map[string]string{
			ssaWarAnnoKustomize:  "disabled",
			ssaWarAnnoPausedBy:   CheckNameSSAFieldManagerWarGuard,
			ssaWarAnnoPauseUntil: base.Add(-1 * time.Minute).UTC().Format(time.RFC3339),
		},
		ssaWarMF("kustomize-controller", "", base.Add(-40*time.Minute), ""),
	)
	// Node-scoped drain hold (Unschedulable=true) must NOT block HealAllowedUpgradeOnly pause removal.
	drainingNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Spec:       corev1.NodeSpec{Unschedulable: true},
	}

	cs := fake.NewSimpleClientset(depPaused, drainingNode)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	chk := newSSAWarTestHarness(d)

	probetest.FreezeNow(d, base)
	res := probetest.Drive(t, t.Context(), d, chk)
	if !res.Pass {
		t.Fatalf("expected Pass, got %+v", res)
	}

	got, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "paused-app", metav1.GetOptions{})
	if got.Annotations[ssaWarAnnoKustomize] != "" || got.Annotations[ssaWarAnnoPausedBy] != "" || got.Annotations[ssaWarAnnoPauseUntil] != "" {
		t.Fatalf("expected expired pause cleared despite open TargetBreaker and node drain, got %+v", got.Annotations)
	}
	// Fleet pod-kill budget(1) must remain unconsumed by TTL pause clear.
	dBudget := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	if proceed, _ := dBudget.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "other-check/k", Now: base}); !proceed {
		t.Fatal("clearExpiredPauses must not consume fleet pod-kill budget")
	}
}

func TestSSAWarGuardResetsRecentManagersOnIdleCycle(t *testing.T) {
	ssaWarGauge.Reset()
	t.Cleanup(ssaWarGauge.Reset)
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	dep := ssaWarMakeDeployment("apps", "web", "10", 1, nil, nil,
		ssaWarMF("mgr-old", "", base.Add(-2*time.Minute), ""),
	)
	cs := fake.NewSimpleClientset(dep)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	chk := newSSAWarTestHarness(d)

	// Sweep 1: baseline records mgr-old in prev.recentManagers.
	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, t.Context(), d, chk)

	// Sweep 2: no non-status changes -> idle reset must clear prev.recentManagers.
	t2 := base.Add(5 * time.Minute)
	probetest.FreezeNow(d, t2)
	_ = probetest.Drive(t, t.Context(), d, chk)

	tr := chk.tracks[ssaWarObjKey("Deployment", "apps", "web")]
	if tr == nil {
		t.Fatal("expected track entry to remain")
	}
	if len(tr.recentManagers) != 0 {
		t.Fatalf("expected recentManagers cleared on idle reset, got %v", tr.recentManagers)
	}
}

func ssaWarMakeRollout(ns, name, rv string, gen int64, labels, annos map[string]string, mfs ...metav1.ManagedFieldsEntry) *unstructured.Unstructured {
	u := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "argoproj.io/v1alpha1",
			"kind":       "Rollout",
			"metadata": map[string]any{
				"namespace":       ns,
				"name":            name,
				"uid":             "ro-" + ns + "-" + name,
				"resourceVersion": rv,
				"generation":      gen,
			},
		},
	}
	if labels != nil {
		u.SetLabels(labels)
	}
	if annos != nil {
		u.SetAnnotations(annos)
	}
	u.SetManagedFields(mfs)
	return u
}

func TestSSAWarGuardArgoRolloutPresenceAndWar(t *testing.T) {
	ssaWarGauge.Reset()
	t.Cleanup(ssaWarGauge.Reset)
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("presence-gated when Rollout CRD absent", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		// Empty scheme without Rollout registered -> SafeAllUnstructured maps panic to NotFound -> clean Pass.
		dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)
		chk := NewSSAFieldManagerWarGuardCheck(d)
		res := probetest.Drive(t, t.Context(), d, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected clean Pass when Rollout CRD absent, got %+v", res)
		}
	})

	t.Run("detects ping-pong on Rollout and pauses Flux when enabled", func(t *testing.T) {
		ssaWarGauge.Reset()
		ro := ssaWarMakeRollout("apps", "checkout", "10", 1,
			map[string]string{ssaWarLabelKustomize: "apps"}, nil,
			ssaWarMF("kustomize-controller", "", base.Add(-2*time.Minute), `{"f:spec":{"f:replicas":{}}}`),
			ssaWarMF("hpa-controller", "", base.Add(-3*time.Minute), `{"f:spec":{"f:replicas":{}}}`),
		)
		dyn := testutil.NewFakeDyn(testutil.DynListKinds(), ro)
		cs := fake.NewSimpleClientset()
		t.Setenv(ssaWarPauseEnv, "true")
		d := probetest.NewDeps(cs, dyn)
		chk := newSSAWarTestHarness(d)

		// Sweep 1: baseline.
		probetest.FreezeNow(d, base)
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("sweep 1 expected pass, got %+v", res)
		}

		updateRollout := func(rv string, gen int64, mfIdx int, at time.Time) {
			cur, err := dyn.Resource(k8smeta.GVRArgoRollout).Namespace("apps").Get(t.Context(), "checkout", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			cur.SetResourceVersion(rv)
			cur.SetGeneration(gen)
			mfs := cur.GetManagedFields()
			mfs[mfIdx].Time = &metav1.Time{Time: at}
			cur.SetManagedFields(mfs)
			if _, err := dyn.Resource(k8smeta.GVRArgoRollout).Namespace("apps").Update(t.Context(), cur, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}

		// Sweep 2: 1st flagged sweep.
		t2 := base.Add(5 * time.Minute)
		updateRollout("13", 3, 1, t2)
		probetest.FreezeNow(d, t2)
		res2 := probetest.Drive(t, t.Context(), d, chk)
		if res2.Pass || !strings.Contains(res2.Why, "Rollout apps/checkout") {
			t.Fatalf("sweep 2 expected Rollout failure, got %+v", res2)
		}
		if m := probetest.FindMetric(t, "node_automation_ssa_field_manager_war", map[string]string{
			"namespace": "apps", "kind": "Rollout", "name": "checkout", "managers": "hpa-controller,kustomize-controller",
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected Rollout ssa war gauge=1, got %v", m)
		}
		evs, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
		if len(evs.Items) != 1 || evs.Items[0].Regarding.APIVersion != "argoproj.io/v1alpha1" || evs.Items[0].Regarding.Kind != "Rollout" {
			t.Fatalf("unexpected Rollout Warning Event: %+v", evs.Items)
		}

		// Sweep 3: 2nd sustained sweep -> patches Rollout pause annotations via dynamic client.
		t3 := base.Add(10 * time.Minute)
		updateRollout("16", 5, 0, t3)
		probetest.FreezeNow(d, t3)
		_ = probetest.Drive(t, t.Context(), d, chk)
		gotRO, err := dyn.Resource(k8smeta.GVRArgoRollout).Namespace("apps").Get(t.Context(), "checkout", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		annos := gotRO.GetAnnotations()
		if annos[ssaWarAnnoKustomize] != "disabled" || annos[ssaWarAnnoPausedBy] != CheckNameSSAFieldManagerWarGuard {
			t.Fatalf("expected Flux pause annotations on Rollout, got %+v", annos)
		}

		// Sweep 4: past TTL -> auto-clears pause annotations.
		t4 := t3.Add(ssaWarPauseTTL + time.Minute)
		probetest.FreezeNow(d, t4)
		_ = probetest.Drive(t, t.Context(), d, chk)
		gotRO, _ = dyn.Resource(k8smeta.GVRArgoRollout).Namespace("apps").Get(t.Context(), "checkout", metav1.GetOptions{})
		annos = gotRO.GetAnnotations()
		if annos[ssaWarAnnoKustomize] != "" || annos[ssaWarAnnoPausedBy] != "" {
			t.Fatalf("expected expired pause annotations cleared on Rollout, got %+v", annos)
		}

		// Sweep 5: 403 on Rollout list skips cleanly without infra error.
		dyn.PrependReactor("list", "rollouts", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "argoproj.io", Resource: "rollouts"}, "", fmt.Errorf("forbidden"))
		})
		probetest.FreezeNow(d, t4.Add(5*time.Minute))
		res5 := probetest.Drive(t, t.Context(), d, chk)
		if !res5.Pass || res5.Infra != nil {
			t.Fatalf("expected clean Pass on Rollout 403, got %+v", res5)
		}
	})
}

func apiserverFrozenPartitionPolicy(now time.Time) *heal.Policy {
	pol := heal.NewPolicy()
	pgCfg := heal.DefaultPartitionGuardConfig()
	pgCfg.Now = func() time.Time { return now }
	pol.ConfigurePartitionGuard(pgCfg)
	mkWorker := func(name string, ready corev1.ConditionStatus) corev1.Node {
		return corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: ready}}},
		}
	}
	pol.ObserveClusterNodes([]corev1.Node{
		mkWorker("pw-1", corev1.ConditionTrue),
		mkWorker("pw-2", corev1.ConditionTrue),
		mkWorker("pw-3", corev1.ConditionTrue),
	}, now.Add(-2*time.Minute))
	pol.ObserveClusterNodes([]corev1.Node{
		mkWorker("pw-1", corev1.ConditionFalse),
		mkWorker("pw-2", corev1.ConditionFalse),
		mkWorker("pw-3", corev1.ConditionTrue),
	}, now.Add(-time.Minute))
	return pol
}

func TestSSAWarGuardClearExpiredPauseBypassesPartitionGuard(t *testing.T) {
	ssaWarGauge.Reset()
	t.Cleanup(ssaWarGauge.Reset)
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	pol := apiserverFrozenPartitionPolicy(base)
	if frozen, _ := pol.PartitionFrozen(); !frozen {
		t.Fatal("expected PartitionGuard frozen")
	}

	dep := ssaWarMakeDeployment("apps", "web", "10", 1, nil, map[string]string{
		ssaWarAnnoKustomize:  "disabled",
		ssaWarAnnoPausedBy:   CheckNameSSAFieldManagerWarGuard,
		ssaWarAnnoPauseUntil: base.Add(-time.Minute).UTC().Format(time.RFC3339),
	})
	cs := fake.NewSimpleClientset(dep)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Policy = pol
	probetest.FreezeNow(d, base)
	chk := NewSSAFieldManagerWarGuardCheck(d)

	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
		t.Fatalf("expected clean Pass when clearing expired pause, got %+v", res)
	}
	got, err := cs.AppsV1().Deployments("apps").Get(t.Context(), "web", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Annotations[ssaWarAnnoKustomize] != "" || got.Annotations[ssaWarAnnoPausedBy] != "" || got.Annotations[ssaWarAnnoPauseUntil] != "" {
		t.Fatalf("expected expired Flux pause cleared despite frozen PartitionGuard, got %+v", got.Annotations)
	}
}
