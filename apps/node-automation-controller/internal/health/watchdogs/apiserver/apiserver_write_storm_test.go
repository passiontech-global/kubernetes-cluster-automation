// apiserver_write_storm_test.go — coverage for the
// apiserver-write-storm-breaker check: the client/resource
// offender labels, the 10-minute persistence window, the heal
// sub-gate (detect-only still emits gauge+event), the per-pass
// suspend cap, exempt/already-suspended/non-Ready filtering, and
// the stamped-only restore.
package apiserver

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

// stormDeps wires Deps to a fake Prometheus answering the three
// signature queries: rate/p99 scalars plus the topk offender list.
func stormDeps(t *testing.T, rate, p99 float64,
	top []probetest.PromTestSample) (*probefw.Deps, *unstructured.Unstructured) {

	t.Helper()
	srv, _ := probetest.PromTestServer(t,
		func(query string) []probetest.PromTestSample {
			switch {
			case strings.Contains(query, "histogram_quantile"):
				return []probetest.PromTestSample{{Value: p99}}
			case strings.Contains(query, "topk"):
				return top
			default:
				return []probetest.PromTestSample{{Value: rate}}
			}
		})
	cs := fake.NewSimpleClientset()
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	return d, nil
}

type writeStormTestHarness struct {
	*apiserverWriteStormCheck
	mc *probefw.ManagedCheck
}

func (h *writeStormTestHarness) Run(ctx context.Context) probefw.Result {
	return h.mc.Run(ctx)
}

func newWriteStormTestHarness(d *probefw.Deps, heal bool) *writeStormTestHarness {
	c := &apiserverWriteStormCheck{
		Deps:      d,
		reliefDue: true,
		reliefCadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameAPIServerWriteStorm,
		},
		healEnabled: heal,
	}
	mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:            CheckNameAPIServerWriteStorm,
		Gauge:           apiserverWriteStormGauge,
		WhyPrefix:       "apiserver write storm: ",
		JoinSep:         ", ",
		EventCooldown:   writeStormEventCooldown,
		EventMaxSweep:   20,
		FirstSeenMinAge: writeStormMinAge,
		Run:             c.run,
	})
	return &writeStormTestHarness{apiserverWriteStormCheck: c, mc: mc}
}

// stormCheck builds the check with heals armed — the fixture
// maintenance verdict is permissive like every other heal test.
func stormCheck(d *probefw.Deps, heal bool) *writeStormTestHarness {
	return newWriteStormTestHarness(d, heal)
}

// fluxKS builds a Ready Kustomization in the given namespace.
func fluxKS(ns, name string, suspend bool, annos map[string]string,
	ready bool) *unstructured.Unstructured {

	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kustomize.toolkit.fluxcd.io/v1",
		"kind":       "Kustomization",
		"metadata": map[string]any{
			"namespace": ns, "name": name,
		},
		"spec": map[string]any{"suspend": suspend},
	}}
	if annos != nil {
		am := map[string]any{}
		for k, v := range annos {
			am[k] = v
		}
		u.Object["metadata"].(map[string]any)["annotations"] = am
	}
	status := "False"
	if ready {
		status = "True"
	}
	_ = unstructured.SetNestedSlice(u.Object, []any{
		map[string]any{"type": "Ready", "status": status},
	}, "status", "conditions")
	return u
}

func TestWriteStormPersistenceWindow(t *testing.T) {
	top := []probetest.PromTestSample{
		{Labels: map[string]string{"client": "popeye", "resource": "pods"}, Value: 42},
	}
	d, _ := stormDeps(t, 50, 3, top)
	ch := stormCheck(d, false) // detect-only — no flux census needed
	base := time.Now()

	probetest.FreezeNow(d, base)
	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
		t.Fatalf("first breaching sweep must pass inside window: %+v", res)
	}
	probetest.FreezeNow(d, base.Add(writeStormMinAge-time.Minute))
	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
		t.Fatalf("inside window must pass: %+v", res)
	}
	probetest.FreezeNow(d, base.Add(writeStormMinAge+time.Minute))
	res := probetest.Drive(t, t.Context(), ch.Deps, ch)
	if res.Pass {
		t.Fatal("storm past the window must fail the sweep")
	}
	// The offender pair must be labelled by client+resource — the
	// "user" label regression reported every offender as "-/x".
	m := probetest.FindMetric(t, "node_automation_apiserver_write_storm",
		map[string]string{"client": "popeye", "resource": "pods"})
	if m == nil {
		t.Fatal("offender gauge missing client/resource labels")
	}
}

func TestWriteStormHealDisabledStillDetects(t *testing.T) {
	// healEnabled=false: the gauge + finding fire but NO Flux
	// object may be patched — detect-only mode.
	top := []probetest.PromTestSample{
		{Labels: map[string]string{"client": "flux", "resource": "kustomizations"}, Value: 9},
	}
	srv, _ := probetest.PromTestServer(t,
		func(query string) []probetest.PromTestSample {
			switch {
			case strings.Contains(query, "histogram_quantile"):
				return []probetest.PromTestSample{{Value: 3}}
			case strings.Contains(query, "topk"):
				return top
			default:
				return []probetest.PromTestSample{{Value: 50}}
			}
		})
	ks := fluxKS("apps", "stormed", false, nil, true)
	cs := fake.NewSimpleClientset()
	dyn := probetest.OpDyn(ks)
	d := probetest.NewDeps(cs, dyn)
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	probetest.FreezeNow(d, time.Now())

	ch := stormCheck(d, false)
	// Age the signature past the window directly through the
	// ledger — two sweeps 11m apart.
	base := time.Now()
	probetest.FreezeNow(d, base)
	probetest.Drive(t, t.Context(), ch.Deps, ch)
	probetest.FreezeNow(d, base.Add(writeStormMinAge+time.Minute))
	res := probetest.Drive(t, t.Context(), ch.Deps, ch)
	if res.Pass {
		t.Fatal("storm past window must fail even with heals off")
	}
	got, err := dyn.Resource(k8smeta.GVRFluxKustomization).
		Namespace("apps").Get(t.Context(), "stormed", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get kustomization: %v", err)
	}
	if susp, _, _ := unstructured.NestedBool(got.Object, "spec", "suspend"); susp {
		t.Fatal("heal-disabled check suspended a Flux object")
	}
}

func TestWriteStormSuspendEligibilityAndCap(t *testing.T) {
	// 12 eligible Ready Kustomizations + decoys: one in flux-system
	// (exempt NS), one already suspended, one Ready=False, one
	// carrying the exempt annotation. The cap must hold at 10.
	ksList := []*unstructured.Unstructured{}
	for i := 0; i < 12; i++ {
		ksList = append(ksList, fluxKS("apps", "ks-"+string(rune('a'+i)), false, nil, true))
	}
	ksList = append(ksList,
		fluxKS("flux-system", "core", false, nil, true), // exempt NS
		fluxKS("apps", "hands-off", false, map[string]string{kube.AnnoWriteStormExempt: "true"}, true),
		fluxKS("apps", "not-ready", false, nil, false),   // Ready=False
		fluxKS("apps", "pre-suspended", true, nil, true), // already suspended
	)
	var dynObjs []runtime.Object
	for _, u := range ksList {
		dynObjs = append(dynObjs, runtime.Object(u))
	}
	dyn := probetest.OpDyn(dynObjs...)
	d, _ := stormDeps(t, 50, 3, nil)
	d.Dyn = dyn
	probetest.FreezeNow(d, time.Now())
	ch := stormCheck(d, true)

	base := time.Now()
	probetest.FreezeNow(d, base)
	probetest.Drive(t, t.Context(), ch.Deps, ch)
	probetest.FreezeNow(d, base.Add(writeStormMinAge+time.Minute))
	probetest.Drive(t, t.Context(), ch.Deps, ch)

	suspended := 0
	for _, u := range ksList {
		if u.GetName() == "pre-suspended" {
			continue // already down before the storm — not our patch
		}
		got, err := dyn.Resource(k8smeta.GVRFluxKustomization).
			Namespace(u.GetNamespace()).Get(t.Context(), u.GetName(), metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get %s/%s: %v", u.GetNamespace(), u.GetName(), err)
		}
		susp, _, _ := unstructured.NestedBool(got.Object, "spec", "suspend")
		if !susp {
			continue
		}
		suspended++
		stamp := kube.EffectiveAnno(t.Context(), got, kube.AnnoWriteStormSuspendedBy)
		if stamp == "" {
			t.Fatalf("%s/%s suspended without the check stamp",
				u.GetNamespace(), u.GetName())
		}
	}
	if suspended != writeStormMaxSuspends {
		t.Fatalf("suspended=%d want cap %d", suspended, writeStormMaxSuspends)
	}
	// The exempt-NS, exempt-anno and non-Ready objects must be
	// untouched — no suspend patch, no stamp.
	for _, name := range []string{"core", "hands-off", "not-ready"} {
		var ns string
		if name == "core" {
			ns = "flux-system"
		} else {
			ns = "apps"
		}
		got, _ := dyn.Resource(k8smeta.GVRFluxKustomization).
			Namespace(ns).Get(t.Context(), name, metav1.GetOptions{})
		annos, _, _ := unstructured.NestedStringMap(got.Object, "metadata", "annotations")
		if _, stamped := annos[kube.AnnoWriteStormSuspendedBy]; stamped && name != "pre-suspended" {
			t.Fatalf("%s/%s must not carry the storm stamp", ns, name)
		}
	}
}

// A restore pass with an empty Flux census is a SUCCESSFUL census
// with nothing to restore — it must disarm reliefDue/suspended, not
// keep the check re-listing every Flux kind for ever after a restart
// with no objects this check suspended.
func TestWriteStormRestoreEmptyCensusDisarms(t *testing.T) {
	d, _ := stormDeps(t, 0, 0, nil) // no storm; no Flux objects at all
	ch := stormCheck(d, true)
	ch.suspended = true
	ch.reliefDue = true

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
		t.Fatalf("clean sweep must pass: %+v", res)
	}
	if ch.reliefDue || ch.suspended {
		t.Fatalf("empty restore census must disarm relief: reliefDue=%v suspended=%v",
			ch.reliefDue, ch.suspended)
	}
}

// An explicitly false write-storm-exempt annotation opts the object
// IN — presence alone must not silently disable storm relief.
func TestWriteStormExemptFalseStillEligible(t *testing.T) {
	ks := fluxKS("apps", "not-exempt", false,
		map[string]string{kube.AnnoWriteStormExempt: "false"}, true)
	d, _ := stormDeps(t, 0, 0, nil)
	d.Dyn = probetest.OpDyn(ks)

	targets := stormCheck(d, true).stormFluxTargets(
		probetest.SweepCtx(t.Context(), d), logr.Discard(), false)
	if len(targets) != 1 || targets[0].name != "not-exempt" {
		t.Fatalf("exempt=false object must remain a suspend target, got %+v", targets)
	}
}

func TestWriteStormRestoreOnlyStamped(t *testing.T) {
	// A storm-suspended object (stamp present) restores on
	// recovery; a hand-suspended object (no stamp) stays down.
	stamped := fluxKS("apps", "was-stormed", true,
		map[string]string{kube.AnnoWriteStormSuspendedBy: "2025-01-01T00:00:00Z"}, true)
	hand := fluxKS("apps", "hand-suspended", true, nil, true)
	dyn := probetest.OpDyn(stamped, hand)
	d, _ := stormDeps(t, 0, 0, nil) // no storm — recovery path
	d.Dyn = dyn
	ch := stormCheck(d, true)
	// Arm the suspended flag the way a prior storm would have.
	ch.suspended = true
	ch.reliefDue = true

	res := probetest.Drive(t, t.Context(), ch.Deps, ch)
	if !res.Pass {
		t.Fatalf("clean sweep must pass: %+v", res)
	}
	got, _ := dyn.Resource(k8smeta.GVRFluxKustomization).
		Namespace("apps").Get(t.Context(), "was-stormed", metav1.GetOptions{})
	if susp, _, _ := unstructured.NestedBool(got.Object, "spec", "suspend"); susp {
		t.Fatal("stamped object was not restored after storm cleared")
	}
	got, _ = dyn.Resource(k8smeta.GVRFluxKustomization).
		Namespace("apps").Get(t.Context(), "hand-suspended", metav1.GetOptions{})
	if susp, _, _ := unstructured.NestedBool(got.Object, "spec", "suspend"); !susp {
		t.Fatal("hand-suspended object was resurrected — restore must be stamped-only")
	}
}

func TestWriteStormHealDisabledDoesNotRestore(t *testing.T) {
	stamped := fluxKS("apps", "was-stormed", true,
		map[string]string{kube.AnnoWriteStormSuspendedBy: "2025-01-01T00:00:00Z"}, true)
	dyn := probetest.OpDyn(stamped)
	var patches int
	dyn.PrependReactor("patch", "*", func(ktesting.Action) (bool, runtime.Object, error) {
		patches++
		return false, nil, nil
	})
	d, _ := stormDeps(t, 0, 0, nil) // clean metrics — would trigger restore if healEnabled
	d.Dyn = dyn
	ch := stormCheck(d, false)
	ch.suspended = true
	ch.reliefDue = true

	res := probetest.Drive(t, t.Context(), ch.Deps, ch)
	if !res.Pass {
		t.Fatalf("clean sweep must pass: %+v", res)
	}
	if patches != 0 {
		t.Fatalf("heal-disabled check issued %d patches during restore", patches)
	}
	if ch.reliefDue {
		t.Fatal("heal-disabled restore must disarm reliefDue")
	}
	got, err := dyn.Resource(k8smeta.GVRFluxKustomization).
		Namespace("apps").Get(t.Context(), "was-stormed", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get kustomization: %v", err)
	}
	if susp, _, _ := unstructured.NestedBool(got.Object, "spec", "suspend"); !susp {
		t.Fatal("heal-disabled check unsuspended a Flux object")
	}
	if gotStamp := kube.EffectiveAnno(t.Context(), got, kube.AnnoWriteStormSuspendedBy); gotStamp == "" {
		t.Fatal("heal-disabled check cleared the storm stamp")
	}
}

func TestWriteStormRestoreDeferredDuringMaintenance(t *testing.T) {
	now := time.Now()
	stamped := fluxKS("apps", "was-stormed", true,
		map[string]string{kube.AnnoWriteStormSuspendedBy: "2025-01-01T00:00:00Z"}, true)
	cordoned := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-drain"},
		Spec: corev1.NodeSpec{
			Unschedulable: true,
			Taints: []corev1.Taint{{
				Key:       corev1.TaintNodeUnschedulable,
				Effect:    corev1.TaintEffectNoSchedule,
				TimeAdded: &metav1.Time{Time: now.Add(-5 * time.Minute)},
			}},
		},
	}
	dyn := probetest.OpDyn(stamped)
	d, _ := stormDeps(t, 0, 0, nil)
	d.CS = fake.NewSimpleClientset(cordoned)
	d.Dyn = dyn
	probetest.FreezeNow(d, now)
	ch := stormCheck(d, true)
	ch.suspended = true
	ch.reliefDue = true

	res := probetest.Drive(t, t.Context(), ch.Deps, ch)
	if !res.Pass {
		t.Fatalf("clean sweep must pass: %+v", res)
	}
	if !ch.suspended || !ch.reliefDue {
		t.Fatal("deferred restore must keep suspended/reliefDue armed for retry")
	}
	got, _ := dyn.Resource(k8smeta.GVRFluxKustomization).Namespace("apps").Get(t.Context(), "was-stormed", metav1.GetOptions{})
	if susp, _, _ := unstructured.NestedBool(got.Object, "spec", "suspend"); !susp {
		t.Fatal("restore mutated Flux object while maintenance mutex was held")
	}
}

func TestWriteStormRefundsBudgetWhenPatchedZeroAndContinuesOnSingleGVRFailure(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	heal.ConfigureBudget(1, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	// 1) Dry-run suppresses all suspend patches (patched == 0) -> budget must refund!
	ks := fluxKS("apps", "active-ks", false, nil, true)
	dyn := probetest.OpDyn(ks)
	d, _ := stormDeps(t, 200, 3, nil)
	d.Dyn = dyn
	probetest.FreezeNow(d, now)
	ch := stormCheck(d, true)
	ch.mc.FirstSeen().Seed("storm", now.Add(-writeStormMinAge-time.Minute))

	heal.ConfigureDryRun(false, map[string]bool{CheckNameAPIServerWriteStorm: true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
	_ = probetest.Drive(t, t.Context(), ch.Deps, ch)
	heal.ConfigureDryRun(false, nil)

	if proceed, _ := ch.HealAllowed(probetest.SweepCtx(t.Context(), ch.Deps), logr.Discard(), heal.GateOpts{Key: "verify-budget", Cooldown: time.Minute, Now: now}); !proceed {
		t.Fatal("write-storm suspend with patched==0 leaked fleet budget grant")
	}

	// 2) Single-GVR list failure during restore must NOT skip restoring healthy GVR objects!
	now2 := now.Add(2 * time.Hour)
	stampedKS := fluxKS("apps", "was-stormed", true,
		map[string]string{kube.AnnoWriteStormSuspendedBy: "2025-01-01T00:00:00Z"}, true)
	dyn2 := probetest.OpDyn(stampedKS)
	dyn2.PrependReactor("list", "helmreleases", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, context.DeadlineExceeded
	})
	d2, _ := stormDeps(t, 0, 0, nil)
	d2.Dyn = dyn2
	probetest.FreezeNow(d2, now2)
	ch2 := stormCheck(d2, true)
	ch2.suspended = true
	ch2.reliefDue = true

	_ = probetest.Drive(t, t.Context(), ch2.Deps, ch2)
	got, _ := dyn2.Resource(k8smeta.GVRFluxKustomization).Namespace("apps").Get(t.Context(), "was-stormed", metav1.GetOptions{})
	if susp, _, _ := unstructured.NestedBool(got.Object, "spec", "suspend"); susp {
		t.Fatal("single-GVR list failure aborted restore of Kustomization")
	}
	if !ch2.reliefDue {
		t.Fatal("partial GVR restore failure must keep reliefDue armed for retry")
	}
}

func TestWriteStormReliefScanHeavyCadenceStartupStagger(t *testing.T) {
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ks := fluxKS("apps", "was-stormed", true,
		map[string]string{kube.AnnoWriteStormSuspendedBy: "2025-01-01T00:00:00Z"}, true)
	dyn := probetest.OpDyn(ks)
	var listCalls int
	dyn.PrependReactor("list", "kustomizations", func(ktesting.Action) (bool, runtime.Object, error) {
		listCalls++
		return false, nil, nil
	})
	d, _ := stormDeps(t, 0, 0, nil)
	d.Dyn = dyn
	probetest.FreezeNow(d, base)

	ch := newWriteStormTestHarness(d, true)
	// WithSweepStagger (production intervals >=5m): skips startup AllUnstructured relief scan until cadence is due.
	sctxStagger := probefw.WithSweepStagger(probetest.SweepCtx(t.Context(), ch.Deps))
	if res := ch.Run(sctxStagger); !res.Pass {
		t.Fatalf("staggered startup sweep must pass: %+v", res)
	}
	if listCalls != 0 || !ch.reliefDue {
		t.Fatalf("expected startup relief scan deferred under WithSweepStagger, listCalls=%d reliefDue=%v", listCalls, ch.reliefDue)
	}

	// Advancing past HeavyScanInterval runs the deferred restore scan cleanly.
	probetest.FreezeNow(d, base.Add(probefw.HeavyScanInterval+time.Minute))
	if res := ch.Run(probefw.WithSweepStagger(probetest.SweepCtx(t.Context(), ch.Deps))); !res.Pass {
		t.Fatalf("due relief sweep must pass: %+v", res)
	}
	if listCalls == 0 || ch.reliefDue {
		t.Fatalf("expected relief scan executed after HeavyScanInterval, listCalls=%d reliefDue=%v", listCalls, ch.reliefDue)
	}
}

type writeRTFunc func(*http.Request) (*http.Response, error)

func (f writeRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWriteStormPromUnconfiguredVsCircuitOpen(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// Unconfigured Prometheus -> clean skip without InfraErr.
	dUnconf := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	dUnconf.Cfg.HTTPContent.URL = ""
	probetest.FreezeNow(dUnconf, base)
	chUnconf := stormCheck(dUnconf, false)
	if res := probetest.Drive(t, t.Context(), dUnconf, chUnconf); !res.Pass || res.Infra != nil {
		t.Fatalf("unconfigured Prom must pass cleanly without InfraErr, got %+v", res)
	}

	// Active write storm followed by errPromCircuitOpen -> carries gauge and sets InfraErr.
	d, _ := stormDeps(t, 50, 2.5, []probetest.PromTestSample{{
		Labels: map[string]string{"client": "c1", "resource": "deployments"},
		Value:  25,
	}})
	ch := stormCheck(d, false)
	ch.mc.FirstSeen().Seed("storm", base.Add(-writeStormMinAge-time.Minute))
	probetest.FreezeNow(d, base)
	if res := probetest.Drive(t, t.Context(), d, ch); res.Pass {
		t.Fatalf("expected write storm FAIL, got %+v", res)
	}

	promq.InvalidateAutoDetectCache()
	t.Cleanup(promq.InvalidateAutoDetectCache)
	d.Cfg.HTTPContent = probefw.HTTPContentConfig{AutoDetect: true}
	d.Cfg.ObsBackendMode = promq.ObsBackendAuto
	d.HTTPClient = &http.Client{Transport: writeRTFunc(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/api/v1/query") {
			return nil, errors.New("dial tcp: connection refused")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("OK")),
			Header:     make(http.Header),
		}, nil
	})}
	sctx := probetest.SweepCtx(t.Context(), d)
	for i := range 3 {
		_, _ = d.PromQuery(sctx, "up{w=\""+string(rune('a'+i))+"\"}")
	}
	res := ch.Run(sctx)
	if res.Pass || res.Infra == nil || !strings.Contains(res.Infra.Error(), "prometheus circuit open") {
		t.Fatalf("expected carried FAIL with circuit-open InfraErr, got %+v", res)
	}
	if !apiserverWriteStormGauge.DeleteLabelValues("c1", "deployments") {
		t.Fatal("expected carried write storm gauge on circuit-open")
	}
}

func TestWriteStormRestoreBypassesPartitionGuard(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	pol := apiserverFrozenPartitionPolicy(base)
	if frozen, _ := pol.PartitionFrozen(); !frozen {
		t.Fatal("expected PartitionGuard frozen")
	}

	stampedKS := fluxKS("apps", "was-stormed", true,
		map[string]string{kube.AnnoWriteStormSuspendedBy: "2025-01-01T00:00:00Z"}, true)
	d, _ := stormDeps(t, 0, 0, nil)
	d.Dyn = probetest.OpDyn(stampedKS)
	d.Policy = pol
	probetest.FreezeNow(d, base)

	ch := stormCheck(d, true)
	ch.suspended = true
	ch.reliefDue = true

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
		t.Fatalf("expected quiet restore Pass, got %+v", res)
	}
	got, err := d.Dyn.Resource(k8smeta.GVRFluxKustomization).Namespace("apps").Get(t.Context(), "was-stormed", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if susp, _, _ := unstructured.NestedBool(got.Object, "spec", "suspend"); susp {
		t.Fatal("expected write-storm restore to unsuspend Flux Kustomization despite frozen PartitionGuard")
	}
	if got.GetAnnotations()[kube.AnnoWriteStormSuspendedBy] != "" {
		t.Fatalf("expected AnnoWriteStormSuspendedBy cleared, got %+v", got.GetAnnotations())
	}
	if ch.reliefDue || ch.suspended {
		t.Fatalf("expected reliefDue/suspended cleared after restore, got reliefDue=%v suspended=%v", ch.reliefDue, ch.suspended)
	}
}

func TestWriteStormSuspendParentKustomizationAndFluxPatchGate(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("child Flux CR skips when parent Kustomization is in targets", func(t *testing.T) {
		parentKS := fluxKS("apps", "parent-ks", false, nil, true)
		childKS := fluxKS("apps", "child-ks", false, nil, true)
		childKS.SetLabels(map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "parent-ks",
			"kustomize.toolkit.fluxcd.io/namespace": "apps",
		})
		d, _ := stormDeps(t, 200, 3, nil)
		d.Dyn = probetest.OpDyn(parentKS, childKS)
		probetest.FreezeNow(d, base)
		ch := stormCheck(d, true)
		ch.mc.FirstSeen().Seed("storm", base.Add(-writeStormMinAge-time.Minute))

		_ = probetest.Drive(t, t.Context(), d, ch)
		gotParent, _ := d.Dyn.Resource(k8smeta.GVRFluxKustomization).Namespace("apps").Get(t.Context(), "parent-ks", metav1.GetOptions{})
		if susp, _, _ := unstructured.NestedBool(gotParent.Object, "spec", "suspend"); !susp {
			t.Fatal("expected parent Kustomization suspended")
		}
		gotChild, _ := d.Dyn.Resource(k8smeta.GVRFluxKustomization).Namespace("apps").Get(t.Context(), "child-ks", metav1.GetOptions{})
		if susp, _, _ := unstructured.NestedBool(gotChild.Object, "spec", "suspend"); susp {
			t.Fatal("expected child Flux CR skipped when parent Kustomization is suspended")
		}
	})

	t.Run("FluxPatchGate blocks suspend fight on parent-managed CR in exempt parent namespace", func(t *testing.T) {
		pol := heal.NewPolicy()
		pol.ConfigureFluxConflictLoop(2, 30*time.Minute)
		childKS := fluxKS("apps", "managed-ks", false, nil, true)
		childKS.SetLabels(map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "cluster",
			"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
		})
		childKS.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: "kustomize-controller"}})
		// Pre-consume FluxPatchGate limit=1 for this child CR.
		if !pol.FluxPatchGate("kustomization", childKS, CheckNameAPIServerWriteStorm+":kustomization/apps/managed-ks", base) {
			t.Fatal("pre-seed FluxPatchGate failed")
		}

		d, _ := stormDeps(t, 200, 3, nil)
		d.Dyn = probetest.OpDyn(childKS)
		d.Policy = pol
		probetest.FreezeNow(d, base)
		ch := stormCheck(d, true)
		ch.mc.FirstSeen().Seed("storm", base.Add(-writeStormMinAge-time.Minute))

		_ = probetest.Drive(t, t.Context(), d, ch)
		gotChild, _ := d.Dyn.Resource(k8smeta.GVRFluxKustomization).Namespace("apps").Get(t.Context(), "managed-ks", metav1.GetOptions{})
		if susp, _, _ := unstructured.NestedBool(gotChild.Object, "spec", "suspend"); susp {
			t.Fatal("FluxPatchGate must prevent suspend fight when kustomize-controller keeps reverting child CR")
		}
	})

	t.Run("child Flux CR is NOT skipped when parent Kustomization has self-heal disabled", func(t *testing.T) {
		parentKS := fluxKS("apps", "parent-disabled", false, map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled}, true)
		childKS := fluxKS("apps", "child-ks", false, nil, true)
		childKS.SetLabels(map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "parent-disabled",
			"kustomize.toolkit.fluxcd.io/namespace": "apps",
		})
		d, _ := stormDeps(t, 200, 3, nil)
		d.Dyn = probetest.OpDyn(parentKS, childKS)
		probetest.FreezeNow(d, base)
		ch := stormCheck(d, true)
		ch.mc.FirstSeen().Seed("storm", base.Add(-writeStormMinAge-time.Minute))

		_ = probetest.Drive(t, t.Context(), d, ch)
		gotParent, _ := d.Dyn.Resource(k8smeta.GVRFluxKustomization).Namespace("apps").Get(t.Context(), "parent-disabled", metav1.GetOptions{})
		if susp, _, _ := unstructured.NestedBool(gotParent.Object, "spec", "suspend"); susp {
			t.Fatal("expected parent-disabled Kustomization to remain unsuspended")
		}
		gotChild, _ := d.Dyn.Resource(k8smeta.GVRFluxKustomization).Namespace("apps").Get(t.Context(), "child-ks", metav1.GetOptions{})
		if susp, _, _ := unstructured.NestedBool(gotChild.Object, "spec", "suspend"); !susp {
			t.Fatal("expected child Flux CR suspended when parent Kustomization was not suspended (self-heal=disabled)")
		}
	})

	t.Run("parent Kustomization sorting after child alphabetically suspends first and skips child", func(t *testing.T) {
		parentKS := fluxKS("apps", "z-parent-ks", false, nil, true)
		childKS := fluxKS("apps", "a-child-ks", false, nil, true)
		childKS.SetLabels(map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "z-parent-ks",
			"kustomize.toolkit.fluxcd.io/namespace": "apps",
		})
		childHR := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "helm.toolkit.fluxcd.io/v2",
			"kind":       "HelmRelease",
			"metadata": map[string]any{
				"namespace": "apps",
				"name":      "a-child-hr",
				"labels": map[string]any{
					"kustomize.toolkit.fluxcd.io/name":      "z-parent-ks",
					"kustomize.toolkit.fluxcd.io/namespace": "apps",
				},
			},
			"spec": map[string]any{"suspend": false},
			"status": map[string]any{
				"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
			},
		}}
		d, _ := stormDeps(t, 200, 3, nil)
		d.Dyn = probetest.OpDyn(parentKS, childKS, childHR)
		probetest.FreezeNow(d, base)
		ch := stormCheck(d, true)
		ch.mc.FirstSeen().Seed("storm", base.Add(-writeStormMinAge-time.Minute))

		_ = probetest.Drive(t, t.Context(), d, ch)
		gotParent, _ := d.Dyn.Resource(k8smeta.GVRFluxKustomization).Namespace("apps").Get(t.Context(), "z-parent-ks", metav1.GetOptions{})
		if susp, _, _ := unstructured.NestedBool(gotParent.Object, "spec", "suspend"); !susp {
			t.Fatal("expected z-parent-ks suspended")
		}
		gotChildKS, _ := d.Dyn.Resource(k8smeta.GVRFluxKustomization).Namespace("apps").Get(t.Context(), "a-child-ks", metav1.GetOptions{})
		if susp, _, _ := unstructured.NestedBool(gotChildKS.Object, "spec", "suspend"); susp {
			t.Fatal("expected a-child-ks skipped after z-parent-ks suspended")
		}
		gotChildHR, _ := d.Dyn.Resource(k8smeta.GVRHelmReleaseV2).Namespace("apps").Get(t.Context(), "a-child-hr", metav1.GetOptions{})
		if susp, _, _ := unstructured.NestedBool(gotChildHR.Object, "spec", "suspend"); susp {
			t.Fatal("expected a-child-hr skipped after z-parent-ks suspended")
		}
	})
}

func TestWriteStormPerObject403ContinuesAndKeepsReliefArmed(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// Suspend loop: 403 on first Kustomization must continue and suspend the second.
	ksDeny := fluxKS("alpha", "ks-deny", false, nil, true)
	ksAllow := fluxKS("beta", "ks-allow", false, nil, true)
	dynSusp := probetest.OpDyn(ksDeny, ksAllow)
	dynSusp.PrependReactor("patch", "kustomizations", func(a ktesting.Action) (bool, runtime.Object, error) {
		pa := a.(ktesting.PatchAction)
		if pa.GetName() == "ks-deny" {
			return true, nil, apierrors.NewForbidden(k8smeta.GVRFluxKustomization.GroupResource(), "ks-deny", errors.New("rbac"))
		}
		return false, nil, nil
	})
	dSusp, _ := stormDeps(t, 200, 3, nil)
	dSusp.Dyn = dynSusp
	probetest.FreezeNow(dSusp, base)
	chSusp := stormCheck(dSusp, true)
	chSusp.mc.FirstSeen().Seed("storm", base.Add(-writeStormMinAge-time.Minute))
	_ = probetest.Drive(t, t.Context(), dSusp, chSusp)
	gotAllow, _ := dynSusp.Resource(k8smeta.GVRFluxKustomization).Namespace("beta").Get(t.Context(), "ks-allow", metav1.GetOptions{})
	if susp, _, _ := unstructured.NestedBool(gotAllow.Object, "spec", "suspend"); !susp {
		t.Fatal("expected ks-allow suspended despite 403 on ks-deny")
	}

	// Restore loop: 403 on first Kustomization must continue to restore second AND keep reliefDue armed.
	stamp := map[string]string{kube.AnnoWriteStormSuspendedBy: "2026-11-09T00:00:00Z"}
	ksDenyR := fluxKS("alpha", "ks-deny", true, stamp, false)
	ksAllowR := fluxKS("beta", "ks-allow", true, stamp, false)
	dynRest := probetest.OpDyn(ksDenyR, ksAllowR)
	dynRest.PrependReactor("patch", "kustomizations", func(a ktesting.Action) (bool, runtime.Object, error) {
		pa := a.(ktesting.PatchAction)
		if pa.GetName() == "ks-deny" {
			return true, nil, apierrors.NewForbidden(k8smeta.GVRFluxKustomization.GroupResource(), "ks-deny", errors.New("rbac"))
		}
		return false, nil, nil
	})
	dRest, _ := stormDeps(t, 1, 0.05, nil)
	dRest.Dyn = dynRest
	probetest.FreezeNow(dRest, base)
	chRest := stormCheck(dRest, true)
	chRest.suspended = true
	chRest.reliefDue = true
	_ = probetest.Drive(t, t.Context(), dRest, chRest)
	gotAllowR, _ := dynRest.Resource(k8smeta.GVRFluxKustomization).Namespace("beta").Get(t.Context(), "ks-allow", metav1.GetOptions{})
	if susp, _, _ := unstructured.NestedBool(gotAllowR.Object, "spec", "suspend"); susp {
		t.Fatal("expected ks-allow restored despite 403 on ks-deny")
	}
	if !chRest.reliefDue {
		t.Fatal("expected reliefDue to remain armed when ks-deny returned 403")
	}
}
