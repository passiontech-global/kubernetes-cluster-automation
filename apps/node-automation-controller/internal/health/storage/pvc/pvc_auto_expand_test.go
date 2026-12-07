// pvc_auto_expand_test.go — coverage for pvc-auto-expand: detection-only
// default, env/annotation opt-in, explicit opt-out, +25%/min +1Gi sizing,
// 2x cap & custom max annotation, allowVolumeExpansion=false skip, active
// resize condition skip, 6h cooldown, runaway fill-rate pause, FluxPatchGate,
// and maintenance hold.
package pvc

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func pvcAutoExpandProber(cs *fake.Clientset) *probefw.Deps {
	return probetest.NewDeps(cs, probetest.OpDyn())
}

func makeExpandableSC(name string, allow bool) *storagev1.StorageClass {
	return &storagev1.StorageClass{
		ObjectMeta:           metav1.ObjectMeta{Name: name},
		Provisioner:          "csi.example.com",
		AllowVolumeExpansion: ptr.To(allow),
	}
}

func makeBoundPVC(ns, name, scName, reqSize, capSize string, annos map[string]string) *corev1.PersistentVolumeClaim {
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   ns,
			Name:        name,
			UID:         types.UID("uid-" + ns + "-" + name),
			Annotations: annos,
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			StorageClassName: ptr.To(scName),
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceStorage: resource.MustParse(reqSize),
				},
			},
		},
		Status: corev1.PersistentVolumeClaimStatus{
			Phase: corev1.ClaimBound,
		},
	}
	if capSize != "" {
		pvc.Status.Capacity = corev1.ResourceList{
			corev1.ResourceStorage: resource.MustParse(capSize),
		}
	}
	return pvc
}

func mockPromLowFreeServer(t *testing.T, samples ...[3]string) *httptest.Server {
	return mockPromAutoExpandServer(t, samples, nil)
}

func mockPromAutoExpandServer(t *testing.T, spaceSamples, inodeSamples [][3]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		samples := spaceSamples
		if strings.Contains(r.FormValue("query"), "inodes") {
			samples = inodeSamples
		}
		var parts []string
		for _, s := range samples {
			parts = append(parts, fmt.Sprintf(
				`{"metric":{"namespace":%q,"persistentvolumeclaim":%q},"value":[1,%q]}`,
				s[0], s[1], s[2]))
		}
		_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[%s]}}`,
			strings.Join(parts, ","))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func pvcLowFreeSeries(t *testing.T, ns, pvc string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_pvc_low_free_space",
		map[string]string{"namespace": ns, "pvc": pvc})
}

func pvcReqStorage(pvc *corev1.PersistentVolumeClaim) resource.Quantity {
	return pvc.Spec.Resources.Requests[corev1.ResourceStorage]
}

func runAutoExpandSweep(chk probefw.Check, d *probefw.Deps) probefw.Result {
	sctx := probetest.SweepCtx(context.Background(), d)
	res := chk.Run(sctx)
	probetest.VerifySweep(sctx)
	return res
}

func TestPVCAutoExpandPromUnavailableNoOp(t *testing.T) {
	pvcLowFreeSpaceGauge.Reset()
	cs := fake.NewSimpleClientset(makeBoundPVC("apps", "data-0", "fast-csi", "10Gi", "10Gi", nil))
	p := pvcAutoExpandProber(cs)
	p.Cfg.HTTPContent.URL = ""
	chk := NewPVCAutoExpandCheck(p)

	res := runAutoExpandSweep(chk, p)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("unconfigured prom must gracefully pass, got %+v", res)
	}

	// Configured unreachable Prom endpoint must record InfraErr (M6).
	p.Cfg.HTTPContent.URL = "http://127.0.0.1:1/"
	resErr := runAutoExpandSweep(chk, p)
	if resErr.Infra == nil {
		t.Fatalf("unreachable prom must record InfraErr, got %+v", resErr)
	}
}

func TestPVCAutoExpandDetectionOnlyDefault(t *testing.T) {
	pvcLowFreeSpaceGauge.Reset()
	base := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	sc := makeExpandableSC("fast-csi", true)
	pvc := makeBoundPVC("apps", "data-0", "fast-csi", "10Gi", "10Gi", nil)
	cs := fake.NewSimpleClientset(sc, pvc)
	srv := mockPromLowFreeServer(t, [3]string{"apps", "data-0", "0.10"})

	p := pvcAutoExpandProber(cs)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := NewPVCAutoExpandCheck(p)

	// Sweep 1: arms first-seen ledger (under 10m window -> passes).
	probetest.FreezeNow(p, base)
	if res := runAutoExpandSweep(chk, p); !res.Pass {
		t.Fatalf("first observation must arm, not fail: %+v", res)
	}

	// Sweep 2 (+11m): breaches >=10m -> fails, emits Warning Event, does NOT expand by default.
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	res := runAutoExpandSweep(chk, p)
	if res.Pass {
		t.Fatalf("sustained <15%% free must fail: %+v", res)
	}
	if !strings.Contains(res.Why, "apps/data-0") {
		t.Fatalf("Why missing apps/data-0: %q", res.Why)
	}
	if v, ok := pvcLowFreeSeries(t, "apps", "data-0"); !ok || v != 1 {
		t.Fatalf("gauge = %v,%v want 1,true", v, ok)
	}

	evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != pvcLowFreeEventReason {
		t.Fatalf("expected 1 PVCLowFreeSpace event, got err=%v items=%+v", err, evs.Items)
	}

	got, err := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "data-0", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if req := pvcReqStorage(got); req.String() != "10Gi" {
		t.Fatalf("detection-only default mutated PVC size to %s", req.String())
	}
}

func TestPVCAutoExpandEnvAndAnnotationOptInOut(t *testing.T) {
	base := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

	t.Run("env opt-in expands +25% and min +1Gi and respects opt-out false", func(t *testing.T) {
		pvcLowFreeSpaceGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")

		sc := makeExpandableSC("fast-csi", true)
		// 10Gi -> +25% = 12800Mi
		pvcBig := makeBoundPVC("apps", "big", "fast-csi", "10Gi", "10Gi", nil)
		// 2Gi -> +25% = 0.5Gi < min +1Gi -> 3Gi
		pvcSmall := makeBoundPVC("apps", "small", "fast-csi", "2Gi", "2Gi", nil)
		// Explicit opt-out "false" overrides env=true
		pvcOptOut := makeBoundPVC("apps", "optout", "fast-csi", "10Gi", "10Gi", map[string]string{
			annoPVCAutoExpand: "false",
		})

		cs := fake.NewSimpleClientset(sc, pvcBig, pvcSmall, pvcOptOut)
		srv := mockPromLowFreeServer(t,
			[3]string{"apps", "big", "0.08"},
			[3]string{"apps", "small", "0.05"},
			[3]string{"apps", "optout", "0.05"},
		)
		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		st := &pvcAutoExpandCheck{
			Deps:          p,
			healEnabled:   true,
			expandHistory: map[string]*pvcExpandRecord{},
		}
		chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
			Name:      CheckNamePVCAutoExpand,
			Gauge:     pvcLowFreeSpaceGauge,
			WhyPrefix: "pvc low free space: ",
			Run:       st.run,
		})

		probetest.FreezeNow(p, base)
		_ = runAutoExpandSweep(chk, p)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = runAutoExpandSweep(chk, p)

		bigGot, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "big", metav1.GetOptions{})
		if got := bigGot.Spec.Resources.Requests[corev1.ResourceStorage]; got.Value() != 12800*pvcAutoExpandOneMiB {
			t.Fatalf("big PVC size = %s (%d), want 12800Mi", got.String(), got.Value())
		}
		if bigGot.Annotations[annoPVCAutoExpandBaseline] != "10Gi" {
			t.Fatalf("baseline annotation = %q, want 10Gi", bigGot.Annotations[annoPVCAutoExpandBaseline])
		}

		smallGot, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "small", metav1.GetOptions{})
		if got := smallGot.Spec.Resources.Requests[corev1.ResourceStorage]; got.Value() != 3*pvcAutoExpandOneGiB {
			t.Fatalf("small PVC size = %s (%d), want 3Gi", got.String(), got.Value())
		}

		optOutGot, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "optout", metav1.GetOptions{})
		if req := pvcReqStorage(optOutGot); req.String() != "10Gi" {
			t.Fatalf("opted-out PVC size = %s, want 10Gi", req.String())
		}
	})

	t.Run("annotation opt-in works when env is false", func(t *testing.T) {
		pvcLowFreeSpaceGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "false")

		sc := makeExpandableSC("fast-csi", true)
		pvcOptIn := makeBoundPVC("apps", "optin", "fast-csi", "4Gi", "4Gi", map[string]string{
			annoPVCAutoExpand: "true",
		})
		cs := fake.NewSimpleClientset(sc, pvcOptIn)
		srv := mockPromLowFreeServer(t, [3]string{"apps", "optin", "0.10"})

		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		st := &pvcAutoExpandCheck{
			Deps:          p,
			healEnabled:   true,
			expandHistory: map[string]*pvcExpandRecord{},
		}
		chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
			Name:      CheckNamePVCAutoExpand,
			Gauge:     pvcLowFreeSpaceGauge,
			WhyPrefix: "pvc low free space: ",
			Run:       st.run,
		})

		probetest.FreezeNow(p, base)
		_ = runAutoExpandSweep(chk, p)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = runAutoExpandSweep(chk, p)

		got, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "optin", metav1.GetOptions{})
		if req := got.Spec.Resources.Requests[corev1.ResourceStorage]; req.Value() != 5*pvcAutoExpandOneGiB {
			t.Fatalf("annotated opt-in PVC size = %s, want 5Gi", req.String())
		}
	})
}

func TestPVCAutoExpandSafetyGuardsAndCaps(t *testing.T) {
	base := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

	t.Run("skips non-expandable SC, active resize conditions, req > cap", func(t *testing.T) {
		pvcLowFreeSpaceGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")

		scNo := makeExpandableSC("no-expand", false)
		scYes := makeExpandableSC("yes-expand", true)

		pvcNoSC := makeBoundPVC("apps", "nosc", "no-expand", "10Gi", "10Gi", nil)
		pvcResizing := makeBoundPVC("apps", "resizing", "yes-expand", "10Gi", "10Gi", nil)
		pvcResizing.Status.Conditions = []corev1.PersistentVolumeClaimCondition{{
			Type:   corev1.PersistentVolumeClaimResizing,
			Status: corev1.ConditionTrue,
		}}
		pvcReqGT := makeBoundPVC("apps", "reqgt", "yes-expand", "12Gi", "10Gi", nil)

		cs := fake.NewSimpleClientset(scNo, scYes, pvcNoSC, pvcResizing, pvcReqGT)
		srv := mockPromLowFreeServer(t,
			[3]string{"apps", "nosc", "0.05"},
			[3]string{"apps", "resizing", "0.05"},
			[3]string{"apps", "reqgt", "0.05"},
		)
		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		st := &pvcAutoExpandCheck{
			Deps:          p,
			healEnabled:   true,
			expandHistory: map[string]*pvcExpandRecord{},
		}
		chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
			Name:      CheckNamePVCAutoExpand,
			Gauge:     pvcLowFreeSpaceGauge,
			WhyPrefix: "pvc low free space: ",
			Run:       st.run,
		})

		probetest.FreezeNow(p, base)
		_ = runAutoExpandSweep(chk, p)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = runAutoExpandSweep(chk, p)

		for _, tc := range []struct{ name, want string }{
			{"nosc", "10Gi"},
			{"resizing", "10Gi"},
			{"reqgt", "12Gi"},
		} {
			got, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), tc.name, metav1.GetOptions{})
			if req := pvcReqStorage(got); req.String() != tc.want {
				t.Fatalf("%s expanded unexpectedly: %s", tc.name, req.String())
			}
		}
	})

	t.Run("2x baseline cap and custom max annotation", func(t *testing.T) {
		pvcLowFreeSpaceGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")

		sc := makeExpandableSC("fast-csi", true)
		// Already at 18Gi with baseline 10Gi -> 2x cap is 20Gi (clamped from 22.5Gi)
		pvc2x := makeBoundPVC("apps", "cap2x", "fast-csi", "18Gi", "18Gi", map[string]string{
			annoPVCAutoExpandBaseline: "10Gi",
		})
		// Already at 20Gi with baseline 10Gi -> capped, no expansion, emits PVCAutoExpandCapReached
		pvcAtCap := makeBoundPVC("apps", "atcap", "fast-csi", "20Gi", "20Gi", map[string]string{
			annoPVCAutoExpandBaseline: "10Gi",
		})
		// Custom max 12Gi on 10Gi -> clamped to 12Gi
		pvcCustom := makeBoundPVC("apps", "custom", "fast-csi", "10Gi", "10Gi", map[string]string{
			annoPVCAutoExpandMax: "12Gi",
		})

		cs := fake.NewSimpleClientset(sc, pvc2x, pvcAtCap, pvcCustom)
		srv := mockPromLowFreeServer(t,
			[3]string{"apps", "cap2x", "0.05"},
			[3]string{"apps", "atcap", "0.05"},
			[3]string{"apps", "custom", "0.05"},
		)
		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		st := &pvcAutoExpandCheck{
			Deps:          p,
			healEnabled:   true,
			expandHistory: map[string]*pvcExpandRecord{},
		}
		chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
			Name:      CheckNamePVCAutoExpand,
			Gauge:     pvcLowFreeSpaceGauge,
			WhyPrefix: "pvc low free space: ",
			Run:       st.run,
		})

		probetest.FreezeNow(p, base)
		_ = runAutoExpandSweep(chk, p)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = runAutoExpandSweep(chk, p)

		got2x, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "cap2x", metav1.GetOptions{})
		if req := pvcReqStorage(got2x); req.Value() != 20*pvcAutoExpandOneGiB {
			t.Fatalf("cap2x = %s, want 20Gi", req.String())
		}
		gotAtCap, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "atcap", metav1.GetOptions{})
		if req := pvcReqStorage(gotAtCap); req.String() != "20Gi" {
			t.Fatalf("atcap = %s, want 20Gi", req.String())
		}
		gotCustom, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "custom", metav1.GetOptions{})
		if req := pvcReqStorage(gotCustom); req.Value() != 12*pvcAutoExpandOneGiB {
			t.Fatalf("custom = %s, want 12Gi", req.String())
		}
	})
}

func TestPVCAutoExpandCooldownRunawayFluxAndHold(t *testing.T) {
	base := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

	t.Run("6h cooldown and runaway fill-rate pause", func(t *testing.T) {
		pvcLowFreeSpaceGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")

		sc := makeExpandableSC("fast-csi", true)
		pvc := makeBoundPVC("apps", "runaway", "fast-csi", "10Gi", "10Gi", nil)
		cs := fake.NewSimpleClientset(sc, pvc)
		srv := mockPromLowFreeServer(t, [3]string{"apps", "runaway", "0.05"})

		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		chk := NewPVCAutoExpandCheck(p)

		// Arm & first expansion at +11m (10Gi -> 12800Mi)
		probetest.FreezeNow(p, base)
		_ = runAutoExpandSweep(chk, p)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = runAutoExpandSweep(chk, p)

		// Simulate storage backend finishing resize so capacity == request
		cur, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "runaway", metav1.GetOptions{})
		if req := pvcReqStorage(cur); req.Value() != 12800*pvcAutoExpandOneMiB {
			t.Fatalf("expand #1 failed: %s", req.String())
		}
		cur.Status.Capacity = corev1.ResourceList{
			corev1.ResourceStorage: cur.Spec.Resources.Requests[corev1.ResourceStorage],
		}
		_, _ = cs.CoreV1().PersistentVolumeClaims("apps").UpdateStatus(t.Context(), cur, metav1.UpdateOptions{})

		// +3h: still inside 6h cooldown -> no expansion
		probetest.FreezeNow(p, base.Add(3*time.Hour))
		_ = runAutoExpandSweep(chk, p)
		after3h, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "runaway", metav1.GetOptions{})
		if req := pvcReqStorage(after3h); req.Value() != 12800*pvcAutoExpandOneMiB {
			t.Fatalf("expanded inside 6h cooldown: %s", req.String())
		}

		// +6h30m: cooldown expired -> expand #2 (12800Mi -> 16000Mi)
		probetest.FreezeNow(p, base.Add(6*time.Hour+30*time.Minute))
		_ = runAutoExpandSweep(chk, p)
		after6h, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "runaway", metav1.GetOptions{})
		if req := pvcReqStorage(after6h); req.Value() != 16000*pvcAutoExpandOneMiB {
			t.Fatalf("expand #2 after 6h cooldown = %s, want 16000Mi", req.String())
		}
		after6h.Status.Capacity = corev1.ResourceList{
			corev1.ResourceStorage: after6h.Spec.Resources.Requests[corev1.ResourceStorage],
		}
		_, _ = cs.CoreV1().PersistentVolumeClaims("apps").UpdateStatus(t.Context(), after6h, metav1.UpdateOptions{})

		// +13h (inside 24h runaway window, 2 expansions already happened): paused + emits runaway Warning Event
		probetest.FreezeNow(p, base.Add(13*time.Hour))
		_ = runAutoExpandSweep(chk, p)
		after13h, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "runaway", metav1.GetOptions{})
		if req := pvcReqStorage(after13h); req.Value() != 16000*pvcAutoExpandOneMiB {
			t.Fatalf("runaway pause did not halt expansion #3: %s", req.String())
		}
		evs, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
		foundRunaway := false
		for _, ev := range evs.Items {
			if ev.Reason == pvcAutoExpandRunawayReason {
				foundRunaway = true
				break
			}
		}
		if !foundRunaway {
			t.Fatalf("expected %s Warning Event on runaway pause, got %+v", pvcAutoExpandRunawayReason, evs.Items)
		}
	})

	t.Run("FluxPatchGate and maintenance hold block expansion and refund budget", func(t *testing.T) {
		pvcLowFreeSpaceGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")

		heal.ConfigureFluxConflictLoop(3, 30*time.Minute)
		t.Cleanup(func() { heal.ConfigureFluxConflictLoop(0, 0) })
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		sc := makeExpandableSC("fast-csi", true)
		fluxPVC := makeBoundPVC("apps", "flux-pvc", "fast-csi", "10Gi", "10Gi", nil)
		fluxPVC.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "helm-controller"}}
		// Pre-record 2 Flux hits so the 3rd triggers FluxPatchGate denial.
		heal.FluxPatchGate("pvc", fluxPVC, CheckNamePVCAutoExpand+":apps/flux-pvc", base)
		heal.FluxPatchGate("pvc", fluxPVC, CheckNamePVCAutoExpand+":apps/flux-pvc", base)

		freePVC := makeBoundPVC("apps", "free-pvc", "fast-csi", "10Gi", "10Gi", nil)

		cs := fake.NewSimpleClientset(sc, fluxPVC, freePVC)
		srv := mockPromLowFreeServer(t,
			[3]string{"apps", "flux-pvc", "0.05"},
			[3]string{"apps", "free-pvc", "0.05"},
		)
		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		st := &pvcAutoExpandCheck{
			Deps:          p,
			healEnabled:   true,
			expandHistory: map[string]*pvcExpandRecord{},
		}
		chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
			Name:      CheckNamePVCAutoExpand,
			Gauge:     pvcLowFreeSpaceGauge,
			WhyPrefix: "pvc low free space: ",
			Run:       st.run,
		})

		probetest.FreezeNow(p, base)
		_ = runAutoExpandSweep(chk, p)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = runAutoExpandSweep(chk, p)

		gotFlux, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "flux-pvc", metav1.GetOptions{})
		if req := pvcReqStorage(gotFlux); req.String() != "10Gi" {
			t.Fatalf("FluxPatchGate failed to block flux-pvc expansion: %s", req.String())
		}
		gotFree, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "free-pvc", metav1.GetOptions{})
		if req := pvcReqStorage(gotFree); req.Value() != 12800*pvcAutoExpandOneMiB {
			t.Fatalf("FluxPatchGate denial did not refund budget for free-pvc: %s", req.String())
		}

		// Maintenance hold blocks expansion.
		pvcHold := makeBoundPVC("apps", "hold-pvc", "fast-csi", "10Gi", "10Gi", nil)
		csHold := fake.NewSimpleClientset(
			[]runtime.Object{
				sc,
				pvcHold,
				&appsv1.DaemonSet{
					ObjectMeta: metav1.ObjectMeta{
						Namespace:   "kube-system",
						Name:        "kured",
						Annotations: map[string]string{"weave.works/kured-node-lock": "cluster-upgrade"},
					},
				},
			}...,
		)
		srvHold := mockPromLowFreeServer(t, [3]string{"apps", "hold-pvc", "0.05"})
		pHold := pvcAutoExpandProber(csHold)
		pHold.Cfg.HTTPContent.URL = srvHold.URL
		pHold.HTTPClient = srvHold.Client()
		chkHold := NewPVCAutoExpandCheck(pHold)

		probetest.FreezeNow(pHold, base)
		_ = runAutoExpandSweep(chkHold, pHold)
		probetest.FreezeNow(pHold, base.Add(11*time.Minute))
		_ = runAutoExpandSweep(chkHold, pHold)

		gotHold, _ := csHold.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "hold-pvc", metav1.GetOptions{})
		if req := pvcReqStorage(gotHold); req.String() != "10Gi" {
			t.Fatalf("maintenance hold failed to block expansion: %s", req.String())
		}
	})

	t.Run("static empty storageClassName skips default SC, cap never shrinks below capacity, and deleted PVC skips", func(t *testing.T) {
		pvcLowFreeSpaceGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")

		defaultSC := makeExpandableSC("default-expand", true)
		defaultSC.Annotations = map[string]string{"storageclass.kubernetes.io/is-default-class": "true"}

		// Explicit storageClassName="" means static binding (NO StorageClass) -> must NOT fall back to defaultSC.
		staticPVC := makeBoundPVC("apps", "static-pvc", "", "10Gi", "10Gi", nil)
		// curReq (10Gi) < curCap (15Gi) with max 12Gi -> must NOT shrink to 12Gi!
		shrinkCapPVC := makeBoundPVC("apps", "shrink-cap", "default-expand", "10Gi", "15Gi", map[string]string{
			annoPVCAutoExpandMax: "12Gi",
		})
		// curReq (10Gi) < curCap (15Gi) with max 30Gi -> expands from 15Gi (+25% = 18.75Gi = 19200Mi).
		growFromCapPVC := makeBoundPVC("apps", "grow-cap", "default-expand", "10Gi", "15Gi", map[string]string{
			annoPVCAutoExpandMax: "30Gi",
		})

		cs := fake.NewSimpleClientset(defaultSC, staticPVC, shrinkCapPVC, growFromCapPVC)
		srv := mockPromLowFreeServer(t,
			[3]string{"apps", "static-pvc", "0.05"},
			[3]string{"apps", "shrink-cap", "0.05"},
			[3]string{"apps", "grow-cap", "0.05"},
			[3]string{"apps", "deleted-stale", "0.05"},
		)
		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		st := &pvcAutoExpandCheck{
			Deps:          p,
			healEnabled:   true,
			expandHistory: map[string]*pvcExpandRecord{},
		}
		chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
			Name:      CheckNamePVCAutoExpand,
			Gauge:     pvcLowFreeSpaceGauge,
			WhyPrefix: "pvc low free space: ",
			Run:       st.run,
		})

		probetest.FreezeNow(p, base)
		_ = runAutoExpandSweep(chk, p)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		res := runAutoExpandSweep(chk, p)

		if strings.Contains(res.Why, "deleted-stale") {
			t.Fatalf("stale PromQL PVC without k8s object should not alert: %q", res.Why)
		}
		gotStatic, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "static-pvc", metav1.GetOptions{})
		if req := pvcReqStorage(gotStatic); req.String() != "10Gi" {
			t.Fatalf("static storageClassName=\"\" expanded via default SC: %s", req.String())
		}
		gotShrink, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "shrink-cap", metav1.GetOptions{})
		if req := pvcReqStorage(gotShrink); req.String() != "10Gi" {
			t.Fatalf("shrink-cap mutated below capacity: %s", req.String())
		}
		gotGrow, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "grow-cap", metav1.GetOptions{})
		if req := pvcReqStorage(gotGrow); req.Value() != 19200*pvcAutoExpandOneMiB {
			t.Fatalf("grow-cap = %s (%d), want 19200Mi", req.String(), req.Value())
		}
	})
}

func TestPVCAutoExpandCarryLedgerFailsOnHeldSeries(t *testing.T) {
	pvcLowFreeSpaceGauge.Reset()
	t.Cleanup(pvcLowFreeSpaceGauge.Reset)
	base := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)

	pvc := makeBoundPVC("apps", "db-data", "sc", "10Gi", "10Gi", nil)
	cs := fake.NewSimpleClientset(pvc)
	srv := mockPromLowFreeServer(t, [3]string{"apps", "db-data", "0.05"})
	p := pvcAutoExpandProber(cs)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := NewPVCAutoExpandCheck(p)

	// Empty carry on Prom failure -> records InfraErr (not silent Pass=true).
	p.Cfg.HTTPContent.URL = "http://127.0.0.1:1/"
	probetest.FreezeNow(p, base)
	if res := runAutoExpandSweep(chk, p); res.Infra == nil {
		t.Fatalf("empty carry on Prom failure = %+v, want non-nil Infra", res)
	}

	// Seed active failure.
	p.Cfg.HTTPContent.URL = srv.URL
	probetest.FreezeNow(p, base)
	_ = runAutoExpandSweep(chk, p)
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	if res := runAutoExpandSweep(chk, p); res.Pass {
		t.Fatal("expected FAIL once low free space persisted")
	}

	// Prom unavailable while carrying held tuple -> stays FAIL with InfraErr and preserves gauge.
	p.Cfg.HTTPContent.URL = "http://127.0.0.1:1/"
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	resCarry := runAutoExpandSweep(chk, p)
	if resCarry.Pass || resCarry.Infra == nil || resCarry.Why == "" {
		t.Fatalf("non-empty carry = %+v, want Pass=false Why!=empty Infra!=nil", resCarry)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_pvc_low_free_space",
		map[string]string{"namespace": "apps", "pvc": "db-data"}); !ok || v != 1 {
		t.Fatalf("expected carried gauge=1, got v=%v ok=%v", v, ok)
	}
}

func TestPVCAutoExpandInodeExhaustionAndSharedExpand(t *testing.T) {
	pvcLowFreeSpaceGauge.Reset()
	pvcLowFreeInodesGauge.Reset()
	t.Cleanup(func() {
		pvcLowFreeSpaceGauge.Reset()
		pvcLowFreeInodesGauge.Reset()
	})
	base := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	t.Run("detects <10% free inodes >=10m, emits PVCLowFreeInodes, and expands once when opted in", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")
		sc := makeExpandableSC("fast-csi", true)
		pvc := makeBoundPVC("apps", "inodes-0", "fast-csi", "4Gi", "4Gi", nil)
		cs := fake.NewSimpleClientset(sc, pvc)
		// Both space (<15%) and inodes (<10%) breach -> expand must only run ONCE (+1Gi -> 5Gi, not twice).
		srv := mockPromAutoExpandServer(t,
			[][3]string{{"apps", "inodes-0", "0.11"}},
			[][3]string{{"apps", "inodes-0", "0.05"}},
		)
		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		st := &pvcAutoExpandCheck{
			Deps:          p,
			healEnabled:   true,
			expandHistory: map[string]*pvcExpandRecord{},
		}
		chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
			Name:      CheckNamePVCAutoExpand,
			Gauge:     pvcLowFreeSpaceGauge,
			WhyPrefix: "pvc low free space: ",
			Run:       st.run,
		})

		probetest.FreezeNow(p, base)
		if res := runAutoExpandSweep(chk, p); !res.Pass {
			t.Fatalf("first sighting must pass while arming window: %+v", res)
		}

		probetest.FreezeNow(p, base.Add(11*time.Minute))
		res := runAutoExpandSweep(chk, p)
		if res.Pass {
			t.Fatalf("expected FAIL for sustained inode exhaustion: %+v", res)
		}
		if !strings.Contains(res.Why, "inodes_free=5.0%") {
			t.Fatalf("Why missing inode detail: %q", res.Why)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_pvc_low_free_inodes",
			map[string]string{"namespace": "apps", "pvc": "inodes-0"}); !ok || v != 1 {
			t.Fatalf("expected inode gauge=1, got (%v, %v)", v, ok)
		}
		got, err := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "inodes-0", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if req := pvcReqStorage(got); req.Value() != 5*pvcAutoExpandOneGiB {
			t.Fatalf("expanded size = %s (%d), want 5Gi (single shared expansion)", req.String(), req.Value())
		}
		evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		foundInodeEv := false
		for _, ev := range evs.Items {
			if ev.Reason == pvcLowInodesEventReason {
				foundInodeEv = true
			}
		}
		if !foundInodeEv {
			t.Fatalf("expected %s event, got %+v", pvcLowInodesEventReason, evs.Items)
		}
	})

	t.Run("inode-only breach without space breach obeys 2x cap and carry-forward", func(t *testing.T) {
		pvcLowFreeInodesGauge.Reset()
		sc := makeExpandableSC("fast-csi", true)
		pvc := makeBoundPVC("apps", "inodes-cap", "fast-csi", "4Gi", "4Gi", map[string]string{
			annoPVCAutoExpand:         "true",
			annoPVCAutoExpandBaseline: "2Gi", // already at 4Gi == 2x cap
		})
		cs := fake.NewSimpleClientset(sc, pvc)
		srv := mockPromAutoExpandServer(t, nil, [][3]string{{"apps", "inodes-cap", "0.02"}})
		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		st := &pvcAutoExpandCheck{
			Deps:          p,
			healEnabled:   true,
			expandHistory: map[string]*pvcExpandRecord{},
		}
		chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
			Name:      CheckNamePVCAutoExpand,
			Gauge:     pvcLowFreeSpaceGauge,
			WhyPrefix: "pvc low free space: ",
			Run:       st.run,
		})

		probetest.FreezeNow(p, base)
		_ = runAutoExpandSweep(chk, p)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		if res := runAutoExpandSweep(chk, p); res.Pass {
			t.Fatalf("expected FAIL on inode breach")
		}
		got, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "inodes-cap", metav1.GetOptions{})
		if req := pvcReqStorage(got); req.Value() != 4*pvcAutoExpandOneGiB {
			t.Fatalf("2x cap violated: got %s", req.String())
		}

		// Prom outage carries inode gauge forward as FAIL.
		p.Cfg.HTTPContent.URL = "http://127.0.0.1:1/"
		probetest.FreezeNow(p, base.Add(16*time.Minute))
		resCarry := runAutoExpandSweep(chk, p)
		if resCarry.Pass || resCarry.Why == "" {
			t.Fatalf("expected FAIL carry for inode ledger, got %+v", resCarry)
		}
	})

	t.Run("403 Forbidden on PVC patch exempts IncError and refunds grant", func(t *testing.T) {
		pvcLowFreeSpaceGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		sc := makeExpandableSC("fast-csi", true)
		pvcA := makeBoundPVC("apps", "aaa-403", "fast-csi", "10Gi", "10Gi", nil)
		pvcB := makeBoundPVC("apps", "bbb-ok", "fast-csi", "10Gi", "10Gi", nil)
		cs := fake.NewSimpleClientset(sc, pvcA, pvcB)
		cs.PrependReactor("patch", "persistentvolumeclaims", func(a ktesting.Action) (bool, runtime.Object, error) {
			pa, ok := a.(ktesting.PatchAction)
			if ok && pa.GetName() == "aaa-403" {
				return true, nil, &apierrors.StatusError{ErrStatus: metav1.Status{
					Status: metav1.StatusFailure, Reason: metav1.StatusReasonForbidden, Code: http.StatusForbidden,
				}}
			}
			return false, nil, nil
		})
		srv := mockPromLowFreeServer(t,
			[3]string{"apps", "aaa-403", "0.05"},
			[3]string{"apps", "bbb-ok", "0.05"},
		)
		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		st := &pvcAutoExpandCheck{
			Deps:          p,
			healEnabled:   true,
			expandHistory: map[string]*pvcExpandRecord{},
		}
		chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
			Name:      CheckNamePVCAutoExpand,
			Gauge:     pvcLowFreeSpaceGauge,
			WhyPrefix: "pvc low free space: ",
			Run:       st.run,
		})

		probetest.FreezeNow(p, base)
		_ = runAutoExpandSweep(chk, p)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		beforeErrs := probetest.CounterSnapshot(t, p.Name)
		_ = runAutoExpandSweep(chk, p)
		probetest.AssertCounterDelta(t, p.Name, beforeErrs, 0)

		gotB, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "bbb-ok", metav1.GetOptions{})
		if req := pvcReqStorage(gotB); req.Value() <= 10*pvcAutoExpandOneGiB {
			t.Fatalf("expected bbb-ok expanded after aaa-403 refunded grant, got %s", req.String())
		}
	})

	t.Run("409 Conflict on PVC patch exempts IncError and refunds grant and TargetBreaker", func(t *testing.T) {
		pvcLowFreeSpaceGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")
		heal.ConfigureBudget(1, time.Hour)
		heal.ConfigureTargetBreaker(1, time.Hour)
		t.Cleanup(func() {
			heal.ConfigureBudget(0, 0)
			heal.ConfigureTargetBreaker(0, 0)
		})

		sc := makeExpandableSC("fast-csi", true)
		pvcA := makeBoundPVC("apps", "aaa-409", "fast-csi", "10Gi", "10Gi", nil)
		pvcB := makeBoundPVC("apps", "bbb-ok", "fast-csi", "10Gi", "10Gi", nil)
		cs := fake.NewSimpleClientset(sc, pvcA, pvcB)
		var returnConflict atomic.Bool
		returnConflict.Store(true)
		cs.PrependReactor("patch", "persistentvolumeclaims", func(a ktesting.Action) (bool, runtime.Object, error) {
			pa, ok := a.(ktesting.PatchAction)
			if ok && pa.GetName() == "aaa-409" && returnConflict.Load() {
				return true, nil, &apierrors.StatusError{ErrStatus: metav1.Status{
					Status: metav1.StatusFailure, Reason: metav1.StatusReasonConflict, Code: http.StatusConflict,
				}}
			}
			return false, nil, nil
		})
		srv := mockPromLowFreeServer(t,
			[3]string{"apps", "aaa-409", "0.05"},
			[3]string{"apps", "bbb-ok", "0.05"},
		)
		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		st := &pvcAutoExpandCheck{
			Deps:          p,
			healEnabled:   true,
			expandHistory: map[string]*pvcExpandRecord{},
		}
		chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
			Name:      CheckNamePVCAutoExpand,
			Gauge:     pvcLowFreeSpaceGauge,
			WhyPrefix: "pvc low free space: ",
			Run:       st.run,
		})

		probetest.FreezeNow(p, base)
		_ = runAutoExpandSweep(chk, p)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		beforeErrs := probetest.CounterSnapshot(t, p.Name)
		_ = runAutoExpandSweep(chk, p)
		probetest.AssertCounterDelta(t, p.Name, beforeErrs, 0)

		gotB, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "bbb-ok", metav1.GetOptions{})
		if req := pvcReqStorage(gotB); req.Value() <= 10*pvcAutoExpandOneGiB {
			t.Fatalf("expected bbb-ok expanded after aaa-409 refunded grant, got %s", req.String())
		}

		// Re-arm budget and lift 409: aaa-409 must expand immediately (TargetBreaker refunded).
		returnConflict.Store(false)
		heal.ConfigureBudget(1, time.Hour)
		probetest.FreezeNow(p, base.Add(12*time.Minute))
		_ = runAutoExpandSweep(chk, p)
		gotA, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "aaa-409", metav1.GetOptions{})
		if req := pvcReqStorage(gotA); req.Value() <= 10*pvcAutoExpandOneGiB {
			t.Fatalf("expected aaa-409 expanded after 409 TargetBreaker refund, got %s", req.String())
		}
	})

	t.Run("H1 dry-run does not burn FluxPatchGate and M15 Prom outage preserves expandHistory", func(t *testing.T) {
		pvcLowFreeSpaceGauge.Reset()
		t.Cleanup(pvcLowFreeSpaceGauge.Reset)
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")
		heal.ConfigureFluxConflictLoop(2, 30*time.Minute)
		t.Cleanup(func() { heal.ConfigureFluxConflictLoop(0, 0); heal.ConfigureDryRun(false, nil) })

		sc := makeExpandableSC("fast-csi", true)
		fluxPVC := makeBoundPVC("apps", "dry-flux-pvc", "fast-csi", "10Gi", "10Gi", nil)
		fluxPVC.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "helm-controller"}}
		cs := fake.NewSimpleClientset(sc, fluxPVC)
		srv := mockPromLowFreeServer(t, [3]string{"apps", "dry-flux-pvc", "0.05"})
		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		st := &pvcAutoExpandCheck{
			Deps:          p,
			healEnabled:   true,
			expandHistory: map[string]*pvcExpandRecord{},
		}
		chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
			Name:      CheckNamePVCAutoExpand,
			Gauge:     pvcLowFreeSpaceGauge,
			WhyPrefix: "pvc low free space: ",
			Run:       st.run,
		})

		probetest.FreezeNow(p, base)
		_ = runAutoExpandSweep(chk, p)
		heal.ConfigureDryRun(false, map[string]bool{CheckNamePVCAutoExpand: true})
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = runAutoExpandSweep(chk, p)

		// Turning off dry-run must still execute the 1st live Flux-managed expansion cleanly.
		heal.ConfigureDryRun(false, nil)
		probetest.FreezeNow(p, base.Add(12*time.Minute))
		_ = runAutoExpandSweep(chk, p)
		got, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "dry-flux-pvc", metav1.GetOptions{})
		if req := pvcReqStorage(got); req.Value() <= 10*pvcAutoExpandOneGiB {
			t.Fatalf("dry-run burned FluxPatchGate budget (H1), got req=%s", req.String())
		}

		// M15: paused expandHistory must NOT be wiped when only one Prom query fails.
		st.expandHistory["apps/dry-flux-pvc"] = &pvcExpandRecord{windowStart: base.Add(-25 * time.Hour), count: 2, paused: true}
		p.Cfg.HTTPContent.URL = "http://127.0.0.1:1/"
		probetest.FreezeNow(p, base.Add(20*time.Minute))
		_ = runAutoExpandSweep(chk, p)
		if st.expandHistory["apps/dry-flux-pvc"] == nil {
			t.Fatal("transient Prom error wiped expandHistory runaway pause state (M15)")
		}
	})
}

func TestPVCAutoExpandPostgresWAL80PercentIncludingKMC(t *testing.T) {
	pvcLowFreeSpaceGauge.Reset()
	t.Cleanup(pvcLowFreeSpaceGauge.Reset)
	t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")

	sc := makeExpandableSC("fast-csi", true)
	appWAL := makeBoundPVC("apps", "pg-main-1-wal", "fast-csi", "10Gi", "10Gi", nil)
	appWAL.Labels = map[string]string{"cnpg.io/cluster": "pg-main", "cnpg.io/pvcRole": "PG_WAL"}
	kmcWAL := makeBoundPVC("kmc-prod", "kine-pg-1-wal", "fast-csi", "10Gi", "10Gi", nil)
	kmcWAL.Labels = map[string]string{"cnpg.io/cluster": "kine-pg"}
	regularPVC := makeBoundPVC("apps", "web-data", "fast-csi", "10Gi", "10Gi", nil)
	walletPVC := makeBoundPVC("apps", "wallet-1", "fast-csi", "10Gi", "10Gi", nil)
	walletPVC.Labels = map[string]string{"cnpg.io/cluster": "wallet"}

	cs := fake.NewSimpleClientset(sc, appWAL, kmcWAL, regularPVC, walletPVC)
	// 0.18 free ratio = 82% utilization (>=80% pg_wal threshold, <85% regular PVC threshold).
	srv := mockPromLowFreeServer(t,
		[3]string{"apps", "pg-main-1-wal", "0.18"},
		[3]string{"kmc-prod", "kine-pg-1-wal", "0.18"},
		[3]string{"apps", "web-data", "0.18"},
		[3]string{"apps", "wallet-1", "0.18"},
	)
	p := pvcAutoExpandProber(cs)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	pol := heal.NewPolicy()
	pol.ConfigureBudget(10, time.Hour)
	p.Policy = pol

	chk := NewPVCAutoExpandCheck(p)
	base := time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)

	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)

	probetest.FreezeNow(p, base.Add(11*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected FAIL at 82% pg_wal utilization")
	}

	gotAppWAL, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "pg-main-1-wal", metav1.GetOptions{})
	if gotAppWAL.Spec.Resources.Requests.Storage().Value() <= 10*pvcAutoExpandOneGiB {
		t.Fatalf("expected app pg_wal PVC auto-expanded at 82%%, got %s", gotAppWAL.Spec.Resources.Requests.Storage().String())
	}
	gotKMCWAL, _ := cs.CoreV1().PersistentVolumeClaims("kmc-prod").Get(t.Context(), "kine-pg-1-wal", metav1.GetOptions{})
	if gotKMCWAL.Spec.Resources.Requests.Storage().Value() <= 10*pvcAutoExpandOneGiB {
		t.Fatalf("expected kmc-* pg_wal PVC auto-expanded at 82%%, got %s", gotKMCWAL.Spec.Resources.Requests.Storage().String())
	}
	gotRegular, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "web-data", metav1.GetOptions{})
	if gotRegular.Spec.Resources.Requests.Storage().Value() != 10*pvcAutoExpandOneGiB {
		t.Fatalf("non-WAL PVC at 82%% (<85%% threshold) must NOT expand, got %s", gotRegular.Spec.Resources.Requests.Storage().String())
	}
	gotWallet, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "wallet-1", metav1.GetOptions{})
	if gotWallet.Spec.Resources.Requests.Storage().Value() != 10*pvcAutoExpandOneGiB {
		t.Fatalf("CNPG data PVC named wallet-1 must NOT be mistaken for pg_wal at 82%%, got %s", gotWallet.Spec.Resources.Requests.Storage().String())
	}
}

func TestPVCAutoExpandPoolHeadroomCephOpenEBSAndUnrelatedSC(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	makeSC := func(name, prov, poolParam string) *storagev1.StorageClass {
		params := map[string]string{}
		if poolParam != "" {
			params["pool"] = poolParam
		}
		return &storagev1.StorageClass{
			ObjectMeta:           metav1.ObjectMeta{Name: name},
			Provisioner:          prov,
			Parameters:           params,
			AllowVolumeExpansion: ptr.To(true),
		}
	}

	t.Run("Ceph named pool vetoed, healthy Ceph pool & EBS/Longhorn allowed, OpenEBS low pool vetoed", func(t *testing.T) {
		pvcLowFreeSpaceGauge.Reset()
		t.Cleanup(pvcLowFreeSpaceGauge.Reset)

		scCephLow := makeSC("ceph-rbd-low", "rook-ceph.rbd.csi.ceph.com", "replicapool")
		scCephOK := makeSC("ceph-rbd-ok", "rook-ceph.rbd.csi.ceph.com", "ssdpool")
		scOpenEBSLow := makeSC("openebs-low", "openebs.io/local", "openebs-fast")
		scEBS := makeSC("ebs-gp3", "ebs.csi.aws.com", "")
		scLonghorn := makeSC("longhorn", "driver.longhorn.io", "")

		pvcCephLow := makeBoundPVC("apps", "ceph-low-pvc", "ceph-rbd-low", "10Gi", "10Gi", nil)
		pvcCephOK := makeBoundPVC("apps", "ceph-ok-pvc", "ceph-rbd-ok", "10Gi", "10Gi", nil)
		pvcOpenEBSLow := makeBoundPVC("apps", "openebs-low-pvc", "openebs-low", "10Gi", "10Gi", nil)
		pvcEBS := makeBoundPVC("apps", "ebs-pvc", "ebs-gp3", "10Gi", "10Gi", nil)
		pvcLH := makeBoundPVC("apps", "lh-pvc", "longhorn", "10Gi", "10Gi", nil)

		cs := fake.NewSimpleClientset(scCephLow, scCephOK, scOpenEBSLow, scEBS, scLonghorn,
			pvcCephLow, pvcCephOK, pvcOpenEBSLow, pvcEBS, pvcLH)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			q := r.FormValue("query")
			switch {
			case strings.Contains(q, "ceph_pool_metadata"):
				// Joined Ceph query with name label matching StorageClass parameters.pool.
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[`+
					`{"metric":{"pool_id":"1","name":"replicapool"},"value":[1,"0.05"]},`+
					`{"metric":{"pool_id":"2","name":"ssdpool"},"value":[1,"0.55"]}`+
					`]}}`)
			case strings.Contains(q, "ceph_pool_avail_bytes"):
				// Raw Ceph query has numeric pool_id only (no name).
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[`+
					`{"metric":{"pool_id":"1"},"value":[1,"0.05"]},`+
					`{"metric":{"pool_id":"2"},"value":[1,"0.55"]}`+
					`]}}`)
			case strings.Contains(q, "openebs_pool_free_size"):
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[`+
					`{"metric":{"pool":"openebs-fast"},"value":[1,"0.08"]}`+
					`]}}`)
			case strings.Contains(q, "kubelet_volume_stats_available_bytes") && !strings.Contains(q, "predict_linear"):
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[`+
					`{"metric":{"namespace":"apps","persistentvolumeclaim":"ceph-low-pvc"},"value":[1,"0.05"]},`+
					`{"metric":{"namespace":"apps","persistentvolumeclaim":"ceph-ok-pvc"},"value":[1,"0.05"]},`+
					`{"metric":{"namespace":"apps","persistentvolumeclaim":"openebs-low-pvc"},"value":[1,"0.05"]},`+
					`{"metric":{"namespace":"apps","persistentvolumeclaim":"ebs-pvc"},"value":[1,"0.05"]},`+
					`{"metric":{"namespace":"apps","persistentvolumeclaim":"lh-pvc"},"value":[1,"0.05"]}`+
					`]}}`)
			default:
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
			}
		}))
		defer srv.Close()

		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		pol := heal.NewPolicy()
		pol.ConfigureBudget(10, time.Hour)
		p.Policy = pol
		chk := NewPVCAutoExpandCheck(p)

		probetest.FreezeNow(p, base)
		_ = runAutoExpandSweep(chk, p)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = runAutoExpandSweep(chk, p)

		assertSize := func(name string, wantExpanded bool) {
			t.Helper()
			got, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), name, metav1.GetOptions{})
			expanded := got.Spec.Resources.Requests.Storage().Value() > 10*pvcAutoExpandOneGiB
			if expanded != wantExpanded {
				t.Fatalf("PVC %s expanded=%v (size=%s), want %v", name, expanded, got.Spec.Resources.Requests.Storage().String(), wantExpanded)
			}
		}
		assertSize("ceph-low-pvc", false)
		assertSize("ceph-ok-pvc", true)
		assertSize("openebs-low-pvc", false)
		assertSize("ebs-pvc", true)
		assertSize("lh-pvc", true)
	})

	t.Run("Ceph fails closed when pool_id->name metadata mapping is unavailable", func(t *testing.T) {
		pvcLowFreeSpaceGauge.Reset()
		t.Cleanup(pvcLowFreeSpaceGauge.Reset)

		scCeph := makeSC("ceph-rbd", "rook-ceph.rbd.csi.ceph.com", "replicapool")
		scEBS := makeSC("ebs-gp3", "ebs.csi.aws.com", "")
		pvcCeph := makeBoundPVC("apps", "ceph-pvc", "ceph-rbd", "10Gi", "10Gi", nil)
		pvcEBS := makeBoundPVC("apps", "ebs-pvc", "ebs-gp3", "10Gi", "10Gi", nil)
		cs := fake.NewSimpleClientset(scCeph, scEBS, pvcCeph, pvcEBS)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			q := r.FormValue("query")
			switch {
			case strings.Contains(q, "ceph_pool_metadata"):
				// Metadata join returned nothing (ceph_pool_metadata absent).
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
			case strings.Contains(q, "ceph_pool_avail_bytes"):
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[`+
					`{"metric":{"pool_id":"1"},"value":[1,"0.05"]}`+
					`]}}`)
			case strings.Contains(q, "kubelet_volume_stats_available_bytes") && !strings.Contains(q, "predict_linear"):
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[`+
					`{"metric":{"namespace":"apps","persistentvolumeclaim":"ceph-pvc"},"value":[1,"0.05"]},`+
					`{"metric":{"namespace":"apps","persistentvolumeclaim":"ebs-pvc"},"value":[1,"0.05"]}`+
					`]}}`)
			default:
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
			}
		}))
		defer srv.Close()

		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		pol := heal.NewPolicy()
		pol.ConfigureBudget(10, time.Hour)
		p.Policy = pol
		chk := NewPVCAutoExpandCheck(p)

		probetest.FreezeNow(p, base)
		_ = runAutoExpandSweep(chk, p)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = runAutoExpandSweep(chk, p)

		gotCeph, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "ceph-pvc", metav1.GetOptions{})
		if gotCeph.Spec.Resources.Requests.Storage().Value() != 10*pvcAutoExpandOneGiB {
			t.Fatalf("Ceph PVC must fail closed when pool_id->name mapping unavailable, got %s", gotCeph.Spec.Resources.Requests.Storage().String())
		}
		gotEBS, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "ebs-pvc", metav1.GetOptions{})
		if gotEBS.Spec.Resources.Requests.Storage().Value() <= 10*pvcAutoExpandOneGiB {
			t.Fatalf("EBS PVC must NOT be vetoed by unmapped Ceph pool, got %s", gotEBS.Spec.Resources.Requests.Storage().String())
		}
	})
}
