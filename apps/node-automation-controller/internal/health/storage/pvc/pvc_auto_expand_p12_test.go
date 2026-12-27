package pvc

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestPVCAutoExpandInodesUsedBurnRateMaxSizeAndPoolHeadroomVeto(t *testing.T) {
	pvcLowFreeSpaceGauge.Reset()
	pvcLowFreeInodesGauge.Reset()
	pvcBurnRateGauge.Reset()
	t.Cleanup(func() {
		pvcLowFreeSpaceGauge.Reset()
		pvcLowFreeInodesGauge.Reset()
		pvcBurnRateGauge.Reset()
	})
	base := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

	t.Run("inodes_used > 0.85 and predict_linear < 0 trigger alerts and obey max-size cap", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")
		sc := makeExpandableSC("ceph-csi", true)
		pvcInodes := makeBoundPVC("apps", "pvc-inodes-used", "ceph-csi", "4Gi", "4Gi", map[string]string{
			kube.AnnoPVCAutoExpandMaxSize: "5Gi",
		})
		pvcBurn := makeBoundPVC("apps", "pvc-burn", "ceph-csi", "4Gi", "4Gi", map[string]string{
			kube.AnnoPVCAutoExpandMaxSize: "4Gi", // already at max-size cap -> must not expand
		})
		cs := fake.NewSimpleClientset(sc, pvcInodes, pvcBurn)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.FormValue("query")
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.Contains(q, "inodes_used"):
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"apps","persistentvolumeclaim":"pvc-inodes-used"},"value":[1,"0.90"]}]}}`)
			case strings.Contains(q, "predict_linear"):
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"apps","persistentvolumeclaim":"pvc-burn"},"value":[1,"-1048576"]}]}}`)
			case strings.Contains(q, "ceph_pool"):
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"pool":"replicapool"},"value":[1,"0.50"]}]}}`)
			default:
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
			}
		}))
		defer srv.Close()

		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		chk := NewPVCAutoExpandCheck(p)

		probetest.FreezeNow(p, base)
		if res := runAutoExpandSweep(chk, p); !res.Pass {
			t.Fatalf("first sweep should arm persistence, got %+v", res)
		}
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		res := runAutoExpandSweep(chk, p)
		if res.Pass {
			t.Fatalf("expected FAIL for sustained inodes_used and burn-rate, got %+v", res)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_pvc_low_free_inodes",
			map[string]string{"namespace": "apps", "pvc": "pvc-inodes-used"}); !ok || v != 1 {
			t.Fatalf("expected inode gauge=1, got (%v, %v)", v, ok)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_pvc_burn_rate_breach",
			map[string]string{"namespace": "apps", "pvc": "pvc-burn"}); !ok || v != 1 {
			t.Fatalf("expected burn-rate gauge=1, got (%v, %v)", v, ok)
		}

		gotInode, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "pvc-inodes-used", metav1.GetOptions{})
		if q := pvcReqStorage(gotInode); q.Value() != 5*pvcAutoExpandOneGiB {
			t.Fatalf("expected pvc-inodes-used expanded to 5Gi, got %s", q.String())
		}
		gotBurn, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "pvc-burn", metav1.GetOptions{})
		if q := pvcReqStorage(gotBurn); q.Value() != 4*pvcAutoExpandOneGiB {
			t.Fatalf("pvc-auto-expand-max-size cap violated: got %s, want 4Gi", q.String())
		}
	})

	t.Run("vetoes auto-expansion when backing Ceph/OpenEBS storage-pool free ratio < 20%", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")
		scCeph := &storagev1.StorageClass{
			ObjectMeta:           metav1.ObjectMeta{Name: "rook-ceph-block"},
			Provisioner:          "rook-ceph.rbd.csi.ceph.com",
			AllowVolumeExpansion: ptr.To(true),
			Parameters:           map[string]string{"pool": "replicapool"},
		}
		scOpenEBS := &storagev1.StorageClass{
			ObjectMeta:           metav1.ObjectMeta{Name: "openebs-zfspv"},
			Provisioner:          "zfs.csi.openebs.io",
			AllowVolumeExpansion: ptr.To(true),
		}
		pvcCeph := makeBoundPVC("apps", "ceph-data", "rook-ceph-block", "4Gi", "4Gi", nil)
		pvcHealthyPool := makeBoundPVC("apps", "openebs-data", "openebs-zfspv", "4Gi", "4Gi", nil)
		cs := fake.NewSimpleClientset(scCeph, scOpenEBS, pvcCeph, pvcHealthyPool)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.FormValue("query")
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(q, "ceph_pool") {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"pool":"replicapool"},"value":[1,"0.18"]}]}}`)
				return
			}
			if strings.Contains(q, "available_bytes / kubelet_volume_stats_capacity_bytes") {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"apps","persistentvolumeclaim":"ceph-data"},"value":[1,"0.05"]},{"metric":{"namespace":"apps","persistentvolumeclaim":"openebs-data"},"value":[1,"0.05"]}]}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}))
		defer srv.Close()

		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		chk := NewPVCAutoExpandCheck(p)

		probetest.FreezeNow(p, base)
		_ = runAutoExpandSweep(chk, p)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = runAutoExpandSweep(chk, p)

		gotCeph, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "ceph-data", metav1.GetOptions{})
		if q := pvcReqStorage(gotCeph); q.Value() != 4*pvcAutoExpandOneGiB {
			t.Fatalf("ceph-data must NOT expand when replicapool free <20%%, got %s", q.String())
		}
		// openebs-zfspv uses a separate pool (not replicapool) -> allowed to expand.
		gotOpenEBS, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "openebs-data", metav1.GetOptions{})
		if q := pvcReqStorage(gotOpenEBS); q.Value() != 5*pvcAutoExpandOneGiB {
			t.Fatalf("openebs-data should expand when only replicapool is <20%%, got %s", q.String())
		}
	})

	t.Run("sw.Degraded on pool headroom PromQL failure vetoes expansion fail-closed", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")
		sc := makeExpandableSC("ceph-csi", true)
		pvc := makeBoundPVC("apps", "degraded-pvc", "ceph-csi", "4Gi", "4Gi", nil)
		cs := fake.NewSimpleClientset(sc, pvc)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.FormValue("query")
			if strings.Contains(q, "ceph_pool") {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(q, "available_bytes / kubelet_volume_stats_capacity_bytes") {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"apps","persistentvolumeclaim":"degraded-pvc"},"value":[1,"0.05"]}]}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}))
		defer srv.Close()

		p := pvcAutoExpandProber(cs)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		chk := NewPVCAutoExpandCheck(p)

		probetest.FreezeNow(p, base)
		_ = runAutoExpandSweep(chk, p)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = runAutoExpandSweep(chk, p)

		got, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "degraded-pvc", metav1.GetOptions{})
		if q := pvcReqStorage(got); q.Value() != 4*pvcAutoExpandOneGiB {
			t.Fatalf("degraded pool headroom PromQL must veto expansion fail-closed, got %s", q.String())
		}
	})

	t.Run("bytes-triggered expansion preserves stagnated inodeExpandBaseline flag", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")
		sc := makeExpandableSC("ceph-csi", true)
		pvc := makeBoundPVC("apps", "stag-pvc", "ceph-csi", "4Gi", "4Gi", nil)
		cs := fake.NewSimpleClientset(sc, pvc)
		p := pvcAutoExpandProber(cs)
		c := &pvcAutoExpandCheck{
			Deps:        p,
			healEnabled: true,
			inodeExpandBaseline: map[string]*pvcInodeExpandBaseline{
				"apps/stag-pvc": {
					uid:              pvc.UID,
					preCapacityBytes: 3 * pvcAutoExpandOneGiB,
					preInodesTotal:   1000,
					expandedAt:       base.Add(-30 * time.Minute),
					stagnated:        true,
				},
			},
		}
		scCtx := &probefw.SweepContext{Deps: p, Log: logr.Discard(), Now: base}
		c.expandCandidates(probetest.SweepCtx(t.Context(), p), scCtx, []*corev1.PersistentVolumeClaim{pvc},
			map[string]bool{"apps/stag-pvc": true},
			map[string]bool{"apps/stag-pvc": true},
			map[string]float64{"apps/stag-pvc": 1000},
			base,
		)
		if c.inodeExpandBaseline["apps/stag-pvc"] == nil || !c.inodeExpandBaseline["apps/stag-pvc"].stagnated {
			t.Fatalf("expected stagnated=true preserved after mixed bytes+inode expansion, got %+v", c.inodeExpandBaseline["apps/stag-pvc"])
		}
	})

	t.Run("keeps inodeExpandBaseline when freeRatio is 0.12 (88% used) and preInodesTotal == 0", func(t *testing.T) {
		pvcInodeStagnationGauge.Reset()
		t.Cleanup(pvcInodeStagnationGauge.Reset)

		base := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
		pvc := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "mid-inode-pvc", UID: "uid-mid"},
			Spec: corev1.PersistentVolumeClaimSpec{
				Resources: corev1.VolumeResourceRequirements{
					Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("20Gi")},
				},
			},
			Status: corev1.PersistentVolumeClaimStatus{
				Phase:    corev1.ClaimBound,
				Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("20Gi")},
			},
		}
		p := probetest.NewDeps(fake.NewSimpleClientset(pvc), probetest.OpDyn())
		p.Policy = heal.NewPolicy()
		c := &pvcAutoExpandCheck{
			Deps: p,
			inodeExpandBaseline: map[string]*pvcInodeExpandBaseline{
				"apps/mid-inode-pvc": {
					preCapacityBytes: 10 << 30,
					preInodesTotal:   0,
					expandedAt:       base.Add(-15 * time.Minute),
					resizeSettledAt:  base.Add(-10 * time.Minute),
				},
			},
		}
		breaches := map[string]pvcAutoExpandBreach{
			"apps/mid-inode-pvc": {ns: "apps", name: "mid-inode-pvc", freeRatio: 0.12},
		}
		var stagRep probefw.SweepReport
		scCtx := &probefw.SweepContext{Deps: p, Log: logr.Discard(), Now: base}
		c.evaluateInodeStagnation(t.Context(), scCtx, map[string]*corev1.PersistentVolumeClaim{"apps/mid-inode-pvc": pvc},
			breaches, nil, true, &stagRep, base)
		if c.inodeExpandBaseline["apps/mid-inode-pvc"] == nil {
			t.Fatal("inodeExpandBaseline prematurely cleared while still breaching >85% inode usage (freeRatio=0.12)")
		}
		if c.inodeExpandBaseline["apps/mid-inode-pvc"].stagnateSweeps != 1 {
			t.Fatalf("stagnateSweeps = %d, want 1", c.inodeExpandBaseline["apps/mid-inode-pvc"].stagnateSweeps)
		}
	})
}
