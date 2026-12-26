// pvc_reclaim_policy_audit_test.go — unit tests for Wave 19 #2 stateful/DB
// PVC reclaimPolicy=Delete posture audit inside pvc-lifecycle-guard.
package pvc

import (
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestPVCLifecycleStatefulPVReclaimPolicyDeleteAudit(t *testing.T) {
	statefulPVReclaimDeleteGauge.Reset()
	t.Cleanup(statefulPVReclaimDeleteGauge.Reset)

	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "pg"},
		Spec: appsv1.StatefulSetSpec{
			VolumeClaimTemplates: []corev1.PersistentVolumeClaim{{
				ObjectMeta: metav1.ObjectMeta{Name: "data"},
			}},
		},
	}
	nsExempt := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "scratch",
			Annotations: map[string]string{annoReclaimDeleteExempt: "true"},
		},
	}

	// 1. StatefulSet Bound PVC backed by PV with reclaimPolicy=Delete -> MUST flag.
	pvcSTS := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "data-pg-0", UID: "pvc-sts-uid"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-sts-del", StorageClassName: ptr.To("fast-sc")},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	pvSTS := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pv-sts-del"},
		Spec: corev1.PersistentVolumeSpec{
			StorageClassName:              "fast-sc",
			PersistentVolumeReclaimPolicy: corev1.PersistentVolumeReclaimDelete,
		},
		Status: corev1.PersistentVolumeStatus{Phase: corev1.VolumeBound},
	}

	// 2. CNPG-labeled DB PVC backed by PV with reclaimPolicy=Delete -> MUST flag.
	pvcCNPG := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "db",
			Name:      "cnpg-main-1",
			UID:       "pvc-cnpg-uid",
			Labels:    map[string]string{"cnpg.io/cluster": "main"},
		},
		Spec:   corev1.PersistentVolumeClaimSpec{VolumeName: "pv-cnpg-del", StorageClassName: ptr.To("gp3")},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	pvCNPG := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pv-cnpg-del"},
		Spec: corev1.PersistentVolumeSpec{
			StorageClassName:              "gp3",
			PersistentVolumeReclaimPolicy: corev1.PersistentVolumeReclaimDelete,
		},
		Status: corev1.PersistentVolumeStatus{Phase: corev1.VolumeBound},
	}

	// 3. StatefulSet PVC with reclaimPolicy=Retain -> clean.
	pvcRetain := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "data-pg-1"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-sts-retain", StorageClassName: ptr.To("retain-sc")},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	pvRetain := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pv-sts-retain"},
		Spec: corev1.PersistentVolumeSpec{
			StorageClassName:              "retain-sc",
			PersistentVolumeReclaimPolicy: corev1.PersistentVolumeReclaimRetain,
		},
		Status: corev1.PersistentVolumeStatus{Phase: corev1.VolumeBound},
	}

	// 4. PVC explicitly exempt via annotation -> clean.
	pvcExempt := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "db",
			Name:        "data-pg-2",
			Annotations: map[string]string{annoReclaimDeleteExempt: "true"},
		},
		Spec:   corev1.PersistentVolumeClaimSpec{VolumeName: "pv-sts-exempt"},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	pvExempt := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pv-sts-exempt"},
		Spec:       corev1.PersistentVolumeSpec{PersistentVolumeReclaimPolicy: corev1.PersistentVolumeReclaimDelete},
		Status:     corev1.PersistentVolumeStatus{Phase: corev1.VolumeBound},
	}

	// 5. Namespace-exempt DB PVC -> clean.
	pvcNSExempt := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "scratch",
			Name:      "kafka-data-0",
			Labels:    map[string]string{"strimzi.io/cluster": "events"},
		},
		Spec:   corev1.PersistentVolumeClaimSpec{VolumeName: "pv-ns-exempt"},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	pvNSExempt := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pv-ns-exempt"},
		Spec:       corev1.PersistentVolumeSpec{PersistentVolumeReclaimPolicy: corev1.PersistentVolumeReclaimDelete},
		Status:     corev1.PersistentVolumeStatus{Phase: corev1.VolumeBound},
	}

	// 6. Plain non-stateful PVC with Delete -> clean.
	pvcStateless := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "cache-tmp"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-stateless"},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	pvStateless := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pv-stateless"},
		Spec:       corev1.PersistentVolumeSpec{PersistentVolumeReclaimPolicy: corev1.PersistentVolumeReclaimDelete},
		Status:     corev1.PersistentVolumeStatus{Phase: corev1.VolumeBound},
	}

	cs := fake.NewSimpleClientset(
		sts, nsExempt,
		pvcSTS, pvSTS,
		pvcCNPG, pvCNPG,
		pvcRetain, pvRetain,
		pvcExempt, pvExempt,
		pvcNSExempt, pvNSExempt,
		pvcStateless, pvStateless,
	)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewPVCLifecycleGuardCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on stateful PV reclaimPolicy=Delete, got %+v", res)
	}

	for _, want := range []struct{ ns, pvc, pv, sc string }{
		{"db", "data-pg-0", "pv-sts-del", "fast-sc"},
		{"db", "cnpg-main-1", "pv-cnpg-del", "gp3"},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_stateful_pv_reclaim_delete", map[string]string{
			"namespace": want.ns, "pvc": want.pvc, "pv": want.pv, "storageclass": want.sc,
		}); !ok || v != 1 {
			t.Fatalf("expected reclaim_delete gauge=1 for %+v, got (%v, %v)", want, v, ok)
		}
	}

	for _, absent := range []string{"data-pg-1", "data-pg-2", "kafka-data-0", "cache-tmp"} {
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_stateful_pv_reclaim_delete", map[string]string{"pvc": absent}); ok {
			t.Fatalf("expected no reclaim_delete gauge for %s", absent)
		}
	}

	evs, err := cs.EventsV1().Events("db").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) < 2 {
		t.Fatalf("expected >=2 StatefulPVReclaimPolicyDelete Warning Events, got %d (err=%v)", len(evs.Items), err)
	}
	foundReason := 0
	for _, ev := range evs.Items {
		if ev.Reason == pvcReclaimDeleteEventReason {
			foundReason++
		}
	}
	if foundReason != 2 {
		t.Fatalf("expected 2 %s events, got %d", pvcReclaimDeleteEventReason, foundReason)
	}

	// Strictly observe-only: never mutate PVs or PVCs.
	for _, act := range cs.Actions() {
		if act.GetVerb() == "patch" || act.GetVerb() == "update" || act.GetVerb() == "delete" {
			t.Fatalf("unexpected mutating action %s on %s", act.GetVerb(), act.GetResource().Resource)
		}
	}
}

func TestReleasedPVDecommissionedNodeAudit(t *testing.T) {
	pvReleasedDecommissionedNodeGauge.Reset()
	t.Cleanup(pvReleasedDecommissionedNodeGauge.Reset)

	liveNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "prod-01"}}
	pvOrphan := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pv-dead-node", UID: "pv-dead-uid"},
		Spec: corev1.PersistentVolumeSpec{
			StorageClassName: "openebs-hostpath",
			PersistentVolumeSource: corev1.PersistentVolumeSource{
				Local: &corev1.LocalVolumeSource{Path: "/var/openebs/local/pv-dead-node"},
			},
			NodeAffinity: &corev1.VolumeNodeAffinity{
				Required: &corev1.NodeSelector{
					NodeSelectorTerms: []corev1.NodeSelectorTerm{{
						MatchExpressions: []corev1.NodeSelectorRequirement{{
							Key:      corev1.LabelHostname,
							Operator: corev1.NodeSelectorOpIn,
							Values:   []string{"lanit-02"},
						}},
					}},
				},
			},
		},
		Status: corev1.PersistentVolumeStatus{Phase: corev1.VolumeReleased},
	}
	pvLive := pvOrphan.DeepCopy()
	pvLive.Name = "pv-live-node"
	pvLive.UID = "pv-live-uid"
	pvLive.Spec.NodeAffinity.Required.NodeSelectorTerms[0].MatchExpressions[0].Values = []string{"prod-01"}

	cs := fake.NewSimpleClientset(liveNode, pvOrphan, pvLive)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), d, NewPVCLifecycleGuardCheck(d))
	if res.Pass {
		t.Fatal("expected check FAIL for Released PV pinned to decommissioned node")
	}
	if m := probetest.FindMetric(t, "node_automation_pv_released_decommissioned_node", map[string]string{
		"pv": "pv-dead-node", "storageclass": "openebs-hostpath", "node": "lanit-02",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected decommissioned-node gauge=1 for pv-dead-node, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_pv_released_decommissioned_node", map[string]string{
		"pv": "pv-live-node",
	}); m != nil {
		t.Fatalf("did not expect decommissioned-node gauge for live node PV, got %v", m)
	}
	evs, _ := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	found := false
	for _, ev := range evs.Items {
		if ev.Reason == pvReleasedDecommEventReason && ev.Regarding.Name == "pv-dead-node" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected %s warning event for pv-dead-node, got %+v", pvReleasedDecommEventReason, evs.Items)
	}
}
