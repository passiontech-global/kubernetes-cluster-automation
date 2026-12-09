package services

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestServiceEndpointsHygieneGuardDetectionAndPruning(t *testing.T) {
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		endpointsOverCapacityGauge.DeleteLabelValues("apps", "ep-anno")
		endpointsOverCapacityGauge.DeleteLabelValues("apps", "ep-801")
		headlessPublishNotReadyGauge.DeleteLabelValues("apps", "db-crit", "db-crit-hl", "critical")
		headlessPublishNotReadyGauge.DeleteLabelValues("apps", "cache-warn", "cache-warn-hl", "warning")
	})

	//nolint:staticcheck // SA1019: testing core/v1 Endpoints over-capacity detection.
	epAnno := &corev1.Endpoints{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "ep-anno", UID: "e1",
			Annotations: map[string]string{endpointsOverCapacityAnno: "warning"},
		},
	}
	addrs801 := make([]corev1.EndpointAddress, 801)
	for i := range addrs801 {
		addrs801[i] = corev1.EndpointAddress{IP: fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)}
	}
	//nolint:staticcheck // SA1019: testing core/v1 Endpoints address threshold >800.
	ep801 := &corev1.Endpoints{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "ep-801", UID: "e2"},
		Subsets:    []corev1.EndpointSubset{{Addresses: addrs801}},
	}
	//nolint:staticcheck // SA1019: healthy control Endpoints object.
	epOK := &corev1.Endpoints{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "ep-ok", UID: "e3"},
		Subsets:    []corev1.EndpointSubset{{Addresses: []corev1.EndpointAddress{{IP: "10.1.0.1"}}}},
	}

	stsCrit := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "db-crit", UID: "sts-1"},
		Spec:       appsv1.StatefulSetSpec{Replicas: ptr.To(int32(2)), ServiceName: "db-crit-hl"},
	}
	svcCrit := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "db-crit-hl"},
		Spec:       corev1.ServiceSpec{ClusterIP: corev1.ClusterIPNone, PublishNotReadyAddresses: false},
	}
	stsWarn := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "cache-warn", UID: "sts-2"},
		Spec:       appsv1.StatefulSetSpec{Replicas: ptr.To(int32(3)), ServiceName: "cache-warn-hl"},
	}
	svcWarn := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "cache-warn-hl"},
		Spec:       corev1.ServiceSpec{ClusterIP: corev1.ClusterIPNone, PublishNotReadyAddresses: false},
	}
	// Healthy headless STS with publishNotReadyAddresses=true and single-replica STS -> ignored.
	stsGood := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "ok-sts", UID: "sts-3"},
		Spec:       appsv1.StatefulSetSpec{Replicas: ptr.To(int32(3)), ServiceName: "ok-hl"},
	}
	svcGood := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "ok-hl"},
		Spec:       corev1.ServiceSpec{ClusterIP: corev1.ClusterIPNone, PublishNotReadyAddresses: true},
	}
	stsSingle := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "single-sts", UID: "sts-4"},
		Spec:       appsv1.StatefulSetSpec{Replicas: ptr.To(int32(1)), ServiceName: "single-hl"},
	}
	svcSingle := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "single-hl"},
		Spec:       corev1.ServiceSpec{ClusterIP: corev1.ClusterIPNone, PublishNotReadyAddresses: false},
	}

	makeSTSPod := func(stsName, podName string, ready bool) *corev1.Pod {
		condStatus := corev1.ConditionFalse
		if ready {
			condStatus = corev1.ConditionTrue
		}
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps", Name: podName,
				OwnerReferences: []metav1.OwnerReference{{Kind: "StatefulSet", Name: stsName, Controller: ptr.To(true)}},
			},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: condStatus}},
			},
		}
	}

	cs := fake.NewSimpleClientset(
		epAnno, ep801, epOK,
		stsCrit, svcCrit,
		makeSTSPod("db-crit", "db-crit-0", true),
		makeSTSPod("db-crit", "db-crit-1", false), // 1/2 = 50% NotReady -> critical
		stsWarn, svcWarn,
		makeSTSPod("cache-warn", "cache-warn-0", true),
		makeSTSPod("cache-warn", "cache-warn-1", true),
		makeSTSPod("cache-warn", "cache-warn-2", false), // 1/3 = 33% NotReady -> warning
		stsGood, svcGood,
		stsSingle, svcSingle,
	)

	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewServiceEndpointsHygieneGuard(p)
	probetest.FreezeNow(p, base)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected failure, got Pass")
	}
	if strings.Contains(res.Why, "ep-ok") || strings.Contains(res.Why, "ok-sts") || strings.Contains(res.Why, "single-sts") {
		t.Fatalf("unexpected healthy/single resource in Why: %s", res.Why)
	}
	for _, epName := range []string{"ep-anno", "ep-801"} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_service_endpoints_over_capacity", map[string]string{
			"namespace": "apps", "name": epName,
		}); !ok || v != 1 {
			t.Fatalf("missing endpoints gauge for %s: (%v, %v)", epName, v, ok)
		}
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_headless_service_missing_publish_not_ready", map[string]string{
		"namespace": "apps", "statefulset": "db-crit", "service": "db-crit-hl", "severity": "critical",
	}); !ok || v != 1 {
		t.Fatalf("missing critical headless gauge: (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_headless_service_missing_publish_not_ready", map[string]string{
		"namespace": "apps", "statefulset": "cache-warn", "service": "cache-warn-hl", "severity": "warning",
	}); !ok || v != 1 {
		t.Fatalf("missing warning headless gauge: (%v, %v)", v, ok)
	}

	evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 4 {
		t.Fatalf("expected 4 Warning events, got %d err=%v", len(evs.Items), err)
	}
	sawCriticalNote := false
	for _, ev := range evs.Items {
		if ev.Regarding.Name == "db-crit" && strings.Contains(ev.Note, "[Critical]") {
			sawCriticalNote = true
		}
	}
	if !sawCriticalNote {
		t.Fatal("expected [Critical] severity note on db-crit Warning event")
	}

	// Resolve all findings -> Pass + pruned gauges.
	_ = cs.CoreV1().Endpoints("apps").Delete(t.Context(), "ep-anno", metav1.DeleteOptions{})
	_ = cs.CoreV1().Endpoints("apps").Delete(t.Context(), "ep-801", metav1.DeleteOptions{})
	svcCritUpd := svcCrit.DeepCopy()
	svcCritUpd.Spec.PublishNotReadyAddresses = true
	_, _ = cs.CoreV1().Services("apps").Update(t.Context(), svcCritUpd, metav1.UpdateOptions{})
	svcWarnUpd := svcWarn.DeepCopy()
	svcWarnUpd.Spec.PublishNotReadyAddresses = true
	_, _ = cs.CoreV1().Services("apps").Update(t.Context(), svcWarnUpd, metav1.UpdateOptions{})

	// Within HeavyCadence (30m): returns cached Result without issuing Endpoints LISTs.
	var cachedLists int
	cs.PrependReactor("list", "endpoints", func(ktesting.Action) (bool, runtime.Object, error) {
		cachedLists++
		return false, nil, nil
	})
	probetest.FreezeNow(p, base.Add(10*time.Minute))
	resCached := probetest.Drive(t, t.Context(), p, chk)
	if resCached.Pass || cachedLists != 0 {
		t.Fatalf("expected cached failure with 0 Endpoints LISTs inside 30m HeavyCadence, got pass=%v lists=%d", resCached.Pass, cachedLists)
	}

	// Past HeavyCadence (>=30m): re-scans and observes resolution -> Pass + pruned gauges.
	probetest.FreezeNow(p, base.Add(probefw.HeavyScanInterval+time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass {
		t.Fatalf("expected Pass after resolution, got %+v", res2)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_service_endpoints_over_capacity", map[string]string{
		"namespace": "apps", "name": "ep-anno",
	}); ok {
		t.Fatal("stale endpoints gauge not pruned")
	}
}

func TestServiceEndpointsHygieneGuardCarryLedgerOn403(t *testing.T) {
	base := time.Date(2026, 11, 29, 11, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		endpointsOverCapacityGauge.DeleteLabelValues("apps", "ep-anno")
	})

	// 1. Fresh 403 with empty ledger -> Pass=true, Infra=nil.
	csEmpty := fake.NewSimpleClientset()
	csEmpty.PrependReactor("list", "endpoints", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, &apierrors.StatusError{ErrStatus: metav1.Status{
			Status: metav1.StatusFailure, Code: http.StatusForbidden, Reason: metav1.StatusReasonForbidden,
		}}
	})
	pEmpty := probetest.NewDeps(csEmpty, probetest.OpDyn())
	chkEmpty := NewServiceEndpointsHygieneGuard(pEmpty)
	probetest.FreezeNow(pEmpty, base)
	resEmpty := probetest.Drive(t, t.Context(), pEmpty, chkEmpty)
	if !resEmpty.Pass || resEmpty.Infra != nil {
		t.Fatalf("expected Pass=true Infra=nil on 403 with empty ledger, got %+v", resEmpty)
	}

	// 2. Non-empty ledger followed by 403 -> CarryLedger keeps Pass=false + gauge=1.
	//nolint:staticcheck // SA1019: testing core/v1 Endpoints carry-forward across 403.
	epAnno := &corev1.Endpoints{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "ep-anno", UID: "e1",
			Annotations: map[string]string{endpointsOverCapacityAnno: "warning"},
		},
	}
	cs := fake.NewSimpleClientset(epAnno)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewServiceEndpointsHygieneGuard(p)
	probetest.FreezeNow(p, base)

	if r1 := probetest.Drive(t, t.Context(), p, chk); r1.Pass {
		t.Fatal("expected initial finding before 403")
	}
	cs.PrependReactor("list", "endpoints", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, &apierrors.StatusError{ErrStatus: metav1.Status{
			Status: metav1.StatusFailure, Code: http.StatusForbidden, Reason: metav1.StatusReasonForbidden,
		}}
	})
	probetest.FreezeNow(p, base.Add(probefw.HeavyScanInterval+time.Minute))
	r2 := probetest.Drive(t, t.Context(), p, chk)
	if r2.Pass || r2.Infra != nil {
		t.Fatalf("expected carried Pass=false Infra=nil on 403 with held tuple, got %+v", r2)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_service_endpoints_over_capacity", map[string]string{
		"namespace": "apps", "name": "ep-anno",
	}); !ok || v != 1 {
		t.Fatalf("expected carried gauge=1 across 403, got (%v, %v)", v, ok)
	}
}
