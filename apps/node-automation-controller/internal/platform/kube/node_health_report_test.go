package kube

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestListNodeHealthReportsCrossModuleRoundTripAndCorruptHandling(t *testing.T) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)

	// Encode using shared hostkit wire encoder (identical path to nodereporter).
	encoded, err := nodecond.EncodeHealthReport(nodecond.NodeHealthReport{
		Node:          "worker-1",
		UpdatedAt:     now.Add(-30 * time.Second),
		ConditionMode: "sparse",
		ActiveCount:   1,
		Conditions: []nodecond.ProjectedCondition{
			{
				Type:               nodecond.KernelModulesMissing,
				Status:             "True",
				Reason:             "KernelModulesMissingDetected",
				Message:            "watchdog state kernel-modules-missing active since 1700000000",
				LastTransitionTime: now.Add(-5 * time.Minute),
				LastHeartbeatTime:  now.Add(-30 * time.Second),
			},
			{
				Type:               nodecond.WatchdogStale,
				Status:             "False",
				Reason:             "WatchdogFresh",
				LastTransitionTime: now.Add(-time.Hour),
				LastHeartbeatTime:  now.Add(-30 * time.Second),
			},
		},
		Diagnostics: map[string]string{
			"condition_mode":  "sparse",
			"total_evaluated": "97",
			"active_count":    "1",
		},
	})
	if err != nil {
		t.Fatalf("EncodeHealthReport: %v", err)
	}

	validLease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name:      nodecond.HealthReportLeaseName("worker-1"),
			Namespace: nodecond.HealthReportDefaultNamespace,
			Labels: map[string]string{
				nodecond.HealthReportProjectionLabel: nodecond.HealthReportProjectionValue,
				nodecond.HealthReportNodeLabel:       "worker-1",
			},
			Annotations: map[string]string{
				nodecond.HealthReportAnnoKey: encoded,
			},
		},
		Spec: coordinationv1.LeaseSpec{
			HolderIdentity: new("worker-1"),
			RenewTime:      &metav1.MicroTime{Time: now.Add(-30 * time.Second)},
		},
	}
	corruptLease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name:      nodecond.HealthReportLeaseName("worker-corrupt"),
			Namespace: nodecond.HealthReportDefaultNamespace,
			Labels: map[string]string{
				nodecond.HealthReportProjectionLabel: nodecond.HealthReportProjectionValue,
				nodecond.HealthReportNodeLabel:       "worker-corrupt",
			},
			Annotations: map[string]string{
				nodecond.HealthReportAnnoKey: "{not-json",
			},
		},
	}
	spoofedLease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name:      nodecond.HealthReportLeaseName("worker-evil"),
			Namespace: nodecond.HealthReportDefaultNamespace,
			Labels: map[string]string{
				nodecond.HealthReportProjectionLabel: nodecond.HealthReportProjectionValue,
				nodecond.HealthReportNodeLabel:       "worker-evil",
			},
			Annotations: map[string]string{
				// Spoofed payload claiming to be worker-1 inside worker-evil's Lease!
				nodecond.HealthReportAnnoKey: encoded,
			},
		},
	}
	unrelatedLease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "node-ops-operator-leader",
			Namespace: nodecond.HealthReportDefaultNamespace,
		},
	}
	otherNSLease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name:      nodecond.HealthReportLeaseName("worker-other-ns"),
			Namespace: "default",
			Labels: map[string]string{
				nodecond.HealthReportProjectionLabel: nodecond.HealthReportProjectionValue,
			},
			Annotations: map[string]string{
				nodecond.HealthReportAnnoKey: encoded,
			},
		},
	}

	cs := fake.NewSimpleClientset(validLease, corruptLease, spoofedLease, unrelatedLease, otherNSLease)
	var listNS string
	var listCalls atomic.Int32
	cs.PrependReactor("list", "leases", func(a ktesting.Action) (bool, runtime.Object, error) {
		la := a.(ktesting.ListAction)
		listCalls.Add(1)
		listNS = la.GetNamespace()
		if la.GetListRestrictions().Labels.String() != nodecond.HealthReportProjectionLabel+"="+nodecond.HealthReportProjectionValue {
			t.Fatalf("unexpected label selector: %q", la.GetListRestrictions().Labels.String())
		}
		return false, nil, nil
	})

	beforeErrs := testutil.ToFloat64(nodeHealthReportDecodeErrorsTotal)
	reports, err := ListNodeHealthReports(t.Context(), cs, "")
	if err != nil {
		t.Fatalf("ListNodeHealthReports: %v", err)
	}
	if listCalls.Load() != 1 || listNS != nodecond.HealthReportDefaultNamespace {
		t.Fatalf("expected 1 namespaced list in %s, got calls=%d ns=%s",
			nodecond.HealthReportDefaultNamespace, listCalls.Load(), listNS)
	}
	if len(reports) != 1 {
		t.Fatalf("len(reports) = %d, want 1 (validLease only)", len(reports))
	}
	entry, ok := reports["worker-1"]
	if !ok {
		t.Fatalf("missing worker-1 report: %+v", reports)
	}
	if got := testutil.ToFloat64(nodeHealthReportDecodeErrorsTotal); got != beforeErrs+2 {
		t.Fatalf("decode_errors_total = %v, want %v (corrupt + spoofed)", got, beforeErrs+2)
	}

	// Sparse Node omits KernelModulesMissing from Node.status.Conditions,
	// yet NodeConditionTrueWithReport + NodeConditionFreshHeartbeatWithReport
	// resolve it from the decoded off-node Lease report!
	sparseNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{
					Type:               corev1.NodeReady,
					Status:             corev1.ConditionTrue,
					LastHeartbeatTime:  metav1.NewTime(now.Add(-2 * time.Minute)),
					LastTransitionTime: metav1.NewTime(now.Add(-time.Hour)),
				},
			},
		},
	}

	if !NodeConditionTrueWithReport(sparseNode, &entry.Report, nodecond.KernelModulesMissing, now, 10*time.Minute) {
		t.Fatal("expected NodeConditionTrueWithReport to resolve absent Tier-B condition True from fresh report")
	}
	hb, found := NodeConditionFreshHeartbeatWithReport(sparseNode, &entry.Report, nodecond.KernelModulesMissing, now, 10*time.Minute)
	if !found || !hb.Equal(now.Add(-30*time.Second)) {
		t.Fatalf("NodeConditionFreshHeartbeatWithReport = (%v, %v), want %v", hb, found, now.Add(-30*time.Second))
	}

	// Node.status takes precedence over off-node report when present.
	fullNodeWithFalse := sparseNode.DeepCopy()
	fullNodeWithFalse.Status.Conditions = append(fullNodeWithFalse.Status.Conditions, corev1.NodeCondition{
		Type:               nodecond.KernelModulesMissing,
		Status:             corev1.ConditionFalse,
		LastHeartbeatTime:  metav1.NewTime(now.Add(-10 * time.Second)),
		LastTransitionTime: metav1.NewTime(now.Add(-10 * time.Second)),
	})
	if NodeConditionTrueWithReport(fullNodeWithFalse, &entry.Report, nodecond.KernelModulesMissing, now, 10*time.Minute) {
		t.Fatal("Node.status=False must take precedence over off-node report")
	}

	// Stale report (> maxAge) must NOT resolve as True.
	if NodeConditionTrueWithReport(sparseNode, &entry.Report, nodecond.KernelModulesMissing, now.Add(15*time.Minute), 10*time.Minute) {
		t.Fatal("stale off-node report must not resolve True")
	}
}

func TestListNodeHealthReportsFailSoftOnForbidden(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"}, "", errors.New("forbidden"))
	})
	reports, err := ListNodeHealthReports(t.Context(), cs, "node-ops")
	if err != nil {
		t.Fatalf("expected fail-soft nil error on 403, got %v", err)
	}
	if len(reports) != 0 {
		t.Fatalf("expected empty map on 403, got %+v", reports)
	}
}
