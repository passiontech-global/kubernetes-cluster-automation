package lifecycle

import (
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestRuntimeClassHandlerDriftAudit(t *testing.T) {
	runtimeClassHandlerDriftGauge.Reset()
	t.Cleanup(runtimeClassHandlerDriftGauge.Reset)

	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)

	// Clean no-op when no RuntimeClasses and no pods requesting one.
	csEmpty := fake.NewSimpleClientset(makeWorkerWithReady("w1", true, nil))
	dEmpty := probetest.NewDeps(csEmpty, probetest.OpDyn())
	chkEmpty := NewRuntimeClassHandlerDriftAudit(dEmpty)
	if tier := probefw.ResolveShedTier(CheckNameRuntimeClassHandlerDriftAudit, chkEmpty); tier != probefw.Tier2Posture {
		t.Fatalf("ShedTier = %v, want Tier2Posture", tier)
	}
	if res := probetest.Drive(t, t.Context(), dEmpty, chkEmpty); !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean no-op PASS, got %+v", res)
	}

	rcKata := &nodev1.RuntimeClass{
		ObjectMeta: metav1.ObjectMeta{Name: "kata", UID: "rc-kata"},
		Handler:    "kata-qemu",
		Scheduling: &nodev1.Scheduling{
			NodeSelector: map[string]string{"runtime": "kata"},
		},
	}
	rcNvidia := &nodev1.RuntimeClass{
		ObjectMeta: metav1.ObjectMeta{Name: "nvidia", UID: "rc-nvidia"},
		Handler:    "nvidia",
	}
	w1 := makeWorkerWithReady("w1", true, map[string]string{"gpu": "true"})

	podMissingRC := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "p-missing", UID: "p-missing"},
		Spec:       corev1.PodSpec{RuntimeClassName: ptr.To("gvisor"), NodeName: "w1"},
		Status:     corev1.PodStatus{Phase: corev1.PodPending},
	}
	podHandlerErr := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "p-nvidia", UID: "p-nvidia"},
		Spec:       corev1.PodSpec{RuntimeClassName: ptr.To("nvidia"), NodeName: "w1"},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "app",
				State: corev1.ContainerState{
					Waiting: &corev1.ContainerStateWaiting{
						Reason:  "CreateContainerError",
						Message: `failed to get runtime handler "nvidia": no runtime for "nvidia" is configured`,
					},
				},
			}},
		},
	}
	podKataNoNodes := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "p-kata", UID: "p-kata"},
		Spec:       corev1.PodSpec{RuntimeClassName: ptr.To("kata")},
		Status:     corev1.PodStatus{Phase: corev1.PodPending},
	}

	cs := fake.NewSimpleClientset(rcKata, rcNvidia, w1, podMissingRC, podHandlerErr, podKataNoNodes)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)
	chk := NewRuntimeClassHandlerDriftAudit(d)

	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL for RuntimeClass drift issues, got %+v", res)
	}
	for _, tc := range []struct {
		rc, node, reason string
	}{
		{"gvisor", "w1", runtimeClassReasonMissingObject},
		{"nvidia", "w1", runtimeClassReasonHandlerMissing},
		{"kata", "cluster", runtimeClassReasonNoMatchingNodes},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_runtimeclass_handler_drift", map[string]string{
			"runtimeclass": tc.rc, "node": tc.node, "reason": tc.reason,
		}); !ok || v != 1 {
			t.Fatalf("expected gauge=1 for %+v, got (%v, %v)", tc, v, ok)
		}
	}

	evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 2 {
		t.Fatalf("expected 2 RuntimeClassHandlerMissing events in apps, got %d (err=%v)", len(evs.Items), err)
	}
	for _, ev := range evs.Items {
		if ev.Reason != runtimeClassEventReason {
			t.Fatalf("unexpected event reason %q", ev.Reason)
		}
	}

	// On subsequent sweep with event list failure, freshly-emitted handler_missing
	// finding from pod status must NOT be duplicated in Why by CarryLedgerWhere.
	cs.PrependReactor("list", "events", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("events unavailable")
	})
	probetest.FreezeNow(d, base.Add(time.Minute))
	resEvErr := probetest.Drive(t, t.Context(), d, chk)
	if cnt := strings.Count(resEvErr.Why, "apps/p-nvidia"); cnt != 1 {
		t.Fatalf("CarryLedgerWhere duplicated freshly-emitted handler_missing finding (count=%d): %q", cnt, resEvErr.Why)
	}
}
