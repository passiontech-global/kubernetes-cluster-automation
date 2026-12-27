package coredns

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestCoreDNSFatalPluginLoopAndNegativeCacheUnbounded(t *testing.T) {
	coreDNSConfigRiskGauge.Reset()
	t.Cleanup(coreDNSConfigRiskGauge.Reset)

	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)

	// Corefile with denial TTL > 60s (120s) -> CoreDNSNegativeCacheUnbounded.
	cm := corefileCM(`
.:53 {
    loop
    forward . /etc/resolv.conf
    cache 300 {
        serve_stale
        denial 5000 120
    }
}
`)
	// Pod 1: FATAL plugin/loop in termination message.
	podTermLoop := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: coreDNSConfigMapNS, Name: "coredns-term-loop", UID: types.UID("p-term"),
			Labels: map[string]string{"k8s-app": "kube-dns"},
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "coredns",
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						ExitCode:   1,
						Message:    "FATAL plugin/loop: Loop (127.0.0.1:42123 -> :53) detected for zone \".\"",
						FinishedAt: metav1.NewTime(base.Add(-2 * time.Minute)),
					},
				},
			}},
		},
	}
	// Pod 2: CrashLoopBackOff with FATAL plugin/loop in pod logs.
	podLogLoop := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: coreDNSConfigMapNS, Name: "coredns-log-loop", UID: types.UID("p-log"),
			Labels: map[string]string{"k8s-app": "kube-dns"},
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "coredns",
				State: corev1.ContainerState{
					Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"},
				},
			}},
		},
	}

	d := ndotsDeps(t, 0, nil, nil, cm, podTermLoop, podLogLoop)
	probetest.FreezeNow(d, base)
	c := &coreDNSForwardSaturationCheck{
		Deps: d,
		coreDNSLogFn: func(_ context.Context, pod *corev1.Pod) (string, error) {
			if pod.Name == "coredns-log-loop" {
				return "[FATAL] plugin/loop: Loop (127.0.0.1:53000 -> :53) detected", nil
			}
			return "", nil
		},
	}
	chk := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameCoreDNSForwardSaturation,
		Gauge:     coreDNSForwardSaturationGauge,
		WhyPrefix: "coredns forward saturation: ",
		Run:       c.run,
	})

	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL for negative cache >60s + FATAL plugin/loop, got %+v", res)
	}
	if !strings.Contains(res.Why, corefileReasonUnboundedDenial) || !strings.Contains(res.Why, corefileReasonLoopDetected) {
		t.Fatalf("expected both reasons in Why, got %q", res.Why)
	}
	for _, name := range []string{"coredns-term-loop", "coredns-log-loop"} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_config_risk", map[string]string{
			"namespace": "kube-system", "name": name, "reason": corefileReasonLoopDetected,
		}); !ok || v != 1 {
			t.Fatalf("expected coredns_loop_detected=1 for %s, got (%v, %v)", name, v, ok)
		}
	}

	evs, err := d.CS.EventsV1().Events("kube-system").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	reasons := map[string]int{}
	for _, ev := range evs.Items {
		reasons[ev.Reason]++
	}
	if reasons[coreDNSNegativeCacheEventReason] != 1 {
		t.Fatalf("expected 1 CoreDNSNegativeCacheUnbounded event, got %v", reasons)
	}
	if reasons[coreDNSLoopDetectedEventReason] != 2 {
		t.Fatalf("expected 2 CoreDNSLoopDetected events, got %v", reasons)
	}
}
