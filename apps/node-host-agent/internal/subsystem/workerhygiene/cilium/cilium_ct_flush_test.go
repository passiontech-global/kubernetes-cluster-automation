package cilium_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/cilium"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func ctFlushSetup(t *testing.T, annoVal string, maintUntil *time.Time) (*env, *[][]string) {
	t.Helper()
	e := lrpFixture(t)
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:        e.H.Cfg.NodeName,
			Annotations: map[string]string{},
		},
	}
	if annoVal != "" {
		node.Annotations[nodecond.AnnoCiliumCTFlushUntil] = annoVal
	}
	if maintUntil != nil {
		node.Annotations[nodecond.AnnoClusterMaintenanceUntil] = maintUntil.UTC().Format(time.RFC3339)
	}
	if _, err := e.CS.CoreV1().Nodes().Update(context.Background(), node, metav1.UpdateOptions{}); err != nil {
		if _, cerr := e.CS.CoreV1().Nodes().Create(context.Background(), node, metav1.CreateOptions{}); cerr != nil {
			t.Fatalf("seed node: %v", cerr)
		}
	}

	var calls [][]string
	e.H.Cfg.Seams.Ctr.Exec = func(_ context.Context, argv ...string) error {
		calls = append(calls, append([]string{}, argv...))
		return nil
	}
	e.H.Cfg.Coord = nodecoord.NewKube(e.H.Cfg.NodeName, e.CS)
	e.H.Cfg.Coord.Now = func() time.Time { return e.Now }
	return e, &calls
}

func ciliumAgentPod(nodeName, containerID string) corev1.Pod {
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cilium-abcde"},
		Spec:       corev1.PodSpec{NodeName: nodeName},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:        "cilium-agent",
				ContainerID: containerID,
				State:       corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}},
		},
	}
}

func TestCiliumCTFlushAuthorization(t *testing.T) {
	t.Run("valid_future_stamp_execs_ct_flush_logs_action_and_clears_annotation", func(t *testing.T) {
		e, calls := ctFlushSetup(t, "", nil)
		until := e.Now.Add(10 * time.Minute).UTC().Format(time.RFC3339)
		n, _ := e.CS.CoreV1().Nodes().Get(context.Background(), e.H.Cfg.NodeName, metav1.GetOptions{})
		n.Annotations[nodecond.AnnoCiliumCTFlushUntil] = until
		_, _ = e.CS.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{})

		chk := wdepstest.Check[*cilium.CiliumCTFlushCheck](e.H, wdeps.CheckCiliumCTFlush)
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{ciliumAgentPod(e.H.Cfg.NodeName, "containerd://abcdef1234567890")},
		})

		if len(*calls) != 1 {
			t.Fatalf("expected 1 ctr exec call, got %d (%v)", len(*calls), *calls)
		}
		argv := (*calls)[0]
		if argv[0] != "k0s" || argv[1] != "ctr" || argv[2] != "-n" || argv[3] != "k8s.io" ||
			argv[4] != "tasks" || argv[5] != "exec" || argv[6] != "--exec-id" ||
			!strings.HasPrefix(argv[7], "nha-ct-flush-") || argv[8] != "abcdef1234567890" ||
			!slices.Equal(argv[9:], []string{"cilium-dbg", "bpf", "ct", "flush"}) {
			t.Fatalf("unexpected ctr exec argv=%v", argv)
		}

		updated, err := e.CS.CoreV1().Nodes().Get(context.Background(), e.H.Cfg.NodeName, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, exists := updated.Annotations[nodecond.AnnoCiliumCTFlushUntil]; exists {
			t.Fatalf("expected annotation %s to be cleared after flush", nodecond.AnnoCiliumCTFlushUntil)
		}
		if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCiliumCTFlush, "ct_flush")); got != 1 {
			t.Fatalf("ct_flush action metric=%v want 1", got)
		}
		logBytes, err := os.ReadFile(e.H.Cfg.WatchdogLogFile)
		if err != nil || !strings.Contains(string(logBytes), "ACTION: cilium-ct-flush") {
			t.Fatalf("expected ACTION entry in log, got err=%v body=%q", err, string(logBytes))
		}
		// Cooldown file persisted under WatchdogStateDir.
		if _, err := os.Stat(filepath.Join(e.H.Cfg.WatchdogStateDir, "last-cilium-ct-flush")); err != nil {
			t.Fatalf("expected cooldown file written: %v", err)
		}
	})

	t.Run("expired_stamp_no_exec_and_clears_annotation", func(t *testing.T) {
		e, calls := ctFlushSetup(t, "", nil)
		expired := e.Now.Add(-5 * time.Minute).UTC().Format(time.RFC3339)
		n, _ := e.CS.CoreV1().Nodes().Get(context.Background(), e.H.Cfg.NodeName, metav1.GetOptions{})
		n.Annotations[nodecond.AnnoCiliumCTFlushUntil] = expired
		_, _ = e.CS.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{})

		chk := wdepstest.Check[*cilium.CiliumCTFlushCheck](e.H, wdeps.CheckCiliumCTFlush)
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{ciliumAgentPod(e.H.Cfg.NodeName, "containerd://deadbeef")},
		})

		if len(*calls) != 0 {
			t.Fatalf("expired stamp must not exec ctr: %v", *calls)
		}
		updated, _ := e.CS.CoreV1().Nodes().Get(context.Background(), e.H.Cfg.NodeName, metav1.GetOptions{})
		if _, exists := updated.Annotations[nodecond.AnnoCiliumCTFlushUntil]; exists {
			t.Fatal("expected expired stamp to be cleaned up")
		}
	})

	t.Run("maintenance_hold_active_skips_exec", func(t *testing.T) {
		e, calls := ctFlushSetup(t, "", nil)
		maintUntil := e.Now.Add(20 * time.Minute)
		n, _ := e.CS.CoreV1().Nodes().Get(context.Background(), e.H.Cfg.NodeName, metav1.GetOptions{})
		n.Annotations[nodecond.AnnoCiliumCTFlushUntil] = e.Now.Add(10 * time.Minute).UTC().Format(time.RFC3339)
		n.Annotations[nodecond.AnnoClusterMaintenanceUntil] = maintUntil.UTC().Format(time.RFC3339)
		_, _ = e.CS.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{})

		chk := wdepstest.Check[*cilium.CiliumCTFlushCheck](e.H, wdeps.CheckCiliumCTFlush)
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{ciliumAgentPod(e.H.Cfg.NodeName, "containerd://deadbeef")},
		})

		if len(*calls) != 0 {
			t.Fatalf("maintenance hold must block exec: %v", *calls)
		}
	})

	t.Run("cooldown_active_skips_exec", func(t *testing.T) {
		e, calls := ctFlushSetup(t, "", nil)
		n, _ := e.CS.CoreV1().Nodes().Get(context.Background(), e.H.Cfg.NodeName, metav1.GetOptions{})
		n.Annotations[nodecond.AnnoCiliumCTFlushUntil] = e.Now.Add(10 * time.Minute).UTC().Format(time.RFC3339)
		_, _ = e.CS.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{})

		chk := wdepstest.Check[*cilium.CiliumCTFlushCheck](e.H, wdeps.CheckCiliumCTFlush)
		cycle := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{ciliumAgentPod(e.H.Cfg.NodeName, "containerd://deadbeef")},
		}
		chk.Run(context.Background(), cycle)
		if len(*calls) != 1 {
			t.Fatalf("first flush count=%d want 1", len(*calls))
		}

		// Re-stamp within 1h cooldown: must skip!
		n2, _ := e.CS.CoreV1().Nodes().Get(context.Background(), e.H.Cfg.NodeName, metav1.GetOptions{})
		n2.Annotations[nodecond.AnnoCiliumCTFlushUntil] = e.Now.Add(20 * time.Minute).UTC().Format(time.RFC3339)
		_, _ = e.CS.CoreV1().Nodes().Update(context.Background(), n2, metav1.UpdateOptions{})
		e.Now = e.Now.Add(30 * time.Minute)
		chk.Run(context.Background(), cycle)
		if len(*calls) != 1 {
			t.Fatalf("cooldown active should skip second flush, calls=%d", len(*calls))
		}
	})

	t.Run("missing_cilium_agent_pod_fails_closed", func(t *testing.T) {
		e, calls := ctFlushSetup(t, "", nil)
		n, _ := e.CS.CoreV1().Nodes().Get(context.Background(), e.H.Cfg.NodeName, metav1.GetOptions{})
		n.Annotations[nodecond.AnnoCiliumCTFlushUntil] = e.Now.Add(10 * time.Minute).UTC().Format(time.RFC3339)
		_, _ = e.CS.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{})

		chk := wdepstest.Check[*cilium.CiliumCTFlushCheck](e.H, wdeps.CheckCiliumCTFlush)
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         nil, // no cilium-agent pod
		})
		if len(*calls) != 0 {
			t.Fatalf("missing containerID must fail closed, calls=%v", *calls)
		}
	})

	t.Run("canceled_context_aborts", func(t *testing.T) {
		e, calls := ctFlushSetup(t, "", nil)
		n, _ := e.CS.CoreV1().Nodes().Get(context.Background(), e.H.Cfg.NodeName, metav1.GetOptions{})
		n.Annotations[nodecond.AnnoCiliumCTFlushUntil] = e.Now.Add(10 * time.Minute).UTC().Format(time.RFC3339)
		_, _ = e.CS.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{})

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		chk := wdepstest.Check[*cilium.CiliumCTFlushCheck](e.H, wdeps.CheckCiliumCTFlush)
		chk.Run(ctx, &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{ciliumAgentPod(e.H.Cfg.NodeName, "containerd://deadbeef")},
		})
		if len(*calls) != 0 {
			t.Fatalf("canceled context must abort without exec: %v", *calls)
		}
	})

	t.Run("reads_annotation_via_census_cache", func(t *testing.T) {
		e, calls := ctFlushSetup(t, "", nil)
		n, _ := e.CS.CoreV1().Nodes().Get(context.Background(), e.H.Cfg.NodeName, metav1.GetOptions{})
		n.Annotations[nodecond.AnnoCiliumCTFlushUntil] = e.Now.Add(15 * time.Minute).UTC().Format(time.RFC3339)
		_, _ = e.CS.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{})

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		census := kubeutil.NewClusterCensus(e.CS, nil)
		census.Start(ctx)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, ok := census.Nodes(ctx); ok {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		e.H.Cfg.Census = census

		chk := wdepstest.Check[*cilium.CiliumCTFlushCheck](e.H, wdeps.CheckCiliumCTFlush)
		chk.Run(ctx, &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{ciliumAgentPod(e.H.Cfg.NodeName, "containerd://census123")},
		})
		if len(*calls) != 1 || (*calls)[0][8] != "census123" {
			t.Fatalf("expected census-assisted flush for census123, got %v", *calls)
		}
	})
}
