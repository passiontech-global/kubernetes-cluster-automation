package cilium_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ktesting "k8s.io/client-go/testing"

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

	t.Run("forbidden_clear_annotation_logs_once_no_retry_and_never_reflashes_same_stamp", func(t *testing.T) {
		var logMu sync.Mutex
		var logBuf bytes.Buffer
		prevLogger := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&syncWriter{mu: &logMu, buf: &logBuf}, &slog.HandlerOptions{Level: slog.LevelWarn})))
		t.Cleanup(func() { slog.SetDefault(prevLogger) })

		e, calls := ctFlushSetup(t, "", nil)
		// Stamp 2h in the future so we can test both expiry transition AND >1h cooldown with same stamp.
		longFuture := e.Now.Add(2 * time.Hour).UTC().Format(time.RFC3339)
		n, _ := e.CS.CoreV1().Nodes().Get(context.Background(), e.H.Cfg.NodeName, metav1.GetOptions{})
		n.Annotations[nodecond.AnnoCiliumCTFlushUntil] = longFuture
		_, _ = e.CS.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{})

		var patchCalls atomic.Int32
		e.CS.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			patchCalls.Add(1)
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, e.H.Cfg.NodeName, errors.New("nodes patch forbidden"))
		})

		chk := wdepstest.Check[*cilium.CiliumCTFlushCheck](e.H, wdeps.CheckCiliumCTFlush)
		cycle := &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{ciliumAgentPod(e.H.Cfg.NodeName, "containerd://rbactest123")},
		}

		// Cycle 1: executes flush once, attempts clearAnnotation once -> 403 Forbidden logged once.
		chk.Run(context.Background(), cycle)
		if len(*calls) != 1 {
			t.Fatalf("expected 1 flush exec on cycle 1, got %d", len(*calls))
		}
		if patchCalls.Load() != 1 {
			t.Fatalf("expected 1 node patch attempt on cycle 1, got %d", patchCalls.Load())
		}
		logMu.Lock()
		warnAfter1 := strings.Count(logBuf.String(), "annotation clear forbidden")
		logMu.Unlock()
		if warnAfter1 != 1 {
			t.Fatalf("expected 1 RBAC warning log after cycle 1, got %d", warnAfter1)
		}

		// Cycle 2 (T+70m: past 1h cooldown, while SAME stamp is STILL valid in future & stuck on Node!):
		// must NOT re-flush the same stamp and must NOT retry Nodes().Patch or spam WARN.
		e.Now = e.Now.Add(70 * time.Minute)
		chk.Run(context.Background(), cycle)
		if len(*calls) != 1 {
			t.Fatalf("same stamp must NEVER flush twice even past 1h cooldown, got %d execs", len(*calls))
		}
		if patchCalls.Load() != 1 {
			t.Fatalf("expected no retry patch on cycle 2, got %d", patchCalls.Load())
		}

		// Cycle 3 & 4 (T+130m & T+140m: stamp is now expired on Node waiting for L3 GC):
		// clearAnnotation must NOT retry Nodes().Patch or spam WARN!
		e.Now = e.Now.Add(60 * time.Minute)
		chk.Run(context.Background(), cycle)
		e.Now = e.Now.Add(10 * time.Minute)
		chk.Run(context.Background(), cycle)
		if patchCalls.Load() != 1 {
			t.Fatalf("expired 403'd stamp must not trigger retry patches, got %d", patchCalls.Load())
		}
		logMu.Lock()
		warnTotal := strings.Count(logBuf.String(), "annotation clear forbidden")
		logMu.Unlock()
		if warnTotal != 1 {
			t.Fatalf("expected RBAC warning logged exactly once across all cycles, got %d (%s)", warnTotal, logBuf.String())
		}
	})

	t.Run("accepts_cilium_namespace_pod", func(t *testing.T) {
		e, calls := ctFlushSetup(t, "", nil)
		n, _ := e.CS.CoreV1().Nodes().Get(context.Background(), e.H.Cfg.NodeName, metav1.GetOptions{})
		n.Annotations[nodecond.AnnoCiliumCTFlushUntil] = e.Now.Add(10 * time.Minute).UTC().Format(time.RFC3339)
		_, _ = e.CS.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{})

		pod := ciliumAgentPod(e.H.Cfg.NodeName, "containerd://ciliumns999")
		pod.Namespace = "cilium"

		chk := wdepstest.Check[*cilium.CiliumCTFlushCheck](e.H, wdeps.CheckCiliumCTFlush)
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{pod},
		})

		if len(*calls) != 1 || (*calls)[0][8] != "ciliumns999" {
			t.Fatalf("expected flush for cilium namespace pod container ciliumns999, got %v", *calls)
		}
	})

	t.Run("concurrent_stamp_overwrite_preserved_by_json_patch_test", func(t *testing.T) {
		e, calls := ctFlushSetup(t, "", nil)
		until1 := e.Now.Add(10 * time.Minute).UTC().Format(time.RFC3339)
		until2 := e.Now.Add(25 * time.Minute).UTC().Format(time.RFC3339)
		n, _ := e.CS.CoreV1().Nodes().Get(context.Background(), e.H.Cfg.NodeName, metav1.GetOptions{})
		n.Annotations[nodecond.AnnoCiliumCTFlushUntil] = until1
		_, _ = e.CS.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{})

		// Simulate a concurrent controller/operator re-stamping AnnoCiliumCTFlushUntil while ctr exec runs.
		origExec := e.H.Cfg.Seams.Ctr.Exec
		e.H.Cfg.Seams.Ctr.Exec = func(ctx context.Context, args ...string) error {
			err := origExec(ctx, args...)
			cur, gerr := e.CS.CoreV1().Nodes().Get(ctx, e.H.Cfg.NodeName, metav1.GetOptions{})
			if gerr == nil {
				cur.Annotations[nodecond.AnnoCiliumCTFlushUntil] = until2
				_, _ = e.CS.CoreV1().Nodes().Update(ctx, cur, metav1.UpdateOptions{})
			}
			return err
		}

		chk := wdepstest.Check[*cilium.CiliumCTFlushCheck](e.H, wdeps.CheckCiliumCTFlush)
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{ciliumAgentPod(e.H.Cfg.NodeName, "containerd://abcdef1234567890")},
		})
		if len(*calls) != 1 {
			t.Fatalf("expected 1 ctr exec call, got %d", len(*calls))
		}

		var sawJSONPatch bool
		for _, a := range e.CS.Actions() {
			if pa, ok := a.(ktesting.PatchAction); ok && pa.GetResource().Resource == "nodes" {
				if pa.GetPatchType() != types.JSONPatchType {
					t.Fatalf("patch type = %s, want %s", pa.GetPatchType(), types.JSONPatchType)
				}
				body := string(pa.GetPatch())
				if !strings.Contains(body, `"op":"test"`) || !strings.Contains(body, until1) {
					t.Fatalf("JSONPatch body missing test op on observed value %q: %s", until1, body)
				}
				sawJSONPatch = true
			}
		}
		if !sawJSONPatch {
			t.Fatal("expected JSONPatch node action")
		}

		updated, err := e.CS.CoreV1().Nodes().Get(context.Background(), e.H.Cfg.NodeName, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if got := updated.Annotations[nodecond.AnnoCiliumCTFlushUntil]; got != until2 {
			t.Fatalf("concurrent stamp %q was clobbered, got %q", until2, got)
		}
	})
}

type syncWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
