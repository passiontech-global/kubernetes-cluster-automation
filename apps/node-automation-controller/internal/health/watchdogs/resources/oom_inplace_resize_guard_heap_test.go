// oom_inplace_resize_guard_heap_test.go — unit tests for W17-P2-6 HeavyCadence
// strictly observe-only static runtime heap/memlimit > 90% memory limit audit.
package resources

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func TestOOMHeapLimitAudit(t *testing.T) {
	oomResizeBurstGauge.Reset()
	oomHeapExceedsLimitGauge.Reset()
	t.Cleanup(func() {
		oomResizeBurstGauge.Reset()
		oomHeapExceedsLimitGauge.Reset()
	})

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	makePod := func(ns, name, ctrName, limMem string, cmd, args []string, env []corev1.EnvVar) *corev1.Pod {
		p := oomResizeMakePod(ns, name, "n1", ctrName, "256Mi", limMem, 0, base.Add(-time.Hour), time.Time{}, map[string]string{
			oomResizeAnnoOptIn: "true", // must STILL never trigger in-place resize
		})
		p.Spec.Containers[0].Command = cmd
		p.Spec.Containers[0].Args = args
		p.Spec.Containers[0].Env = env
		return p
	}

	// 1. JVM -Xmx2g with 2Gi limit (100% > 90%) -> FAIL.
	jvmBad := makePod("apps", "jvm-bad", "app", "2Gi", nil, []string{"-Xmx2g"}, nil)
	// 2. JVM JAVA_TOOL_OPTIONS="-Xms512m -Xmx950m" with 1Gi (1024Mi) limit (92.8% > 90%) -> FAIL.
	jvmEnvBad := makePod("apps", "jvm-env-bad", "app", "1Gi", nil, nil, []corev1.EnvVar{
		{Name: "JAVA_TOOL_OPTIONS", Value: "-Xms512m -Xmx950m"},
	})
	// 3. JVM -Xmx1536m with 2Gi limit (75% <= 90%) -> PASS.
	jvmOK := makePod("apps", "jvm-ok", "app", "2Gi", nil, []string{"-Xmx1536m"}, nil)
	// 4. Node.js --max-old-space-size 1000 with 1Gi (1024Mi) limit (97.7% > 90%) -> FAIL.
	nodeBad := makePod("web", "node-bad", "api", "1Gi", nil, []string{"node", "--max-old-space-size", "1000", "server.js"}, nil)
	// 5. Node.js NODE_OPTIONS="--max-old-space-size=800" with 1Gi limit (78.1% <= 90%) -> PASS.
	nodeOK := makePod("web", "node-ok", "api", "1Gi", nil, nil, []corev1.EnvVar{
		{Name: "NODE_OPTIONS", Value: "--max-old-space-size=800"},
	})
	// 6. Go GOMEMLIMIT=1900MiB with 2Gi (2048Mi) limit (92.8% > 90%) -> FAIL.
	goBad := makePod("core", "go-bad", "worker", "2Gi", nil, nil, []corev1.EnvVar{
		{Name: "GOMEMLIMIT", Value: "1900MiB"},
	})
	// 7. Go GOMEMLIMIT=1800MiB with 2Gi limit (87.9% <= 90%) -> PASS.
	goOK := makePod("core", "go-ok", "worker", "2Gi", nil, nil, []corev1.EnvVar{
		{Name: "GOMEMLIMIT", Value: "1800MiB"},
	})
	// 8. Shell-wrapped Command/Args (-Xmx and --max-old-space-size inside sh -c string).
	shellWrappedJVM := makePod("apps", "shell-jvm", "app", "1Gi", []string{"sh", "-c"}, []string{"java -Xmx960m -jar app.jar"}, nil)
	shellWrappedNode := makePod("web", "shell-node", "api", "1Gi", []string{"sh", "-c", "node --max-old-space-size=980 server.js"}, nil, nil)
	// 9. No memory limit -> ignored cleanly.
	noLimit := oomResizeMakePod("core", "no-limit", "n1", "app", "128Mi", "1Gi", 0, base.Add(-time.Hour), time.Time{}, nil)
	noLimit.Spec.Containers[0].Resources.Limits = nil
	noLimit.Spec.Containers[0].Args = []string{"-Xmx64g"}

	t.Setenv("NODE_AUTOMATION_OOM_INPLACE_RESIZE_HEAL_ENABLED", "true")
	cs := fake.NewSimpleClientset(
		oomResizeMakeNode("n1", "32Gi"),
		jvmBad, jvmEnvBad, jvmOK, nodeBad, nodeOK, goBad, goOK, shellWrappedJVM, shellWrappedNode, noLimit,
	)
	patches := oomResizeCapturePatches(cs, nil)
	d := oomResizeTestProber(cs)
	probetest.FreezeNow(d, base)

	chk := NewOOMInplaceResizeGuardCheck(d)
	res1 := oomResizeRunSweep(chk, d)
	if res1.Pass {
		t.Fatal("expected check FAIL when runtime heap >90% of memory limit")
	}
	if len(*patches) != 0 {
		t.Fatalf("static heap audit must be strictly observe-only (0 resize patches), got %+v", *patches)
	}

	expected := []struct {
		ns, pod, ctr string
		want         float64
	}{
		{"apps", "jvm-bad", "app", 1},
		{"apps", "jvm-env-bad", "app", 1},
		{"apps", "jvm-ok", "app", 0},
		{"web", "node-bad", "api", 1},
		{"web", "node-ok", "api", 0},
		{"core", "go-bad", "worker", 1},
		{"core", "go-ok", "worker", 0},
		{"apps", "shell-jvm", "app", 1},
		{"web", "shell-node", "api", 1},
		{"core", "no-limit", "app", 0},
	}
	for _, tc := range expected {
		got := testutil.ToFloat64(oomHeapExceedsLimitGauge.WithLabelValues(tc.ns, tc.pod, tc.ctr))
		if got != tc.want {
			t.Fatalf("gauge(%s,%s,%s) = %v, want %v", tc.ns, tc.pod, tc.ctr, got, tc.want)
		}
	}

	evs, err := cs.EventsV1().Events("core").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list core events: %v", err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != oomHeapEventReason {
		t.Fatalf("core events = %+v, want 1 %s", evs.Items, oomHeapEventReason)
	}

	// Sweep 2 (+5m, inside HeavyCadence): cached finding holds, event stays deduped, even if pod deleted until HeavyCadence fires.
	if err := cs.CoreV1().Pods("core").Delete(context.Background(), "go-bad", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete go-bad: %v", err)
	}
	probetest.FreezeNow(d, base.Add(5*time.Minute))
	_ = oomResizeRunSweep(chk, d)
	if got := testutil.ToFloat64(oomHeapExceedsLimitGauge.WithLabelValues("core", "go-bad", "worker")); got != 1 {
		t.Fatalf("expected cached HeavyCadence gauge=1 before interval elapses, got %v", got)
	}

	// Sweep 3 (+HeavyScanInterval+1m): HeavyCadence re-scans and clears deleted pod gauge.
	probetest.FreezeNow(d, base.Add(probefw.HeavyScanInterval+time.Minute))
	_ = oomResizeRunSweep(chk, d)
	if got := testutil.ToFloat64(oomHeapExceedsLimitGauge.WithLabelValues("core", "go-bad", "worker")); got != 0 {
		t.Fatalf("expected cleared gauge=0 after HeavyCadence rescan, got %v", got)
	}

	// Check exact 90% boundary: 900Mi / 1000Mi = 90.0% (NOT >90%) -> passes.
	if err := cs.CoreV1().Pods("apps").Delete(context.Background(), "jvm-bad", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete jvm-bad: %v", err)
	}
	exact90 := makePod("apps", "exact-90", "app", "1000Mi", nil, []string{"-Xmx900m"}, nil)
	exact90.Spec.Containers[0].Resources.Limits[corev1.ResourceMemory] = resource.MustParse("1000Mi")
	if _, err := cs.CoreV1().Pods("apps").Create(context.Background(), exact90, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create exact-90: %v", err)
	}
	probetest.FreezeNow(d, base.Add(2*probefw.HeavyScanInterval+2*time.Minute))
	_ = oomResizeRunSweep(chk, d)
	if got := testutil.ToFloat64(oomHeapExceedsLimitGauge.WithLabelValues("apps", "exact-90", "app")); got != 0 {
		t.Fatalf("exact 90%% boundary must not alert, got %v", got)
	}
}
