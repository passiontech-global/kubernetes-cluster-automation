// runtime_guards_test.go — guard tests: the subproc-oom
// living-dead subproc OOM detector, the sa-token-ttl SA-token TTL
// guard, the localpv-quota LocalPV quota enforcer, the run-tmpfs /run
// tmpfs guard and the kernel-pressure memory-compaction remedy.
package runtime_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/runtime"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// mkOOMScope lays down one kubepods pod slice with a container
// scope carrying memory.events + cgroup.procs (named mkOOMScope —
// the throttle test's mkPodSlice helper already owns that name).
func mkOOMScope(t *testing.T, e *env, uid, ctrID string, oomKill int64, pid1 int) string {
	t.Helper()
	podDir := filepath.Join(e.H.Cfg.Runtime.CgroupRoot, "kubepods.slice",
		"kubepods-burstable.slice",
		"kubepods-burstable-pod"+strings.ReplaceAll(uid, "-", "_")+".slice")
	scope := filepath.Join(podDir, "cri-containerd-"+ctrID+".scope")
	wdepstest.WriteFile(t, filepath.Join(scope, "memory.events"),
		fmt.Sprintf("low 0\nhigh 0\nmax 0\noom 0\noom_kill %d\n", oomKill))
	if pid1 > 0 {
		wdepstest.WriteFile(t, filepath.Join(scope, "cgroup.procs"),
			fmt.Sprintf("%d\n%d\n", pid1, pid1+1))
	}
	return scope
}

// --- subproc-oom: living-dead subprocess OOM detector ---

func TestSubprocOOMLivingDead(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "default",
			UID: types.UID(wdepstest.UIDA)},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pod)
	h := e.H
	ctx := context.Background()
	cg := t.TempDir()
	h.Cfg.Runtime.CgroupRoot = cg
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*pod}}
	chk := wdepstest.Check[*runtime.SubprocOOMCheck](h, wdeps.CheckSubprocOOM)

	scope := mkOOMScope(t, e, wdepstest.UIDA, "aaa111", 1, 4242)
	chk.Run(ctx, ce) // baseline — first sighting only
	// oom_kill advances with the SAME pid1 → pending verdict.
	wdepstest.WriteFile(t, filepath.Join(scope, "memory.events"), "oom_kill 2\n")
	chk.Run(ctx, ce)
	// 61s later, pid1 unchanged → living-dead event.
	e.Now = e.Now.Add(61 * time.Second)
	chk.Run(ctx, ce)
	evs, err := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "ContainerSubprocessOOMKilled" {
		t.Fatalf("events=%+v want one ContainerSubprocessOOMKilled", evs.Items)
	}
	if h.ContainerSubprocessOOM != 1 {
		t.Fatalf("ContainerSubprocessOOM=%d want 1", h.ContainerSubprocessOOM)
	}
	// Same generation → no double-report next cycle.
	e.Now = e.Now.Add(61 * time.Second)
	chk.Run(ctx, ce)
	evs2, _ := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if len(evs2.Items) != 1 {
		t.Fatalf("double-reported event: %d", len(evs2.Items))
	}
}

func TestSubprocOOMRealInitKillNoEvent(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	cg := t.TempDir()
	h.Cfg.Runtime.CgroupRoot = cg
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}

	scope := mkOOMScope(t, e, wdepstest.UIDB, "bbb222", 0, 1000)
	chk := wdepstest.Check[*runtime.SubprocOOMCheck](h, wdeps.CheckSubprocOOM)
	chk.Run(ctx, ce)
	// Kill lands AND pid1 changes (container restarted) → no event.
	wdepstest.WriteFile(t, filepath.Join(scope, "memory.events"), "oom_kill 1\n")
	wdepstest.WriteFile(t, filepath.Join(scope, "cgroup.procs"), "2000\n")
	chk.Run(ctx, ce)
	e.Now = e.Now.Add(2 * time.Minute)
	chk.Run(ctx, ce)
	evs, _ := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if len(evs.Items) != 0 {
		t.Fatalf("legit init-kill produced living-dead event: %+v", evs.Items)
	}
	// The detection counter must not have fired either — a pod-less
	// fixture only masks the false positive at event-create time.
	if h.ContainerSubprocessOOM != 0 {
		t.Fatalf("ContainerSubprocessOOM=%d want 0 for a legit init-kill restart",
			h.ContainerSubprocessOOM)
	}
	// Missing kubepods.slice root → abort, never panic.
	h.Cfg.Runtime.CgroupRoot = filepath.Join(cg, "nope")
	chk.Run(ctx, ce)
}

func TestSubprocOOMKillStormStillConfirms(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "storm", Namespace: "default",
			UID: types.UID(wdepstest.UIDA)},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pod)
	h := e.H
	ctx := context.Background()
	h.Cfg.Runtime.CgroupRoot = t.TempDir()
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*pod}}
	chk := wdepstest.Check[*runtime.SubprocOOMCheck](h, wdeps.CheckSubprocOOM)

	scope := mkOOMScope(t, e, wdepstest.UIDA, "ccc333", 1, 4242)
	chk.Run(ctx, ce) // baseline — first sighting only
	// A subprocess kill lands EVERY cycle while pid1 survives —
	// pendingAt must stay armed from the FIRST kill so the verdict
	// still fires ~60s out, not be postponed forever.
	for i := int64(2); i <= 4; i++ {
		wdepstest.WriteFile(t, filepath.Join(scope, "memory.events"),
			fmt.Sprintf("oom_kill %d\n", i))
		chk.Run(ctx, ce)
		e.Now = e.Now.Add(31 * time.Second)
	}
	chk.Run(ctx, ce) // ~93s after the first kill
	evs, err := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "ContainerSubprocessOOMKilled" {
		t.Fatalf("events=%+v want one ContainerSubprocessOOMKilled", evs.Items)
	}
	if h.ContainerSubprocessOOM != 1 {
		t.Fatalf("ContainerSubprocessOOM=%d want 1", h.ContainerSubprocessOOM)
	}
}

// TestSubprocOOMGroupKillEvent — pod-cgroup-oomkill-metrics: memory.events
// oom_group_kill advancing emits ContainerCgroupOOMGroupKilled on
// the owning Pod with the memory.stat breakdown — no confirm
// window (the whole cgroup is already dead).
func TestSubprocOOMGroupKillEvent(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "groupkilled", Namespace: "default",
			UID: types.UID(wdepstest.UIDA)},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pod)
	h := e.H
	ctx := context.Background()
	h.Cfg.Runtime.CgroupRoot = t.TempDir()
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*pod}}
	chk := wdepstest.Check[*runtime.SubprocOOMCheck](h, wdeps.CheckSubprocOOM)

	scope := mkOOMScope(t, e, wdepstest.UIDA, "ddd444", 0, 4242)
	wdepstest.WriteFile(t, filepath.Join(scope, "memory.events"),
		"low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 1\n")
	wdepstest.WriteFile(t, filepath.Join(scope, "memory.stat"),
		"anon 104857600\nshmem 52428800\nfile 209715200\n")
	chk.Run(ctx, ce) // baseline — first sighting, no delta
	// The group kill advances → event lands immediately.
	wdepstest.WriteFile(t, filepath.Join(scope, "memory.events"),
		"low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 2\n")
	chk.Run(ctx, ce)
	evs, err := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 ||
		evs.Items[0].Reason != "ContainerCgroupOOMGroupKilled" {
		t.Fatalf("events=%+v want one ContainerCgroupOOMGroupKilled", evs.Items)
	}
	if evs.Items[0].Regarding.Name != "groupkilled" {
		t.Fatalf("event regarding=%q want pod groupkilled",
			evs.Items[0].Regarding.Name)
	}
	if !strings.Contains(evs.Items[0].Note, "anon=100MiB") ||
		!strings.Contains(evs.Items[0].Note, "shmem=50MiB") ||
		!strings.Contains(evs.Items[0].Note, "file=200MiB") {
		t.Fatalf("event note missing mem_stat breakdown: %q",
			evs.Items[0].Note)
	}
	// Flat counter → no repeat.
	chk.Run(ctx, ce)
	evs, _ = e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if len(evs.Items) != 1 {
		t.Fatalf("double-reported group kill: %d events", len(evs.Items))
	}
}

// --- sa-token-ttl: projected SA token TTL guard ---

// fakeJWT builds a syntactically-valid compact JWT carrying exp.
func fakeJWT(exp int64) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	pl := base64.RawURLEncoding.EncodeToString(
		[]byte(fmt.Sprintf(`{"exp":%d}`, exp)))
	return hdr + "." + pl + ".sig"
}

func TestSATokenTTLStalled(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "api-client", Namespace: "default",
			UID: types.UID(wdepstest.UIDC)},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pod)
	h := e.H
	ctx := context.Background()
	tokDir := filepath.Join(e.KubepodsDir, wdepstest.UIDC,
		"volumes", "kubernetes.io~projected", "kube-api-access-xyz")
	exp := e.Now.Add(120 * time.Second).Unix() // 120s < 600s floor
	wdepstest.WriteFile(t, filepath.Join(tokDir, "token"), fakeJWT(exp)+"\n")

	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*pod}}
	chk := wdepstest.Check[*runtime.SATokenTTLCheck](h, wdeps.CheckSATokenTTL)
	chk.Run(ctx, ce)
	if h.SATokenMinTTLSec != 120 {
		t.Fatalf("SATokenMinTTLSec=%v want 120", h.SATokenMinTTLSec)
	}
	evs, err := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "SATokenRotationStalled" {
		t.Fatalf("events=%+v want one SATokenRotationStalled", evs.Items)
	}
	// The resync annotation was stamped.
	got, err := e.CS.CoreV1().Pods("default").Get(ctx, "api-client", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Annotations["passiontech.dev/token-resync-at"] == "" {
		t.Fatal("token-resync-at annotation missing after stall")
	}
	// Second cycle within the nudge cooldown → no second patch.
	patches := func() int {
		n := 0
		for _, a := range e.CS.Actions() {
			if a.GetVerb() == "patch" && a.GetResource().Resource == "pods" {
				n++
			}
		}
		return n
	}
	chk.Run(ctx, ce)
	if patches() != 1 {
		t.Fatalf("pod patches=%d want 1 (cooldown dedupe)", patches())
	}
}

func TestSATokenTTLHealthy(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "ok", Namespace: "default",
			UID: types.UID(wdepstest.UIDD)},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pod)
	h := e.H
	ctx := context.Background()
	// Far-future token → min TTL only, no event/nudge.
	tokDir := filepath.Join(e.KubepodsDir, wdepstest.UIDD,
		"volumes", "kubernetes.io~projected", "kube-api-access-ok")
	exp := e.Now.Add(40 * time.Minute).Unix()
	wdepstest.WriteFile(t, filepath.Join(tokDir, "token"), fakeJWT(exp)+"\n")
	// Atomic kubelet ..data/token layout (bypasses non-root `token` symlink under fs.protected_symlinks=1).
	atomicDir := filepath.Join(e.KubepodsDir, wdepstest.UIDB,
		"volumes", "kubernetes.io~projected", "kube-api-access-atomic")
	wdepstest.WriteFile(t, filepath.Join(atomicDir, "..2026_11_26", "token"), fakeJWT(exp-600)+"\n")
	if err := os.Symlink("..2026_11_26", filepath.Join(atomicDir, "..data")); err != nil {
		t.Fatal(err)
	}
	atomicPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "atomic-ok", Namespace: "default",
			UID: types.UID(wdepstest.UIDB)},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	// Garbage token on another pod dir → skipped, never logged.
	badDir := filepath.Join(e.KubepodsDir, wdepstest.UIDE,
		"volumes", "kubernetes.io~projected", "v")
	wdepstest.WriteFile(t, filepath.Join(badDir, "token"), "not-a-jwt\n")

	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*pod, *atomicPod}}
	wdepstest.Check[*runtime.SATokenTTLCheck](h, wdeps.CheckSATokenTTL).Run(ctx, ce)
	if h.SATokenMinTTLSec < 1700 || h.SATokenMinTTLSec > 1800 {
		t.Fatalf("SATokenMinTTLSec=%v want ~1800 (from ..data/token)", h.SATokenMinTTLSec)
	}
	evs, _ := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if len(evs.Items) != 0 {
		t.Fatalf("healthy token produced event: %+v", evs.Items)
	}
	if strings.Contains(e.LogLines(t), "not-a-jwt") {
		t.Fatal("token contents leaked into the log")
	}
}

func TestSATokenTTLShortLifetimeProportionalFloorAndDotDataVolumeName(t *testing.T) {
	fakeClaimsJWT := func(claims string) string {
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
		pl := base64.RawURLEncoding.EncodeToString([]byte(claims))
		return hdr + "." + pl + ".sig"
	}
	healthyShort := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "short-ok", Namespace: "default", UID: types.UID(wdepstest.UIDA)},
		Spec:       corev1.PodSpec{NodeName: "node-a"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	stalledShort := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "short-stalled", Namespace: "default", UID: types.UID(wdepstest.UIDB)},
		Spec:       corev1.PodSpec{NodeName: "node-a"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, healthyShort, stalledShort)
	ctx := context.Background()

	// 30m (1800s) token at 20% remaining (360s): 0.15*1800 = 270s < 600s default floor -> NOT stalled.
	okDir := filepath.Join(e.KubepodsDir, wdepstest.UIDA, "volumes", "kubernetes.io~projected", "kube-api-access-ok")
	wdepstest.WriteFile(t, filepath.Join(okDir, "token"),
		fakeClaimsJWT(fmt.Sprintf(`{"iat":%d,"exp":%d}`, e.Now.Add(-1440*time.Second).Unix(), e.Now.Add(360*time.Second).Unix())))

	// 30m token via nbf & ..data/token at 200s remaining (< 270s effectiveMin) -> stalled + logs volume name without ..data.
	badDir := filepath.Join(e.KubepodsDir, wdepstest.UIDB, "volumes", "kubernetes.io~projected", "kube-api-access-short")
	wdepstest.WriteFile(t, filepath.Join(badDir, "..2026_12_01", "token"),
		fakeClaimsJWT(fmt.Sprintf(`{"nbf":%d,"exp":%d}`, e.Now.Add(-1600*time.Second).Unix(), e.Now.Add(200*time.Second).Unix())))
	if err := os.Symlink("..2026_12_01", filepath.Join(badDir, "..data")); err != nil {
		t.Fatal(err)
	}

	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*healthyShort, *stalledShort}}
	wdepstest.Check[*runtime.SATokenTTLCheck](e.H, wdeps.CheckSATokenTTL).Run(ctx, ce)

	evs, err := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Regarding.Name != "short-stalled" {
		t.Fatalf("expected only short-stalled event, got %+v", evs.Items)
	}
	if !strings.Contains(evs.Items[0].Note, "< 270s floor") {
		t.Fatalf("expected proportional 270s floor in event note, got %q", evs.Items[0].Note)
	}
	logs := e.LogLines(t)
	if !strings.Contains(logs, "projected token kube-api-access-short ttl=200s") {
		t.Fatalf("expected stripped volume name (no ..data) in log, got:\n%s", logs)
	}
	if strings.Contains(logs, "projected token ..data") {
		t.Fatalf("volume name still contains ..data:\n%s", logs)
	}
}

func TestSATokenTTLExpiredNegativeAndTerminalPods(t *testing.T) {
	expiredPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "expired", Namespace: "default", UID: types.UID(wdepstest.UIDA)},
		Spec:       corev1.PodSpec{NodeName: "node-a"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	healthyPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "healthy", Namespace: "default", UID: types.UID(wdepstest.UIDB)},
		Spec:       corev1.PodSpec{NodeName: "node-a"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	succeededPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "done", Namespace: "default", UID: types.UID(wdepstest.UIDC)},
		Spec:       corev1.PodSpec{NodeName: "node-a"},
		Status:     corev1.PodStatus{Phase: corev1.PodSucceeded},
	}
	deletingPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "term", Namespace: "default", UID: types.UID(wdepstest.UIDD),
			DeletionTimestamp: new(metav1.NewTime(time.Now())),
		},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, expiredPod, healthyPod, succeededPod, deletingPod)
	ctx := context.Background()

	// Expired Running pod (-30s) + healthy Running pod (+2400s): minTTL must stay -30.
	wdepstest.WriteFile(t, filepath.Join(e.KubepodsDir, wdepstest.UIDA, "volumes", "kubernetes.io~projected", "v", "token"),
		fakeJWT(e.Now.Add(-30*time.Second).Unix()))
	wdepstest.WriteFile(t, filepath.Join(e.KubepodsDir, wdepstest.UIDB, "volumes", "kubernetes.io~projected", "v", "token"),
		fakeJWT(e.Now.Add(40*time.Minute).Unix()))
	// Terminal/deleting/orphan pods with even older tokens must be ignored.
	wdepstest.WriteFile(t, filepath.Join(e.KubepodsDir, wdepstest.UIDC, "volumes", "kubernetes.io~projected", "v", "token"),
		fakeJWT(e.Now.Add(-5*time.Hour).Unix()))
	wdepstest.WriteFile(t, filepath.Join(e.KubepodsDir, wdepstest.UIDD, "volumes", "kubernetes.io~projected", "v", "token"),
		fakeJWT(e.Now.Add(-6*time.Hour).Unix()))
	wdepstest.WriteFile(t, filepath.Join(e.KubepodsDir, wdepstest.UIDE, "volumes", "kubernetes.io~projected", "v", "token"),
		fakeJWT(e.Now.Add(-7*time.Hour).Unix()))

	chk := wdepstest.Check[*runtime.SATokenTTLCheck](e.H, wdeps.CheckSATokenTTL)
	chk.Run(ctx, &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         []corev1.Pod{*expiredPod, *healthyPod, *succeededPod, *deletingPod},
	})
	if e.H.SATokenMinTTLSec != -30 {
		t.Fatalf("SATokenMinTTLSec=%v want -30 (expired token overwritten or terminal pod leaked)", e.H.SATokenMinTTLSec)
	}
	if !e.H.SATokenTTLMeasured {
		t.Fatal("SATokenTTLMeasured must be true when a Running pod token was measured")
	}

	// Only terminal/deleting/orphan pods -> none measured -> -1 sentinel and SATokenTTLMeasured=false.
	chk.Run(ctx, &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         []corev1.Pod{*succeededPod, *deletingPod},
	})
	if e.H.SATokenMinTTLSec != -1 {
		t.Fatalf("SATokenMinTTLSec=%v want -1 when no Running non-deleting pod measured", e.H.SATokenMinTTLSec)
	}
	if e.H.SATokenTTLMeasured {
		t.Fatal("SATokenTTLMeasured must be false when no Running non-deleting pod was measured")
	}
}

func TestSATokenTTLFutureSkewSelfHeals(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "skewed", Namespace: "default", UID: types.UID(wdepstest.UIDA),
			Annotations: map[string]string{
				"passiontech.dev/token-resync-at": fmt.Sprintf("%d", time.Now().Add(2*time.Hour).Unix()),
			},
		},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pod)
	pod.Annotations["passiontech.dev/token-resync-at"] = fmt.Sprintf("%d", e.Now.Add(2*time.Hour).Unix())
	if _, err := e.CS.CoreV1().Pods("default").Update(context.Background(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, filepath.Join(e.KubepodsDir, wdepstest.UIDA, "volumes", "kubernetes.io~projected", "v", "token"),
		fakeJWT(e.Now.Add(60*time.Second).Unix()))

	chk := wdepstest.Check[*runtime.SATokenTTLCheck](e.H, wdeps.CheckSATokenTTL)
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*pod}})

	got, err := e.CS.CoreV1().Pods("default").Get(context.Background(), "skewed", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Annotations["passiontech.dev/token-resync-at"] != fmt.Sprintf("%d", e.Now.Unix()) {
		t.Fatalf("future-skewed annotation was not self-healed: got %q want %d",
			got.Annotations["passiontech.dev/token-resync-at"], e.Now.Unix())
	}
}

// --- localpv-quota: LocalPV quota enforcer ---

func TestLocalPVQuotaThrottle(t *testing.T) {
	pv := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pvc-abc123"},
		Spec: corev1.PersistentVolumeSpec{
			Capacity: corev1.ResourceList{
				corev1.ResourceStorage: resource.MustParse("1Gi"),
			},
		},
	}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: "default"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pvc-abc123"},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "hog", Namespace: "default",
			UID: types.UID(wdepstest.UIDA)},
		Spec: corev1.PodSpec{
			NodeName: "node-a",
			Volumes: []corev1.Volume{{
				Name: "data",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
						ClaimName: "data"},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pv, pvc, pod)
	h := e.H
	ctx := context.Background()
	prov := t.TempDir()
	h.Cfg.Disk.LocalPVQuotaDir = prov
	pvcDir := filepath.Join(prov, "pvc-abc123")
	// 1.6Gi of data in a 1Gi PV (>1.5x).
	big := filepath.Join(pvcDir, "big.bin")
	if err := os.MkdirAll(pvcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	bf, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := bf.Truncate(1717986918); err != nil { // 1.6Gi > 1.5x the 1Gi PV
		t.Fatal(err)
	}
	_ = bf.Close()
	// A live task for the pod.
	e.Live[7777] = true
	e.MkTask(t, wdepstest.UIDA, "hog", 7777)
	e.DiskUsed = 0.85 // >80% node disk
	reniced := map[int]bool{}
	ioniced := map[int]bool{}
	h.Cfg.Seams.Host.ReniceFn = func(pid int) error { reniced[pid] = true; return nil }
	h.Cfg.Seams.Host.IoniceIdleFn = func(pid int) error { ioniced[pid] = true; return nil }
	// pod cgroup slice for the io.weight drop.
	cg := t.TempDir()
	h.Cfg.Runtime.CgroupRoot = cg
	podDir := filepath.Join(cg, "kubepods.slice", "kubepods-burstable.slice",
		"kubepods-burstable-pod"+strings.ReplaceAll(wdepstest.UIDA, "-", "_")+".slice")
	wdepstest.WriteFile(t, filepath.Join(podDir, "io.weight"), "100")

	tasks, _ := h.BuildTaskMap()
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true,
		Pods: []corev1.Pod{*pod},
		TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
			return tasks, true
		}}
	wdepstest.Check[*runtime.LocalPVQuotaCheck](h, wdeps.CheckLocalPVQuota).Run(ctx, ce)
	if !reniced[7777] || !ioniced[7777] {
		t.Fatalf("tasks not deprioritized: renice=%v ionice=%v", reniced, ioniced)
	}
	if w, _ := os.ReadFile(filepath.Join(podDir, "io.weight")); string(w) != "1" {
		t.Fatalf("io.weight=%q want 1", w)
	}
	evs, _ := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	found := false
	for _, ev := range evs.Items {
		if ev.Reason == "LocalPVQuotaExceeded" {
			found = true
		}
	}
	if !found || h.LocalPVQuotaThrottled != 1 {
		t.Fatalf("LocalPVQuotaExceeded=%v throttled=%d", found, h.LocalPVQuotaThrottled)
	}
	// Below-pressure run must not re-throttle the ledger entry.
	e.DiskUsed = 0.50
	wdepstest.Check[*runtime.LocalPVQuotaCheck](h, wdeps.CheckLocalPVQuota).Run(ctx, ce)
	if h.LocalPVQuotaThrottled != 1 {
		t.Fatalf("throttled=%d want 1 (ledger)", h.LocalPVQuotaThrottled)
	}
}

func TestLocalPVQuotaPrunesThrottledOnDirRemoval(t *testing.T) {
	pv := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pvc-prune1"},
		Spec: corev1.PersistentVolumeSpec{
			Capacity: corev1.ResourceList{
				corev1.ResourceStorage: resource.MustParse("1Gi"),
			},
		},
	}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: "default"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pvc-prune1"},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "hog", Namespace: "default", UID: types.UID(wdepstest.UIDA)},
		Spec: corev1.PodSpec{
			NodeName: "node-a",
			Volumes: []corev1.Volume{{
				Name: "data",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data"},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pv, pvc, pod)
	h := e.H
	ctx := context.Background()
	prov := t.TempDir()
	h.Cfg.Disk.LocalPVQuotaDir = prov
	pvcDir := filepath.Join(prov, "pvc-prune1")
	mkOverQuota := func() {
		if err := os.MkdirAll(pvcDir, 0o755); err != nil {
			t.Fatal(err)
		}
		bf, err := os.Create(filepath.Join(pvcDir, "big.bin"))
		if err != nil {
			t.Fatal(err)
		}
		if err := bf.Truncate(1717986918); err != nil {
			t.Fatal(err)
		}
		_ = bf.Close()
	}
	mkOverQuota()
	e.Live[7777] = true
	e.MkTask(t, wdepstest.UIDA, "hog", 7777)
	e.DiskUsed = 0.85
	tasks, _ := h.BuildTaskMap()
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         []corev1.Pod{*pod},
		TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return tasks, true },
	}
	chk := wdepstest.Check[*runtime.LocalPVQuotaCheck](h, wdeps.CheckLocalPVQuota)

	// Cycle 1: throttles pvc-prune1 once.
	chk.Run(ctx, ce)
	if h.LocalPVQuotaThrottled != 1 {
		t.Fatalf("throttled=%d want 1", h.LocalPVQuotaThrottled)
	}

	// Cycle 2: unpressured while dir exists -> ledger kept, no re-throttle on next pressured run.
	e.DiskUsed = 0.50
	chk.Run(ctx, ce)
	e.DiskUsed = 0.85
	chk.Run(ctx, ce)
	if h.LocalPVQuotaThrottled != 1 {
		t.Fatalf("throttled=%d want 1 while pvc dir remained", h.LocalPVQuotaThrottled)
	}

	// Cycle 3 (non-root): EACCES on root aborts BEFORE pruning, preserving ledger.
	if os.Geteuid() != 0 {
		if err := os.Chmod(prov, 0o000); err != nil {
			t.Fatal(err)
		}
		chk.Run(ctx, ce)
		if err := os.Chmod(prov, 0o755); err != nil {
			t.Fatal(err)
		}
		chk.Run(ctx, ce)
		if h.LocalPVQuotaThrottled != 1 {
			t.Fatalf("throttled=%d want 1 (ReadDir EACCES must not prune)", h.LocalPVQuotaThrottled)
		}
	}

	// Cycle 4: pvc-prune1 removed (len(candidates)==0) -> prunes ledger.
	if err := os.RemoveAll(pvcDir); err != nil {
		t.Fatal(err)
	}
	chk.Run(ctx, ce)

	// Cycle 5: recreated pvc-prune1 over quota -> throttled again.
	mkOverQuota()
	chk.Run(ctx, ce)
	if h.LocalPVQuotaThrottled != 2 {
		t.Fatalf("throttled=%d want 2 after pvc dir removal pruned ledger", h.LocalPVQuotaThrottled)
	}
}

// TestLocalPVQuotaNoDirsSkipsAPI — no pvc-* dir under the scan
// roots → the cluster-wide PV/PVC lists never fire (sweeper parity).
func TestLocalPVQuotaNoDirsSkipsAPI(t *testing.T) {
	pv := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pvc-abc123"},
		Spec: corev1.PersistentVolumeSpec{
			Capacity: corev1.ResourceList{
				corev1.ResourceStorage: resource.MustParse("1Gi"),
			},
		},
	}
	e := fixture(t, pv)
	e.H.Cfg.Disk.LocalPVQuotaDir = t.TempDir() // empty root — no pvc-* dirs
	e.DiskUsed = 0.85
	lists := func() (pvN, pvcN int) {
		for _, a := range e.CS.Actions() {
			switch a.GetResource().Resource {
			case "persistentvolumes":
				if a.GetVerb() == "list" {
					pvN++
				}
			case "persistentvolumeclaims":
				if a.GetVerb() == "list" {
					pvcN++
				}
			}
		}
		return pvN, pvcN
	}
	e.H.Check(wdeps.CheckLocalPVQuota).Run(context.Background(),
		&wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	if pvN, pvcN := lists(); pvN != 0 || pvcN != 0 {
		t.Fatalf("no-dir cycle issued API lists: pv=%d pvc=%d", pvN, pvcN)
	}

	// With a pvc-* candidate on disk the lists DO fire.
	if err := os.MkdirAll(
		filepath.Join(e.H.Cfg.Disk.LocalPVQuotaDir, "pvc-abc123"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.H.Check(wdeps.CheckLocalPVQuota).Run(context.Background(),
		&wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	pvN, pvcN := lists()
	if pvN != 1 || pvcN != 1 {
		t.Fatalf("candidate cycle lists: pv=%d pvc=%d, want 1/1", pvN, pvcN)
	}
}

// --- run-tmpfs: /run tmpfs guard ---

func TestRunTmpfsGuard(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	runDir := t.TempDir()
	h.Cfg.Disk.HostRunDir = runDir
	// statfs seam per-path: /run reports 85% bytes; k0sdata stays low.
	h.Cfg.Seams.Host.StatfsFn = func(path string, st *unix.Statfs_t) error {
		st.Blocks = 100
		st.Files = 100
		st.Ffree = 50
		if path == runDir {
			st.Bavail = 15 // 85% used
		} else {
			st.Bavail = 100 - uint64(e.DiskUsed*100)
		}
		return nil
	}
	// Orphan .tmp files: one old, one fresh.
	old := filepath.Join(runDir, "orphan.tmp")
	fresh := filepath.Join(runDir, "fresh.tmp")
	wdepstest.WriteFile(t, old, "stale")
	wdepstest.WriteFile(t, fresh, "new")
	past := e.Now.Add(-3 * time.Hour)
	_ = os.Chtimes(old, past, past)

	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: false}
	wdepstest.Check[*runtime.RunTmpfsCheck](h, wdeps.CheckRunTmpfs).Run(ctx, ce)
	if h.RunTmpfsUsedRatio < 0.84 {
		t.Fatalf("RunTmpfsUsedRatio=%v want ~0.85", h.RunTmpfsUsedRatio)
	}
	if !e.SDRan("journalctl") || !e.SDRan("vacuum-size=16M") {
		t.Fatalf("journal vacuum not exec'd: %v", e.SDCmds)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("old orphan .tmp not removed")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("fresh .tmp removed")
	}
	if h.RunTmpfsCleanups != 1 {
		t.Fatalf("RunTmpfsCleanups=%d want 1", h.RunTmpfsCleanups)
	}
	// 15m cooldown: second cycle does not re-vacuum.
	nCmds := len(e.SDCmds)
	wdepstest.Check[*runtime.RunTmpfsCheck](h, wdeps.CheckRunTmpfs).Run(ctx, ce)
	if len(e.SDCmds) != nCmds {
		t.Fatal("vacuum re-ran inside the 15m budget")
	}
}

// TestRunTmpfsGuardSkipsOpenFD — the orphan .tmp sweep must not
// unlink a *.tmp file that a live process still holds open:
// unlinking would orphan the writer's inode (no space regained,
// data lost at close). Regression: the sweep's only guard used to
// be the .tmp suffix + 2h mtime. The fd is represented by a
// symlink under the fake /proc (<pid>/fd/3 → file), the same
// shape os.Readlink sees on a real host; the test also keeps a
// real os.Open handle to mirror the writer.
func TestRunTmpfsGuardSkipsOpenFD(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	runDir := t.TempDir()
	h.Cfg.Disk.HostRunDir = runDir
	h.Cfg.Seams.Host.StatfsFn = func(path string, st *unix.Statfs_t) error {
		st.Blocks = 100
		st.Files = 100
		st.Ffree = 50
		if path == runDir {
			st.Bavail = 15 // 85% used — sweep fires
		} else {
			st.Bavail = 100 - uint64(e.DiskUsed*100)
		}
		return nil
	}
	held := filepath.Join(runDir, "spool.tmp")
	wdepstest.WriteFile(t, held, "in-flight spool data")
	past := e.Now.Add(-3 * time.Hour)
	_ = os.Chtimes(held, past, past)
	// Real open handle — the writer's side of the contract.
	f, err := os.Open(held)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// Fake /proc: pid 4242's fd table carries the same file.
	fdDir := filepath.Join(e.ProcDir, "4242", "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(held, filepath.Join(fdDir, "3")); err != nil {
		t.Fatal(err)
	}

	wdepstest.Check[*runtime.RunTmpfsCheck](h, wdeps.CheckRunTmpfs).
		Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: false})
	if _, err := os.Stat(held); err != nil {
		t.Fatalf("open .tmp swept despite held fd: %v", err)
	}
	if b, rerr := os.ReadFile(held); rerr != nil || string(b) != "in-flight spool data" {
		t.Fatalf("held .tmp content clobbered: %q err=%v", b, rerr)
	}
	if !e.SDRan("vacuum-size=16M") {
		t.Fatalf("journal vacuum not exec'd: %v", e.SDCmds)
	}
}

// --- kernel-pressure: page-alloc-failure → compact_memory ---

func TestPageAllocCompaction(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	target := filepath.Join(e.ProcDir, "sys", "vm", "compact_memory")
	wdepstest.WriteFile(t, target, "0\n")
	chk := wdepstest.Check[*runtime.HostOOMCheck](h, wdeps.CheckHostOOM)
	ce := &wdeps.CycleEnv{WorkerActive: true}
	// No latch → no write.
	chk.Run(ctx, ce)
	if b, _ := os.ReadFile(target); string(b) != "0\n" {
		t.Fatalf("compact_memory poked without latch: %q", b)
	}
	// Latch held → write 1 + counter + cooldown.
	h.State.Enter("page-alloc-failure", "order:4")
	chk.Run(ctx, ce)
	if b, _ := os.ReadFile(target); string(b) != "1" {
		t.Fatalf("compact_memory=%q want 1", b)
	}
	if h.MemoryCompactionRuns != 1 {
		t.Fatalf("MemoryCompactionRuns=%d want 1", h.MemoryCompactionRuns)
	}
	// Registry contract: the consumer Exits the latch after a
	// successful compact — a held latch would re-fire every 30m.
	if h.State.Exists("page-alloc-failure") {
		t.Fatal("page-alloc-failure latch still held after compact")
	}
	// Cooldown blocks the repeat.
	wdepstest.WriteFile(t, target, "0\n")
	chk.Run(ctx, ce)
	if b, _ := os.ReadFile(target); string(b) != "0\n" {
		t.Fatal("compact_memory re-poked inside the 30m budget")
	}
}

// TestSubprocOOMMemoryStatBreakdown — subproc-oom-breakdown: at living-dead
// confirmation the memory.stat of the same cgroup is folded into
// the event note ("mem_stat=anon=XMiB shmem=YMiB file=ZMiB") — a
// big shmem is the tmpfs/emptyDir{medium:Memory} fingerprint.
func TestSubprocOOMMemoryStatBreakdown(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "tmpfs", Namespace: "default",
			UID: types.UID(wdepstest.UIDA)},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pod)
	h := e.H
	ctx := context.Background()
	h.Cfg.Runtime.CgroupRoot = t.TempDir()
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*pod}}
	chk := wdepstest.Check[*runtime.SubprocOOMCheck](h, wdeps.CheckSubprocOOM)

	scope := mkOOMScope(t, e, wdepstest.UIDA, "mem111", 1, 4242)
	// 3.5 GiB anon, 1.2 GiB shmem, 0.1 GiB file (byte-exact MiB
	// rounding: 3758096384 → 3584, 1288490189 → 1229, 107374183 → 102).
	wdepstest.WriteFile(t, filepath.Join(scope, "memory.stat"),
		"anon 3758096384\nfile 107374183\nshmem 1288490189\nkernel 100\nsock 5\n")
	chk.Run(ctx, ce) // baseline
	wdepstest.WriteFile(t, filepath.Join(scope, "memory.events"), "oom_kill 2\n")
	chk.Run(ctx, ce)
	e.Now = e.Now.Add(61 * time.Second)
	chk.Run(ctx, ce)
	evs, err := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 {
		t.Fatalf("events=%d want 1", len(evs.Items))
	}
	note := evs.Items[0].Note
	want := "mem_stat=anon=3584MiB shmem=1229MiB file=102MiB"
	if !strings.Contains(note, want) {
		t.Fatalf("event note missing breakdown %q:\n%s", want, note)
	}
	if !strings.Contains(e.LogLines(t), want) {
		t.Fatalf("log missing breakdown %q:\n%s", want, e.LogLines(t))
	}
}

func TestLocalPVQuotaProtectedRailsAndHold(t *testing.T) {
	cases := []struct {
		name string
		pod  *corev1.Pod
		hold bool
	}{
		{
			name: "protected_namespace",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "sys", Namespace: "kube-system", UID: types.UID(wdepstest.UIDA)},
				Spec: corev1.PodSpec{
					NodeName: "node-a",
					Volumes: []corev1.Volume{{Name: "d", VolumeSource: corev1.VolumeSource{
						PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "c"},
					}}},
				},
				Status: corev1.PodStatus{Phase: corev1.PodRunning},
			},
		},
		{
			name: "db_quorum_label",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: "pg", Namespace: "default", UID: types.UID(wdepstest.UIDA),
					Labels: map[string]string{"cnpg.io/cluster": "pg"},
				},
				Spec: corev1.PodSpec{
					NodeName: "node-a",
					Volumes: []corev1.Volume{{Name: "d", VolumeSource: corev1.VolumeSource{
						PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "c"},
					}}},
				},
				Status: corev1.PodStatus{Phase: corev1.PodRunning},
			},
		},
		{
			name: "statefulset_owner",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: "sts-0", Namespace: "default", UID: types.UID(wdepstest.UIDA),
					OwnerReferences: []metav1.OwnerReference{{Kind: "StatefulSet", Name: "sts"}},
				},
				Spec: corev1.PodSpec{
					NodeName: "node-a",
					Volumes: []corev1.Volume{{Name: "d", VolumeSource: corev1.VolumeSource{
						PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "c"},
					}}},
				},
				Status: corev1.PodStatus{Phase: corev1.PodRunning},
			},
		},
		{
			name: "hold_local_action",
			hold: true,
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "hog", Namespace: "default", UID: types.UID(wdepstest.UIDA)},
				Spec: corev1.PodSpec{
					NodeName: "node-a",
					Volumes: []corev1.Volume{{Name: "d", VolumeSource: corev1.VolumeSource{
						PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "c"},
					}}},
				},
				Status: corev1.PodStatus{Phase: corev1.PodRunning},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pv := &corev1.PersistentVolume{
				ObjectMeta: metav1.ObjectMeta{Name: "pvc-abc123"},
				Spec: corev1.PersistentVolumeSpec{
					Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")},
				},
			}
			pvc := &corev1.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: tc.pod.Namespace},
				Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pvc-abc123"},
			}
			e := fixture(t, pv, pvc, tc.pod)
			prov := t.TempDir()
			e.H.Cfg.Disk.LocalPVQuotaDir = prov
			pvcDir := filepath.Join(prov, "pvc-abc123")
			if err := os.MkdirAll(pvcDir, 0o755); err != nil {
				t.Fatal(err)
			}
			bf, err := os.Create(filepath.Join(pvcDir, "big.bin"))
			if err != nil {
				t.Fatal(err)
			}
			_ = bf.Truncate(1717986918)
			_ = bf.Close()

			e.Live[7777] = true
			e.MkTask(t, wdepstest.UIDA, "hog", 7777)
			e.DiskUsed = 0.85
			reniced := false
			e.H.Cfg.Seams.Host.ReniceFn = func(int) error { reniced = true; return nil }
			if tc.hold {
				e.H.Cfg.Coord = &nodecoord.Coord{
					Now: func() time.Time { return e.Now },
					GetAnnos: func(context.Context) (map[string]string, error) {
						return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
					},
				}
			}
			tasks, _ := e.H.BuildTaskMap()
			wdepstest.Check[*runtime.LocalPVQuotaCheck](e.H, wdeps.CheckLocalPVQuota).Run(
				context.Background(), &wdeps.CycleEnv{
					WorkerActive: true,
					APIOK:        true,
					Pods:         []corev1.Pod{*tc.pod},
					TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return tasks, true },
				})
			if reniced || e.H.LocalPVQuotaThrottled != 0 {
				t.Fatalf("protected/held pod was throttled: reniced=%v throttled=%d",
					reniced, e.H.LocalPVQuotaThrottled)
			}
		})
	}
}

func TestSATokenTTLStallSkipsTerminalOrDeletingLivePod(t *testing.T) {
	cases := []struct {
		name       string
		deleteLive bool
		mutate     func(p *corev1.Pod, now time.Time)
	}{
		{
			name: "transitioned_to_succeeded",
			mutate: func(p *corev1.Pod, _ time.Time) {
				p.Status.Phase = corev1.PodSucceeded
			},
		},
		{
			name: "transitioned_to_deleting",
			mutate: func(p *corev1.Pod, now time.Time) {
				ts := metav1.NewTime(now)
				p.DeletionTimestamp = &ts
			},
		},
		{
			name:       "NotFound",
			deleteLive: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snapPod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "racy", Namespace: "default", UID: types.UID(wdepstest.UIDA)},
				Spec:       corev1.PodSpec{NodeName: "node-a"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			}
			livePod := snapPod.DeepCopy()
			e := fixture(t, livePod)
			ctx := context.Background()
			if tc.deleteLive {
				if err := e.CS.CoreV1().Pods("default").Delete(ctx, livePod.Name, metav1.DeleteOptions{}); err != nil {
					t.Fatal(err)
				}
			} else {
				tc.mutate(livePod, e.Now)
				if _, err := e.CS.CoreV1().Pods("default").Update(ctx, livePod, metav1.UpdateOptions{}); err != nil {
					t.Fatal(err)
				}
			}

			tokDir := filepath.Join(e.KubepodsDir, wdepstest.UIDA,
				"volumes", "kubernetes.io~projected", "kube-api-access-xyz")
			wdepstest.WriteFile(t, filepath.Join(tokDir, "token"),
				fakeJWT(e.Now.Add(120*time.Second).Unix())+"\n")

			chk := wdepstest.Check[*runtime.SATokenTTLCheck](e.H, wdeps.CheckSATokenTTL)
			chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*snapPod}})

			evs, err := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if len(evs.Items) != 0 {
				t.Fatalf("expected 0 events for %s live pod, got %+v", tc.name, evs.Items)
			}
			for _, a := range e.CS.Actions() {
				if a.GetVerb() == "patch" && a.GetResource().Resource == "pods" {
					t.Fatalf("unexpected pod patch for %s live pod", tc.name)
				}
			}
		})
	}
}

func TestSATokenTTLAPIOKFalsePreservesGaugeAndAborts(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "api-client", Namespace: "default", UID: types.UID(wdepstest.UIDA)},
		Spec:       corev1.PodSpec{NodeName: "node-a"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pod)
	ctx := context.Background()
	tokDir := filepath.Join(e.KubepodsDir, wdepstest.UIDA,
		"volumes", "kubernetes.io~projected", "kube-api-access-xyz")
	wdepstest.WriteFile(t, filepath.Join(tokDir, "token"),
		fakeJWT(e.Now.Add(420*time.Second).Unix())+"\n")

	chk := wdepstest.Check[*runtime.SATokenTTLCheck](e.H, wdeps.CheckSATokenTTL)
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*pod}})
	if e.H.SATokenMinTTLSec != 420 {
		t.Fatalf("initial SATokenMinTTLSec=%v want 420", e.H.SATokenMinTTLSec)
	}

	// APIOK=false must abort without clobbering SATokenMinTTLSec to -1.
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: false})
	if e.H.SATokenMinTTLSec != 420 {
		t.Fatalf("APIOK=false overwrote SATokenMinTTLSec=%v want 420", e.H.SATokenMinTTLSec)
	}
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckSATokenTTL, "abort")); got != 1 {
		t.Fatalf("abort cycles=%v want 1", got)
	}
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckSATokenTTL, "ok")); got != 1 {
		t.Fatalf("ok cycles=%v want 1", got)
	}
}

func TestSATokenTTLStallRecycledUIDSkipped(t *testing.T) {
	snapPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "recycled", Namespace: "default", UID: types.UID(wdepstest.UIDA)},
		Spec:       corev1.PodSpec{NodeName: "node-a"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	recycledLivePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "recycled", Namespace: "default", UID: types.UID(wdepstest.UIDB)},
		Spec:       corev1.PodSpec{NodeName: "node-a"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, recycledLivePod)
	ctx := context.Background()
	tokDir := filepath.Join(e.KubepodsDir, wdepstest.UIDA,
		"volumes", "kubernetes.io~projected", "kube-api-access-xyz")
	wdepstest.WriteFile(t, filepath.Join(tokDir, "token"),
		fakeJWT(e.Now.Add(30*time.Second).Unix())+"\n")

	chk := wdepstest.Check[*runtime.SATokenTTLCheck](e.H, wdeps.CheckSATokenTTL)
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*snapPod}})

	evs, err := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 0 {
		t.Fatalf("expected 0 events for recycled same-name pod with different UID, got %+v", evs.Items)
	}
	for _, a := range e.CS.Actions() {
		if a.GetVerb() == "patch" && a.GetResource().Resource == "pods" {
			t.Fatalf("unexpected pod patch on recycled same-name pod with different UID")
		}
	}
}

func TestSATokenTTLGetOrPatchFailureNeverEmitsEvent(t *testing.T) {
	mkPod := func() *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "default", UID: types.UID(wdepstest.UIDA)},
			Spec:       corev1.PodSpec{NodeName: "node-a"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		}
	}

	t.Run("non_notfound_get_error_returns_without_event_or_patch", func(t *testing.T) {
		p := mkPod()
		e := fixture(t, p)
		ctx := context.Background()
		tokDir := filepath.Join(e.KubepodsDir, wdepstest.UIDA, "volumes", "kubernetes.io~projected", "kube-api-access-xyz")
		wdepstest.WriteFile(t, filepath.Join(tokDir, "token"), fakeJWT(e.Now.Add(30*time.Second).Unix())+"\n")

		e.CS.PrependReactor("get", "pods", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
			return true, nil, os.ErrPermission
		})

		chk := wdepstest.Check[*runtime.SATokenTTLCheck](e.H, wdeps.CheckSATokenTTL)
		chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*p}})

		evs, err := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(evs.Items) != 0 {
			t.Fatalf("emitted %d events despite non-NotFound Pods().Get failure", len(evs.Items))
		}
	})

	t.Run("patch_failure_suppresses_event_and_action", func(t *testing.T) {
		p := mkPod()
		e := fixture(t, p)
		ctx := context.Background()
		tokDir := filepath.Join(e.KubepodsDir, wdepstest.UIDA, "volumes", "kubernetes.io~projected", "kube-api-access-xyz")
		wdepstest.WriteFile(t, filepath.Join(tokDir, "token"), fakeJWT(e.Now.Add(30*time.Second).Unix())+"\n")

		e.CS.PrependReactor("patch", "pods", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
			return true, nil, os.ErrPermission
		})

		chk := wdepstest.Check[*runtime.SATokenTTLCheck](e.H, wdeps.CheckSATokenTTL)
		chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*p}})

		evs, err := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(evs.Items) != 0 {
			t.Fatalf("emitted %d SATokenRotationStalled events despite Patch failure", len(evs.Items))
		}
		if strings.Contains(e.LogLines(t), "ACTION: sa-token-ttl nudged") {
			t.Fatalf("emitted ACTION log despite Patch failure:\n%s", e.LogLines(t))
		}
	})
}

func TestLocalPVQuotaIncompleteTasksDefersWithoutPoisoningLedger(t *testing.T) {
	pv := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pvc-incomplete"},
		Spec: corev1.PersistentVolumeSpec{
			Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")},
		},
	}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: "default"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pvc-incomplete"},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "hog", Namespace: "default", UID: types.UID(wdepstest.UIDA)},
		Spec: corev1.PodSpec{
			NodeName: "node-a",
			Volumes: []corev1.Volume{{
				Name: "data",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data"},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pv, pvc, pod)
	ctx := context.Background()
	prov := t.TempDir()
	e.H.Cfg.Disk.LocalPVQuotaDir = prov
	pvcDir := filepath.Join(prov, "pvc-incomplete")
	if err := os.MkdirAll(pvcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	bf, err := os.Create(filepath.Join(pvcDir, "big.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if err := bf.Truncate(1717986918); err != nil {
		t.Fatal(err)
	}
	_ = bf.Close()

	e.Live[7779] = true
	e.MkTask(t, wdepstest.UIDA, "hog", 7779)
	e.DiskUsed = 0.85
	reniced := false
	e.H.Cfg.Seams.Host.ReniceFn = func(pid int) error {
		if pid == 7779 {
			reniced = true
		}
		return nil
	}

	chk := wdepstest.Check[*runtime.LocalPVQuotaCheck](e.H, wdeps.CheckLocalPVQuota)
	chk.Run(ctx, &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         []corev1.Pod{*pod},
		TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return nil, false },
	})
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckLocalPVQuota, "abort")); got != 1 {
		t.Fatalf("abort cycles=%v want 1", got)
	}
	if e.H.LocalPVQuotaThrottled != 0 || reniced {
		t.Fatalf("throttled on incomplete task map: throttled=%d reniced=%v", e.H.LocalPVQuotaThrottled, reniced)
	}

	// Recovery cycle with complete task map must now throttle (ledger was not poisoned).
	chk.Run(ctx, &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         []corev1.Pod{*pod},
	})
	if !reniced || e.H.LocalPVQuotaThrottled != 1 {
		t.Fatalf("recovery failed because ledger was poisoned: reniced=%v throttled=%d", reniced, e.H.LocalPVQuotaThrottled)
	}
}

func TestConntrackLiberalSysClassNetUnreadableAborts(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()
	notDir := filepath.Join(t.TempDir(), "not-a-dir")
	wdepstest.WriteFile(t, notDir, "x")
	e.H.Cfg.SysClassNet = notDir

	chk := wdepstest.Check[*runtime.ConntrackLiberalCheck](e.H, wdeps.CheckConntrackLiberal)
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckConntrackLiberal, "abort")); got != 1 {
		t.Fatalf("abort cycles=%v want 1 on ENOTDIR", got)
	}
}

func TestOrphanHPUnreadableRootAbortsPreservingGauges(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()
	notDir := filepath.Join(t.TempDir(), "not-a-dir")
	wdepstest.WriteFile(t, notDir, "x")
	e.H.Cfg.Disk.OrphanHostPathDirs = []string{notDir}
	e.H.OrphanHostPathDirs = 3
	e.H.OrphanHostPathBytes = 4096

	chk := wdepstest.Check[*runtime.OrphanHPCheck](e.H, wdeps.CheckOrphanHP)
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckOrphanHP, "abort")); got != 1 {
		t.Fatalf("abort cycles=%v want 1 on ENOTDIR", got)
	}
	if e.H.OrphanHostPathDirs != 3 || e.H.OrphanHostPathBytes != 4096 {
		t.Fatalf("gauges clobbered on ENOTDIR: dirs=%d bytes=%d want 3/4096",
			e.H.OrphanHostPathDirs, e.H.OrphanHostPathBytes)
	}
}

func TestOrphanHPMultiRootCacheWarmPartialReadErrAbortsPreservingGauges(t *testing.T) {
	t.Run("pvCacheFresh-allKnown-readErr", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		pv := &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: "pvc-live1"}}
		e := fixture(t, pv)
		ctx := context.Background()

		root1 := t.TempDir()
		root2 := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root1, "pvc-live1"), 0o755); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, filepath.Join(root2, "pvc-orphan2", "data.bin"), strings.Repeat("a", 2048))
		e.H.Cfg.Disk.OrphanHostPathDirs = []string{root1, root2}

		chk := wdepstest.Check[*runtime.OrphanHPCheck](e.H, wdeps.CheckOrphanHP)
		// Cycle 1: warms orphanPVAt and records 1 orphan dir / 2048 bytes from root2.
		chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if e.H.OrphanHostPathDirs != 1 || e.H.OrphanHostPathBytes != 2048 {
			t.Fatalf("setup gauges: dirs=%d bytes=%d want 1/2048",
				e.H.OrphanHostPathDirs, e.H.OrphanHostPathBytes)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckOrphanHP, "ok")); got != 1 {
			t.Fatalf("setup ok cycles=%v want 1", got)
		}

		// Cycle 2: within 30m cache TTL, root2 becomes 0o000 (readErr=true) while root1
		// still yields pvc-live1 (allKnown=true). Must abort and preserve gauges.
		e.Now = e.Now.Add(1 * time.Minute)
		if err := os.Chmod(root2, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(root2, 0o755) })

		chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckOrphanHP, "abort")); got != 1 {
			t.Fatalf("abort cycles=%v want 1 on partial-root readErr with warm cache", got)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckOrphanHP, "ok")); got != 1 {
			t.Fatalf("ok cycles=%v want 1 (fast path must not emit ok on readErr)", got)
		}
		if e.H.OrphanHostPathDirs != 1 || e.H.OrphanHostPathBytes != 2048 {
			t.Fatalf("fast path clobbered gauges on partial readErr: dirs=%d bytes=%d want 1/2048",
				e.H.OrphanHostPathDirs, e.H.OrphanHostPathBytes)
		}

		// Recovery: restore root2 without orphan -> fast path clears gauges cleanly.
		if err := os.Chmod(root2, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(filepath.Join(root2, "pvc-orphan2")); err != nil {
			t.Fatal(err)
		}
		chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckOrphanHP, "ok")); got != 2 {
			t.Fatalf("ok cycles=%v want 2 after recovery", got)
		}
		if e.H.OrphanHostPathDirs != 0 || e.H.OrphanHostPathBytes != 0 {
			t.Fatalf("gauges not cleared after recovery: dirs=%d bytes=%d want 0/0",
				e.H.OrphanHostPathDirs, e.H.OrphanHostPathBytes)
		}
	})

	t.Run("nil-client-with-readErr", func(t *testing.T) {
		e := fixture(t)
		ctx := context.Background()
		root1 := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root1, "pvc-live1"), 0o755); err != nil {
			t.Fatal(err)
		}
		notDir := filepath.Join(t.TempDir(), "not-a-dir")
		wdepstest.WriteFile(t, notDir, "x")
		e.H.Cfg.Disk.OrphanHostPathDirs = []string{root1, notDir}
		e.H.Cfg.Client = nil
		e.H.OrphanHostPathDirs = 2
		e.H.OrphanHostPathBytes = 1024

		chk := wdepstest.Check[*runtime.OrphanHPCheck](e.H, wdeps.CheckOrphanHP)
		chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckOrphanHP, "abort")); got != 1 {
			t.Fatalf("abort cycles=%v want 1 on Client==nil with readErr", got)
		}
		if e.H.OrphanHostPathDirs != 2 || e.H.OrphanHostPathBytes != 1024 {
			t.Fatalf("Client==nil clobbered gauges on readErr: dirs=%d bytes=%d want 2/1024",
				e.H.OrphanHostPathDirs, e.H.OrphanHostPathBytes)
		}
	})
}

func TestR12SubprocOOMPartialCgroupProcs0000(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "subproc-pod", UID: types.UID(wdepstest.UIDA)},
		Spec:       corev1.PodSpec{NodeName: "node-a"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pod)
	scopeDir := filepath.Join(e.H.Cfg.Runtime.CgroupRoot, "kubepods.slice",
		"kubepods-besteffort.slice",
		"kubepods-besteffort-pod"+strings.ReplaceAll(wdepstest.UIDA, "-", "_")+".slice",
		"cri-containerd-app.scope")
	evPath := filepath.Join(scopeDir, "memory.events")
	procsPath := filepath.Join(scopeDir, "cgroup.procs")
	wdepstest.WriteFile(t, evPath, "oom_kill 1\noom_group_kill 0\n")
	wdepstest.WriteFile(t, procsPath, "1234\n")

	chk := e.H.Check(wdeps.CheckSubprocOOM)
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*pod}}
	chk.Run(context.Background(), ce) // baseline at t=0

	// oom_kill increments at t=10s while cgroup.procs is 0o000.
	if err := os.Chmod(procsPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(procsPath, 0o644) })
	wdepstest.WriteFile(t, evPath, "oom_kill 2\noom_group_kill 0\n")
	e.Now = e.Now.Add(10 * time.Second)
	chk.Run(context.Background(), ce)
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckSubprocOOM, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}

	// Recover at t=80s (+70s) with same pid1=1234 -> must emit ContainerSubprocessOOMKilled.
	if err := os.Chmod(procsPath, 0o644); err != nil {
		t.Fatal(err)
	}
	e.Now = e.Now.Add(70 * time.Second)
	chk.Run(context.Background(), ce)
	if e.H.ContainerSubprocessOOM != 1 {
		t.Fatalf("ContainerSubprocessOOM=%d want 1", e.H.ContainerSubprocessOOM)
	}
	evs, err := e.CS.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != "ContainerSubprocessOOMKilled" {
		t.Fatalf("events=%+v err=%v", evs.Items, err)
	}

	// Genuine restart (pid1 changes to 5678 after recovery) does not false-emit.
	wdepstest.WriteFile(t, evPath, "oom_kill 3\noom_group_kill 0\n")
	if err := os.Chmod(procsPath, 0o000); err != nil {
		t.Fatal(err)
	}
	e.Now = e.Now.Add(10 * time.Second)
	chk.Run(context.Background(), ce)
	if err := os.Chmod(procsPath, 0o644); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, procsPath, "5678\n")
	e.Now = e.Now.Add(70 * time.Second)
	chk.Run(context.Background(), ce)
	if e.H.ContainerSubprocessOOM != 1 {
		t.Fatalf("ContainerSubprocessOOM=%d want 1 (genuine restart should not emit)", e.H.ContainerSubprocessOOM)
	}
}

func TestSubprocOOMFailedEmitOrInconclusiveAPIRetriesOnRecovery(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "default", UID: types.UID(wdepstest.UIDA)},
		Spec:       corev1.PodSpec{NodeName: "node-a"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pod)
	h := e.H
	h.Cfg.Runtime.CgroupRoot = t.TempDir()
	ctx := context.Background()
	chk := wdepstest.Check[*runtime.SubprocOOMCheck](h, wdeps.CheckSubprocOOM)

	scope := mkOOMScope(t, e, wdepstest.UIDA, "aaa111", 1, 4242)
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*pod}})
	wdepstest.WriteFile(t, filepath.Join(scope, "memory.events"), "oom_kill 2\n")
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*pod}})
	e.Now = e.Now.Add(65 * time.Second)

	// 1. Inconclusive pod list (!APIOK, Pods=nil) must NOT advance st.reported or bump counter.
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: false})
	if h.ContainerSubprocessOOM != 0 {
		t.Fatalf("ContainerSubprocessOOM=%d want 0 on !APIOK", h.ContainerSubprocessOOM)
	}

	// 2. EmitPodEvent failure must NOT advance st.reported or bump counter.
	failEvents := true
	e.CS.PrependReactor("create", "events", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		if failEvents {
			return true, nil, os.ErrPermission
		}
		return false, nil, nil
	})
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*pod}})
	if h.ContainerSubprocessOOM != 0 {
		t.Fatalf("ContainerSubprocessOOM=%d want 0 when EmitPodEvent fails", h.ContainerSubprocessOOM)
	}

	// 3. Recovery -> retries and emits event cleanly!
	failEvents = false
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*pod}})
	if h.ContainerSubprocessOOM != 1 {
		t.Fatalf("ContainerSubprocessOOM=%d want 1 on recovery retry", h.ContainerSubprocessOOM)
	}
	evs, err := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != "ContainerSubprocessOOMKilled" {
		t.Fatalf("events=%+v err=%v", evs.Items, err)
	}
}

func TestLocalPVQuotaSkipsCompletedAndFormatsFractionRatio(t *testing.T) {
	pv := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pvc-shared"},
		Spec: corev1.PersistentVolumeSpec{
			Capacity: corev1.ResourceList{
				corev1.ResourceStorage: resource.MustParse("1Gi"),
			},
		},
	}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: "default"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pvc-shared"},
	}
	livePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "live-hog", Namespace: "default", UID: types.UID(wdepstest.UIDA)},
		Spec: corev1.PodSpec{
			NodeName: "node-a",
			Volumes: []corev1.Volume{{
				Name:         "data",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	// Completed pod listed AFTER livePod in API — must NOT clobber livePod in podByPV!
	donePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "zzz-done-job", Namespace: "default", UID: types.UID(wdepstest.UIDB)},
		Spec: corev1.PodSpec{
			NodeName: "node-a",
			Volumes: []corev1.Volume{{
				Name:         "data",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
	}

	e := fixture(t, pv, pvc, livePod, donePod)
	e.DiskUsed = 0.85
	prov := t.TempDir()
	e.H.Cfg.Disk.LocalPVQuotaDir = prov
	pvcDir := filepath.Join(prov, "pvc-shared")
	if err := os.MkdirAll(pvcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	bf, err := os.Create(filepath.Join(pvcDir, "big.bin"))
	if err != nil {
		t.Fatal(err)
	}
	// ~1.5x (1.55Gi) to exercise non-rounded %.2gx formatting (not "2x").
	if err := bf.Truncate(1664299827); err != nil {
		t.Fatal(err)
	}
	_ = bf.Close()

	// Both live and completed pods present; livePod has an active PID.
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         []corev1.Pod{*livePod, *donePod},
		TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
			return map[string][]wdeps.CtrTask{
				wdepstest.UIDA: {{Name: "app", PID: 42001, Live: true}},
			}, true
		},
	}
	chk := wdepstest.Check[*runtime.LocalPVQuotaCheck](e.H, wdeps.CheckLocalPVQuota)
	for range 2 {
		chk.Run(context.Background(), ce)
		e.Now = e.Now.Add(e.H.Cfg.Interval)
	}
	evs, err := e.CS.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) == 0 {
		t.Fatalf("expected LocalPVQuotaExceeded event on live pod, err=%v events=%v", err, evs.Items)
	}
	if evs.Items[0].Regarding.Name != "live-hog" {
		t.Fatalf("event attributed to %q instead of live-hog (Succeeded pod clobbered map)", evs.Items[0].Regarding.Name)
	}
	if !strings.Contains(evs.Items[0].Note, "1.6x") && !strings.Contains(evs.Items[0].Note, "1.5x") {
		t.Fatalf("expected fractional ratio in event note, got %q", evs.Items[0].Note)
	}
}

func TestCgroupDyingAllWritesFailDoesNotLogActionOrBumpCounter(t *testing.T) {
	e := fixture(t)
	cg := t.TempDir()
	e.H.Cfg.Runtime.CgroupRoot = cg
	wdepstest.WriteFile(t, filepath.Join(cg, "cgroup.stat"), "nr_dying_descendants 7000\n")
	// Note: intentionally do NOT create /proc/sys/vm/drop_caches AND make cg read-only so memory.reclaim write fails too!
	if err := os.Chmod(cg, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cg, 0o755) })
	if os.Geteuid() == 0 {
		t.Skip("chmod 0555 does not block root writes")
	}

	chk := wdepstest.Check[*runtime.CgroupDyingCheck](e.H, wdeps.CheckCgroupDying)
	ce := &wdeps.CycleEnv{WorkerActive: true}
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)

	if e.H.CgroupReclaimRuns != 0 {
		t.Fatalf("CgroupReclaimRuns=%d want 0 when all reclaim writes fail", e.H.CgroupReclaimRuns)
	}
	if logs := e.LogLines(t); strings.Contains(logs, "ACTION: cgroup-dying-leak") {
		t.Fatalf("unexpected ACTION log when all writes failed:\n%s", logs)
	}
}
