package concoursejanitor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// ---------------------------------------------------------------------------
// concourse-worker-stall — stalled / Garden max-containers recovery
// ---------------------------------------------------------------------------

// cjSteadyWorkerPod is a worker Ready since `readyAt` — past the
// cjSteadyWorkerMinAge steady-state gate when readyAt is old.
func cjSteadyWorkerPod(name, uid, node string, readyAt time.Time) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: cjNamespace, Name: name,
			UID: types.UID(uid), CreationTimestamp: metav1.NewTime(readyAt),
		},
		Spec: corev1.PodSpec{NodeName: node},
		Status: corev1.PodStatus{Conditions: []corev1.PodCondition{
			{Type: corev1.PodReady, Status: corev1.ConditionTrue,
				LastTransitionTime: metav1.NewTime(readyAt)},
		}},
	}
}

// The Garden fault classifier matches both observed signatures and
// stays clean on worker noise.
func TestWorkerGardenFaultClassifier(t *testing.T) {
	for _, tc := range []struct {
		logs string
		want string
	}{
		{"", ""},
		{"worker: build 42 finished\nworker: volume gc ok\n", ""},
		{"gardener: error: max containers reached for this worker\n", "garden-max-containers"},
		{"baggageclaim: failed to create volume: no space left on device\n", "baggageclaim-volume-create-failed"},
		{"BAGGAGECLAIM: FAILED TO CREATE VOLUME: disk full\n", "baggageclaim-volume-create-failed"},
		{"some other garden error\n", ""},
	} {
		if got := workerGardenFault(tc.logs); got != tc.want {
			t.Errorf("workerGardenFault(%q) = %q, want %q", tc.logs, got, tc.want)
		}
	}
}

// A steady-state worker TSA-recorded `stalled` with a perfectly
// healthy cache is wiped through the standard chain: stats → land →
// drained → delete → prune → Ready.
func TestConcourseJanitorStalledWorkerWipedDespiteUnderCapCache(t *testing.T) {
	var events []string
	old := time.Now().Add(-3 * time.Hour)
	cs := fake.NewSimpleClientset(
		cjWorkerSTS(1),
		cjSteadyWorkerPod("concourse-worker-0", "uid-0", "node-a", old),
		cjReadySibling(),
		cjLocalUsers())
	cjReplaceOnDelete(cs, &events, true)
	st := &cjFakeStats{events: &events, calls: map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) {
			return 50 * gib, 200 * gib, 10 * gib, nil // under caps
		}}
	j := cjTestJanitor(cs, st,
		&cjFakeATC{events: &events,
			states: map[string]string{
				"concourse-worker-0":  "stalled",
				"concourse-worker-99": "running",
			}})
	j.prom = &cjFakeProm{bcBytes: 10 * gib, bcOK: true}
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"login:admin",
		"stats:node-a",
		"state:concourse-worker-0", // stalled detection
		"land:concourse-worker-0",
		"delete:concourse-worker-0",
		"prune:concourse-worker-0",
		"stats:node-a",
	}
	if fmt.Sprint(events) != fmt.Sprint(want) {
		t.Fatalf("events:\n%v\nwant:\n%v", events, want)
	}
	if got := cjPod(t, cs, "concourse-worker-0").UID; got != "uid-new-concourse-worker-0" {
		t.Fatalf("stalled worker not replaced: uid %s", got)
	}
}

// A steady-state worker whose TSA state is healthy but whose
// concourse-worker log carries the Garden max-containers signature is
// also wiped; the log read rides the workerLogTail seam.
func TestConcourseJanitorMaxContainersLogWiped(t *testing.T) {
	var events []string
	old := time.Now().Add(-3 * time.Hour)
	cs := fake.NewSimpleClientset(
		cjWorkerSTS(1),
		cjSteadyWorkerPod("concourse-worker-0", "uid-0", "node-a", old),
		cjReadySibling(),
		cjLocalUsers())
	cjReplaceOnDelete(cs, &events, true)
	st := &cjFakeStats{events: &events, calls: map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) {
			return 50 * gib, 200 * gib, 10 * gib, nil
		}}
	j := cjTestJanitor(cs, st,
		&cjFakeATC{events: &events,
			states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
	j.prom = &cjFakeProm{bcBytes: 10 * gib, bcOK: true}
	j.workerLogTail = func(_ context.Context, _ *corev1.Pod) (string, error) {
		return "gardener: max containers reached\n", nil
	}
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := cjPod(t, cs, "concourse-worker-0").UID; got != "uid-new-concourse-worker-0" {
		t.Fatalf("max-containers worker not replaced: uid %s", got)
	}
	if !strings.Contains(fmt.Sprint(events), "land:concourse-worker-0") {
		t.Fatalf("recovery chain skipped the land step: %v", events)
	}
}

// The detection stays armed only past the steady-state age: a worker
// Ready 5 minutes ago (likely still inside init-rm from a previous
// wipe) is kept even when the TSA says stalled. State is never
// queried for young pods.
func TestConcourseJanitorYoungWorkerKeptEvenWhenStalled(t *testing.T) {
	var events []string
	fresh := time.Now().Add(-5 * time.Minute)
	cs := fake.NewSimpleClientset(
		cjWorkerSTS(1),
		cjSteadyWorkerPod("concourse-worker-0", "uid-0", "node-a", fresh),
		cjLocalUsers())
	st := &cjFakeStats{events: &events, calls: map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) {
			return 50 * gib, 200 * gib, 10 * gib, nil
		}}
	j := cjTestJanitor(cs, st,
		&cjFakeATC{events: &events,
			states: map[string]string{"concourse-worker-0": "stalled"}})
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := cjPod(t, cs, "concourse-worker-0").UID; got != "uid-0" {
		t.Fatalf("young stalled worker was replaced: uid %s", got)
	}
	for _, e := range events {
		if strings.HasPrefix(e, "state:") {
			t.Fatalf("worker state queried for a young pod: %v", events)
		}
	}
}

// concourse-worker-stall parity — a worker pod that is NOT Ready and
// has stayed that way past cjSteadyWorkerMinAge is wedged: it takes
// no builds while the cache looks healthy, so the under-cap branch
// must not skip it forever. It goes through the standard
// drain → delete → prune → waitReady chain even though the TSA state
// read is never consulted (the wedged verdict precedes it).
func TestConcourseJanitorWedgedNotReadyPodReplacedDespiteUnderCap(t *testing.T) {
	var events []string
	old := time.Now().Add(-time.Hour)
	p := cjWorkerPod("concourse-worker-0", "uid-0", "node-a", false, nil)
	p.CreationTimestamp = metav1.NewTime(old)
	p.Status.Conditions = []corev1.PodCondition{
		{Type: corev1.PodReady, Status: corev1.ConditionFalse,
			LastTransitionTime: metav1.NewTime(old)},
	}
	cs := fake.NewSimpleClientset(cjWorkerSTS(1), p, cjLocalUsers(), cjReadySibling())
	cjReplaceOnDelete(cs, &events, true)
	st := &cjFakeStats{events: &events, calls: map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) {
			return 50 * gib, 200 * gib, 10 * gib, nil // under caps
		}}
	j := cjTestJanitor(cs, st,
		&cjFakeATC{events: &events,
			states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
	j.prom = &cjFakeProm{bcBytes: 10 * gib, bcOK: true}
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fmt.Sprint(events), "delete:concourse-worker-0") {
		t.Fatalf("wedged not-Ready pod was not deleted: %v", events)
	}
	if got := cjPod(t, cs, "concourse-worker-0").UID; got != "uid-new-concourse-worker-0" {
		t.Fatalf("wedged not-Ready worker not replaced: uid %s", got)
	}
}

// A not-Ready pod whose Ready condition flipped recently is still
// churning (or mid init-rm) — the under-cap branch keeps it and never
// queries the TSA state for it.
func TestConcourseJanitorYoungNotReadyPodKeptDespiteUnderCap(t *testing.T) {
	var events []string
	p := cjWorkerPod("concourse-worker-0", "uid-0", "node-a", false, nil)
	p.CreationTimestamp = metav1.NewTime(time.Now().Add(-time.Hour)) // past readyTimeout guard
	p.Status.Conditions = []corev1.PodCondition{
		{Type: corev1.PodReady, Status: corev1.ConditionFalse,
			LastTransitionTime: metav1.NewTime(time.Now().Add(-5 * time.Minute))},
	}
	cs := fake.NewSimpleClientset(cjWorkerSTS(1), p, cjLocalUsers(), cjReadySibling())
	st := &cjFakeStats{events: &events, calls: map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) {
			return 50 * gib, 200 * gib, 10 * gib, nil // under caps
		}}
	j := cjTestJanitor(cs, st,
		&cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-99")})
	j.prom = &cjFakeProm{bcBytes: 10 * gib, bcOK: true}
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := cjPod(t, cs, "concourse-worker-0").UID; got != "uid-0" {
		t.Fatalf("young not-Ready pod was replaced: uid %s", got)
	}
	for _, e := range events {
		if strings.HasPrefix(e, "state:") || strings.HasPrefix(e, "delete:") {
			t.Fatalf("young not-Ready pod was touched: %v", events)
		}
	}
}

// A pod still inside init-rm (an init container has not terminated
// and pod age < readyTimeout) is never replaced — replacing mid-wipe
// restarts the wipe without freeing anything new.
func TestConcourseJanitorInitRmNotReadyPodUntouched(t *testing.T) {
	var events []string
	old := time.Now().Add(-time.Hour)
	p := cjWorkerPod("concourse-worker-0", "uid-0", "node-a", false, nil)
	p.CreationTimestamp = metav1.NewTime(old)
	p.Status.Conditions = []corev1.PodCondition{
		{Type: corev1.PodReady, Status: corev1.ConditionFalse,
			LastTransitionTime: metav1.NewTime(old)},
	}
	p.Status.InitContainerStatuses = []corev1.ContainerStatus{{
		Name: "init-rm",
		State: corev1.ContainerState{
			Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(old)},
		},
	}}
	cs := fake.NewSimpleClientset(cjWorkerSTS(1), p, cjLocalUsers(), cjReadySibling())
	st := &cjFakeStats{events: &events, calls: map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) {
			return 50 * gib, 200 * gib, 10 * gib, nil // under caps
		}}
	j := cjTestJanitor(cs, st,
		&cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-99")})
	j.prom = &cjFakeProm{bcBytes: 10 * gib, bcOK: true}
	j.cfg.readyTimeout = 2 * time.Hour // pod is inside readyTimeout
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := cjPod(t, cs, "concourse-worker-0").UID; got != "uid-0" {
		t.Fatalf("mid init-rm pod was replaced: uid %s", got)
	}
	for _, e := range events {
		if strings.HasPrefix(e, "state:") || strings.HasPrefix(e, "delete:") {
			t.Fatalf("mid init-rm pod was touched: %v", events)
		}
	}
}

func TestConcourseJanitorHardeningH21H22M24M26L13(t *testing.T) {
	t.Run("pod wedged in init-rm past readyTimeout is replaced (M24)", func(t *testing.T) {
		var events []string
		old := time.Now().Add(-time.Hour)
		p := cjWorkerPod("concourse-worker-0", "uid-0", "node-a", false, nil)
		p.CreationTimestamp = metav1.NewTime(old)
		p.Status.Conditions = []corev1.PodCondition{
			{Type: corev1.PodReady, Status: corev1.ConditionFalse,
				LastTransitionTime: metav1.NewTime(old)},
		}
		p.Status.InitContainerStatuses = []corev1.ContainerStatus{{
			Name:  "init-rm",
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(old)}},
		}}
		cs := fake.NewSimpleClientset(cjWorkerSTS(1), p, cjLocalUsers(), cjReadySibling())
		cjReplaceOnDelete(cs, &events, true)
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(string, int) (int64, int64, int64, error) {
				return 50 * gib, 200 * gib, 10 * gib, nil
			}}
		j := cjTestJanitor(cs, st, &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-99")})
		j.prom = &cjFakeProm{bcBytes: 10 * gib, bcOK: true}
		// readyTimeout is 100ms in cjTestJanitor -> pod is past readyTimeout.
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		if got := cjPod(t, cs, "concourse-worker-0").UID; got != "uid-new-concourse-worker-0" {
			t.Fatalf("wedged init-rm pod past readyTimeout was not replaced: uid %s", got)
		}
	})

	t.Run("native sidecar initContainer does not block worker-not-ready replacement (M24)", func(t *testing.T) {
		var events []string
		old := time.Now().Add(-time.Hour)
		p := cjWorkerPod("concourse-worker-0", "uid-0", "node-a", false, nil)
		p.CreationTimestamp = metav1.NewTime(old)
		p.Spec.InitContainers = []corev1.Container{{
			Name:          "sidecar",
			RestartPolicy: ptr.To(corev1.ContainerRestartPolicyAlways),
		}}
		p.Status.Conditions = []corev1.PodCondition{
			{Type: corev1.PodReady, Status: corev1.ConditionFalse,
				LastTransitionTime: metav1.NewTime(old)},
		}
		p.Status.InitContainerStatuses = []corev1.ContainerStatus{{
			Name:  "sidecar",
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(old)}},
		}}
		cs := fake.NewSimpleClientset(cjWorkerSTS(1), p, cjLocalUsers(), cjReadySibling())
		cjReplaceOnDelete(cs, &events, true)
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(string, int) (int64, int64, int64, error) {
				return 50 * gib, 200 * gib, 10 * gib, nil
			}}
		j := cjTestJanitor(cs, st, &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-99")})
		j.prom = &cjFakeProm{bcBytes: 10 * gib, bcOK: true}
		// Even inside readyTimeout, staleWorkerReason ignores native sidecars (M24).
		j.cfg.readyTimeout = 2 * time.Hour
		if reason := j.staleWorkerReason(ctx, p, p.Name, true, logr.Discard()); reason != "worker-not-ready" {
			t.Fatalf("staleWorkerReason inside readyTimeout = %q, want worker-not-ready", reason)
		}
		j.cfg.readyTimeout = 100 * time.Millisecond
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		if got := cjPod(t, cs, "concourse-worker-0").UID; got != "uid-new-concourse-worker-0" {
			t.Fatalf("worker with native sidecar was not replaced: uid %s", got)
		}
	})

	t.Run("deletePod returning 404 NotFound still prunes and waits for replacement (H21)", func(t *testing.T) {
		var events []string
		cs := fake.NewSimpleClientset(
			cjWorkerSTS(1),
			cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
			cjReadySibling(),
			cjLocalUsers())
		cs.PrependReactor("delete", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			d := a.(ktesting.DeleteAction)
			events = append(events, "delete-404:"+d.GetName())
			_ = cs.Tracker().Delete(cjPodsGVR, d.GetNamespace(), d.GetName())
			_ = cs.Tracker().Add(cjWorkerPod(d.GetName(), "uid-new-"+d.GetName(), "node-a", true, nil))
			return true, nil, apierrors.NewNotFound(corev1.Resource("pods"), d.GetName())
		})
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(_ string, call int) (int64, int64, int64, error) {
				if call == 1 {
					return 160 * gib, 200 * gib, 10 * gib, nil
				}
				return 40 * gib, 200 * gib, 10 * gib, nil
			}}
		j := cjTestJanitor(cs, st, &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(fmt.Sprint(events), "prune:concourse-worker-0") {
			t.Fatalf("expected prune after 404 NotFound on delete, events: %v", events)
		}
	})

	t.Run("sibling dying mid-drain aborts pod delete (H22)", func(t *testing.T) {
		var events []string
		cs := fake.NewSimpleClientset(
			cjWorkerSTS(1),
			cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
			cjReadySibling(),
			cjLocalUsers())
		cjReplaceOnDelete(cs, &events, true)
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(string, int) (int64, int64, int64, error) {
				return 160 * gib, 200 * gib, 10 * gib, nil
			}}
		// Make sibling unready during drain() inside landWorker!
		atc := &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")}
		pollATC := &drainPollFakeATC{
			cjFakeATC: atc,
			onWorkers: func(call int) ([]workerRef, error) {
				if call == 1 {
					return []workerRef{
						{Name: "concourse-worker-0", State: "running"},
						{Name: "concourse-worker-99", State: "running"},
					}, nil
				}
				if p99, err := cs.Tracker().Get(cjPodsGVR, cjNamespace, "concourse-worker-99"); err == nil {
					cp := p99.(*corev1.Pod).DeepCopy()
					cp.Status.Conditions = nil
					_ = cs.Tracker().Update(cjPodsGVR, cp, cjNamespace)
				}
				return []workerRef{
					{Name: "concourse-worker-0", State: "landed", ActiveTasks: 0},
					{Name: "concourse-worker-99", State: "running"},
				}, nil
			},
		}
		j := cjTestJanitor(cs, st, pollATC)
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(fmt.Sprint(events), "delete:concourse-worker-0") {
			t.Fatalf("pod deleted despite sole Ready sibling dying mid-drain: %v", events)
		}
	})

	t.Run("exhausted heal budget defers worker delete via heal.Gate (M26)", func(t *testing.T) {
		var events []string
		cs := fake.NewSimpleClientset(
			cjWorkerSTS(1),
			cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
			cjReadySibling(),
			cjLocalUsers())
		cjReplaceOnDelete(cs, &events, true)
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(string, int) (int64, int64, int64, error) {
				return 160 * gib, 200 * gib, 10 * gib, nil
			}}
		pol := heal.NewPolicy()
		pol.ConfigureBudget(1, time.Hour)
		now := time.Now()
		pctx := heal.WithPolicy(ctx, pol)
		if ok, _ := heal.Gate(pctx, logr.Discard(), nil, cs, cjPlanDynFake(), "pre-spend", now); !ok {
			t.Fatal("expected initial budget token")
		}
		j := cjTestJanitor(cs, st, &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
		j.now = func() time.Time { return now }
		if err := j.run(pctx); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(fmt.Sprint(events), "delete:concourse-worker-0") {
			t.Fatalf("pod deleted despite exhausted heal budget: %v", events)
		}
	})

	t.Run("non-404 getPod error IncErrors (L13) and nil hc is safe", func(t *testing.T) {
		var events []string
		cs := fake.NewSimpleClientset(
			cjWorkerSTS(1),
			cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
			cjReadySibling(),
			cjLocalUsers())
		cs.PrependReactor("get", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver timeout")
		})
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(string, int) (int64, int64, int64, error) { return 0, 0, 0, nil }}
		j := cjTestJanitor(cs, st, &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
		j.queue = "cj-get-pod-err-test"
		before := testutil.QueueErrorCount(t, j.queue)
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		if got := testutil.QueueErrorCount(t, j.queue) - before; got != 1 {
			t.Fatalf("expected 1 IncError on non-404 getPod failure, got %v", got)
		}
		if c := newATCClient(cjATCBase, nil); c.hc == nil || c.hc.CheckRedirect == nil {
			t.Fatal("newATCClient(nil) must initialize same-origin http.Client (libs:F5, L13)")
		}
	})
}

// ---------------------------------------------------------------------------
// fetchWorkerLogTail — the production workerLogTail seam: a bounded
// GetLogs tail of the concourse-worker container. The fake clientset's
// get/pods/log reactor serves the body; a fetch failure propagates so
// the caller reads inconclusive, never "no fault".
// ---------------------------------------------------------------------------
func TestFetchWorkerLogTail(t *testing.T) {
	pod := cjWorkerPod("worker-1", "uid-1", "node-a", true, nil)

	t.Run("returns the log tail", func(t *testing.T) {
		cs := fake.NewSimpleClientset(pod)
		cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
			"line one\nbaggageclaim: failed to create volume: no space\n", nil))
		j := &concourseWorkdirJanitor{queue: "concourse-workdir-janitor",
			cs: cs, cfg: cjConfig{reqTimeout: 10 * time.Second}}
		logs, err := j.fetchWorkerLogTail(ctx, pod)
		if err != nil {
			t.Fatalf("fetchWorkerLogTail: %v", err)
		}
		if !strings.Contains(logs, "baggageclaim") {
			t.Fatalf("log tail = %q, want the worker log body", logs)
		}
	})

	t.Run("fetch failure propagates", func(t *testing.T) {
		cs := fake.NewSimpleClientset(pod)
		cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
			"", errors.New("kubelet log read boom")))
		j := &concourseWorkdirJanitor{queue: "concourse-workdir-janitor",
			cs: cs, cfg: cjConfig{reqTimeout: 10 * time.Second}}
		if _, err := j.fetchWorkerLogTail(ctx, pod); err == nil {
			t.Fatal("log fetch failure must propagate")
		}
	})
}

func TestH5AndM15ConcourseJanitorFixes(t *testing.T) {
	now := time.Now()
	old := now.Add(-3 * time.Hour)
	for _, st := range []string{"landed", "landing", "retiring", "retired"} {
		t.Run("H5_replaces_under_cap_worker_stuck_in_"+st, func(t *testing.T) {
			var events []string
			cs := fake.NewSimpleClientset(
				cjWorkerSTS(1),
				cjSteadyWorkerPod("concourse-worker-0", "uid-0", "node-a", old),
				cjReadySibling(),
				cjLocalUsers(),
			)
			cjReplaceOnDelete(cs, &events, true)
			stats := &cjFakeStats{events: &events, calls: map[string]int{},
				fn: func(_ string, _ int) (int64, int64, int64, error) {
					return 50 * gib, 200 * gib, 10 * gib, nil // well under caps
				}}
			atc := &cjFakeATC{events: &events, states: map[string]string{
				"concourse-worker-0":  st,
				"concourse-worker-99": "running",
			}}
			j := cjTestJanitor(cs, stats, atc)
			j.prom = &cjFakeProm{bcBytes: 10 * gib, bcOK: true}
			if err := j.run(ctx); err != nil {
				t.Fatalf("j.run(%s): %v", st, err)
			}
			if got := cjPod(t, cs, "concourse-worker-0").UID; got != "uid-new-concourse-worker-0" {
				t.Fatalf("H5: worker-0 in TSA state %q was not replaced (UID=%s)", st, got)
			}
		})
	}
}
