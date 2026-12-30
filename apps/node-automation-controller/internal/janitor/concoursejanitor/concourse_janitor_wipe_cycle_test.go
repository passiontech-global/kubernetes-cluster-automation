package concoursejanitor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// Workdir under cap AND nodefs under threshold → keep the cache, no
// delete. Requires Prometheus baggageclaim metric (never falls back to
// nodefs - imageFs - 32GiB).
func TestConcourseJanitorKeepCache(t *testing.T) {
	var events []string
	cs := fake.NewSimpleClientset(
		cjWorkerSTS(1),
		cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
		cjReadySibling(),
		cjLocalUsers())
	st := &cjFakeStats{events: &events, calls: map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) {
			return 50 * gib, 200 * gib, 10 * gib, nil
		}}
	j := cjTestJanitor(cs, st,
		&cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
	j.prom = &cjFakeProm{bcBytes: 8 * gib, bcOK: true}
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := cjPod(t, cs, "concourse-worker-0").UID; got != "uid-0" {
		t.Fatalf("pod was replaced despite staying under thresholds (uid %s)", got)
	}
	want := []string{"login:admin", "stats:node-a", "state:concourse-worker-0"}
	if fmt.Sprint(events) != fmt.Sprint(want) {
		t.Fatalf("events %v, want %v", events, want)
	}
}

// The full wipe path, ordinals descending: stats → land →
// drained (active_tasks==0) → delete → prune (inside the init-rm window)
// → new uid → Ready (no baseline pod-patch annotation).
func TestConcourseJanitorFullWipeOrder(t *testing.T) {
	var events []string
	var patches atomic.Int32
	cs := fake.NewSimpleClientset(
		cjWorkerSTS(2),
		cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
		cjSettledWorkerPod("concourse-worker-1", "uid-1", "node-b", nil),
		cjLocalUsers())
	cs.PrependReactor("patch", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		patches.Add(1)
		return false, nil, nil
	})
	cjReplaceOnDelete(cs, &events, true)
	atcStates := cjRunningStates("concourse-worker-0", "concourse-worker-1")
	atc := &cjFakeATC{events: &events, states: atcStates}
	// Simulate the replacement worker registering back as "running" at ATC
	// after post-wipe Ready so the next ordinal's quorum check passes.
	st := &cjFakeStats{events: &events, calls: map[string]int{},
		fn: func(node string, call int) (int64, int64, int64, error) {
			if call == 1 {
				return 160 * gib, 200 * gib, 10 * gib, nil // 80% → wipe
			}
			if node == "node-b" {
				atcStates["concourse-worker-1"] = "running"
			} else if node == "node-a" {
				atcStates["concourse-worker-0"] = "running"
			}
			return 40 * gib, 200 * gib, 10 * gib, nil
		}}
	j := cjTestJanitor(cs, st, atc)
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"login:admin",
		"stats:node-b",
		"land:concourse-worker-1",
		"delete:concourse-worker-1",
		"prune:concourse-worker-1",
		"stats:node-b",
		"stats:node-a",
		"land:concourse-worker-0",
		"delete:concourse-worker-0",
		"prune:concourse-worker-0",
		"stats:node-a",
	}
	if fmt.Sprint(events) != fmt.Sprint(want) {
		t.Fatalf("events:\n%v\nwant:\n%v", events, want)
	}
	if patches.Load() != 0 {
		t.Fatalf("expected 0 pod patch calls (annotateBaseline removed), got %d", patches.Load())
	}
	for _, name := range []string{"concourse-worker-0", "concourse-worker-1"} {
		p := cjPod(t, cs, name)
		if p.UID != types.UID("uid-new-"+name) {
			t.Fatalf("pod %s not replaced: uid %s", name, p.UID)
		}
	}
}

// ATC login failure is fail-closed: aborts run with error/metric and
// performs zero pod deletions.
func TestConcourseJanitorNoFlyAborts(t *testing.T) {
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
	atc := &cjFakeATC{events: &events, loginErr: errors.New("atc down"),
		states: cjRunningStates("concourse-worker-0", "concourse-worker-99")}
	j := cjTestJanitor(cs, st, atc)
	before := testutil.QueueErrorCount(t, "concourse-workdir-janitor")
	if err := j.run(ctx); err == nil {
		t.Fatal("expected error when ATC login fails (fail-closed)")
	}
	if got := testutil.QueueErrorCount(t, "concourse-workdir-janitor") - before; got != 1 {
		t.Fatalf("expected 1 error metric on ATC login failure, got %v", got)
	}
	if got := cjPod(t, cs, "concourse-worker-0").UID; got != "uid-0" {
		t.Fatalf("pod deleted despite ATC login failure: uid %s", got)
	}
	want := []string{"login:admin"}
	if fmt.Sprint(events) != fmt.Sprint(want) {
		t.Fatalf("events %v, want %v", events, want)
	}
}

// Unreadable stats/summary fails CLOSED (skip, 0 deletes) and is
// metered exactly once on the queue error metric.
func TestConcourseJanitorStatsErrorFailClosed(t *testing.T) {
	var events []string
	cs := fake.NewSimpleClientset(
		cjWorkerSTS(1),
		cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
		cjReadySibling(),
		cjLocalUsers())
	cjReplaceOnDelete(cs, &events, true)
	st := &cjFakeStats{events: &events, calls: map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) {
			return 0, 0, 0, errors.New("kubelet down")
		}}
	j := cjTestJanitor(cs, st,
		&cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
	before := testutil.QueueErrorCount(t, "concourse-workdir-janitor")
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := cjPod(t, cs, "concourse-worker-0").UID; got != "uid-0" {
		t.Fatalf("stats error wiped pod instead of failing closed: uid %s", got)
	}
	for _, e := range events {
		if e == "delete:concourse-worker-0" {
			t.Fatalf("unexpected delete in events %v", events)
		}
	}
	if got := testutil.QueueErrorCount(t, "concourse-workdir-janitor") - before; got != 1 {
		t.Fatalf("fail-closed stats error metered %v times, want exactly 1", got)
	}
}

// Non-Prometheus stats (!fromProm) fail CLOSED even when a legacy
// baseline annotation is present — never falls back to nodefs - 32GiB.
func TestConcourseJanitorNonPromSkipsFailClosed(t *testing.T) {
	var events []string
	cs := fake.NewSimpleClientset(
		cjWorkerSTS(1),
		cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a",
			map[string]string{"passiontech.dev/baseline-nodefs-gib": "30"}),
		cjReadySibling(),
		cjLocalUsers())
	st := &cjFakeStats{events: &events, calls: map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) {
			return 180 * gib, 200 * gib, 10 * gib, nil
		}}
	j := cjTestJanitor(cs, st,
		&cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
	j.prom = nil
	before := testutil.QueueErrorCount(t, "concourse-workdir-janitor")
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := cjPod(t, cs, "concourse-worker-0").UID; got != "uid-0" {
		t.Fatalf("non-Prometheus stats triggered wipe: uid %s", got)
	}
	if got := testutil.QueueErrorCount(t, "concourse-workdir-janitor") - before; got != 1 {
		t.Fatalf("non-Prometheus skip metered %v times, want 1", got)
	}
}

// No replacement pod inside the uid-poll window aborts the run —
// bash `exit 1` ("new pod not created").
func TestConcourseJanitorNewPodNeverAppears(t *testing.T) {
	var events []string
	cs := fake.NewSimpleClientset(
		cjWorkerSTS(1),
		cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
		cjReadySibling(),
		cjLocalUsers())
	// Default tracker delete — object vanishes, nothing replaces it.
	st := &cjFakeStats{events: &events, calls: map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) {
			return 160 * gib, 200 * gib, 10 * gib, nil
		}}
	j := cjTestJanitor(cs, st,
		&cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
	if err := j.run(ctx); err == nil ||
		!strings.Contains(err.Error(), "new pod not created") {
		t.Fatalf("expected 'new pod not created' error, got %v", err)
	}
}

// A replacement that never goes Ready (init-rm still wiping past the
// window) is a run error too.
func TestConcourseJanitorReadyTimeout(t *testing.T) {
	var events []string
	cs := fake.NewSimpleClientset(
		cjWorkerSTS(1),
		cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
		cjReadySibling(),
		cjLocalUsers())
	cjReplaceOnDelete(cs, &events, false) // successor never Ready
	st := &cjFakeStats{events: &events, calls: map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) {
			return 160 * gib, 200 * gib, 10 * gib, nil
		}}
	j := cjTestJanitor(cs, st,
		&cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
	if err := j.run(ctx); err == nil || !strings.Contains(err.Error(), "not Ready") {
		t.Fatalf("expected a Ready-timeout error, got %v", err)
	}
}

// Steady-age (>= 2h) and per-pod wipe cooldown (>= 6h) prevent thrashing
// recently rebooted or recently wiped workers.
func TestConcourseJanitorSteadyAgeAndWipeCooldown(t *testing.T) {
	t.Run("skips Ready worker younger than 2h", func(t *testing.T) {
		var events []string
		base := time.Now()
		p := cjWorkerPod("concourse-worker-0", "uid-0", "node-a", true, nil)
		p.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-90 * time.Minute))
		cs := fake.NewSimpleClientset(cjWorkerSTS(1), p, cjReadySibling(), cjLocalUsers())
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(string, int) (int64, int64, int64, error) {
				return 180 * gib, 200 * gib, 10 * gib, nil
			}}
		j := cjTestJanitor(cs, st,
			&cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
		j.now = func() time.Time { return base }
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		if cjPod(t, cs, "concourse-worker-0").UID != "uid-0" {
			t.Fatal("worker younger than 2h steady age was wiped")
		}
	})

	t.Run("enforces 6h per-pod wipe cooldown", func(t *testing.T) {
		var events []string
		base := time.Now()
		p := cjWorkerPod("concourse-worker-0", "uid-0", "node-a", true, nil)
		p.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-3 * time.Hour))
		cs := fake.NewSimpleClientset(cjWorkerSTS(1), p, cjReadySibling(), cjLocalUsers())
		cjReplaceOnDelete(cs, &events, true)
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(string, int) (int64, int64, int64, error) {
				return 180 * gib, 200 * gib, 10 * gib, nil
			}}
		atc := &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")}
		j := cjTestJanitor(cs, st, atc)
		j.now = func() time.Time { return base }
		j.wipeCooldowns.Stamp("concourse-worker-0", base.Add(-5*time.Hour))

		// Inside 6h cooldown -> skipped.
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		if cjPod(t, cs, "concourse-worker-0").UID != "uid-0" {
			t.Fatal("worker inside 6h wipe cooldown was wiped")
		}

		// After cooldown expires -> wiped.
		base = base.Add(2 * time.Hour)
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		if cjPod(t, cs, "concourse-worker-0").UID == "uid-0" {
			t.Fatal("worker past 6h wipe cooldown was not wiped")
		}
	})
}

// Missing StatefulSet is a hard error — bash `exit 1`.
func TestConcourseJanitorMissingSTS(t *testing.T) {
	var events []string
	cs := fake.NewSimpleClientset(cjLocalUsers())
	j := cjTestJanitor(cs, &cjFakeStats{
		events: &events, calls: map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) { return 0, 0, 0, nil }},
		&cjFakeATC{events: &events, states: map[string]string{}})
	if err := j.run(ctx); err == nil {
		t.Fatal("expected error when sts concourse-worker is missing")
	}
}

// A young pod that is not yet Ready is skipped entirely — it is almost
// certainly inside init-rm from an earlier wipe; deleting it again
// would only reset rm -rf progress. The guard lifts at readyTimeout.
func TestConcourseJanitorSkipsYoungNotReadyPod(t *testing.T) {
	var events []string
	base := time.Now()
	p := cjWorkerPod("concourse-worker-0", "uid-0", "node-a", false, nil)
	p.CreationTimestamp = metav1.NewTime(base) // younger than readyTimeout
	cs := fake.NewSimpleClientset(cjWorkerSTS(1), p, cjLocalUsers(), cjReadySibling())
	st := &cjFakeStats{events: &events, calls: map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) {
			return 160 * gib, 200 * gib, 10 * gib, nil // 80% — would wipe
		}}
	j := cjTestJanitor(cs, st,
		&cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
	j.now = func() time.Time { return base.Add(10 * time.Millisecond) }
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := cjPod(t, cs, "concourse-worker-0").UID; got != "uid-0" {
		t.Fatalf("young not-Ready pod was replaced (uid %s)", got)
	}
	// The mid-init-rm guard precedes readStats: no stats read, no
	// land, no delete — login is the only side effect.
	want := []string{"login:admin"}
	if fmt.Sprint(events) != fmt.Sprint(want) {
		t.Fatalf("events %v, want %v", events, want)
	}
}

// The same pod past readyTimeout is wiped normally — the guard exists
// to protect init-rm progress, not to shelter a wedged pod.
func TestConcourseJanitorWipesOldNotReadyPod(t *testing.T) {
	var events []string
	p := cjWorkerPod("concourse-worker-0", "uid-0", "node-a", false, nil)
	p.CreationTimestamp = metav1.NewTime(time.Now().Add(-3 * time.Hour))
	cs := fake.NewSimpleClientset(cjWorkerSTS(1), p, cjLocalUsers(), cjReadySibling())
	cjReplaceOnDelete(cs, &events, true)
	st := &cjFakeStats{events: &events, calls: map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) {
			return 160 * gib, 200 * gib, 10 * gib, nil
		}}
	j := cjTestJanitor(cs, st,
		&cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e == "delete:concourse-worker-0" {
			return // wiped as expected
		}
	}
	t.Fatalf("old not-Ready pod was not wiped: %v", events)
}

type cjFakeProm struct {
	bcBytes int64
	bcOK    bool
	bcErr   error
	scBytes int64
	scOK    bool
	scErr   error
	trBytes int64
	trOK    bool
	trErr   error
}

func (f *cjFakeProm) BaggageclaimBytes(context.Context, string) (int64, bool, error) {
	return f.bcBytes, f.bcOK, f.bcErr
}

func (f *cjFakeProm) SharedCacheBytes(context.Context, string) (int64, bool, error) {
	return f.scBytes, f.scOK, f.scErr
}

func (f *cjFakeProm) TrashBytes(context.Context, string) (int64, bool, error) {
	return f.trBytes, f.trOK, f.trErr
}

// Wipe trigger matrix:
//   - nodefs 78% + baggageclaim 10GiB -> NO wipe (non-Concourse PVC pressure)
//   - nodefs 78% + baggageclaim 30GiB -> WIPE (pressure + >=25GiB reclaimable)
//   - nodefs 50% + baggageclaim 105GiB -> WIPE (unconditional >100GiB cap)
//   - nodefs 65% + baggageclaim 40GiB -> NO wipe (below raised 75% threshold)
func TestConcourseJanitorTriggerThresholdsAndPromPreference(t *testing.T) {
	cases := []struct {
		name     string
		nodeUsed int64
		nodeCap  int64
		annos    map[string]string
		prom     concourseMetricsReader
		wantWipe bool
	}{
		{
			name:     "nodefs 78pct with 10GiB baggageclaim keeps cache",
			nodeUsed: 156 * gib,
			nodeCap:  200 * gib,
			annos:    map[string]string{"passiontech.dev/baseline-nodefs-gib": "40"},
			prom:     &cjFakeProm{bcBytes: 10 * gib, bcOK: true},
			wantWipe: false,
		},
		{
			name:     "nodefs 78pct with 30GiB baggageclaim wipes",
			nodeUsed: 156 * gib,
			nodeCap:  200 * gib,
			prom:     &cjFakeProm{bcBytes: 30 * gib, bcOK: true},
			wantWipe: true,
		},
		{
			name:     "nodefs 50pct with 105GiB baggageclaim wipes unconditionally",
			nodeUsed: 100 * gib,
			nodeCap:  200 * gib,
			prom:     &cjFakeProm{bcBytes: 105 * gib, bcOK: true},
			wantWipe: true,
		},
		{
			name:     "nodefs 65pct with 40GiB baggageclaim keeps cache under 75pct threshold",
			nodeUsed: 130 * gib,
			nodeCap:  200 * gib,
			prom:     &cjFakeProm{bcBytes: 40 * gib, bcOK: true},
			wantWipe: false,
		},
		{
			name:     "promq error fails closed (no wipe even with legacy annotation)",
			nodeUsed: 156 * gib,
			nodeCap:  200 * gib,
			annos:    map[string]string{"passiontech.dev/baseline-nodefs-gib": "100"},
			prom:     &cjFakeProm{bcErr: errors.New("prom down")},
			wantWipe: false,
		},
		{
			name:     "promq empty sample fails closed (no wipe even with legacy annotation)",
			nodeUsed: 156 * gib,
			nodeCap:  200 * gib,
			annos:    map[string]string{"passiontech.dev/baseline-nodefs-gib": "100"},
			prom:     &cjFakeProm{bcOK: false},
			wantWipe: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			pod := cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", tc.annos)
			cs := fake.NewSimpleClientset(cjWorkerSTS(1), pod, cjReadySibling(), cjLocalUsers())
			if tc.wantWipe {
				cjReplaceOnDelete(cs, &events, true)
			}
			st := &cjFakeStats{events: &events, calls: map[string]int{},
				fn: func(_ string, call int) (int64, int64, int64, error) {
					if call == 1 {
						return tc.nodeUsed, tc.nodeCap, 10 * gib, nil
					}
					return 40 * gib, tc.nodeCap, 10 * gib, nil
				}}
			j := cjTestJanitor(cs, st, &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
			j.prom = tc.prom
			if err := j.run(ctx); err != nil {
				t.Fatal(err)
			}
			wiped := cjPod(t, cs, "concourse-worker-0").UID != "uid-0"
			if wiped != tc.wantWipe {
				t.Fatalf("wiped=%v, want %v (events=%v)", wiped, tc.wantWipe, events)
			}
		})
	}
}

// UID-suffixed worker names match exact podName or podName+"-" only
// (concourse-worker-1 must never match concourse-worker-10 or its UID suffix).
func TestConcourseJanitorUIDSuffixedWorkerMatching(t *testing.T) {
	t.Run("match helpers reject numeric prefix collisions", func(t *testing.T) {
		if atcWorkerMatchesPod("concourse-worker-10", "concourse-worker-1") {
			t.Fatal("concourse-worker-1 must not match concourse-worker-10")
		}
		if atcWorkerMatchesPod("concourse-worker-10-abc123", "concourse-worker-1") {
			t.Fatal("concourse-worker-1 must not match concourse-worker-10-abc123")
		}
		if !atcWorkerMatchesPod("concourse-worker-1-abc123", "concourse-worker-1") {
			t.Fatal("concourse-worker-1 must match concourse-worker-1-abc123")
		}
		if !atcWorkerMatchesPod("concourse-worker-1", "concourse-worker-1") {
			t.Fatal("concourse-worker-1 must match exact name")
		}
	})

	t.Run("wipe targets UID-suffixed worker and counts UID-suffixed running sibling", func(t *testing.T) {
		var events []string
		cs := fake.NewSimpleClientset(
			cjWorkerSTS(1),
			cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
			cjWorkerPod("concourse-worker-10", "uid-10", "node-b", true, nil),
			cjLocalUsers())
		cjReplaceOnDelete(cs, &events, true)
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(string, int) (int64, int64, int64, error) {
				return 160 * gib, 200 * gib, 10 * gib, nil
			}}
		atc := &cjFakeATC{
			events: &events,
			states: map[string]string{
				"concourse-worker-0-uid0abc":  "running",
				"concourse-worker-10-uid10xy": "running",
			},
		}
		j := cjTestJanitor(cs, st, atc)
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		want := []string{
			"login:admin",
			"stats:node-a",
			"land:concourse-worker-0-uid0abc",
			"delete:concourse-worker-0",
			"prune:concourse-worker-0-uid0abc",
			"stats:node-a",
		}
		if fmt.Sprint(events) != fmt.Sprint(want) {
			t.Fatalf("events:\n%v\nwant:\n%v", events, want)
		}
	})
}

func TestConcourseJanitorActiveTasksBlocksDelete(t *testing.T) {
	var events []string
	cs := fake.NewSimpleClientset(
		cjWorkerSTS(1),
		cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
		cjReadySibling(),
		cjLocalUsers())
	st := &cjFakeStats{events: &events, calls: map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) {
			return 160 * gib, 200 * gib, 10 * gib, nil
		}}
	atc := &cjFakeATC{
		events: &events,
		states: map[string]string{
			"concourse-worker-0":  "landed",
			"concourse-worker-99": "running",
		},
		tasks: map[string]int{
			"concourse-worker-0": 2, // still executing builds
		},
	}
	j := cjTestJanitor(cs, st, atc)
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	if cjPod(t, cs, "concourse-worker-0").UID != "uid-0" {
		t.Fatal("worker with active_tasks > 0 must not be deleted")
	}
}

func TestConcourseJanitorRefreshesWorkerPodsAfterEachWipe(t *testing.T) {
	t.Run("re-lists worker pods after each completed wipe cycle", func(t *testing.T) {
		var events []string
		cs := fake.NewSimpleClientset(
			cjWorkerSTS(3),
			cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
			cjSettledWorkerPod("concourse-worker-1", "uid-1", "node-b", nil),
			cjSettledWorkerPod("concourse-worker-2", "uid-2", "node-c", nil),
			cjLocalUsers())
		var podLists atomic.Int32
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			podLists.Add(1)
			return false, nil, nil
		})
		cjReplaceOnDelete(cs, &events, true)
		atcStates := cjRunningStates("concourse-worker-0", "concourse-worker-1", "concourse-worker-2")
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(node string, call int) (int64, int64, int64, error) {
				if call == 1 {
					return 160 * gib, 200 * gib, 10 * gib, nil
				}
				switch node {
				case "node-c":
					atcStates["concourse-worker-2"] = "running"
				case "node-b":
					atcStates["concourse-worker-1"] = "running"
				case "node-a":
					atcStates["concourse-worker-0"] = "running"
				}
				return 40 * gib, 200 * gib, 10 * gib, nil
			}}
		j := cjTestJanitor(cs, st, &cjFakeATC{events: &events, states: atcStates})
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		// 1 pre-wipe + 1 post-drain list per wiped worker across 3 wiped workers = 6 (H22).
		if got := podLists.Load(); got != 6 {
			t.Fatalf("worker pod LIST count across 3 wiped workers = %d, want 6", got)
		}
	})

	t.Run("sees sibling turn unready after first wipe and skips last ready worker", func(t *testing.T) {
		var events []string
		cs := fake.NewSimpleClientset(
			cjWorkerSTS(2),
			cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
			cjSettledWorkerPod("concourse-worker-1", "uid-1", "node-b", nil),
			cjLocalUsers())
		cjReplaceOnDelete(cs, &events, true)
		var deletes atomic.Int32
		cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		var lists atomic.Int32
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			// Call 1: pre-worker-1, Call 2: post-drain worker-1, Call 3: pre-worker-0.
			if lists.Add(1) == 3 {
				// Simulate worker-1 becoming unready right after its wipe finished:
				// the refreshed snapshot on worker-0's turn must see 0 Ready siblings.
				if p1, err := cs.Tracker().Get(cjPodsGVR, cjNamespace, "concourse-worker-1"); err == nil {
					cp := p1.(*corev1.Pod).DeepCopy()
					cp.Status.Conditions = nil
					_ = cs.Tracker().Update(cjPodsGVR, cp, cjNamespace)
				}
			}
			return false, nil, nil
		})
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(_ string, call int) (int64, int64, int64, error) {
				if call == 1 {
					return 160 * gib, 200 * gib, 10 * gib, nil
				}
				return 40 * gib, 200 * gib, 10 * gib, nil
			}}
		j := cjTestJanitor(cs, st, &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-1")})
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		if deletes.Load() != 1 {
			t.Fatalf("expected only worker-1 deleted before refreshed snapshot saw worker-1 unready, got deletes=%d", deletes.Load())
		}
	})
}

func TestConcourseJanitorSelfHealDisabledRespected(t *testing.T) {
	t.Run("passiontech.dev/self-heal disabled blocks deletePod without waiting", func(t *testing.T) {
		var events []string
		p := cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil)
		p.Annotations = map[string]string{kube.AnnoSelfHeal: "disabled"}

		cs := fake.NewSimpleClientset(
			cjWorkerSTS(1),
			p,
			cjReadySibling(),
			cjLocalUsers())
		var mutations atomic.Int32
		for _, verb := range []string{"patch", "delete"} {
			cs.PrependReactor(verb, "pods", func(ktesting.Action) (bool, runtime.Object, error) {
				mutations.Add(1)
				return false, nil, nil
			})
		}
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(_ string, _ int) (int64, int64, int64, error) {
				return 160 * gib, 200 * gib, 10 * gib, nil
			}}
		atc := &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")}
		j := cjTestJanitor(cs, st, atc)
		if err := j.run(ctx); err != nil {
			t.Fatalf("j.run with self-heal=disabled: %v", err)
		}
		if mutations.Load() != 0 {
			t.Fatalf("expected 0 patch/delete mutations with self-heal=disabled, got %d", mutations.Load())
		}
		got := cjPod(t, cs, "concourse-worker-0")
		if got.UID != "uid-0" {
			t.Fatalf("worker pod replaced despite self-heal=disabled: %s", got.UID)
		}
		// Ensure land-worker was skipped too when self-heal=disabled.
		for _, ev := range events {
			if strings.HasPrefix(ev, "land:") {
				t.Fatalf("landWorker called despite self-heal=disabled: %v", events)
			}
		}
	})
}

func TestConcourseJanitorBug10GateBeforeDrainAndLandedSiblings(t *testing.T) {
	t.Run("skips landWorker when heal budget exhausted before drain", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		var events []string
		cs := fake.NewSimpleClientset(
			cjWorkerSTS(1),
			cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
			cjReadySibling(),
			cjLocalUsers())
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(string, int) (int64, int64, int64, error) {
				return 160 * gib, 200 * gib, 10 * gib, nil
			}}
		atc := &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")}
		j := cjTestJanitor(cs, st, atc)

		// Exhaust the 1-token fleet budget before running the janitor.
		if proceed, unver := heal.Gate(ctx, logr.Discard(), j.maintenance, cs, j.dyn, "other/item", time.Now()); !proceed || unver {
			t.Fatalf("pre-exhaust budget gate = (%v,%v), want (true,false)", proceed, unver)
		}

		if err := j.run(ctx); err != nil {
			t.Fatalf("j.run with exhausted budget: %v", err)
		}
		for _, ev := range events {
			if strings.HasPrefix(ev, "land:") {
				t.Fatalf("landWorker called despite exhausted budget: %v", events)
			}
		}
		if got := cjPod(t, cs, "concourse-worker-0"); got.UID != "uid-0" {
			t.Fatalf("worker pod replaced despite exhausted budget: %s", got.UID)
		}
	})

	t.Run("refunds heal budget grant if aborted after drain before delete", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		var events []string
		cs := fake.NewSimpleClientset(
			cjWorkerSTS(1),
			cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
			cjReadySibling(),
			cjLocalUsers())
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(string, int) (int64, int64, int64, error) {
				return 160 * gib, 200 * gib, 10 * gib, nil
			}}
		atc := &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")}
		// When drain polls fire, drop the sibling's Ready condition so the
		// post-drain sibling capacity check aborts delete cleanly.
		pollATC := &drainPollFakeATC{
			cjFakeATC: atc,
			onWorkers: func(call int) ([]workerRef, error) {
				if call == 1 {
					return []workerRef{
						{Name: "concourse-worker-0", State: "running"},
						{Name: "concourse-worker-99", State: "running"},
					}, nil
				}
				if p1, err := cs.Tracker().Get(cjPodsGVR, cjNamespace, cjReadySibling().Name); err == nil {
					cp := p1.(*corev1.Pod).DeepCopy()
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
			t.Fatalf("j.run mid-drain abort: %v", err)
		}
		if got := cjPod(t, cs, "concourse-worker-0"); got.UID != "uid-0" {
			t.Fatalf("worker pod deleted despite sibling becoming unready mid-drain: %s", got.UID)
		}
		// Grant was refunded on abort so subsequent Gate calls can still proceed.
		if proceed, unver := heal.Gate(ctx, logr.Discard(), j.maintenance, cs, j.dyn, "other/after-abort", time.Now()); !proceed || unver {
			t.Fatalf("grant was not refunded after mid-drain abort (proceed=%v unver=%v)", proceed, unver)
		}
	})

	t.Run("excludes ATC landed sibling and aborts when flyOK is false", func(t *testing.T) {
		var events []string
		sib := cjReadySibling()
		cs := fake.NewSimpleClientset(
			cjWorkerSTS(1),
			cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil),
			sib,
			cjLocalUsers())
		cjReplaceOnDelete(cs, &events, true)
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(_ string, call int) (int64, int64, int64, error) {
				if call == 1 {
					return 160 * gib, 200 * gib, 10 * gib, nil
				}
				return 40 * gib, 200 * gib, 10 * gib, nil
			}}
		atc := &cjFakeATC{
			events: &events,
			states: map[string]string{
				"concourse-worker-0": "running",
				sib.Name:             "landed",
			},
		}
		j := cjTestJanitor(cs, st, atc)
		if err := j.run(ctx); err != nil {
			t.Fatalf("j.run with landed sibling: %v", err)
		}
		if got := cjPod(t, cs, "concourse-worker-0"); got.UID != "uid-0" {
			t.Fatalf("worker-0 deleted when only sibling is ATC landed: %s", got.UID)
		}

		// When ATC login fails (flyOK == false), run aborts fail-closed (0 deletes).
		atc.loginErr = errors.New("atc unreachable")
		if err := j.run(ctx); err == nil {
			t.Fatal("expected error when ATC login fails")
		}
		if got := cjPod(t, cs, "concourse-worker-0"); got.UID != "uid-0" {
			t.Fatal("worker-0 deleted despite flyOK=false")
		}
	})

	t.Run("readyWorkerSiblings requires running ATC state (rejects empty/unregistered)", func(t *testing.T) {
		sib := cjReadySibling()
		sibPods := []corev1.Pod{
			*cjSettledWorkerPod("concourse-worker-0", "u0", "n0", nil),
			*sib,
		}
		for _, tc := range []struct {
			state string
			want  int
		}{
			{"", 0},
			{"running", 1},
			{"stalled", 0},
			{"landing", 0},
			{"retiring", 0},
			{"retired", 0},
			{"landed", 0},
		} {
			got := readyWorkerSiblings(sibPods, "concourse-worker-0", map[string]string{sib.Name: tc.state})
			if got != tc.want {
				t.Fatalf("readyWorkerSiblings(state=%q) = %d, want %d", tc.state, got, tc.want)
			}
		}
		if got := readyWorkerSiblings(sibPods, "concourse-worker-0", map[string]string{}); got != 0 {
			t.Fatalf("readyWorkerSiblings(missing sibling) = %d, want 0", got)
		}
		if got := readyWorkerSiblings(sibPods, "concourse-worker-0", nil); got != 1 {
			t.Fatalf("readyWorkerSiblings(atcStates=nil) = %d, want 1", got)
		}
	})
}

// Lowered default cap (65 GiB), env override, and shared_cache isolation:
// - 70 GiB baggageclaim wipes under default 65 GiB cap (at low nodefs 50%)
// - 70 GiB baggageclaim keeps under maxWorkdirGiB=80 override
// - 80 GiB shared_cache + 10 GiB baggageclaim NEVER wipes pod, yet logs WARN (>85 GiB combined)
func TestConcourseJanitor65GiBCapAndSharedCacheIsolation(t *testing.T) {
	t.Run("70GiB baggageclaim wipes under default 65GiB cap", func(t *testing.T) {
		var events []string
		pod := cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil)
		cs := fake.NewSimpleClientset(cjWorkerSTS(1), pod, cjReadySibling(), cjLocalUsers())
		cjReplaceOnDelete(cs, &events, true)
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(_ string, call int) (int64, int64, int64, error) {
				return 100 * gib, 200 * gib, 10 * gib, nil // 50% nodefs
			}}
		j := cjTestJanitor(cs, st, &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
		j.prom = &cjFakeProm{bcBytes: 70 * gib, bcOK: true}
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		if cjPod(t, cs, "concourse-worker-0").UID == "uid-0" {
			t.Fatal("70GiB baggageclaim was not wiped under default 65GiB cap")
		}
	})

	t.Run("CONCOURSE_JANITOR_MAX_WORKDIR_GIB override keeps 70GiB", func(t *testing.T) {
		t.Setenv(cjMaxWorkdirGiBEnv, "80")
		sc := loadCJSetupConfig()
		if sc.maxWorkdirGiB != 80 {
			t.Fatalf("loadCJSetupConfig maxWorkdirGiB=%d, want 80", sc.maxWorkdirGiB)
		}

		var events []string
		pod := cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil)
		cs := fake.NewSimpleClientset(cjWorkerSTS(1), pod, cjReadySibling(), cjLocalUsers())
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(string, int) (int64, int64, int64, error) {
				return 100 * gib, 200 * gib, 10 * gib, nil
			}}
		j := cjTestJanitor(cs, st, &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
		j.cfg.maxWorkdirGiB = sc.maxWorkdirGiB
		j.prom = &cjFakeProm{bcBytes: 70 * gib, bcOK: true}
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		if cjPod(t, cs, "concourse-worker-0").UID != "uid-0" {
			t.Fatal("70GiB baggageclaim was wiped despite 80GiB override")
		}
	})

	t.Run("invalid env falls back to default 65GiB", func(t *testing.T) {
		for _, bad := range []string{"0", "-5", "not-a-number"} {
			t.Setenv(cjMaxWorkdirGiBEnv, bad)
			if got := loadCJSetupConfig().maxWorkdirGiB; got != 65 {
				t.Fatalf("env=%q maxWorkdirGiB=%d, want 65", bad, got)
			}
		}
	})

	t.Run("high shared_cache never triggers pod delete and logs combined >85GiB warning", func(t *testing.T) {
		var events []string
		pod := cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil)
		cs := fake.NewSimpleClientset(cjWorkerSTS(1), pod, cjReadySibling(), cjLocalUsers())
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(string, int) (int64, int64, int64, error) {
				return 100 * gib, 200 * gib, 10 * gib, nil // 50% nodefs
			}}
		j := cjTestJanitor(cs, st, &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
		j.prom = &cjFakeProm{
			bcBytes: 10 * gib, bcOK: true,
			scBytes: 80 * gib, scOK: true, // combined = 90GiB > 85GiB
		}

		var logs []string
		log := logr.New(&cjSliceSink{lines: &logs})
		runCtx := logr.NewContext(ctx, log)
		if err := j.run(runCtx); err != nil {
			t.Fatal(err)
		}
		if cjPod(t, cs, "concourse-worker-0").UID != "uid-0" {
			t.Fatal("pod must NEVER be deleted due to high shared_cache_bytes")
		}
		joined := strings.Join(logs, "\n")
		if !strings.Contains(joined, "WARN: total concourse workdir (shared+baggageclaim) exceeds 85GiB") {
			t.Fatalf("expected combined >85GiB warning log, got:\n%s", joined)
		}
	})

	t.Run("CONCOURSE_JANITOR_MIN_NODEFS_PCT override and bounds", func(t *testing.T) {
		for _, bad := range []string{"0", "-1", "100", "150", "bogus"} {
			t.Setenv(cjMinNodefsPctEnv, bad)
			if got := loadCJSetupConfig().minNodefsPct; got != 75 {
				t.Fatalf("env=%q minNodefsPct=%d, want 75", bad, got)
			}
		}

		t.Setenv(cjMinNodefsPctEnv, "85")
		sc := loadCJSetupConfig()
		if sc.minNodefsPct != 85 {
			t.Fatalf("loadCJSetupConfig minNodefsPct=%d, want 85", sc.minNodefsPct)
		}

		var events []string
		pod := cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil)
		cs := fake.NewSimpleClientset(cjWorkerSTS(1), pod, cjReadySibling(), cjLocalUsers())
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(string, int) (int64, int64, int64, error) {
				return 160 * gib, 200 * gib, 10 * gib, nil // 80% nodefs (< 85% override)
			}}
		j := cjTestJanitor(cs, st, &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
		j.cfg.minNodefsPct = sc.minNodefsPct
		j.prom = &cjFakeProm{bcBytes: 30 * gib, bcOK: true}
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		if cjPod(t, cs, "concourse-worker-0").UID != "uid-0" {
			t.Fatal("80% nodefs was wiped despite MIN_NODEFS_PCT=85 override")
		}
	})

	t.Run("CONCOURSE_JANITOR_MIN_RECLAIMABLE_GIB override and bounds", func(t *testing.T) {
		for _, bad := range []string{"0", "-5", "bogus"} {
			t.Setenv(cjMinReclaimableGiBEnv, bad)
			if got := loadCJSetupConfig().minReclaimableGiB; got != 25 {
				t.Fatalf("env=%q minReclaimableGiB=%d, want 25", bad, got)
			}
		}

		t.Setenv(cjMinReclaimableGiBEnv, "40")
		sc := loadCJSetupConfig()
		if sc.minReclaimableGiB != 40 {
			t.Fatalf("loadCJSetupConfig minReclaimableGiB=%d, want 40", sc.minReclaimableGiB)
		}

		var events []string
		pod := cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil)
		cs := fake.NewSimpleClientset(cjWorkerSTS(1), pod, cjReadySibling(), cjLocalUsers())
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(string, int) (int64, int64, int64, error) {
				return 160 * gib, 200 * gib, 10 * gib, nil // 80% nodefs (>= 75% default)
			}}
		j := cjTestJanitor(cs, st, &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
		j.cfg.minReclaimableGiB = sc.minReclaimableGiB
		j.prom = &cjFakeProm{bcBytes: 30 * gib, bcOK: true} // < 40GiB override
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		if cjPod(t, cs, "concourse-worker-0").UID != "uid-0" {
			t.Fatal("30GiB baggageclaim under 80% nodefs was wiped despite MIN_RECLAIMABLE_GIB=40")
		}
	})

	t.Run("CONCOURSE_JANITOR_COMBINED_WARN_GIB override and bounds", func(t *testing.T) {
		for _, bad := range []string{"0", "-2", "bogus"} {
			t.Setenv(cjCombinedWarnGiBEnv, bad)
			if got := loadCJSetupConfig().combinedWarnGiB; got != 85 {
				t.Fatalf("env=%q combinedWarnGiB=%d, want 85", bad, got)
			}
		}

		t.Setenv(cjCombinedWarnGiBEnv, "100")
		sc := loadCJSetupConfig()
		if sc.combinedWarnGiB != 100 {
			t.Fatalf("loadCJSetupConfig combinedWarnGiB=%d, want 100", sc.combinedWarnGiB)
		}

		var events []string
		pod := cjSettledWorkerPod("concourse-worker-0", "uid-0", "node-a", nil)
		cs := fake.NewSimpleClientset(cjWorkerSTS(1), pod, cjReadySibling(), cjLocalUsers())
		st := &cjFakeStats{events: &events, calls: map[string]int{},
			fn: func(string, int) (int64, int64, int64, error) {
				return 100 * gib, 200 * gib, 10 * gib, nil // 50% nodefs
			}}
		j := cjTestJanitor(cs, st, &cjFakeATC{events: &events, states: cjRunningStates("concourse-worker-0", "concourse-worker-99")})
		j.cfg.combinedWarnGiB = sc.combinedWarnGiB
		j.prom = &cjFakeProm{
			bcBytes: 10 * gib, bcOK: true,
			scBytes: 80 * gib, scOK: true, // combined 90GiB <= 100GiB override
		}

		var logs []string
		logCtx := logr.NewContext(ctx, logr.New(&cjSliceSink{lines: &logs}))
		if err := j.run(logCtx); err != nil {
			t.Fatal(err)
		}
		joined := strings.Join(logs, "\n")
		if strings.Contains(joined, "WARN: total concourse workdir") {
			t.Fatalf("unexpected combined warning under 100GiB override:\n%s", joined)
		}
	})
}

type cjSliceSink struct {
	lines *[]string
}

func (s *cjSliceSink) Init(logr.RuntimeInfo)            {}
func (s *cjSliceSink) Enabled(int) bool                 { return true }
func (s *cjSliceSink) Info(_ int, msg string, _ ...any) { *s.lines = append(*s.lines, msg) }
func (s *cjSliceSink) Error(_ error, msg string, _ ...any) {
	*s.lines = append(*s.lines, msg)
}
func (s *cjSliceSink) WithValues(...any) logr.LogSink { return s }
func (s *cjSliceSink) WithName(string) logr.LogSink   { return s }

func TestConcourseJanitorPostDrainUIDMismatchSkipsAndRefunds(t *testing.T) {
	now := time.Now()
	pol := heal.NewPolicy()
	pol.ConfigureBudget(1, time.Hour)

	var events []string
	oldPod := cjSettledWorkerPod("concourse-worker-0", "uid-old", "node-a", nil)
	cs := fake.NewSimpleClientset(cjWorkerSTS(1), oldPod, cjReadySibling(), cjLocalUsers())

	var deleted bool
	cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		deleted = true
		return false, nil, nil
	})

	swapped := false
	atc := &cjFakeATC{
		events: &events,
		states: cjRunningStates("concourse-worker-0", "concourse-worker-99"),
	}
	pollATC := &drainPollFakeATC{
		cjFakeATC: atc,
		onWorkers: func(call int) ([]workerRef, error) {
			if !swapped {
				swapped = true
				// Simulate external pod replacement mid-drain: same name, new UID.
				if err := cs.Tracker().Delete(cjPodsGVR, cjNamespace, "concourse-worker-0"); err != nil {
					return nil, err
				}
				rep := cjSettledWorkerPod("concourse-worker-0", "uid-replaced", "node-a", nil)
				if err := cs.Tracker().Add(rep); err != nil {
					return nil, err
				}
			}
			return []workerRef{
				{Name: "concourse-worker-0", State: "landed", ActiveTasks: 0},
				{Name: "concourse-worker-99", State: "running"},
			}, nil
		},
	}
	st := &cjFakeStats{
		events: &events,
		calls:  map[string]int{},
		fn: func(string, int) (int64, int64, int64, error) {
			return 160 * gib, 200 * gib, 10 * gib, nil // 80% -> trigger wipe
		},
	}
	j := cjTestJanitor(cs, st, pollATC)
	j.now = func() time.Time { return now }

	pCtx := heal.WithPolicy(ctx, pol)
	replaced, err := j.processPod(pCtx, "concourse-worker-0", true, logr.Discard())
	if err != nil {
		t.Fatalf("processPod error = %v, want nil", err)
	}
	if replaced {
		t.Fatal("expected replaced=false when pod UID changed during drain")
	}
	if deleted {
		t.Fatal("replacement pod was deleted despite UID mismatch")
	}
	if got := cjPod(t, cs, "concourse-worker-0").UID; got != "uid-replaced" {
		t.Fatalf("replacement pod UID = %q, want uid-replaced", got)
	}
	// Budget grant (limit=1) must be refunded when delete is skipped.
	if ok, _ := heal.Allowed(pCtx, logr.Discard(), heal.GateOpts{
		Policy: pol, CS: cs, Dyn: j.dyn, Key: "verify-refund", Now: now,
	}); !ok {
		t.Fatal("budget grant was not refunded on post-drain UID mismatch")
	}
}
