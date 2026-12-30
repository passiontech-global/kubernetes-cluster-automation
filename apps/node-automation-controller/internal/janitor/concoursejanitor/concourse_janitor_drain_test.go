package concoursejanitor

import (
	"context"
	"errors"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

// An ATC error during drain polling is NOT "worker gone" — the poll
// keeps waiting (until drainTimeout) so a transient blip cannot cut
// in-flight builds early. Under fail-closed drain semantics, if the
// drain times out without confirming landed+active_tasks==0, the pod
// is NOT deleted.
func TestConcourseJanitorDrainKeepsPollingOnATCError(t *testing.T) {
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
	atc := &cjFakeATC{
		events: &events,
		states: cjRunningStates("concourse-worker-0", "concourse-worker-99"),
	}
	pollATC := &drainPollFakeATC{
		cjFakeATC: atc,
		onWorkers: func(call int) ([]workerRef, error) {
			// Call 1: quorum list (via workerStates), call 2: pre-land workers list,
			// calls 3+: transient ATC 502 during drain polling.
			if call <= 1 {
				return []workerRef{
					{Name: "concourse-worker-0", State: "running"},
					{Name: "concourse-worker-99", State: "running"},
				}, nil
			}
			return nil, errors.New("atc 502")
		},
	}
	j := cjTestJanitor(cs, st, pollATC)
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	if pollATC.workerCalls < 3 {
		t.Fatalf("drain did not keep polling on ATC error: calls=%d", pollATC.workerCalls)
	}
	for _, e := range events {
		if e == "delete:concourse-worker-0" {
			t.Fatalf("pod deleted despite unconfirmed drain: %v", events)
		}
	}
}

type drainPollFakeATC struct {
	*cjFakeATC
	workerCalls int
	onWorkers   func(call int) ([]workerRef, error)
}

func (d *drainPollFakeATC) workers(ctx context.Context) ([]workerRef, error) {
	d.workerCalls++
	if d.onWorkers != nil {
		return d.onWorkers(d.workerCalls)
	}
	return d.cjFakeATC.workers(ctx)
}

// land-worker failure aborts delete (fail-closed) immediately without
// waiting for drainTimeout or deleting an undrained worker.
func TestConcourseJanitorLandFailAbortsDelete(t *testing.T) {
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
	atc := &cjFakeATC{events: &events, landErr: errors.New("atc 503"),
		states: cjRunningStates("concourse-worker-0", "concourse-worker-99")}
	j := cjTestJanitor(cs, st, atc)
	j.cfg.drainTimeout = 5 * time.Second
	start := time.Now()
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("land-worker failure waited %s instead of aborting immediately", elapsed)
	}
	for _, e := range events {
		if e == "delete:concourse-worker-0" {
			t.Fatalf("pod deleted despite land-worker failure: %v", events)
		}
	}
}

// The ATC de-registers a dead worker asynchronously — a state that
// still reads "running" right after pod delete flips a few polls
// later, and the bounded poll must catch it before deciding (no
// prune while "running", prune once it settles).
func TestConcourseJanitorPruneWaitsForStateSettle(t *testing.T) {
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
	atc := &cjFakeATC{
		events: &events,
		states: cjRunningStates("concourse-worker-0", "concourse-worker-99"),
	}
	pollATC := &drainPollFakeATC{
		cjFakeATC: atc,
		onWorkers: func(call int) ([]workerRef, error) {
			// Call 1: pre-land, Call 2: drain poll (landed, 0 tasks),
			// Calls 3-4: post-delete prune lag ("running"), Call 5+: "landed".
			if call == 1 {
				return []workerRef{
					{Name: "concourse-worker-0", State: "running"},
					{Name: "concourse-worker-99", State: "running"},
				}, nil
			}
			if call == 2 {
				return []workerRef{
					{Name: "concourse-worker-0", State: "landed", ActiveTasks: 0},
					{Name: "concourse-worker-99", State: "running"},
				}, nil
			}
			if call <= 4 {
				return []workerRef{
					{Name: "concourse-worker-0", State: "running"},
					{Name: "concourse-worker-99", State: "running"},
				}, nil
			}
			return []workerRef{
				{Name: "concourse-worker-0", State: "landed"},
				{Name: "concourse-worker-99", State: "running"},
			}, nil
		},
	}
	j := cjTestJanitor(cs, st, pollATC)
	j.cfg.pruneStateWait = 50 * time.Millisecond
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	pruned := false
	for _, e := range events {
		if e == "prune:concourse-worker-0" {
			pruned = true
		}
	}
	if !pruned {
		t.Fatalf("worker record lagged but prune never ran: %v", events)
	}
	if pollATC.workerCalls < 5 {
		t.Fatalf("expected the prune poll to retry past the lag, got %d workers calls", pollATC.workerCalls)
	}
}

// deletePod passes the re-fetched UID as a delete precondition — a
// pod that churned to a different UID between re-get and delete must
// conflict rather than be removed unvetted.
func TestConcourseJanitorDeletePodUIDPrecondition(t *testing.T) {
	pod := cjWorkerPod("concourse-worker-0", "uid-0", "node-a", true, nil)
	cs := fake.NewSimpleClientset(pod)
	var gotUID *types.UID
	cs.PrependReactor("delete", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			opts := a.(ktesting.DeleteAction).GetDeleteOptions()
			if opts.Preconditions != nil {
				gotUID = opts.Preconditions.UID
			}
			return false, nil, nil // fall through to the tracker
		})
	j := cjTestJanitor(cs, nil, nil)
	deleted, err := j.deletePod(ctx, pod)
	if err != nil || !deleted {
		t.Fatalf("deletePod = (%v, %v), want (true, nil)", deleted, err)
	}
	if gotUID == nil || *gotUID != "uid-0" {
		t.Fatalf("delete missing the UID precondition: %v", gotUID)
	}
}
