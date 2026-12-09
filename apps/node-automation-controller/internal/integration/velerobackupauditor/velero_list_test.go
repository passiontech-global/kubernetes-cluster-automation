// velero_list_test.go — the shared paged dynamic read: kube.ListEach
// must visit EVERY PAGE in the callback (no whole-list accumulation),
// a 410 Gone restart re-walks from a fresh first page, and a fetch
// failure must surface as an error (the callers' CRD-absent path).
package velerobackupauditor

import (
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	kfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestVeleroListEachVisitsEveryPage(t *testing.T) {
	dyn := newDynFake()
	calls := 0
	dyn.PrependReactor("list", "schedules",
		func(ktesting.Action) (bool, runtime.Object, error) {
			calls++
			list := &unstructured.UnstructuredList{}
			switch calls {
			case 1:
				list.Items = []unstructured.Unstructured{
					*veleroSchedule("velero", "page-one", false, 0)}
				list.SetContinue("next-page")
			case 2:
				list.Items = []unstructured.Unstructured{
					*veleroSchedule("velero", "page-two", false, 0)}
			default:
				t.Fatalf("unexpected list call #%d — pagination did not stop", calls)
			}
			return true, list, nil
		})
	a := newVeleroAuditor(dyn, time.Now())

	// The callback sees each page as it lands; nothing outside it
	// retains the page bodies.
	var visited []string
	pages := 0
	err := a.veleroListEach(ctx, veleroScheduleGVR, nil,
		func(page []unstructured.Unstructured) error {
			pages++
			for i := range page {
				visited = append(visited, page[i].GetName())
			}
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("list calls = %d, want 2 (one per page)", calls)
	}
	if pages != 2 {
		t.Fatalf("callback pages = %d, want 2", pages)
	}
	if len(visited) != 2 || visited[0] != "page-one" || visited[1] != "page-two" {
		t.Fatalf("page order lost: %q", visited)
	}
}

func TestVeleroListEachResourceExpiredRestartsOnce(t *testing.T) {
	dyn := newDynFake()
	calls := 0
	dyn.PrependReactor("list", "schedules",
		func(ktesting.Action) (bool, runtime.Object, error) {
			calls++
			list := &unstructured.UnstructuredList{
				Items: []unstructured.Unstructured{
					*veleroSchedule("velero", "page-one", false, 0)},
			}
			switch calls {
			case 1:
				list.SetContinue("next-page")
			case 2:
				// The continue token's RV was compacted mid-walk.
				return true, nil, apierrors.NewResourceExpired("token gone")
			}
			return true, list, nil
		})
	a := newVeleroAuditor(dyn, time.Now())

	visits := 0
	if err := a.veleroListEach(ctx, veleroScheduleGVR, nil,
		func([]unstructured.Unstructured) error {
			visits++
			return nil
		}); err != nil {
		t.Fatal(err)
	}
	if calls != 3 || visits != 2 {
		t.Fatalf("calls = %d, visits = %d, want 3/2 (one-shot restart)", calls, visits)
	}
}

func TestVeleroListFetchError(t *testing.T) {
	dyn := newDynFake()
	dyn.PrependReactor("list", "schedules",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	a := newVeleroAuditor(dyn, time.Now())

	called := false
	err := a.veleroListEach(ctx, veleroScheduleGVR, nil,
		func([]unstructured.Unstructured) error {
			called = true
			return nil
		})
	if err == nil {
		t.Fatal("fetch error swallowed")
	}
	if called {
		t.Fatal("callback ran on a failed list")
	}
}

func TestVeleroListEach410ResetPreventsDuplicateAccumulation(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	t.Run("collectBackups resets stuck slice on 410 retry", func(t *testing.T) {
		dyn := newDynFake()
		var calls int
		dyn.PrependReactor("list", "backups", func(ktesting.Action) (bool, runtime.Object, error) {
			calls++
			b := veleroBackup("velero", "b-stuck", "sched-1", "InProgress", 7*time.Hour, 1, 2, 0, 0)
			list := &unstructured.UnstructuredList{Items: []unstructured.Unstructured{*b}}
			switch calls {
			case 1:
				list.SetContinue("next")
			case 2:
				return true, nil, apierrors.NewResourceExpired("410 gone")
			}
			return true, list, nil
		})
		a := newVeleroAuditor(dyn, now)
		_, _, stuck, err := a.collectBackups(ctx)
		if err != nil {
			t.Fatalf("collectBackups: %v", err)
		}
		if calls != 3 || len(stuck) != 1 {
			t.Fatalf("calls=%d len(stuck)=%d, want 3 / 1 (no duplicate on 410 retry)", calls, len(stuck))
		}
	})

	t.Run("auditSchedules resets veleroCoverages and count on 410 retry", func(t *testing.T) {
		dyn := newDynFake()
		var calls int
		dyn.PrependReactor("list", "schedules", func(ktesting.Action) (bool, runtime.Object, error) {
			calls++
			s := veleroSchedule("velero", "daily", false, 48*time.Hour)
			list := &unstructured.UnstructuredList{Items: []unstructured.Unstructured{*s}}
			switch calls {
			case 1:
				list.SetContinue("next")
			case 2:
				return true, nil, apierrors.NewResourceExpired("410 gone")
			}
			return true, list, nil
		})
		a := newVeleroAuditor(dyn, now)
		b := veleroBackup("velero", "b-ok", "daily", "Completed", time.Hour, 10, 10, 0, 0)
		present, count, err := a.auditSchedules(ctx, map[string]*unstructured.Unstructured{"velero/daily": b}, nil, nil, logr.Discard())
		if err != nil || !present {
			t.Fatalf("auditSchedules = (present=%v, count=%d, err=%v)", present, count, err)
		}
		if count != 1 || len(a.veleroCoverages) != 1 {
			t.Fatalf("count=%d coverages=%d, want 1/1 (no duplicate on 410 retry)", count, len(a.veleroCoverages))
		}
	})

	t.Run("auditRestores resets seenStuckRestore and earliestStart on 410 retry", func(t *testing.T) {
		dyn := newDynFake()
		var calls int
		dyn.PrependReactor("list", "restores", func(ktesting.Action) (bool, runtime.Object, error) {
			calls++
			switch calls {
			case 1:
				rOld := veleroRestore("velero", "r-old", "InProgress", now.Add(-10*time.Hour), now.Add(-10*time.Hour))
				list := &unstructured.UnstructuredList{Items: []unstructured.Unstructured{*rOld}}
				list.SetContinue("next")
				return true, list, nil
			case 2:
				return true, nil, apierrors.NewResourceExpired("410 gone")
			default:
				rNew := veleroRestore("velero", "r-new", "InProgress", now.Add(-7*time.Hour), now.Add(-7*time.Hour))
				return true, &unstructured.UnstructuredList{Items: []unstructured.Unstructured{*rNew}}, nil
			}
		})
		// Pod started -8h ago: wedged relative to r-old (-10h) ONLY if earliestStart wasn't reset,
		// NOT wedged relative to r-new (-7h) since podStart (-8h) is before -7h? Wait:
		// veleroServerPodWedged returns !podStart.After(earliestStuckStart), i.e., podStart <= earliestStart.
		// So pod started -8h ago IS <= -7h (would bounce on r-new) whereas pod started -8h IS > -10h (not <= -10h)!
		// Conversely, a pod started -8h ago when call 1 has -7h and call 3 has -10h?
		// Wait: if call 1 has r-old at -10h and call 3 has r-new at -7h:
		// - Without reset: earliestStart stays min(-10h, -7h) = -10h -> pod started -8h ago has podStart (-8h) > -10h -> NOT bounced.
		// - With reset: earliestStart resets to -7h -> pod started -8h ago has podStart (-8h) <= -7h -> BOUNCED!
		srv := veleroServerPod("velero", "velero-8h", now.Add(-8*time.Hour), true, true)
		cs := kfake.NewSimpleClientset(srv)
		testutil.EmulateEviction(cs)
		a := newVeleroAuditor(dyn, now)
		a.cs = cs
		a.queue = "velero-backup-auditor"
		if err := a.auditRestores(ctx); err != nil {
			t.Fatalf("auditRestores: %v", err)
		}
		last := a.seenStuckRestore.Last()
		if calls != 3 || len(last) != 1 {
			t.Fatalf("calls=%d seen=%+v, want 3 / 1 entry", calls, last)
		}
		if _, hasOld := last[pausedKey{"velero", "r-old"}]; hasOld {
			t.Fatalf("r-old from aborted pre-410 walk survived in seenStuckRestore: %+v", last)
		}
		if _, hasNew := last[pausedKey{"velero", "r-new"}]; !hasNew {
			t.Fatalf("r-new missing from seenStuckRestore: %+v", last)
		}
		if _, err := cs.CoreV1().Pods("velero").Get(ctx, "velero-8h", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("earliestStart was not reset from -10h to -7h (velero-8h pod survived, err=%v)", err)
		}
	})

	t.Run("auditDBBackups resets primary and byCluster slices on 410 retry", func(t *testing.T) {
		dyn := newDynFake()
		var primCalls, bakCalls int
		dyn.PrependReactor("list", "scheduledbackups", func(ktesting.Action) (bool, runtime.Object, error) {
			primCalls++
			sb := cnpgScheduledBackup("data", "sb-1", "db-1", false, 48*time.Hour)
			list := &unstructured.UnstructuredList{Items: []unstructured.Unstructured{*sb}}
			switch primCalls {
			case 1:
				list.SetContinue("next")
			case 2:
				return true, nil, apierrors.NewResourceExpired("410 gone")
			}
			return true, list, nil
		})
		dyn.PrependReactor("list", "backups", func(ktesting.Action) (bool, runtime.Object, error) {
			bakCalls++
			b := cnpgBackup("data", "b-1", "db-1", "completed", time.Hour,
				now.Add(-2*time.Hour).Format(time.RFC3339), now.Add(-time.Hour).Format(time.RFC3339))
			list := &unstructured.UnstructuredList{Items: []unstructured.Unstructured{*b}}
			switch bakCalls {
			case 1:
				list.SetContinue("next")
			case 2:
				return true, nil, apierrors.NewResourceExpired("410 gone")
			}
			return true, list, nil
		})
		a := newVeleroAuditor(dyn, now)
		var seenPrimary, seenBackups int
		err := a.auditDBBackups(ctx, &state.GaugeLedger[dbBackupKey]{}, dbBackupAudit{
			primaryGVR:     cnpgScheduledBackupGVR,
			backupGVR:      cnpgBackupGVR,
			ownerPath:      []string{"spec", "cluster", "name"},
			altOwnerPath:   []string{"spec", "clusterName"},
			primaryListErr: "list sb",
			backupListErr:  "list b",
			listBackups: func(n int) bool {
				seenPrimary = n
				return n > 0
			},
			identity: func(obj *unstructured.Unstructured) (string, string, bool) {
				return obj.GetNamespace(), "db-1", false
			},
			reasons: func(backups []*unstructured.Unstructured, _ time.Time) []string {
				seenBackups = len(backups)
				return nil
			},
			hasGood: func([]*unstructured.Unstructured) bool { return true },
		})
		if err != nil {
			t.Fatalf("auditDBBackups: %v", err)
		}
		if seenPrimary != 1 || seenBackups != 1 {
			t.Fatalf("seenPrimary=%d seenBackups=%d, want 1/1 (duplicated across 410 retry)", seenPrimary, seenBackups)
		}
	})
}
