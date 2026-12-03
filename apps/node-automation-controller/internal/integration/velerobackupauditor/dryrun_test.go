// dryrun_test.go — regression coverage for dry-run and self-heal enforcement across
// Velero backup-repo reinit, schedule failed-backup retry, and wedged PVB cleanup.
package velerobackupauditor

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	kfake "k8s.io/client-go/kubernetes/fake"
	dtesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestVeleroDryRunSuppressesAllMutations(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	heal.ConfigureDryRun(false, map[string]bool{"velero-backup-auditor": true})
	heal.ConfigureBudget(1, time.Minute)
	t.Cleanup(func() {
		heal.ConfigureDryRun(false, nil)
		heal.ConfigureBudget(0, 0)
	})

	repo := testutil.Unstructured(veleroRepoGVR.GroupVersion().WithKind("BackupRepository"), "velero", "repo-1", map[string]any{
		"status": map[string]any{"phase": "NotReady"},
	})
	repo.SetUID(types.UID("uid-repo"))

	sched := veleroScheduleWithTemplate("velero", "nightly", false, "default", nil)
	bsl := veleroBSL("velero", "default", "Available")
	failedBackup := testutil.Unstructured(veleroBackupGVR.GroupVersion().WithKind("Backup"), "velero", "nightly-failed", map[string]any{
		"status": map[string]any{"phase": "Failed"},
	})

	pvb := testutil.Unstructured(veleroPVBGVR.GroupVersion().WithKind("PodVolumeBackup"), "apps", "pvb-1", map[string]any{
		"spec":   map[string]any{"node": "n1"},
		"status": map[string]any{"phase": "InProgress"},
	})
	pvb.SetUID(types.UID("uid-pvb"))
	agent := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "velero", Name: "node-agent-n1",
			CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Hour)),
		},
		Spec:   corev1.PodSpec{NodeName: "n1"},
		Status: corev1.PodStatus{Phase: corev1.PodPending},
	}

	cs := kfake.NewSimpleClientset(agent)
	dyn := testutil.NewDynamicClient(repo, sched, bsl, failedBackup, pvb)
	var mutations atomic.Int32
	for _, verb := range []string{"delete", "create", "patch"} {
		dyn.PrependReactor(verb, "*", func(dtesting.Action) (bool, runtime.Object, error) {
			mutations.Add(1)
			return false, nil, nil
		})
	}

	a := &veleroBackupAuditor{
		cs: cs, dyn: dyn, queue: "velero-backup-auditor", veleroNS: "velero",
		now: shared.NewClock(func() time.Time { return now }),
	}
	ctx := heal.WithModule(t.Context(), "velero-backup-auditor")

	a.reinitStaleRepo(ctx, repo, "velero", "repo-1")
	a.maybeRetryFailedBackup(ctx, sched, failedBackup, "velero", "nightly", nil, map[string]bool{}, logr.Discard())
	acted, bounced := a.cleanWedgedTransfer(ctx, veleroPVBGVR, pvb, now.Add(-1*time.Hour), now, "pvb")
	if acted || bounced {
		t.Fatalf("cleanWedgedTransfer under dry-run = (%v,%v), want (false,false)", acted, bounced)
	}
	if mutations.Load() != 0 {
		t.Fatalf("expected 0 dynamic mutations under dry-run, got %d", mutations.Load())
	}

	// Verify budget grant was refunded on all 3 suppressions: a live delete can still succeed!
	heal.ConfigureDryRun(false, nil)
	repo.SetAnnotations(map[string]string{kube.AnnoSelfHeal: "enabled"})
	a.reinitStaleRepo(t.Context(), repo, "velero", "repo-1")
	if mutations.Load() != 1 {
		t.Fatalf("expected 1 live mutation after dry-run refund, got %d", mutations.Load())
	}
}

func TestVeleroRetryBackupConflictDoesNotDoubleRefundBudget(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	heal.ConfigureBudget(2, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	sched := veleroScheduleWithTemplate("velero", "nightly", false, "default", nil)
	bsl := veleroBSL("velero", "default", "Available")
	failedBackup := testutil.Unstructured(veleroBackupGVR.GroupVersion().WithKind("Backup"), "velero", "nightly-failed", map[string]any{
		"status": map[string]any{"phase": "Failed"},
	})

	cs := kfake.NewSimpleClientset()
	dyn := testutil.NewDynamicClient(sched, bsl, failedBackup)
	dyn.PrependReactor("create", "backups", func(dtesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Group: "velero.io", Resource: "backups"}, "nightly-retry")
	})

	a := &veleroBackupAuditor{
		cs: cs, dyn: dyn, queue: "velero-backup-auditor", veleroNS: "velero",
		now: shared.NewClock(func() time.Time { return now }),
	}

	ok, unverifiable := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{Verdict: nil, CS: cs, Dyn: dyn, Key: "sibling-grant", Now: now})
	if !ok || unverifiable {
		t.Fatalf("sibling grant failed: (%v,%v)", ok, unverifiable)
	}

	a.maybeRetryFailedBackup(t.Context(), sched, failedBackup, "velero", "nightly", nil, map[string]bool{}, logr.Discard())

	ok1, _ := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{Verdict: nil, CS: cs, Dyn: dyn, Key: "probe-1", Now: now})
	ok2, _ := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{Verdict: nil, CS: cs, Dyn: dyn, Key: "probe-2", Now: now})
	if !ok1 || ok2 {
		t.Fatalf("budget grants after AlreadyExists create failure: ok1=%v ok2=%v, want ok1=true ok2=false (double refund popped sibling grant)", ok1, ok2)
	}
}

func TestVeleroCleanWedgedTransferBudgetRefundSemantics(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name     string
		delErr   error
		selfHeal string
		wantFree int // out of max=2 after sibling consumed 1 grant
	}{
		{
			name:     "403 forbidden refunds grant without leaking",
			delErr:   apierrors.NewForbidden(schema.GroupResource{Group: "velero.io", Resource: "podvolumebackups"}, "pvb-1", nil),
			wantFree: 1,
		},
		{
			name:     "409 conflict refunds grant without leaking",
			delErr:   apierrors.NewConflict(schema.GroupResource{Group: "velero.io", Resource: "podvolumebackups"}, "pvb-1", nil),
			wantFree: 1,
		},
		{
			name:     "404 not found does not double-refund sibling grant",
			delErr:   apierrors.NewNotFound(schema.GroupResource{Group: "velero.io", Resource: "podvolumebackups"}, "pvb-1"),
			wantFree: 1,
		},
		{
			name:     "self-heal disabled (!executed) does not double-refund sibling grant",
			selfHeal: "disabled",
			wantFree: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			heal.ConfigureBudget(2, time.Hour)
			t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

			pvb := testutil.Unstructured(veleroPVBGVR.GroupVersion().WithKind("PodVolumeBackup"), "apps", "pvb-1", map[string]any{
				"spec":   map[string]any{"node": "n1"},
				"status": map[string]any{"phase": "InProgress"},
			})
			pvb.SetUID(types.UID("uid-pvb"))
			if tc.selfHeal != "" {
				pvb.SetAnnotations(map[string]string{kube.AnnoSelfHeal: tc.selfHeal})
			}
			// No agent pod in velero NS -> pvbAgentWedged returns true, podBounced stays false.
			cs := kfake.NewSimpleClientset()
			dyn := testutil.NewDynamicClient(pvb)
			if tc.delErr != nil {
				dyn.PrependReactor("delete", "podvolumebackups", func(dtesting.Action) (bool, runtime.Object, error) {
					return true, nil, tc.delErr
				})
			}

			ok, unverifiable := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{Verdict: nil, CS: cs, Dyn: dyn, Key: "sibling-grant", Now: now})
			if !ok || unverifiable {
				t.Fatalf("sibling grant failed: (%v,%v)", ok, unverifiable)
			}

			a := &veleroBackupAuditor{
				cs: cs, dyn: dyn, queue: "velero-backup-auditor", veleroNS: "velero",
				now: shared.NewClock(func() time.Time { return now }),
			}
			acted, bounced := a.cleanWedgedTransfer(t.Context(), veleroPVBGVR, pvb, now.Add(-time.Hour), now, "pvb")
			if acted || bounced {
				t.Fatalf("cleanWedgedTransfer = (%v,%v), want (false,false)", acted, bounced)
			}

			ok1, _ := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{Verdict: nil, CS: cs, Dyn: dyn, Key: "probe-1", Now: now})
			ok2, _ := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{Verdict: nil, CS: cs, Dyn: dyn, Key: "probe-2", Now: now})
			if !ok1 || ok2 {
				t.Fatalf("budget grants after %s: ok1=%v ok2=%v, want ok1=true ok2=false", tc.name, ok1, ok2)
			}
		})
	}
}
