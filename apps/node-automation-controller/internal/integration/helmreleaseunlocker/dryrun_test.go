// dryrun_test.go — regression coverage for dry-run / self-heal enforcement across
// helmreleaseunlocker duties plus helm_stall_unwedge RS-scaled cooldown/attempt recording.
package helmreleaseunlocker

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	kfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	natestutil "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestHelmReleaseUnlockerDryRunAndStallAttemptPersistence(t *testing.T) {
	t.Run("dry-run suppresses pending secret unlock, stall unwedge, immutable job, and flux source nudge", func(t *testing.T) {
		heal.ConfigureDryRun(false, map[string]bool{"helmrelease-unlocker": true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

		hr := hrObj("apps", "myapp", "v2")
		hrReady(hr, "False", "another operation is in progress")
		ks := natestutil.Unstructured(fluxKustomizationGVR.GroupVersion().WithKind("Kustomization"), "apps", "k1", map[string]any{
			"status": map[string]any{
				"conditions": []any{map[string]any{
					"type": "Ready", "status": "False",
					"message":            "Job/apps/mig-1: spec.template: field is immutable",
					"lastTransitionTime": time.Now().Add(-30 * time.Minute).UTC().Format(time.RFC3339),
				}},
			},
		})
		srcGVK := schema.GroupVersionKind{Group: "source.toolkit.fluxcd.io", Version: "v1", Kind: "GitRepository"}
		src := natestutil.Unstructured(srcGVK, "flux-system", "app-repo", map[string]any{
			"status": map[string]any{"artifact": map[string]any{"revision": "main@sha1:abc"}},
		})
		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "mig-1", UID: "job-uid"},
			Status: batchv1.JobStatus{
				Conditions: []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: corev1.ConditionTrue}},
			},
		}
		dyn := newDynFake(hr, ks, src)
		cs := kfake.NewSimpleClientset(
			helmRelSecret("apps", "sh.helm.release.v1.myapp.v1", "myapp", 1, "deployed"),
			helmRelSecret("apps", "sh.helm.release.v1.myapp.v2", "myapp", 2, "pending-upgrade"),
			job,
		)
		var mutations atomic.Int32
		for _, v := range []string{"delete", "patch"} {
			cs.PrependReactor(v, "*", func(ktesting.Action) (bool, runtime.Object, error) {
				mutations.Add(1)
				return false, nil, nil
			})
			dyn.PrependReactor(v, "*", func(ktesting.Action) (bool, runtime.Object, error) {
				mutations.Add(1)
				return false, nil, nil
			})
		}

		u := newUnlocker(cs, dyn, time.Hour, "apps/myapp")
		ctx := heal.WithModule(t.Context(), "helmrelease-unlocker")
		if err := u.run(ctx); err != nil {
			t.Fatalf("dry-run run: %v", err)
		}
		if acted := u.nudgeSource(ctx, fluxSourceRef{kind: "GitRepository", namespace: "flux-system", name: "app-repo"}, "apps/myapp", map[fluxSourceRef]bool{}); acted {
			t.Fatal("nudgeSource must return false under dry-run")
		}
		if mutations.Load() != 0 {
			t.Fatalf("expected 0 mutations under dry-run, got %d", mutations.Load())
		}
	})

	t.Run("helm_stall_unwedge records cooldown and attempt once RS scale-down lands even if HR patch fails", func(t *testing.T) {
		cur := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
		hr := stalledHR("ops", "connect", "onepassword", "stalled resources")
		dyn := newDynFake(hr)
		dyn.PrependReactor("patch", "helmreleases", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("injected HR patch failure")
		})
		dep := stalledDeploy("onepassword", "connect", 2)
		oldRS := stallRS("onepassword", "connect-1", "connect", 1, 2, true)
		newRS := stallRS("onepassword", "connect-2", "connect", 2, 1, false)
		cs := kfake.NewSimpleClientset(
			dep, oldRS, newRS,
			stallPod("onepassword", "connect-1-a", "connect-1", "n1", ""),
			stallPod("onepassword", "connect-1-b", "connect-1", "n2", ""),
			stallPod("onepassword", "connect-2-x", "connect-2", "",
				"0/2 nodes are available: didn't satisfy existing pods anti-affinity rules"),
		)
		var rsPatches atomic.Int32
		cs.PrependReactor("patch", "replicasets", func(ktesting.Action) (bool, runtime.Object, error) {
			rsPatches.Add(1)
			return false, nil, nil
		})

		u := newUnlocker(cs, dyn, 0, "")
		u.now = shared.NewClock(func() time.Time { return cur })
		u.stall.enabled = true
		u.stall.firstSeen.Observe("ops/connect", cur.Add(-time.Hour))

		if err := u.run(t.Context()); err != nil {
			t.Fatalf("sweep 1: %v", err)
		}
		if rsPatches.Load() != 1 {
			t.Fatalf("expected 1 RS scale-down patch on sweep 1, got %d", rsPatches.Load())
		}
		att := u.stall.attempts["ops/connect"]
		if att == nil || att.count != 1 {
			t.Fatalf("attempt counter = %+v, want count=1 after RS scale-down landed", att)
		}
		if !u.stall.unwedged.CooledDown("ops/connect", time.Hour, cur.Add(10*time.Minute)) {
			t.Fatal("expected unwedged cooldown to be stamped when RS scale-down landed")
		}

		// Second sweep 10m later must NOT re-scale the RS even though HR patch had failed.
		cur = cur.Add(10 * time.Minute)
		if err := u.run(t.Context()); err != nil {
			t.Fatalf("sweep 2: %v", err)
		}
		if rsPatches.Load() != 1 {
			t.Fatalf("expected still 1 RS scale-down patch inside cooldown, got %d", rsPatches.Load())
		}
	})
}
