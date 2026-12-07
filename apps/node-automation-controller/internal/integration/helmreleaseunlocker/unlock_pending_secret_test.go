// unlock_pending_secret_test.go — the pending-secret decision path:
// the unlock itself, the no-rollback refusal, the v2beta2 fallback,
// unparseable versions, delete errors and the NotFound race, plus the
// flux release/storage namespace resolvers.
package helmreleaseunlocker

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// Stuck >30m + newest revision pending + older deployed revision →
// pending secret deleted and reconcile requested on the HR.
func TestHelmReleaseUnlockerDeletesPendingSecret(t *testing.T) {
	hr := hrObj("apps", "myapp", "v2")
	hrReady(hr, "False", "Helm upgrade failed: another operation (install/upgrade/rollback) is in progress")

	dyn := newDynFake(hr)
	cs := kfake.NewSimpleClientset(
		helmRelSecret("apps", "sh.helm.release.v1.myrel.v1", "myapp", 1, "superseded"),
		helmRelSecret("apps", "sh.helm.release.v1.myrel.v2", "myapp", 2, "deployed"),
		helmRelSecret("apps", "sh.helm.release.v1.myrel.v3", "myapp", 3, "pending-upgrade"),
		// unrelated release pending secret — must NOT be touched
		helmRelSecret("apps", "sh.helm.release.v1.other.v9", "other", 9, "pending-install"),
		// unrelated namespace secret — must NOT be touched
		helmRelSecret("other-ns", "sh.helm.release.v1.myapp.v3", "myapp", 3, "pending-upgrade"),
	)
	u := newUnlocker(cs, dyn, time.Hour, "apps/myapp")

	if err := u.run(ctx); err != nil {
		t.Fatal(err)
	}
	if secretExists(t, cs, "apps", "sh.helm.release.v1.myrel.v3") {
		t.Fatal("newest pending secret not deleted")
	}
	for _, n := range []string{"sh.helm.release.v1.myrel.v1", "sh.helm.release.v1.myrel.v2"} {
		if !secretExists(t, cs, "apps", n) {
			t.Fatalf("rollback revision %s deleted — must be kept", n)
		}
	}
	if !secretExists(t, cs, "apps", "sh.helm.release.v1.other.v9") {
		t.Fatal("other release's pending secret deleted")
	}
	if !secretExists(t, cs, "other-ns", "sh.helm.release.v1.myapp.v3") {
		t.Fatal("secret outside target ns deleted")
	}
	if got := hrAnnotation(t, dyn, helmReleaseGVRs[0], "apps", "myapp", fluxReconcileAnno); got == "" {
		t.Fatal("reconcile.fluxcd.io/requestedAt annotation not stamped")
	}
}

// pending-install with no deployed/superseded predecessor → refuse:
// deleting it would orphan the release.
func TestHelmReleaseUnlockerNoOlderDeployed(t *testing.T) {
	hr := hrObj("apps", "myapp", "v2")
	hrReady(hr, "False", "Helm install failed: another operation is in progress")

	dyn := newDynFake(hr)
	cs := kfake.NewSimpleClientset(
		helmRelSecret("apps", "sh.helm.release.v1.myapp.v1", "myapp", 1, "pending-install"))
	u := newUnlocker(cs, dyn, time.Hour, "apps/myapp")

	if err := u.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !secretExists(t, cs, "apps", "sh.helm.release.v1.myapp.v1") {
		t.Fatal("pending secret deleted despite no rollback target")
	}
	if got := hrAnnotation(t, dyn, helmReleaseGVRs[0], "apps", "myapp", fluxReconcileAnno); got != "" {
		t.Fatal("HR annotated despite refused unlock")
	}
}

// v2 list fails (older flux / CRDs absent) → fall back to v2beta2.
func TestHelmReleaseUnlockerV2beta2Fallback(t *testing.T) {
	hr := hrObj("apps", "myapp", "v2beta2")
	hrReady(hr, "False", "another operation is in progress")

	dyn := newDynFake(hr)
	dyn.PrependReactor("list", "helmreleases",
		func(action ktesting.Action) (bool, runtime.Object, error) {
			if action.GetResource().Version == "v2" {
				return true, nil, errors.New("the server could not find the requested resource")
			}
			return false, nil, nil
		})

	cs := kfake.NewSimpleClientset(
		helmRelSecret("apps", "sh.helm.release.v1.myapp.v1", "myapp", 1, "deployed"),
		helmRelSecret("apps", "sh.helm.release.v1.myapp.v2", "myapp", 2, "pending-uninstall"))
	u := newUnlocker(cs, dyn, time.Hour, "apps/myapp")

	if err := u.run(ctx); err != nil {
		t.Fatal(err)
	}
	if secretExists(t, cs, "apps", "sh.helm.release.v1.myapp.v2") {
		t.Fatal("pending secret not deleted via v2beta2 fallback")
	}
	if got := hrAnnotation(t, dyn, helmReleaseGVRs[1], "apps", "myapp", fluxReconcileAnno); got == "" {
		t.Fatal("HR not annotated on the v2beta2 GVR")
	}
}

// A release secret whose version label is not an integer is skipped —
// it must not crash the revision scan nor become the deletion target.
func TestHelmReleaseUnlockerUnparseableVersionSkipsSecret(t *testing.T) {
	dyn, secrets := stuckHRFixture()
	// A newer pending secret with a garbage version label — the scan
	// skips it and still finds the real newest pending revision.
	bad := helmRelSecret("apps", "sh.helm.release.v1.myapp.vX", "myapp", 3, "pending-upgrade")
	bad.Labels["version"] = "not-a-rev"
	secrets = append(secrets, bad)
	cs := kfake.NewSimpleClientset(secrets...)
	u := newUnlocker(cs, dyn, time.Hour, "apps/myapp")

	if err := u.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !secretExists(t, cs, "apps", "sh.helm.release.v1.myapp.vX") {
		t.Fatal("secret with unparseable version was deleted")
	}
	if secretExists(t, cs, "apps", "sh.helm.release.v1.myapp.v2") {
		t.Fatal("real newest pending secret not deleted")
	}
}

// A failing pending-secret delete aborts that HR's unlock (logged,
// continue) — the run stays nil and no reconcile is requested.
func TestHelmReleaseUnlockerPendingDeleteError(t *testing.T) {
	dyn, secrets := stuckHRFixture()
	cs := kfake.NewSimpleClientset(secrets...)
	cs.PrependReactor("delete", "secrets",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("finalizer wedged")
		})
	u := newUnlocker(cs, dyn, time.Hour, "apps/myapp")
	if err := u.run(ctx); err != nil {
		t.Fatalf("a per-HR unlock failure must not error the run: %v", err)
	}
	if !secretExists(t, cs, "apps", "sh.helm.release.v1.myapp.v2") {
		t.Fatal("pending secret vanished despite the failing delete")
	}
	if got := hrAnnotation(t, dyn, helmReleaseGVRs[0], "apps", "myapp", fluxReconcileAnno); got != "" {
		t.Fatal("HR annotated although the pending secret still exists")
	}
	if _, ok := u.pending.unlocked.Entries()["apps/myapp"]; ok {
		t.Fatal("HR marked unlocked although unlock failed")
	}
}

// The three resolvers mirror upstream flux exactly:
//   - hrReleaseName = GetReleaseName(): spec.releaseName, then
//     "<targetNamespace>-<name>" when targetNamespace is set, then the
//     bare object name;
//   - hrStorageNS = GetStorageNamespace(): spec.storageNamespace ||
//     HR namespace — where the release secrets live (targetNamespace
//     is NOT in this chain);
//   - hrReleaseNS = spec.targetNamespace || HR namespace — where the
//     release (and its hook Jobs) is installed.
func TestHRNameAndNamespaceFallbacks(t *testing.T) {
	hr := hrObj("apps", "myapp", "v2")
	if got := hrReleaseName(hr); got != "myapp" {
		t.Fatalf("hrReleaseName fallback = %q, want myapp", got)
	}
	if got := hrStorageNS(hr); got != "apps" {
		t.Fatalf("hrStorageNS fallback = %q, want apps", got)
	}
	if got := hrReleaseNS(hr); got != "apps" {
		t.Fatalf("hrReleaseNS fallback = %q, want apps", got)
	}

	// targetNamespace alone prefixes the release name (flux's rule —
	// same-named HRs released into different namespaces must not
	// collide) and moves the RELEASE ns, but the secrets stay in the
	// HR's own namespace (the storage default).
	hr.Object["spec"] = map[string]any{"targetNamespace": "target-ns"}
	if got := hrReleaseName(hr); got != "target-ns-myapp" {
		t.Fatalf("hrReleaseName = %q, want target-ns-myapp", got)
	}
	if got := hrStorageNS(hr); got != "apps" {
		t.Fatalf("hrStorageNS = %q, want apps (targetNamespace is not storage)", got)
	}
	if got := hrReleaseNS(hr); got != "target-ns" {
		t.Fatalf("hrReleaseNS = %q, want target-ns", got)
	}

	// releaseName wins over the prefix rule.
	hr.Object["spec"].(map[string]any)["releaseName"] = "customrel"
	if got := hrReleaseName(hr); got != "customrel" {
		t.Fatalf("hrReleaseName = %q, want customrel", got)
	}

	// storageNamespace moves ONLY the secrets — release name and
	// release namespace are untouched by it.
	hr.Object["spec"].(map[string]any)["storageNamespace"] = "storage-ns"
	if got := hrStorageNS(hr); got != "storage-ns" {
		t.Fatalf("hrStorageNS = %q, want storage-ns", got)
	}
	if got := hrReleaseName(hr); got != "customrel" {
		t.Fatalf("hrReleaseName = %q, want customrel (storageNamespace must not leak)", got)
	}
	if got := hrReleaseNS(hr); got != "target-ns" {
		t.Fatalf("hrReleaseNS = %q, want target-ns (storageNamespace must not leak)", got)
	}
}

// Release secrets with only deployed/superseded revisions — no
// pending-* — mean the deadlock signature is absent: clean skip, no
// delete, no annotate.
func TestHelmReleaseUnlockerNoPendingSecret(t *testing.T) {
	hr := hrObj("apps", "myapp", "v2")
	cs := kfake.NewSimpleClientset(
		helmRelSecret("apps", "sh.helm.release.v1.myapp.v1", "myapp", 1, "deployed"),
		helmRelSecret("apps", "sh.helm.release.v1.myapp.v2", "myapp", 2, "superseded"))
	dyn := newDynFake(hr)
	u := newUnlocker(cs, dyn, 0, "")
	acted, err := u.unlock(ctx, helmReleaseGVRs[0], hr)
	if err != nil {
		t.Fatalf("absent pending secret must be a clean skip: %v", err)
	}
	if acted {
		t.Fatal("skip path must not report acted — the caller stamps the unlock ledger on acted")
	}
	for _, name := range []string{
		"sh.helm.release.v1.myapp.v1", "sh.helm.release.v1.myapp.v2"} {
		if !secretExists(t, cs, "apps", name) {
			t.Fatalf("non-pending secret %s touched", name)
		}
	}
	if got := hrAnnotation(t, dyn, helmReleaseGVRs[0], "apps", "myapp", fluxReconcileAnno); got != "" {
		t.Fatal("reconcile requested despite no pending release")
	}
}

// A pending-secret delete racing helm-controller's own cleanup
// (NotFound) is a benign skip: no IncError, no unlock stamp, and the
// next sweep re-evaluates the now secret-less HR.
func TestHelmReleaseUnlockerPendingSecretDeleteNotFound(t *testing.T) {
	dyn, secrets := stuckHRFixture()
	cs := kfake.NewSimpleClientset(secrets...)
	cs.PrependReactor("delete", "secrets",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewNotFound(
				corev1.Resource("secrets"), "sh.helm.release.v1.myapp.v2")
		})
	u := newUnlocker(cs, dyn, time.Hour, "apps/myapp")

	before := testutil.QueueErrorCount(t, "helmrelease-unlocker")
	if err := u.run(ctx); err != nil {
		t.Fatalf("a NotFound race must not error the run: %v", err)
	}
	if got := testutil.QueueErrorCount(t, "helmrelease-unlocker") - before; got != 0 {
		t.Fatalf("NotFound delete counted as an error: +%v", got)
	}
	if _, ok := u.pending.unlocked.Entries()["apps/myapp"]; ok {
		t.Fatal("HR stamped unlocked although the delete raced away")
	}
	if got := hrAnnotation(t, dyn, helmReleaseGVRs[0], "apps", "myapp", fluxReconcileAnno); got != "" {
		t.Fatal("requestedAt stamped although the delete raced away")
	}
}

func TestHelmReleaseUnlockerBug08StalePendingAndLiveReverify(t *testing.T) {
	t.Run("refuses stale pending revision when newer release revision exists", func(t *testing.T) {
		hr := hrObj("apps", "myapp", "v2")
		hrReady(hr, "False", "Helm upgrade failed: another operation (install/upgrade/rollback) is in progress")

		dyn := newDynFake(hr)
		cs := kfake.NewSimpleClientset(
			helmRelSecret("apps", "sh.helm.release.v1.myapp.v1", "myapp", 1, "superseded"),
			helmRelSecret("apps", "sh.helm.release.v1.myapp.v2", "myapp", 2, "pending-upgrade"),
			helmRelSecret("apps", "sh.helm.release.v1.myapp.v3", "myapp", 3, "deployed"),
		)
		u := newUnlocker(cs, dyn, time.Hour, "apps/myapp")

		if err := u.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !secretExists(t, cs, "apps", "sh.helm.release.v1.myapp.v2") {
			t.Fatal("stale pending secret v2 deleted despite newer v3 release existing")
		}
		if got := hrAnnotation(t, dyn, helmReleaseGVRs[0], "apps", "myapp", fluxReconcileAnno); got != "" {
			t.Fatalf("HR annotated despite stale pending revision: %q", got)
		}
	})

	t.Run("aborts delete when live Get shows secret transitioned out of pending and refunds grant", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		hr := hrObj("apps", "myapp", "v2")
		hrReady(hr, "False", "another operation is in progress")
		v1 := helmRelSecret("apps", "sh.helm.release.v1.myapp.v1", "myapp", 1, "superseded")
		v2 := helmRelSecret("apps", "sh.helm.release.v1.myapp.v2", "myapp", 2, "pending-upgrade")
		v2.UID = "uid-v2"
		v2.ResourceVersion = "10"

		dyn := newDynFake(hr)
		cs := kfake.NewSimpleClientset(v1, v2)
		cs.PrependReactor("get", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
			ga := a.(ktesting.GetAction)
			if ga.GetName() == v2.Name {
				live := v2.DeepCopy()
				live.Labels["status"] = "deployed"
				live.ResourceVersion = "11"
				return true, live, nil
			}
			return false, nil, nil
		})
		u := newUnlocker(cs, dyn, time.Hour, "apps/myapp")

		if err := u.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !secretExists(t, cs, "apps", v2.Name) {
			t.Fatal("secret deleted despite live Get showing status=deployed")
		}
		if got := hrAnnotation(t, dyn, helmReleaseGVRs[0], "apps", "myapp", fluxReconcileAnno); got != "" {
			t.Fatalf("HR annotated despite live abort: %q", got)
		}
		// Grant was refunded so budget capacity remains available.
		proceed, unver := heal.Gate(ctx, logr.Discard(), nil, cs, dyn, "other/hr", u.now.Now())
		if !proceed || unver {
			t.Fatalf("heal grant was not refunded after live Get status transition abort (proceed=%v unver=%v)", proceed, unver)
		}
	})

	t.Run("aborts delete when live Get shows UID mismatch and sets RV+UID Preconditions on match", func(t *testing.T) {
		hr := hrObj("apps", "myapp", "v2")
		hrReady(hr, "False", "another operation is in progress")
		v1 := helmRelSecret("apps", "sh.helm.release.v1.myapp.v1", "myapp", 1, "deployed")
		v2 := helmRelSecret("apps", "sh.helm.release.v1.myapp.v2", "myapp", 2, "pending-upgrade")
		v2.UID = types.UID("uid-stale")
		v2.ResourceVersion = "10"

		dyn := newDynFake(hr)
		cs := kfake.NewSimpleClientset(v1, v2)
		uidMismatch := true
		var gotUID types.UID
		var gotRV string
		cs.PrependReactor("get", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
			ga := a.(ktesting.GetAction)
			if ga.GetName() == v2.Name && uidMismatch {
				live := v2.DeepCopy()
				live.UID = types.UID("uid-new")
				live.ResourceVersion = "12"
				return true, live, nil
			}
			return false, nil, nil
		})
		cs.PrependReactor("delete", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
			da := a.(ktesting.DeleteAction)
			if pre := da.GetDeleteOptions().Preconditions; pre != nil {
				if pre.UID != nil {
					gotUID = *pre.UID
				}
				if pre.ResourceVersion != nil {
					gotRV = *pre.ResourceVersion
				}
			}
			return false, nil, nil
		})
		u := newUnlocker(cs, dyn, time.Hour, "apps/myapp")

		if err := u.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !secretExists(t, cs, "apps", v2.Name) {
			t.Fatal("secret deleted despite UID mismatch")
		}

		// Now live Get returns the matching secret with RV="10"; delete must carry both UID & RV.
		uidMismatch = false
		if err := u.run(ctx); err != nil {
			t.Fatal(err)
		}
		if secretExists(t, cs, "apps", v2.Name) {
			t.Fatal("secret not deleted when live UID & pending status matched")
		}
		if gotUID != "uid-stale" || gotRV != "10" {
			t.Fatalf("DeleteOptions Preconditions = (UID=%q, RV=%q), want (uid-stale, 10)", gotUID, gotRV)
		}
	})
}

func TestM26HRReleaseNameHistoryAndShortenName(t *testing.T) {
	hrHist := hrObj("flux-system", "very-long-helm-release-name-exceeding-fifty-three-characters", "v1")
	hrHist.Object["spec"] = map[string]any{"targetNamespace": "some-long-target-namespace"}
	hrHist.Object["status"] = map[string]any{
		"history": []any{map[string]any{"name": "from-history-release"}},
	}
	if got := hrReleaseName(hrHist); got != "from-history-release" {
		t.Fatalf("hrReleaseName with status.history[0].name = %q, want from-history-release", got)
	}

	hrLong := hrObj("flux-system", "very-long-helm-release-name-exceeding-fifty-three-characters", "v1")
	hrLong.Object["spec"] = map[string]any{"targetNamespace": "some-long-target-namespace"}
	got := hrReleaseName(hrLong)
	if len(got) > fluxMaxReleaseNameLen {
		t.Fatalf("shortened release name length = %d (> %d): %q", len(got), fluxMaxReleaseNameLen, got)
	}
	if !strings.HasPrefix(got, "some-long-target-namespace-") {
		t.Fatalf("shortened release name = %q, want prefix some-long-target-namespace-", got)
	}
}
