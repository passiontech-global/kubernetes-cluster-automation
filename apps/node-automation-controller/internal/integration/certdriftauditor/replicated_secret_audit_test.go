// replicated_secret_audit_test.go — coverage for the
// kubernetes-replicator resync heal (replicator-cert-drift):
// forceReplicationResync strips the replicated-from-version
// annotation so the replicator copies the source fresh — rate-limited
// per destination, counted on failure, stamped only on delivery.
package certdriftauditor

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

var (
	resyncRef = replicatedSecretRef{
		namespace: "app", name: "dest-tls", source: "ca/ca-src"}
	resyncKey = replicationMetricKey{
		namespace: "app", name: "dest-tls", source: "ca/ca-src"}
	authorizedSrc = &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ca", Name: "ca-src",
			Annotations: map[string]string{replicateToAnno: "app"},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{"tls.crt": []byte("NEW")},
	}
)

// The strip is the whole heal: the destination loses its
// replicated-from-version annotation so kubernetes-replicator copies
// the source fresh next pass, and the cooldown is stamped on the
// DELIVERED patch only.
func TestForceReplicationResyncStrips(t *testing.T) {
	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "app", Name: "dest-tls",
			Annotations: map[string]string{
				replicatedFromVersionAnno: "42"},
		},
	})
	now := time.Now()
	a := newCertDriftAuditor(cs, cdaDyn(), now)
	a.forceReplicationResync(ctx, resyncRef, resyncKey, authorizedSrc)

	s, err := cs.CoreV1().Secrets("app").Get(ctx, "dest-tls", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Annotations[replicatedFromVersionAnno]; ok {
		t.Fatal("replicated-from-version annotation survived the strip — the resync never lands")
	}
	if _, ok := a.resyncHeals.Last(replStreakKey(resyncKey)); !ok {
		t.Fatal("delivered strip did not stamp the resync cooldown")
	}
}

// A destination inside the cooldown window is skipped BEFORE the
// patch is attempted — the in-RAM ledger bounds the heal to once
// per hour per destination.
func TestForceReplicationResyncCooldownSkips(t *testing.T) {
	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "app", Name: "dest-tls",
			Annotations: map[string]string{
				replicatedFromVersionAnno: "42"},
		},
	})
	patches := 0
	cs.PrependReactor("patch", "secrets",
		func(ktesting.Action) (bool, runtime.Object, error) {
			patches++
			return false, nil, nil
		})
	now := time.Now()
	a := newCertDriftAuditor(cs, nil, now)
	a.resyncHeals.Stamp(replStreakKey(resyncKey), now.Add(-time.Minute))
	a.forceReplicationResync(ctx, resyncRef, resyncKey, authorizedSrc)
	if patches != 0 {
		t.Fatalf("patched %d times inside the cooldown, want 0", patches)
	}
}

// A failed patch is counted and NOT stamped — the next sweep must
// retry rather than sit out the hour with a drifted copy.
func TestForceReplicationResyncPatchError(t *testing.T) {
	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "app", Name: "dest-tls",
			Annotations: map[string]string{
				replicatedFromVersionAnno: "42"},
		},
	})
	cs.PrependReactor("patch", "secrets",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	now := time.Now()
	a := newCertDriftAuditor(cs, cdaDyn(), now)
	a.queue = "cert-drift-auditor"
	before := testutil.QueueErrorCount(t, "cert-drift-auditor")
	a.forceReplicationResync(ctx, resyncRef, resyncKey, authorizedSrc)

	if _, ok := a.resyncHeals.Last(replStreakKey(resyncKey)); ok {
		t.Fatal("failed patch stamped the cooldown — the drift is masked for an hour")
	}
	if got := testutil.QueueErrorCount(t, "cert-drift-auditor") - before; got != 1 {
		t.Fatalf("queue errors delta = %v, want 1", got)
	}
}

// Persistent drift across 4 sweeps escalates from replicated-from-version
// stripping (scan 2) to direct merge-patch sync of tls.crt/tls.key/ca.crt
// from the source Secret (scan 4), and clears the drift gauge on scan 5.
func TestReplicatedDriftEscalatesToDirectSyncAfterFourScans(t *testing.T) {
	testutil.CleanupMetric(t, metrics.ReplicatedSecretDrift, "app", "dest-tls", "default/src-tls")

	src := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "default",
			Name:        "src-tls",
			Annotations: map[string]string{replicateToAnno: "app"},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			"tls.crt": []byte("NEW-CERT"),
			"tls.key": []byte("NEW-KEY"),
			"ca.crt":  []byte("NEW-CA"),
		},
	}
	dest := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "app", Name: "dest-tls",
			Annotations: map[string]string{
				replicatedFromAnno:        "default/src-tls",
				replicatedFromVersionAnno: "11",
			},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			"tls.crt": []byte("OLD-CERT"),
			"tls.key": []byte("OLD-KEY"),
		},
	}
	cs := fake.NewSimpleClientset(src, dest)
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())

	// Scan 1: mid-sync grace — no gauge, no patch.
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	got, _ := cs.CoreV1().Secrets("app").Get(ctx, "dest-tls", metav1.GetOptions{})
	if _, ok := got.Annotations[replicatedFromVersionAnno]; !ok {
		t.Fatal("scan 1 stripped replicated-from-version too early")
	}

	// Scan 2: drift latches, strips replicated-from-version, data still old.
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	got, _ = cs.CoreV1().Secrets("app").Get(ctx, "dest-tls", metav1.GetOptions{})
	if _, ok := got.Annotations[replicatedFromVersionAnno]; ok {
		t.Fatal("scan 2 did not strip replicated-from-version")
	}
	if !bytes.Equal(got.Data["tls.crt"], []byte("OLD-CERT")) {
		t.Fatalf("scan 2 direct-synced too early: tls.crt=%q", got.Data["tls.crt"])
	}

	// Scan 3: still below replicationDirectSyncScans (4) — no direct sync yet.
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	got, _ = cs.CoreV1().Secrets("app").Get(ctx, "dest-tls", metav1.GetOptions{})
	if !bytes.Equal(got.Data["tls.crt"], []byte("OLD-CERT")) {
		t.Fatalf("scan 3 direct-synced too early: tls.crt=%q", got.Data["tls.crt"])
	}

	// Scan 4: escalates to direct fallback sync.
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	got, _ = cs.CoreV1().Secrets("app").Get(ctx, "dest-tls", metav1.GetOptions{})
	if !bytes.Equal(got.Data["tls.crt"], []byte("NEW-CERT")) ||
		!bytes.Equal(got.Data["tls.key"], []byte("NEW-KEY")) ||
		!bytes.Equal(got.Data["ca.crt"], []byte("NEW-CA")) {
		t.Fatalf("scan 4 did not direct-sync source data: got=%v", got.Data)
	}
	if _, ok := a.directSyncHeals.Last("app/dest-tls/default/src-tls"); !ok {
		t.Fatal("directSyncHeals cooldown was not stamped")
	}

	// Scan 5: destination now matches source — streak resets and gauge drops.
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := driftGauge("app", "dest-tls", "default/src-tls"); got != 0 {
		t.Fatalf("drift gauge after convergence = %v, want 0", got)
	}
}

func TestDirectSyncReplicatedSecretCooldownDisabledAndError(t *testing.T) {
	t.Run("cooldown skips patch", func(t *testing.T) {
		cs := fake.NewSimpleClientset(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "dest-tls"},
			Type:       corev1.SecretTypeTLS,
			Data:       map[string][]byte{"tls.crt": []byte("OLD")},
		})
		patches := 0
		cs.PrependReactor("patch", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
			patches++
			return false, nil, nil
		})
		now := time.Now()
		a := newCertDriftAuditor(cs, nil, now)
		a.directSyncHeals.Stamp(replStreakKey(resyncKey), now.Add(-10*time.Minute))
		a.directSyncReplicatedSecret(ctx, resyncRef, resyncKey, authorizedSrc)
		if patches != 0 {
			t.Fatalf("patched %d times inside cooldown, want 0", patches)
		}
	})

	t.Run("disabled flag skips direct sync at scan 4", func(t *testing.T) {
		testutil.CleanupMetric(t, metrics.ReplicatedSecretDrift, "app", "dest-tls", "default/src-tls")
		src := replicatedSecret("default", "src-tls", "", "NEW")
		src.Annotations[replicateToAnno] = "app"
		dest := replicatedSecret("app", "dest-tls", "default/src-tls", "OLD")
		cs := fake.NewSimpleClientset(src, dest)
		a := newCertDriftAuditor(cs, cdaDyn(), time.Now())
		a.disableReplicatedDirectSync = true

		for range 4 {
			if err := a.run(ctx); err != nil {
				t.Fatal(err)
			}
		}
		got, _ := cs.CoreV1().Secrets("app").Get(ctx, "dest-tls", metav1.GetOptions{})
		if !bytes.Equal(got.Data["tls.crt"], []byte("OLD")) {
			t.Fatalf("direct sync patched despite disableReplicatedDirectSync=true: %q", got.Data["tls.crt"])
		}
	})

	t.Run("patch error counts queue error and does not stamp cooldown", func(t *testing.T) {
		cs := fake.NewSimpleClientset(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       "app",
				Name:            "dest-tls",
				ResourceVersion: "11",
				Annotations:     map[string]string{replicatedFromAnno: "ca/ca-src"},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": []byte("OLD")},
		})
		cs.PrependReactor("patch", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
		a := newCertDriftAuditor(cs, cdaDyn(), time.Now())
		a.queue = "cert-drift-auditor"
		before := testutil.QueueErrorCount(t, "cert-drift-auditor")
		a.directSyncReplicatedSecret(ctx, resyncRef, resyncKey, authorizedSrc)
		if _, ok := a.directSyncHeals.Last(replStreakKey(resyncKey)); ok {
			t.Fatal("failed patch stamped directSyncHeals cooldown")
		}
		if got := testutil.QueueErrorCount(t, "cert-drift-auditor") - before; got != 1 {
			t.Fatalf("queue errors delta = %v, want 1", got)
		}
	})
}

func TestReplicateToMissingTargetsDetection(t *testing.T) {
	testutil.CleanupMetric(t, metrics.ReplicatedSecretDrift, "ns-present", "wildcard-tls", "default/wildcard-tls")
	testutil.CleanupMetric(t, metrics.ReplicatedSecretDrift, "ns-missing", "wildcard-tls", "default/wildcard-tls")
	testutil.CleanupMetric(t, metrics.ReplicatedSecretDrift, "ns-term", "wildcard-tls", "default/wildcard-tls")
	testutil.CleanupMetric(t, metrics.ReplicatedSecretDrift, "ns-absent", "wildcard-tls", "default/wildcard-tls")

	src := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: "wildcard-tls",
			Annotations: map[string]string{
				replicateToAnno: "ns-present, ns-missing, ns-missing, ns-term, ns-absent, default, .*, ns-[a-z]+",
			},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{"tls.crt": []byte("CERT")},
	}
	presentCopy := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ns-present", Name: "wildcard-tls",
			Annotations: map[string]string{replicatedFromAnno: "default/wildcard-tls"},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{"tls.crt": []byte("CERT")},
	}
	nsDefault := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}}
	nsPresent := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-present"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}}
	nsMissing := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-missing"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}}
	nsTerm := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-term"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceTerminating}}

	cs := fake.NewSimpleClientset(src, presentCopy, nsDefault, nsPresent, nsMissing, nsTerm)
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())

	// Scan 1: below replicationDriftScans threshold.
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := driftGauge("ns-missing", "wildcard-tls", "default/wildcard-tls"); got != 0 {
		t.Fatalf("missing target gauge after 1 scan = %v, want 0", got)
	}

	// Scan 2: missing active literal target latches 1; present/terminating/absent/regex stay 0.
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := driftGauge("ns-missing", "wildcard-tls", "default/wildcard-tls"); got != 1 {
		t.Fatalf("missing target gauge after 2 scans = %v, want 1", got)
	}
	if got := driftGauge("ns-present", "wildcard-tls", "default/wildcard-tls"); got != 0 {
		t.Fatalf("present target gauge = %v, want 0", got)
	}
	if got := driftGauge("ns-term", "wildcard-tls", "default/wildcard-tls"); got != 0 {
		t.Fatalf("terminating target gauge = %v, want 0", got)
	}
	if got := driftGauge("ns-absent", "wildcard-tls", "default/wildcard-tls"); got != 0 {
		t.Fatalf("non-existent target gauge = %v, want 0", got)
	}

	// Creating the target Secret clears the series on the next scan.
	if _, err := cs.CoreV1().Secrets("ns-missing").Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns-missing", Name: "wildcard-tls"},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{"tls.crt": []byte("CERT")},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := driftGauge("ns-missing", "wildcard-tls", "default/wildcard-tls"); got != 0 {
		t.Fatalf("target gauge did not clear after secret created: %v", got)
	}

	// Namespace list errors carry forward previously-emitted drift series
	// and preserve streaks without failing run().
	cs.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("namespaces list unavailable")
	})
	// Re-arm ns-missing drift (delete the secret we just created and run 2 scans without reactor).
	cs.ReactionChain = cs.ReactionChain[1:]
	if err := cs.CoreV1().Secrets("ns-missing").Delete(ctx, "wildcard-tls", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := a.run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := driftGauge("ns-missing", "wildcard-tls", "default/wildcard-tls"); got != 1 {
		t.Fatalf("pre-outage missing target gauge = %v, want 1", got)
	}
	cs.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("namespaces list unavailable")
	})
	if err := a.run(ctx); err != nil {
		t.Fatalf("namespaces list error broke run(): %v", err)
	}
	if got := driftGauge("ns-missing", "wildcard-tls", "default/wildcard-tls"); got != 1 {
		t.Fatalf("namespaces list error pruned active drift gauge = %v, want 1 (carried forward)", got)
	}
	if got := a.replicationMismatch.Count("ns-missing/wildcard-tls/default/wildcard-tls"); got < 2 {
		t.Fatalf("namespaces list error wiped replicationMismatch streak = %d, want >=2", got)
	}

	// A previously drifted replicated-from copy that converged in this sweep
	// must NOT be re-carried as missing if namespaces list fails.
	cs.ReactionChain = cs.ReactionChain[1:]
	if _, err := cs.CoreV1().Secrets("ns-present").Update(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "ns-present",
			Name:        "wildcard-tls",
			Annotations: map[string]string{replicatedFromAnno: "default/wildcard-tls"},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{"tls.crt": []byte("DRIFTED")},
	}, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := a.run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := driftGauge("ns-present", "wildcard-tls", "default/wildcard-tls"); got != 1 {
		t.Fatalf("pre-converge replicated-from gauge = %v, want 1", got)
	}
	if _, err := cs.CoreV1().Secrets("ns-present").Update(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "ns-present",
			Name:        "wildcard-tls",
			Annotations: map[string]string{replicatedFromAnno: "default/wildcard-tls"},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{"tls.crt": []byte("CERT")},
	}, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	cs.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("namespaces list unavailable")
	})
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := driftGauge("ns-present", "wildcard-tls", "default/wildcard-tls"); got != 0 {
		t.Fatalf("converged replicated-from gauge = %v, want 0", got)
	}
	if _, pinned := a.seenReplication.Last()[replicationMetricKey{
		namespace: "ns-present", name: "wildcard-tls", source: "default/wildcard-tls",
	}]; pinned {
		t.Fatal("converged present secret remained pinned in seenReplication after namespace list error")
	}
}

func TestReplicatedSecretAuditGatesAndDryRun(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	t.Run("maintenance mutex active defers resync and direct sync", func(t *testing.T) {
		dest := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "app", Name: "dest-tls",
				Annotations: map[string]string{replicatedFromVersionAnno: "42"},
			},
		}
		cordoned := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "n1"},
			Spec:       corev1.NodeSpec{Unschedulable: true},
		}
		cs := fake.NewSimpleClientset(dest, cordoned)
		patches := 0
		cs.PrependReactor("patch", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
			patches++
			return false, nil, nil
		})
		a := newCertDriftAuditor(cs, cdaDyn(), now)
		a.forceReplicationResync(ctx, resyncRef, resyncKey, authorizedSrc)
		a.directSyncReplicatedSecret(ctx, resyncRef, resyncKey, authorizedSrc)
		if patches != 0 {
			t.Fatalf("expected 0 patches under active maintenance mutex, got %d", patches)
		}
	})

	t.Run("dry-run suppresses resync and refunds budget", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })
		dest := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "app", Name: "dest-tls",
				Annotations: map[string]string{
					replicatedFromVersionAnno: "42",
					kube.AnnoSelfHeal:         "audit",
				},
			},
		}
		cs := fake.NewSimpleClientset(dest)
		patches := 0
		cs.PrependReactor("patch", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
			patches++
			return false, nil, nil
		})
		dyn := cdaDyn()
		a := newCertDriftAuditor(cs, dyn, now)
		ref := resyncRef
		ref.obj = dest
		a.forceReplicationResync(ctx, ref, resyncKey, authorizedSrc)
		if patches != 0 {
			t.Fatalf("expected 0 patches under self-heal=audit, got %d", patches)
		}
		if _, stamped := a.resyncHeals.Last(replStreakKey(resyncKey)); stamped {
			t.Fatal("dry-run must not stamp resyncHeals")
		}
		if proceed, _ := heal.Gate(ctx, logr.Discard(), nil, cs, dyn, "after", now); !proceed {
			t.Fatal("expected budget grant to be refunded after dry-run suppression")
		}
	})

	t.Run("FluxPatchGate defers Flux-owned secret after loop threshold and refunds budget", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		heal.ConfigureFluxConflictLoop(2, 30*time.Minute)
		t.Cleanup(func() {
			heal.ConfigureBudget(0, 0)
			heal.ConfigureFluxConflictLoop(0, 0)
		})
		dest := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       "app",
				Name:            "dest-tls",
				ResourceVersion: "12",
				Annotations:     map[string]string{replicatedFromAnno: "ca/ca-src"},
				ManagedFields: []metav1.ManagedFieldsEntry{
					{Manager: "kustomize-controller", Operation: "Update"},
				},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": []byte("OLD")},
		}
		// Prime FluxPatchGate so next call trips the loop limit (max=2).
		if !heal.FluxPatchGate("secret", dest, "replicated-secret-audit:app/dest-tls", now.Add(-time.Minute)) {
			t.Fatal("priming FluxPatchGate failed")
		}
		cs := fake.NewSimpleClientset(dest)
		patches := 0
		cs.PrependReactor("patch", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
			patches++
			return false, nil, nil
		})
		dyn := cdaDyn()
		a := newCertDriftAuditor(cs, dyn, now)
		ref := resyncRef
		ref.obj = dest
		a.directSyncReplicatedSecret(ctx, ref, resyncKey, authorizedSrc)
		if patches != 0 {
			t.Fatalf("expected 0 patches after FluxPatchGate tripped, got %d", patches)
		}
		if proceed, _ := heal.Gate(ctx, logr.Discard(), nil, cs, dyn, "after-flux", now); !proceed {
			t.Fatal("expected budget grant to be refunded after FluxPatchGate deferral")
		}
	})
}

func TestH7ReplicatedSourceGetErrorIncErrors(t *testing.T) {
	copySec := replicatedSecret("apps", "tls-copy", "ca/ca-src", "OLD")
	cs := fake.NewSimpleClientset(copySec)
	cs.PrependReactor("get", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
		ga := a.(ktesting.GetAction)
		if ga.GetNamespace() == "ca" && ga.GetName() == "ca-src" {
			return true, nil, errors.New("apiserver transient 503")
		}
		return false, nil, nil
	})
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())
	a.queue = "cert-drift-auditor-h7"
	before := testutil.QueueErrorCount(t, a.queue)
	if err := a.run(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if delta := testutil.QueueErrorCount(t, a.queue) - before; delta != 1 {
		t.Fatalf("expected +1 IncError on replicated source secret Get error, got %v", delta)
	}
}

func TestC1SourceAuthorizesReplicationMatrix(t *testing.T) {
	mkSrc := func(st corev1.SecretType, annos map[string]string) *corev1.Secret {
		return &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "cert-manager", Name: "root-ca", Annotations: annos},
			Type:       st,
			Data:       map[string][]byte{"tls.crt": []byte("CRT"), "tls.key": []byte("KEY")},
		}
	}

	cases := []struct {
		name   string
		src    *corev1.Secret
		destNS string
		want   bool
	}{
		{"nil source", nil, "app", false},
		{"empty destNS", mkSrc(corev1.SecretTypeTLS, map[string]string{replicateToAnno: ".*"}), "", false},
		{"no auth annotations", mkSrc(corev1.SecretTypeTLS, nil), "app", false},
		{"opaque type rejected even with replicate-to", mkSrc(corev1.SecretTypeOpaque, map[string]string{replicateToAnno: "app"}), "app", false},
		{"literal replicate-to exact match", mkSrc(corev1.SecretTypeTLS, map[string]string{replicateToAnno: "other, app"}), "app", true},
		{"literal replicate-to must not prefix-match app-evil", mkSrc(corev1.SecretTypeTLS, map[string]string{replicateToAnno: "app"}), "app-evil", false},
		{"literal replicate-to must not suffix-match my-app", mkSrc(corev1.SecretTypeTLS, map[string]string{replicateToAnno: "app"}), "my-app", false},
		{"regex replicate-to anchored match", mkSrc(corev1.SecretTypeTLS, map[string]string{replicateToAnno: "team-[a-z]+, app-[0-9]+"}), "app-42", true},
		{"regex replicate-to quantifier with comma", mkSrc(corev1.SecretTypeTLS, map[string]string{replicateToAnno: "other, app-[0-9]{1,2}"}), "app-42", true},
		{"regex replicate-to quantifier with comma rejects overflow", mkSrc(corev1.SecretTypeTLS, map[string]string{replicateToAnno: "other, app-[0-9]{1,2}"}), "app-420", false},
		{"regex replicate-to anchored mismatch", mkSrc(corev1.SecretTypeTLS, map[string]string{replicateToAnno: "app-[0-9]+"}), "app-42-evil", false},
		{"regex alternation anchored", mkSrc(corev1.SecretTypeTLS, map[string]string{replicateToAnno: "foo|bar"}), "foo-evil", false},
		{"invalid regex fails closed", mkSrc(corev1.SecretTypeTLS, map[string]string{replicateToAnno: "[invalid"}), "app", false},
		{"pull allowed=true without allowed-namespaces denied", mkSrc(corev1.SecretTypeTLS, map[string]string{replicationAllowedAnno: "true"}), "app", false},
		{"pull allowed=false with matching namespaces denied", mkSrc(corev1.SecretTypeTLS, map[string]string{replicationAllowedAnno: "false", replicationAllowedNamespacesAnno: "app"}), "app", false},
		{"pull allowed=true with matching csv/regex allowed", mkSrc(corev1.SecretTypeTLS, map[string]string{replicationAllowedAnno: "true", replicationAllowedNamespacesAnno: "ns-a, app-.*"}), "app-prod", true},
		{"pull allowed=true with non-matching namespaces denied", mkSrc(corev1.SecretTypeTLS, map[string]string{replicationAllowedAnno: "true", replicationAllowedNamespacesAnno: "ns-a, ns-b"}), "app", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sourceAuthorizesReplication(tc.src, tc.destNS); got != tc.want {
				t.Fatalf("sourceAuthorizesReplication(..., %q) = %v, want %v", tc.destNS, got, tc.want)
			}
		})
	}
}

func TestC1ReplicatedDriftRefusesUnauthorizedCrossNamespaceSyncAndAllowsPullAuth(t *testing.T) {
	t.Run("unauthorized and non-TLS sources never resync or direct-sync", func(t *testing.T) {
		testutil.CleanupMetric(t, metrics.ReplicatedSecretDrift, "tenant-a", "stolen-ca", "cert-manager/root-ca")
		testutil.CleanupMetric(t, metrics.ReplicatedSecretDrift, "tenant-b", "wrong-ns", "cert-manager/pull-ca")
		testutil.CleanupMetric(t, metrics.ReplicatedSecretDrift, "tenant-c", "opaque-src", "cert-manager/opaque-ca")

		// 1. Source TLS Secret with NO replication annotations.
		unauthSrc := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "cert-manager", Name: "root-ca"},
			Type:       corev1.SecretTypeTLS,
			Data: map[string][]byte{
				"tls.crt": []byte("VICTIM-CERT"),
				"tls.key": []byte("VICTIM-PRIVATE-KEY"),
				"ca.crt":  []byte("VICTIM-CA"),
			},
		}
		destUnauth := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "tenant-a", Name: "stolen-ca",
				Annotations: map[string]string{
					replicatedFromAnno:        "cert-manager/root-ca",
					replicatedFromVersionAnno: "1",
				},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": []byte("DUMMY"), "tls.key": []byte("DUMMY-KEY")},
		}

		// 2. Pull-enabled source restricted to "allowed-ns", referenced from "tenant-b".
		pullRestrictedSrc := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "cert-manager", Name: "pull-ca",
				Annotations: map[string]string{
					replicationAllowedAnno:           "true",
					replicationAllowedNamespacesAnno: "allowed-ns",
				},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": []byte("PULL-CERT"), "tls.key": []byte("PULL-KEY")},
		}
		destWrongNS := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "tenant-b", Name: "wrong-ns",
				Annotations: map[string]string{
					replicatedFromAnno:        "cert-manager/pull-ca",
					replicatedFromVersionAnno: "2",
				},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": []byte("DUMMY"), "tls.key": []byte("DUMMY-KEY")},
		}

		// 3. Opaque source even with replicate-to annotation.
		opaqueSrc := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "cert-manager", Name: "opaque-ca",
				Annotations: map[string]string{replicateToAnno: "tenant-c"},
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{"tls.crt": []byte("OPAQUE-CERT"), "tls.key": []byte("OPAQUE-KEY")},
		}
		destOpaqueSrc := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "tenant-c", Name: "opaque-src",
				Annotations: map[string]string{
					replicatedFromAnno:        "cert-manager/opaque-ca",
					replicatedFromVersionAnno: "3",
				},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": []byte("DUMMY"), "tls.key": []byte("DUMMY-KEY")},
		}

		cs := fake.NewSimpleClientset(unauthSrc, destUnauth, pullRestrictedSrc, destWrongNS, opaqueSrc, destOpaqueSrc)
		patchCalls := 0
		cs.PrependReactor("patch", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
			patchCalls++
			return false, nil, nil
		})
		a := newCertDriftAuditor(cs, cdaDyn(), time.Now())
		for scan := 1; scan <= 5; scan++ {
			if err := a.run(ctx); err != nil {
				t.Fatalf("scan %d: %v", scan, err)
			}
		}
		if patchCalls != 0 {
			t.Fatalf("unauthorized cross-ns replicated secrets triggered %d patch calls, want 0", patchCalls)
		}
		for _, tc := range []struct{ ns, name, src string }{
			{"tenant-a", "stolen-ca", "cert-manager/root-ca"},
			{"tenant-b", "wrong-ns", "cert-manager/pull-ca"},
			{"tenant-c", "opaque-src", "cert-manager/opaque-ca"},
		} {
			if got := driftGauge(tc.ns, tc.name, tc.src); got != 0 {
				t.Fatalf("C1 oracle/cardinality leak: ReplicatedSecretDrift(%s,%s,%s) = %v, want 0", tc.ns, tc.name, tc.src, got)
			}
			k := replicationMetricKey{namespace: tc.ns, name: tc.name, source: tc.src}
			if _, ok := a.seenReplication.Last()[k]; ok {
				t.Fatalf("C1 leak: seenReplication retained unauthorized key %+v", k)
			}
			if streak := a.replicationMismatch.Count(replStreakKey(k)); streak != 0 {
				t.Fatalf("C1 leak: replicationMismatch streak=%d for unauthorized key %+v, want 0", streak, k)
			}
		}
		for _, check := range []struct{ ns, name string }{
			{"tenant-a", "stolen-ca"},
			{"tenant-b", "wrong-ns"},
			{"tenant-c", "opaque-src"},
		} {
			got, _ := cs.CoreV1().Secrets(check.ns).Get(ctx, check.name, metav1.GetOptions{})
			if got.Annotations[replicatedFromVersionAnno] == "" {
				t.Fatalf("%s/%s had replicated-from-version stripped despite unauthorized source", check.ns, check.name)
			}
			if !bytes.Equal(got.Data["tls.key"], []byte("DUMMY-KEY")) {
				t.Fatalf("%s/%s leaked source tls.key=%q", check.ns, check.name, got.Data["tls.key"])
			}
		}
	})

	t.Run("pull-authorized TLS source allows resync at scan 2 and direct sync at scan 4", func(t *testing.T) {
		testutil.CleanupMetric(t, metrics.ReplicatedSecretDrift, "app-prod", "pull-copy", "cert-manager/pull-ok")
		src := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "cert-manager", Name: "pull-ok",
				Annotations: map[string]string{
					replicationAllowedAnno:           "true",
					replicationAllowedNamespacesAnno: "other, app-.*",
				},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": []byte("NEW-CERT"), "tls.key": []byte("NEW-KEY")},
		}
		dest := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "app-prod", Name: "pull-copy",
				Annotations: map[string]string{
					replicatedFromAnno:        "cert-manager/pull-ok",
					replicatedFromVersionAnno: "7",
				},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": []byte("OLD-CERT"), "tls.key": []byte("OLD-KEY")},
		}
		cs := fake.NewSimpleClientset(src, dest)
		a := newCertDriftAuditor(cs, cdaDyn(), time.Now())
		for scan := 1; scan <= 4; scan++ {
			if err := a.run(ctx); err != nil {
				t.Fatalf("scan %d: %v", scan, err)
			}
			if scan == 2 {
				got2, _ := cs.CoreV1().Secrets("app-prod").Get(ctx, "pull-copy", metav1.GetOptions{})
				if _, ok := got2.Annotations[replicatedFromVersionAnno]; ok {
					t.Fatal("scan 2 did not strip replicated-from-version for pull-authorized source")
				}
			}
		}
		got4, _ := cs.CoreV1().Secrets("app-prod").Get(ctx, "pull-copy", metav1.GetOptions{})
		if !bytes.Equal(got4.Data["tls.crt"], []byte("NEW-CERT")) || !bytes.Equal(got4.Data["tls.key"], []byte("NEW-KEY")) {
			t.Fatalf("scan 4 did not direct-sync pull-authorized source: %v", got4.Data)
		}
	})
}
