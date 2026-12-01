// dryrun_test.go — regression coverage for dry-run / self-heal enforcement across
// certmanagerreaper duties (certificate_reap, stuck_certificaterequest_reap, solver_gc).
package certmanagerreaper

import (
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestCertManagerReaperDryRun(t *testing.T) {
	now := time.Now()

	t.Run("self-heal=audit on Certificate suppresses Order reap without burning reset budget", func(t *testing.T) {
		cert := cmrCert("apps", "web-tls", "False", "")
		cert.SetAnnotations(map[string]string{kube.AnnoSelfHeal: "audit"})
		cr := cmrCertRequestReady("apps", "web-tls-cr", "web-tls", 2*time.Hour)
		ord := cmrOrderOwned("apps", "web-tls-ord", "pending", 2*time.Hour, "web-tls-cr")
		ch := cmrChallenge("apps", "web-tls-ch", true, true, 2*time.Hour, "web-tls-ord")

		dyn := testutil.NewDynWithCRDs(cert, cr, ord, ch)
		var writes atomic.Int32
		for _, v := range []string{"delete", "patch"} {
			dyn.PrependReactor(v, "*", func(ktesting.Action) (bool, runtime.Object, error) {
				writes.Add(1)
				return false, nil, nil
			})
		}

		r := &certManagerReaper{
			cs:                  fake.NewSimpleClientset(),
			dyn:                 dyn,
			queue:               "certmanager-reaper",
			now:                 shared.NewClock(func() time.Time { return now }),
			issuerBrakeDisabled: true,
			solverGCDisabled:    true,
		}
		if err := r.run(ctx); err != nil {
			t.Fatalf("run: %v", err)
		}
		if writes.Load() != 0 {
			t.Fatalf("expected 0 writes under self-heal=audit, got %d", writes.Load())
		}
		if st := r.resets["apps/web-tls"]; st != nil && st.total != 0 {
			t.Fatalf("dry-run incremented reset budget total=%d, want 0", st.total)
		}
	})

	t.Run("dry-run module suppresses stuck CertificateRequest delete and solver GC", func(t *testing.T) {
		heal.ConfigureDryRun(false, map[string]bool{"certmanager-reaper": true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

		cert := cmrCert("apps", "cr-tls", "False", "")
		cr := cmrCertRequest("apps", "cr-tls-1", "cr-tls")
		cr.SetCreationTimestamp(metav1.NewTime(now.Add(-2 * time.Hour)))
		pod := solverPod("apps", "cm-acme-http-solver-abc", "missing-ch", "uid-missing")

		dyn := testutil.NewDynWithCRDs(cert, cr)
		cs := fake.NewSimpleClientset(pod)
		var writes atomic.Int32
		for _, v := range []string{"delete", "patch"} {
			dyn.PrependReactor(v, "*", func(ktesting.Action) (bool, runtime.Object, error) {
				writes.Add(1)
				return false, nil, nil
			})
			cs.PrependReactor(v, "*", func(ktesting.Action) (bool, runtime.Object, error) {
				writes.Add(1)
				return false, nil, nil
			})
		}

		r := &certManagerReaper{
			cs:                  cs,
			dyn:                 dyn,
			queue:               "certmanager-reaper",
			now:                 shared.NewClock(func() time.Time { return now }),
			issuerBrakeDisabled: true,
		}
		dctx := heal.WithModule(ctx, "certmanager-reaper")
		if err := r.run(dctx); err != nil {
			t.Fatalf("run: %v", err)
		}
		if writes.Load() != 0 {
			t.Fatalf("expected 0 writes under dry-run, got %d", writes.Load())
		}
		if !cmrCRExists(t, dyn, "apps", "cr-tls-1") {
			t.Fatal("stuck CR deleted under dry-run")
		}
		if _, err := cs.CoreV1().Pods("apps").Get(ctx, "cm-acme-http-solver-abc", metav1.GetOptions{}); err != nil {
			t.Fatalf("solver pod deleted under dry-run: %v", err)
		}
	})
}
