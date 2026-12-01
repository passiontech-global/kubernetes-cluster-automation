// dryrun_test.go — regression coverage for dry-run / self-heal enforcement and
// clock-seam usage in coredns-patcher (Deployment spec, boost stamp cleanup, Corefile).
package corednspatcher

import (
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
)

func TestCoreDNSPatcherDryRunAndClockSeam(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	dep := corednsDeploy("ScheduleAnyway", 0)
	dep.Annotations = map[string]string{
		kube.AnnoSelfHeal:          "audit",
		kube.AnnoCoreDNSBoostUntil: now.Add(-time.Minute).UTC().Format(time.RFC3339),
		kube.AnnoCoreDNSBoostBase:  "4",
	}
	cm := corefileConfigMap(k0sCorefile)
	cm.Annotations = map[string]string{kube.AnnoSelfHeal: "audit"}

	cs := fake.NewSimpleClientset(dep, cm)
	var patches atomic.Int32
	cs.PrependReactor("patch", "*", func(ktesting.Action) (bool, runtime.Object, error) {
		patches.Add(1)
		return false, nil, nil
	})

	r := &corednsPatcher{
		cs:         cs,
		zoneWhen:   "DoNotSchedule",
		minDomains: 2,
		now:        shared.NewClock(func() time.Time { return now }),
	}
	if _, err := r.Reconcile(t.Context(), reconcile.Request{}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if patches.Load() != 0 {
		t.Fatalf("expected 0 patches under self-heal=audit, got %d", patches.Load())
	}

	heal.ConfigureDryRun(false, map[string]bool{"coredns-patcher": true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
	dep.Annotations[kube.AnnoSelfHeal] = ""
	cm.Annotations[kube.AnnoSelfHeal] = ""
	cs2 := fake.NewSimpleClientset(dep, cm)
	patches.Store(0)
	cs2.PrependReactor("patch", "*", func(ktesting.Action) (bool, runtime.Object, error) {
		patches.Add(1)
		return false, nil, nil
	})
	r2 := &corednsPatcher{
		cs:         cs2,
		zoneWhen:   "DoNotSchedule",
		minDomains: 2,
		now:        shared.NewClock(func() time.Time { return now }),
	}
	if _, err := r2.Reconcile(heal.WithModule(t.Context(), "coredns-patcher"), reconcile.Request{}); err != nil {
		t.Fatalf("Reconcile dry-run: %v", err)
	}
	if patches.Load() != 0 {
		t.Fatalf("expected 0 patches under dry-run module, got %d", patches.Load())
	}
}
