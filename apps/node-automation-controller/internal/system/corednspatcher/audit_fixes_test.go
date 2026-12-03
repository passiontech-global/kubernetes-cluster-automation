package corednspatcher

import (
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

func TestM35CoreDNSServeStaleEnvWarnfDisableDenialAndRVPin(t *testing.T) {
	if got := corednsServeStale("0s"); got != "" {
		t.Fatalf("corednsServeStale(0s) = %q, want empty string (disabled)", got)
	}
	var warnMsg string
	var warnKV []any
	envx.SetWarnf(func(msg string, kv ...any) {
		warnMsg = msg
		warnKV = kv
	})
	t.Cleanup(func() { envx.SetWarnf(nil) })
	if got := corednsServeStale("bogus"); got != "1h" {
		t.Fatalf("corednsServeStale(bogus) = %q, want 1h", got)
	}
	if strings.Contains(warnMsg, "%q") || len(warnKV)%2 != 0 || len(warnKV) == 0 {
		t.Fatalf("envx.Warnf must use clean message + even KV pairs, got msg=%q kv=%v", warnMsg, warnKV)
	}

	// Inline block containing `disable denial` must NOT be split across two lines.
	rewritten, changed := corefileCacheHeal("cache 30 { disable denial }", "1h")
	if !changed || !strings.Contains(rewritten, "disable denial") {
		t.Fatalf("corefileCacheHeal corrupted `disable denial`: changed=%v out=%q", changed, rewritten)
	}

	// Corefile patch pins metadata.resourceVersion.
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       corednsConfigNS,
			Name:            corednsConfigName,
			ResourceVersion: "99",
		},
		Data: map[string]string{corednsCorefile: ".:53 {\n    cache 30\n}\n"},
	}
	cs := fake.NewSimpleClientset(cm)
	var patchStr string
	cs.PrependReactor("patch", "configmaps", func(a ktesting.Action) (bool, runtime.Object, error) {
		patchStr = string(a.(ktesting.PatchAction).GetPatch())
		return false, nil, nil
	})
	r := &corednsPatcher{cs: cs, serveStale: "1h", now: shared.SystemClock}
	if err := r.reconcileCorefile(t.Context(), time.Now()); err != nil {
		t.Fatalf("reconcileCorefile: %v", err)
	}
	if !strings.Contains(patchStr, `"resourceVersion":"99"`) {
		t.Fatalf("Corefile patch missing resourceVersion precondition: %s", patchStr)
	}
}

func TestM36CoreDNSNilProbesOmittedAndL15ErrorZeroResult(t *testing.T) {
	d := corednsDeploy("ScheduleAnyway", 0)
	d.Spec.Template.Spec.Containers[0].LivenessProbe = nil
	d.Spec.Template.Spec.Containers[0].ReadinessProbe = nil
	// Trigger drift on another field (strategy) to ensure patch renders WITHOUT livenessProbe/readinessProbe.
	d.Spec.Strategy.RollingUpdate = nil

	cs := fake.NewSimpleClientset(d)
	var patchStr string
	cs.PrependReactor("patch", "deployments", func(a ktesting.Action) (bool, runtime.Object, error) {
		patchStr = string(a.(ktesting.PatchAction).GetPatch())
		return false, nil, nil
	})
	r := &corednsPatcher{cs: cs, zoneWhen: "ScheduleAnyway", now: shared.SystemClock}
	if _, err := r.Reconcile(t.Context(), reconcile.Request{}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if strings.Contains(patchStr, "livenessProbe") || strings.Contains(patchStr, "readinessProbe") {
		t.Fatalf("CoreDNS patch must omit nil probes to avoid 422 Invalid: %s", patchStr)
	}

	// L15: error from clearExpiredBoost must return zero ctrl.Result{}.
	dPinned := corednsDeploy("ScheduleAnyway", 0)
	dPinned.Annotations = map[string]string{
		"passiontech.dev/coredns-boost-until": "2020-01-01T00:00:00Z",
	}
	csErr := fake.NewSimpleClientset(dPinned)
	csErr.PrependReactor("patch", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("patch expired boost failed")
	})
	rErr := &corednsPatcher{cs: csErr, zoneWhen: "ScheduleAnyway", now: shared.SystemClock}
	res, err := rErr.Reconcile(t.Context(), reconcile.Request{})
	if err == nil || res.RequeueAfter != 0 {
		t.Fatalf("error path returned (RequeueAfter=%s, err=%v), want (0, non-nil)", res.RequeueAfter, err)
	}
}
