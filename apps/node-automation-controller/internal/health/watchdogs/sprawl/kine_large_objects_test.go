package sprawl

import (
	"context"
	"strings"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestKineLargeObjectsHelmReleaseAndCRD1MiBThresholdVs512KiBStrict(t *testing.T) {
	kineLargeObjectBytesGauge.Reset()
	sprawlResetKineCRDGauges()
	t.Cleanup(func() {
		kineLargeObjectBytesGauge.Reset()
		sprawlResetKineCRDGauges()
	})

	midPayload := make([]byte, 700*1024) // > 512 KiB, < 1 MiB
	over1MiB := make([]byte, 1100*1024)  // > 1 MiB
	regPayload := make([]byte, 600*1024) // > 512 KiB, < 1 MiB

	// Allowed: Helm release Secrets <= 1 MiB (by Type and by sh.helm.release.v1.* prefix).
	helmByType := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "flux-system", Name: "helm-chart-custom"},
		Type:       helmReleaseSecretType,
		Data:       map[string][]byte{"release": midPayload},
	}
	helmByPrefix := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "flux-system", Name: "sh.helm.release.v1.argocd.v5"},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"release": midPayload},
	}
	// Flagged: Helm release Secret > 1 MiB.
	helmTooBig := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "flux-system", Name: "sh.helm.release.v1.huge.v1"},
		Type:       helmReleaseSecretType,
		Data:       map[string][]byte{"release": over1MiB},
	}
	// Flagged strictly at 512 KiB: regular Opaque Secret and ConfigMap.
	regularSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "regular-big"},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"blob": regPayload},
	}
	regularCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "cm-big"},
		BinaryData: map[string][]byte{"blob": regPayload},
	}

	// Individual CRDs: 700 KiB CRD allowed, >1 MiB CRD flagged, while aggregate CRD budget remains active.
	midCRD := sprawlMakeSmallCRD("remotemachines.infrastructure.cluster.x-k8s.io", "1")
	bigCRD := sprawlMakeSmallCRD("giant.example.io", "1")
	tbl := kube.NewCRDSizeTable(64)
	tbl.Record(midCRD.GetName(), "1", 700*1024)
	tbl.Record(bigCRD.GetName(), "1", 1100*1024)

	d := probetest.NewDeps(
		fake.NewSimpleClientset(helmByType, helmByPrefix, helmTooBig, regularSecret, regularCM),
		sprawlDyn(midCRD, bigCRD),
	)
	d.CRDSize = tbl
	chk := newSprawlTestHarness(d)
	chk.kineCadence = probefw.HeavyCadence{Interval: 30 * time.Minute}
	chk.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
		return 1024, 10 * time.Millisecond, nil
	}

	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass {
		t.Fatalf("expected FAIL for >512KiB regular Secret/ConfigMap and >1MiB Helm Secret/CRD, got %+v", res)
	}

	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
		map[string]string{"kind": "secret", "namespace": "flux-system", "name": helmByType.Name}); ok {
		t.Fatalf("700 KiB helm.sh/release.v1 Secret wrongly flagged")
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
		map[string]string{"kind": "secret", "namespace": "flux-system", "name": helmByPrefix.Name}); ok {
		t.Fatalf("700 KiB sh.helm.release.v1.* Secret wrongly flagged")
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
		map[string]string{"kind": "customresourcedefinition", "namespace": "", "name": midCRD.GetName()}); ok {
		t.Fatalf("700 KiB CRD wrongly flagged individually under 1 MiB guard")
	}

	for _, want := range []struct {
		kind, ns, name string
		minVal         float64
	}{
		{"secret", "flux-system", helmTooBig.Name, kineLargeHelmAndCRDThreshold},
		{"secret", "apps", regularSecret.Name, kineLargeObjectThreshold},
		{"configmap", "apps", regularCM.Name, kineLargeObjectThreshold},
		{"customresourcedefinition", "", bigCRD.GetName(), kineLargeHelmAndCRDThreshold},
	} {
		v, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
			map[string]string{"kind": want.kind, "namespace": want.ns, "name": want.name})
		if !ok || v <= want.minVal {
			t.Fatalf("%s %s/%s gauge = (%v, %v), want >%v", want.kind, want.ns, want.name, v, ok, want.minVal)
		}
		if !strings.Contains(res.Why, want.name) {
			t.Fatalf("finding Why missing %s: %q", want.name, res.Why)
		}
	}
	if !strings.Contains(res.Why, "Kine row guard 1048576") || !strings.Contains(res.Why, "Kine row guard 524288") {
		t.Fatalf("expected both 1048576 and 524288 thresholds reported in Why: %q", res.Why)
	}
	if got := ptestutil.ToFloat64(kineCRDTotalBytesGauge); got != float64(1800*1024) {
		t.Fatalf("aggregate CRD bytes gauge = %v, want %d (must continue summing sub-1MiB CRDs)", got, 1800*1024)
	}
}
