// api_object_sprawl_report_gc_test.go — coverage for the
// api-object-sprawl-report-gc check: dead-owner report GC, census
// gauges and the superseded helm-secret cap.
package sprawl

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

type sprawlTestHarness struct {
	*apiObjectSprawlReportGCCheck
	mc *probefw.ManagedCheck
}

func (h *sprawlTestHarness) Run(ctx context.Context) probefw.Result {
	return h.mc.Run(ctx)
}

func newSprawlTestHarness(d *probefw.Deps) *sprawlTestHarness {
	c := &apiObjectSprawlReportGCCheck{
		Deps: d,
		kineCadence: probefw.HeavyCadence{
			Cycles:     probefw.HeavyScanCycles,
			StaggerKey: CheckNameAPIObjectSprawlReportGC + "-kine",
		},
		historyCadence: probefw.HeavyCadence{
			Cycles:     probefw.HeavyScanCycles,
			StaggerKey: CheckNameAPIObjectSprawlReportGC + "-history",
		},
		historyGCEnabled:        envx.Gate("NODE_AUTOMATION_SPRAWL_HISTORY_GC_ENABLED", true),
		orphanScrapeGCEnabled:   envx.Gate("ORPHAN_SCRAPE_CRD_GC_ENABLED", false),
		crdCountThreshold:       envx.GetenvIntMin(EnvKineCRDCountThreshold, kineCRDCountDefault, 1),
		crdTotalBytesThreshold:  int64(envx.GetenvIntMin(EnvKineCRDTotalBytesThreshold, kineCRDTotalBytesDefault, 1)),
		openAPIV3BytesThreshold: int64(envx.GetenvIntMin(EnvKineOpenAPIV3BytesThreshold, kineOpenAPIV3BytesDefault, 1)),
	}
	mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameAPIObjectSprawlReportGC,
		Gauge:     apiObjectCountGauge,
		WhyPrefix: "api object sprawl: ",
		JoinSep:   ", ",
		Run:       c.run,
	})
	return &sprawlTestHarness{apiObjectSprawlReportGCCheck: c, mc: mc}
}

// sprawlReport builds an unstructured report CR owned by ownerRef,
// created `age` ago. kind must pluralize to the GVR's resource — the
// fake dynamic client stores by guessed resource (same convention as
// every module test seeding unstructured CRs).
func sprawlReport(gvr schema.GroupVersionResource, kind, ns, name string,
	age time.Duration, owner *metav1.OwnerReference) *unstructured.Unstructured {

	obj := testutil.Unstructured(
		gvr.GroupVersion().WithKind(kind), ns, name, nil)
	obj.SetCreationTimestamp(metav1.NewTime(time.Now().Add(-age)))
	obj.SetUID(types.UID("uid-" + ns + "-" + name))
	if owner != nil {
		obj.SetOwnerReferences([]metav1.OwnerReference{*owner})
	}
	return obj
}

func sprawlOwner(kind, name string) *metav1.OwnerReference {
	return &metav1.OwnerReference{
		Kind: kind, Name: name, Controller: ptr.To(true)}
}

func liveReplicaSet(ns, name string) *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Namespace: ns, Name: name}}
}

func helmSecret(ns, release string, version int, status string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      fmt.Sprintf("sh.helm.release.v1.%s.v%d", release, version),
			Labels: map[string]string{
				"owner": "helm", "name": release,
				"version": fmt.Sprint(version), "status": status},
			UID: types.UID(fmt.Sprintf("uid-%s-%s-%d", ns, release, version)),
		},
		// The Secret type helm writes per revision — the literal the
		// shared prune (kube.PruneSupersededHelmSecrets) selects on.
		Type: corev1.SecretType("helm.sh/release.v1"),
	}
}

// sprawlDyn builds a dynamic fake covering the shared CRD table plus
// the argo rollouts kinds the rollout-scale-flap census/GC reads and
// the apiextensions CRDs the kine large-object census scans (the
// shared OpDyn table predates them).
func sprawlDyn(objs ...runtime.Object) dynamic.Interface {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[k8smeta.GVRArgoAnalysisRun] = "AnalysisRunList"
	kinds[k8smeta.GVRArgoExperiment] = "ExperimentList"
	kinds[k8smeta.GVRCustomResourceDefinition] = "CustomResourceDefinitionList"
	return testutil.NewFakeDyn(kinds, objs...)
}

func TestSprawlGCDeletesDeadOwnerReports(t *testing.T) {
	// Orphaned: owned by a ReplicaSet that is gone.
	orphan := sprawlReport(k8smeta.GVRVulnerabilityReport, "VulnerabilityReport",
		"apps", "vr-orphan", 3*time.Hour, sprawlOwner("ReplicaSet", "gone-rs"))
	// Live owner: the ReplicaSet exists.
	liveOwner := sprawlReport(k8smeta.GVRVulnerabilityReport, "VulnerabilityReport",
		"apps", "vr-live", 3*time.Hour, sprawlOwner("ReplicaSet", "live-rs"))
	// Too young: owner gone but under the orphan window.
	young := sprawlReport(k8smeta.GVRVulnerabilityReport, "VulnerabilityReport",
		"apps", "vr-young", 30*time.Minute, sprawlOwner("ReplicaSet", "gone-rs"))
	rs := liveReplicaSet("apps", "live-rs")
	cs := fake.NewSimpleClientset(rs)
	p := probetest.NewDeps(cs, sprawlDyn(orphan, liveOwner, young))
	res := probetest.Drive(t, t.Context(), p, NewAPIObjectSprawlReportGCCheck(p))
	if res.Pass {
		t.Fatalf("live orphans must fail: %+v", res)
	}
	if !strings.Contains(res.Why, "vulnerabilityreports") {
		t.Fatalf("why missing report kind: %q", res.Why)
	}
	if _, err := p.Dyn.Resource(k8smeta.GVRVulnerabilityReport).Namespace("apps").
		Get(t.Context(), "vr-orphan", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("dead-owner report should be deleted, err=%v", err)
	}
	for _, name := range []string{"vr-live", "vr-young"} {
		if _, err := p.Dyn.Resource(k8smeta.GVRVulnerabilityReport).Namespace("apps").
			Get(t.Context(), name, metav1.GetOptions{}); err != nil {
			t.Fatalf("report %s must survive: %v", name, err)
		}
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_api_object_count",
		map[string]string{"resource": "vulnerabilityreports", "namespace": "apps"}); !ok {
		t.Fatal("census gauge missing for vulnerabilityreports")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ephemeral_reports_orphaned",
		map[string]string{"kind": "vulnerabilityreport"}); !ok || v != 1 {
		t.Fatalf("orphan gauge = %v,%v want 1,true (only the dead-owner report)", v, ok)
	}
}

// sprawlArgoCR builds an AnalysisRun/Experiment with a status.phase.
func sprawlArgoCR(gvr schema.GroupVersionResource, kind, ns, name string,
	age time.Duration, phase string) *unstructured.Unstructured {
	obj := testutil.Unstructured(gvr.GroupVersion().WithKind(kind), ns, name,
		map[string]any{"status": map[string]any{"phase": phase}})
	obj.SetCreationTimestamp(metav1.NewTime(time.Now().Add(-age)))
	obj.SetUID(types.UID("uid-" + ns + "-" + name))
	return obj
}

// rollout-scale-flap — terminal-phase AnalysisRuns past the retention threshold
// are GC'd (the Rollouts controller never prunes them); Running ones
// and records inside the window survive.
func TestSprawlGCCollectsCompletedAnalysisRuns(t *testing.T) {
	done := sprawlArgoCR(k8smeta.GVRArgoAnalysisRun, "AnalysisRun",
		"apps", "ar-done", 3*time.Hour, "Successful")
	failed := sprawlArgoCR(k8smeta.GVRArgoAnalysisRun, "AnalysisRun",
		"apps", "ar-failed", 4*time.Hour, "Failed")
	running := sprawlArgoCR(k8smeta.GVRArgoAnalysisRun, "AnalysisRun",
		"apps", "ar-running", 5*time.Hour, "Running")
	young := sprawlArgoCR(k8smeta.GVRArgoAnalysisRun, "AnalysisRun",
		"apps", "ar-young", 30*time.Minute, "Successful")
	p := probetest.NewDeps(fake.NewSimpleClientset(), sprawlDyn(done, failed, running, young))
	res := probetest.Drive(t, t.Context(), p, NewAPIObjectSprawlReportGCCheck(p))
	if res.Pass {
		t.Fatalf("uncollected completed AnalysisRuns must fail: %+v", res)
	}
	for _, name := range []string{"ar-done", "ar-failed"} {
		if _, err := p.Dyn.Resource(k8smeta.GVRArgoAnalysisRun).Namespace("apps").
			Get(t.Context(), name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("completed AnalysisRun %s should be GC'd, err=%v", name, err)
		}
	}
	for _, name := range []string{"ar-running", "ar-young"} {
		if _, err := p.Dyn.Resource(k8smeta.GVRArgoAnalysisRun).Namespace("apps").
			Get(t.Context(), name, metav1.GetOptions{}); err != nil {
			t.Fatalf("AnalysisRun %s must survive: %v", name, err)
		}
	}
}

// rollout-scale-flap — the same GC covers Experiments: only the terminal phases
// (Successful/Failed/Error/Inconclusive) age out.
func TestSprawlGCCollectsCompletedExperiments(t *testing.T) {
	done := sprawlArgoCR(k8smeta.GVRArgoExperiment, "Experiment",
		"apps", "exp-done", 3*time.Hour, "Inconclusive")
	running := sprawlArgoCR(k8smeta.GVRArgoExperiment, "Experiment",
		"apps", "exp-running", 3*time.Hour, "Running")
	p := probetest.NewDeps(fake.NewSimpleClientset(), sprawlDyn(done, running))
	res := probetest.Drive(t, t.Context(), p, NewAPIObjectSprawlReportGCCheck(p))
	if res.Pass {
		t.Fatalf("uncollected completed Experiment must fail: %+v", res)
	}
	if _, err := p.Dyn.Resource(k8smeta.GVRArgoExperiment).Namespace("apps").
		Get(t.Context(), "exp-done", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("completed Experiment should be GC'd, err=%v", err)
	}
	if _, err := p.Dyn.Resource(k8smeta.GVRArgoExperiment).Namespace("apps").
		Get(t.Context(), "exp-running", metav1.GetOptions{}); err != nil {
		t.Fatalf("running Experiment must survive: %v", err)
	}
}

func TestSprawlGCPrunesSupersededHelmSecrets(t *testing.T) {
	var objs []runtime.Object
	for v := 1; v <= 13; v++ {
		objs = append(objs, helmSecret("apps", "myrelease", v, "superseded"))
	}
	// The newest revision is deployed — never a prune candidate.
	objs = append(objs, helmSecret("apps", "myrelease", 14, "deployed"))
	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, sprawlDyn())
	res := probetest.Drive(t, t.Context(), p, NewAPIObjectSprawlReportGCCheck(p))
	if res.Pass {
		t.Fatalf("superseded excess must fail: %+v", res)
	}
	remaining := 0
	list, err := cs.CoreV1().Secrets("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list secrets: %v", err)
	}
	for _, s := range list.Items {
		if s.Labels["status"] == "superseded" {
			remaining++
		}
	}
	if remaining != sprawlMaxSuperseded {
		t.Fatalf("superseded secrets = %d want %d", remaining, sprawlMaxSuperseded)
	}
	if _, err := cs.CoreV1().Secrets("apps").Get(t.Context(),
		"sh.helm.release.v1.myrelease.v14", metav1.GetOptions{}); err != nil {
		t.Fatalf("deployed revision must survive: %v", err)
	}
	// The OLDEST superseded die first — v1..v3 are the excess.
	if _, err := cs.CoreV1().Secrets("apps").Get(t.Context(),
		"sh.helm.release.v1.myrelease.v1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("oldest superseded secret should be pruned, err=%v", err)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_helm_release_secrets_excess",
		map[string]string{"namespace": "apps", "release": "myrelease"}); !ok || v != 3 {
		t.Fatalf("excess gauge = %v,%v want 3,true", v, ok)
	}
}

// Large Helm release secrets (>=512 KiB serialized JSON) tighten the
// superseded keep cap from 10 down to 0 when a live deployed revision
// exists (preserving deployed untouched and clearing KineLargeObjectDetected),
// while small releases (<512 KiB JSON) keep the standard cap of 10.
func TestSprawlGCPrunesLargeHelmSecretsToZeroAndKeepsSmallAtTen(t *testing.T) {
	largeBlob := make([]byte, kineLargeObjectThreshold+1024)
	smallBlob := []byte("small-chart-payload")

	var objs []runtime.Object
	// Large release ("external-secrets"): 6 superseded + 1 deployed -> keep 0 superseded.
	for v := 1; v <= 6; v++ {
		s := helmSecret("external-secrets", "external-secrets", v, "superseded")
		s.Data = map[string][]byte{"release": largeBlob}
		objs = append(objs, s)
	}
	deployedLarge := helmSecret("external-secrets", "external-secrets", 7, "deployed")
	deployedLarge.Data = map[string][]byte{"release": largeBlob}
	objs = append(objs, deployedLarge)

	// Small release ("small-app"): 12 superseded + 1 deployed -> keep 10 superseded.
	for v := 1; v <= 12; v++ {
		s := helmSecret("apps", "small-app", v, "superseded")
		s.Data = map[string][]byte{"release": smallBlob}
		objs = append(objs, s)
	}
	deployedSmall := helmSecret("apps", "small-app", 13, "deployed")
	deployedSmall.Data = map[string][]byte{"release": smallBlob}
	objs = append(objs, deployedSmall)

	testutil.CleanupMetric(t, helmSecretsExcessGauge, "external-secrets", "external-secrets")
	testutil.CleanupMetric(t, helmSecretsExcessGauge, "apps", "small-app")
	testutil.CleanupMetric(t, kineLargeObjectBytesGauge, "secret", "external-secrets", "sh.helm.release.v1.external-secrets.v7")

	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, sprawlDyn())
	res := probetest.Drive(t, t.Context(), p, NewAPIObjectSprawlReportGCCheck(p))
	if res.Pass {
		t.Fatalf("excess superseded secrets must fail: %+v", res)
	}

	// Verify large release pruned all 6 superseded (v1..v6) and kept deployed (v7).
	largeList, err := cs.CoreV1().Secrets("external-secrets").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list external-secrets: %v", err)
	}
	largeSuperseded := 0
	for _, s := range largeList.Items {
		if s.Labels["status"] == "superseded" {
			largeSuperseded++
		}
	}
	if largeSuperseded != sprawlLargeMaxSuperseded {
		t.Fatalf("large release superseded count = %d, want %d", largeSuperseded, sprawlLargeMaxSuperseded)
	}
	if _, err := cs.CoreV1().Secrets("external-secrets").Get(t.Context(),
		"sh.helm.release.v1.external-secrets.v7", metav1.GetOptions{}); err != nil {
		t.Fatalf("large release deployed v7 must survive: %v", err)
	}
	for v := 1; v <= 6; v++ {
		name := fmt.Sprintf("sh.helm.release.v1.external-secrets.v%d", v)
		if _, err := cs.CoreV1().Secrets("external-secrets").Get(t.Context(), name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("large release %s should be pruned, err=%v", name, err)
		}
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_helm_release_secrets_excess",
		map[string]string{"namespace": "external-secrets", "release": "external-secrets"}); !ok || v != 6 {
		t.Fatalf("large release excess gauge = %v,%v want 6,true", v, ok)
	}

	// Verify small release kept 10 superseded (v3..v12) + deployed (v13).
	smallList, err := cs.CoreV1().Secrets("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list apps secrets: %v", err)
	}
	smallSuperseded := 0
	for _, s := range smallList.Items {
		if s.Labels["status"] == "superseded" {
			smallSuperseded++
		}
	}
	if smallSuperseded != sprawlMaxSuperseded {
		t.Fatalf("small release superseded count = %d, want %d", smallSuperseded, sprawlMaxSuperseded)
	}
	if _, err := cs.CoreV1().Secrets("apps").Get(t.Context(),
		"sh.helm.release.v1.small-app.v13", metav1.GetOptions{}); err != nil {
		t.Fatalf("small release deployed v13 must survive: %v", err)
	}
}

// Sprawl GC prunes stale status=failed Helm secrets strictly older than
// highestDeployed, preserves failed secrets when no deployed revision exists
// (highestDeployed < 0) or when v >= highestDeployed, and measures serialized
// base64 JSON size (420 KiB raw -> ~560 KiB JSON > 512 KiB guard).
func TestSprawlGCHelmFailedAndBase64JSONSizePrune(t *testing.T) {
	// 420 KiB raw payload: below 512 KiB raw, but ~560 KiB once base64-encoded
	// into Kubernetes Secret JSON — must trigger large-secret pruning to 0.
	raw420KiB := make([]byte, 420*1024)
	smallBlob := []byte("small-payload")

	// Release "b64-rel": v1 failed (420 KiB), v2 superseded (420 KiB),
	// v3 deployed (small — shrunk on upgrade), v4 failed (small, newer than deployed).
	// -> v1 (old failed < 3) and v2 (large superseded < 3) must be pruned before
	//    auditKineLargeObjects runs, so neither fires kineLargeObjectBytesGauge!
	// -> v3 (deployed) and v4 (failed >= 3) must survive.
	b64v1 := helmSecret("apps", "b64-rel", 1, "failed")
	b64v1.Data = map[string][]byte{"release": raw420KiB}
	b64v2 := helmSecret("apps", "b64-rel", 2, "superseded")
	b64v2.Data = map[string][]byte{"release": raw420KiB}
	b64v3 := helmSecret("apps", "b64-rel", 3, "deployed")
	b64v3.Data = map[string][]byte{"release": smallBlob}
	b64v4 := helmSecret("apps", "b64-rel", 4, "failed")
	b64v4.Data = map[string][]byte{"release": smallBlob}

	// Release "init-fail" (highestDeployed < 0): v1 failed, v2 failed.
	// -> Must NEVER be deleted (preserved for debugging failed initial installs).
	initFail1 := helmSecret("apps", "init-fail", 1, "failed")
	initFail1.Data = map[string][]byte{"release": smallBlob}
	initFail2 := helmSecret("apps", "init-fail", 2, "failed")
	initFail2.Data = map[string][]byte{"release": smallBlob}

	testutil.CleanupMetric(t, helmSecretsExcessGauge, "apps", "b64-rel")
	testutil.CleanupMetric(t, kineLargeObjectBytesGauge, "secret", "apps", b64v1.Name)
	testutil.CleanupMetric(t, kineLargeObjectBytesGauge, "secret", "apps", b64v2.Name)

	cs := fake.NewSimpleClientset(b64v1, b64v2, b64v3, b64v4, initFail1, initFail2)
	p := probetest.NewDeps(cs, sprawlDyn())
	chk := newSprawlTestHarness(p)

	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Pass {
		t.Fatalf("first sweep with large superseded excess must fail: %+v", res)
	}

	// v1 (failed < 3) and v2 (420 KiB raw / >512 KiB JSON superseded < 3) are gone.
	for _, pruned := range []string{b64v1.Name, b64v2.Name} {
		if _, err := cs.CoreV1().Secrets("apps").Get(t.Context(), pruned, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("%s should be pruned, err=%v", pruned, err)
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
			map[string]string{"kind": "secret", "namespace": "apps", "name": pruned}); ok {
			t.Fatalf("pruned secret %s must not linger in kineLargeObjectBytesGauge", pruned)
		}
	}

	// Deployed v3, newer failed v4, and failed-initial-install secrets survive.
	for _, keep := range []string{b64v3.Name, b64v4.Name, initFail1.Name, initFail2.Name} {
		if _, err := cs.CoreV1().Secrets("apps").Get(t.Context(), keep, metav1.GetOptions{}); err != nil {
			t.Fatalf("%s must survive: %v", keep, err)
		}
	}

	// Second sweep: all oversized superseded/failed revisions are gone -> passes cleanly.
	chk.kineCadence.Reset()
	res2 := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if !res2.Pass {
		t.Fatalf("second sweep after auto-GC must pass: %+v", res2)
	}
}

// Kine large-object census — ConfigMap/Secret objects above the 512 KiB Kine row guard
// emit node_automation_kine_large_object_bytes and fail the check;
// objects at or below the threshold stay silent; shrinking (here:
// deleting) the offenders prunes their series and lets the check pass
// again — the emittedLargeObjects ledger reset.
func TestSprawlGCKineLargeObjects(t *testing.T) {
	blob := make([]byte, kineLargeObjectThreshold+1024)
	bigCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "big-cm"},
		BinaryData: map[string][]byte{"blob": blob},
	}
	smallCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "small-cm"},
		Data:       map[string]string{"k": "v"},
	}
	bigSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "big-secret"},
		Data:       map[string][]byte{"release": blob},
		Type:       corev1.SecretTypeOpaque,
	}
	testutil.CleanupMetric(t, kineLargeObjectBytesGauge, "configmap", "apps", "big-cm")
	testutil.CleanupMetric(t, kineLargeObjectBytesGauge, "secret", "apps", "big-secret")

	cs := fake.NewSimpleClientset(bigCM, smallCM, bigSecret)
	p := probetest.NewDeps(cs, sprawlDyn())
	chk := newSprawlTestHarness(p)

	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Pass {
		t.Fatalf("large objects must fail the check: %+v", res)
	}
	for _, want := range []struct{ kind, name string }{
		{"configmap", "big-cm"}, {"secret", "big-secret"},
	} {
		v, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
			map[string]string{"kind": want.kind, "namespace": "apps", "name": want.name})
		if !ok || v <= kineLargeObjectThreshold {
			t.Fatalf("%s %s gauge = %v,%v want >%d,true", want.kind, want.name, v, ok, kineLargeObjectThreshold)
		}
		if !strings.Contains(res.Why, want.name) {
			t.Fatalf("why missing %s finding: %q", want.name, res.Why)
		}
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
		map[string]string{"kind": "configmap", "namespace": "apps", "name": "small-cm"}); ok {
		t.Fatal("small ConfigMap wrongly flagged as a large object")
	}

	// Ledger reset: once the large objects are gone the series prune
	// and the check passes again. The kine census audits every
	// HeavyScanCycles-th Run — rewind the counter so this Run is an
	// audit cycle (production waits up to ~30m for the same read).
	if err := cs.CoreV1().ConfigMaps("apps").Delete(t.Context(), "big-cm", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := cs.CoreV1().Secrets("apps").Delete(t.Context(), "big-secret", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	chk.kineCadence.Reset()
	res2 := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if !res2.Pass {
		t.Fatalf("check must pass once the large objects are gone: %+v", res2)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
		map[string]string{"kind": "configmap", "namespace": "apps", "name": "big-cm"}); ok {
		t.Fatal("resolved ConfigMap series not pruned by the ledger")
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
		map[string]string{"kind": "secret", "namespace": "apps", "name": "big-secret"}); ok {
		t.Fatal("resolved Secret series not pruned by the ledger")
	}
}

// Kine large-object census — the CRD-backed kinds ride the same
// 512 KiB row guard through AllUnstructured: CRDs and CSVs are
// cluster-scoped (empty namespace label), Applications and
// HelmCharts carry theirs, and every hit lands on the shared verdict.
func TestSprawlGCKineLargeObjectsCRDKinds(t *testing.T) {
	blob := strings.Repeat("x", kineLargeObjectThreshold+1024)
	crdBlob := strings.Repeat("x", kineLargeHelmAndCRDThreshold+1024)
	big := func(gvk schema.GroupVersionKind, ns, name, payload string) *unstructured.Unstructured {
		return testutil.Unstructured(gvk, ns, name, map[string]any{
			"spec": map[string]any{"blob": payload},
		})
	}
	crd := big(schema.GroupVersionKind{Group: "apiextensions.k8s.io",
		Version: "v1", Kind: "CustomResourceDefinition"}, "", "big-crd", crdBlob)
	csv := big(schema.GroupVersionKind{Group: "operators.coreos.com",
		Version: "v1alpha1", Kind: "ClusterServiceVersion"}, "", "big-csv", blob)
	app := big(schema.GroupVersionKind{Group: "argoproj.io",
		Version: "v1alpha1", Kind: "Application"}, "argocd", "big-app", blob)
	chart := big(schema.GroupVersionKind{Group: "source.toolkit.fluxcd.io",
		Version: "v1", Kind: "HelmChart"}, "flux-system", "big-chart", blob)
	small := testutil.Unstructured(schema.GroupVersionKind{Group: "argoproj.io",
		Version: "v1alpha1", Kind: "Application"}, "argocd", "small-app",
		map[string]any{"spec": map[string]any{"replicas": int64(1)}})
	for _, kv := range []struct{ kind, ns, name string }{
		{"customresourcedefinition", "", "big-crd"},
		{"clusterserviceversion", "", "big-csv"},
		{"application", "argocd", "big-app"},
		{"helmchart", "flux-system", "big-chart"},
	} {
		testutil.CleanupMetric(t, kineLargeObjectBytesGauge, kv.kind, kv.ns, kv.name)
	}
	testutil.CleanupMetric(t, kineLargeObjectBytesGauge, "application", "argocd", "small-app")

	p := probetest.NewDeps(fake.NewSimpleClientset(), sprawlDyn(crd, csv, app, chart, small))
	res := probetest.Drive(t, t.Context(), p, NewAPIObjectSprawlReportGCCheck(p))
	if res.Pass {
		t.Fatalf("large CRD-backed objects must fail the check: %+v", res)
	}
	for _, want := range []struct{ kind, ns, name string }{
		{"customresourcedefinition", "", "big-crd"},
		{"clusterserviceversion", "", "big-csv"},
		{"application", "argocd", "big-app"},
		{"helmchart", "flux-system", "big-chart"},
	} {
		v, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
			map[string]string{"kind": want.kind, "namespace": want.ns, "name": want.name})
		if !ok || v <= kineLargeObjectThreshold {
			t.Fatalf("%s %s/%s gauge = %v,%v want >%d,true",
				want.kind, want.ns, want.name, v, ok, kineLargeObjectThreshold)
		}
		if !strings.Contains(res.Why, want.name) {
			t.Fatalf("why missing %s finding: %q", want.name, res.Why)
		}
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
		map[string]string{"kind": "application", "namespace": "argocd", "name": "small-app"}); ok {
		t.Fatal("small Application wrongly flagged as a large object")
	}
}

// An absent API resource (the CRD/API not served on this cluster)
// skips quietly — IsNotFound on the dynamic LIST is not infra.
func TestSprawlGCKineLargeObjectsCRDSkipAbsent(t *testing.T) {
	blob := strings.Repeat("x", kineLargeHelmAndCRDThreshold+1024)
	crd := testutil.Unstructured(schema.GroupVersionKind{Group: "apiextensions.k8s.io",
		Version: "v1", Kind: "CustomResourceDefinition"}, "", "big-crd",
		map[string]any{"spec": map[string]any{"blob": blob}})
	dyn := sprawlDyn(crd).(*dynamicfake.FakeDynamicClient)
	// Every operator API absent: NotFound on each dynamic LIST.
	for _, res := range []string{
		"clusterserviceversions", "applications", "helmcharts",
	} {
		resource := res
		dyn.PrependReactor("list", resource,
			func(a ktesting.Action) (bool, runtime.Object, error) {
				return true, nil, apierrors.NewNotFound(
					schema.GroupResource{Resource: resource}, "")
			})
	}
	for _, kv := range []struct{ kind, ns, name string }{
		{"customresourcedefinition", "", "big-crd"},
		{"clusterserviceversion", "", "x"},
		{"application", "argocd", "x"},
		{"helmchart", "flux-system", "x"},
	} {
		testutil.CleanupMetric(t, kineLargeObjectBytesGauge, kv.kind, kv.ns, kv.name)
	}
	p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	res := probetest.Drive(t, t.Context(), p, NewAPIObjectSprawlReportGCCheck(p))
	if res.Pass {
		t.Fatalf("the surviving CRD census must still fail: %+v", res)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
		map[string]string{"kind": "customresourcedefinition", "namespace": "", "name": "big-crd"}); !ok {
		t.Fatal("CRD census series missing after absent-API skips")
	}
}

// A failed dynamic read is infra: the check reports Infra and the
// ledger never Closes, so previously emitted series survive the
// flap instead of being pruned.
func TestSprawlGCKineLargeObjectsCRDInfraErrorKeepsSeries(t *testing.T) {
	blob := strings.Repeat("x", kineLargeObjectThreshold+1024)
	chart := testutil.Unstructured(schema.GroupVersionKind{Group: "source.toolkit.fluxcd.io",
		Version: "v1", Kind: "HelmChart"}, "flux-system", "big-chart",
		map[string]any{"spec": map[string]any{"blob": blob}})
	dyn := sprawlDyn(chart).(*dynamicfake.FakeDynamicClient)
	testutil.CleanupMetric(t, kineLargeObjectBytesGauge, "helmchart", "flux-system", "big-chart")
	p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	chk := newSprawlTestHarness(p)

	if res := probetest.Drive(t, t.Context(), chk.Deps, chk); res.Pass {
		t.Fatalf("large HelmChart must fail the check: %+v", res)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
		map[string]string{"kind": "helmchart", "namespace": "flux-system", "name": "big-chart"}); !ok {
		t.Fatal("helmchart series missing after first sweep")
	}

	// Second sweep: the HelmChart LIST fails AND the object is gone —
	// the stale series must survive because the ledger never Closes.
	// Rewind the cadence counter so this Run is an audit cycle —
	// skipped cycles never reach the dynamic read at all.
	dyn.PrependReactor("list", "helmcharts",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, fmt.Errorf("apiserver down")
		})
	chk.kineCadence.Reset()
	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Infra == nil {
		t.Fatalf("failed dynamic read must be Infra, got %+v", res)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
		map[string]string{"kind": "helmchart", "namespace": "flux-system", "name": "big-chart"}); !ok {
		t.Fatal("infra-failed sweep pruned the live gauge series")
	}
}

// The HeavyScanCycles cadence: cycles between audits must carry the
// last audit's gauge tuples AND findings forward — the bloat objects
// persist until someone shrinks them, so the verdict stays failed and
// the series stays live without paying the cluster-wide census every
// 5m sweep.
func TestSprawlGCKineLargeObjectsCadenceCarryForward(t *testing.T) {
	blob := make([]byte, kineLargeObjectThreshold+1024)
	bigCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "big-cm"},
		BinaryData: map[string][]byte{"blob": blob},
	}
	testutil.CleanupMetric(t, kineLargeObjectBytesGauge, "configmap", "apps", "big-cm")

	cs := fake.NewSimpleClientset(bigCM)
	p := probetest.NewDeps(cs, sprawlDyn())
	chk := newSprawlTestHarness(p)

	if res := probetest.Drive(t, t.Context(), chk.Deps, chk); res.Pass {
		t.Fatalf("audit cycle must flag the large object: %+v", res)
	}
	// Cycles 2..HeavyScanCycles skip the census — the carried
	// findings keep the check failing and the tuple keeps its series.
	for i := 2; i <= probefw.HeavyScanCycles; i++ {
		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass {
			t.Fatalf("cycle %d must carry the audit's failure forward: %+v", i, res)
		}
		if !strings.Contains(res.Why, "big-cm") {
			t.Fatalf("cycle %d why lost the carried finding: %q", i, res.Why)
		}
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
		map[string]string{"kind": "configmap", "namespace": "apps", "name": "big-cm"}); !ok {
		t.Fatal("carry-forward cycle pruned the live series")
	}
	// The next audit cycle re-reads: deleting the object now resolves
	// the finding and prunes the series.
	if err := cs.CoreV1().ConfigMaps("apps").Delete(t.Context(), "big-cm", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	res := probetest.Drive(t, t.Context(), chk.Deps, chk) // cycle HeavyScanCycles+1 == next audit
	if !res.Pass {
		t.Fatalf("audit cycle after deletion must pass: %+v", res)
	}
}

// The kine census reconciles its OWN GaugeScope (kineRep under
// kineLargeObjectBytesGauge) — the counts ledger stays free of kine
// tuples and the kine ledger free of census tuples, so one ledger's
// stale keys can never cross-prune or cross-pollute the other gauge's
// series.
func TestSprawlGCKineGaugeScopeSeparate(t *testing.T) {
	blob := make([]byte, kineLargeObjectThreshold+1024)
	bigCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "big-cm"},
		Data:       map[string]string{"blob": string(blob)},
	}
	// A live census object — the counts ledger must hold its
	// "resource/ns" tuple next to the kine ledger's "kind/ns/name".
	rep := sprawlReport(k8smeta.GVRVulnerabilityReport, "VulnerabilityReport",
		"apps", "vr-census", 30*time.Minute, sprawlOwner("ReplicaSet", "rs-census"))
	testutil.CleanupMetric(t, kineLargeObjectBytesGauge, "configmap", "apps", "big-cm")
	testutil.CleanupMetric(t, apiObjectCountGauge, "vulnerabilityreports", "apps")

	cs := fake.NewSimpleClientset(liveReplicaSet("apps", "rs-census"), bigCM)
	p := probetest.NewDeps(cs, sprawlDyn(rep))
	chk := newSprawlTestHarness(p)

	if res := probetest.Drive(t, t.Context(), chk.Deps, chk); res.Pass {
		t.Fatalf("large object must fail the check: %+v", res)
	}
	// Kine ledger: exactly the kine tuple, no census tuples leaked in.
	if got := chk.emittedLargeObjects.Last(); len(got) != 1 {
		t.Fatalf("kine ledger holds %v, want only the configmap tuple", got)
	}
	if _, ok := chk.emittedLargeObjects.Last()["configmap/apps/big-cm"]; !ok {
		t.Fatal("kine large-object tuple missing from its own ledger")
	}
	// Counts ledger: exactly the census tuple, no kine keys leaked in.
	if got := chk.mc.Emitted().Last(); len(got) != 1 {
		t.Fatalf("counts ledger holds %v, want only the census tuple", got)
	}
	if _, ok := chk.mc.Emitted().Last()["vulnerabilityreports/apps"]; !ok {
		t.Fatal("census tuple missing from the counts ledger")
	}
}

// deleteOrphanReport is the GC's UID-preconditioned delete: success
// and already-gone both count as collected; a Forbidden (RBAC still
// rolling out) skips without metering; any other failure is metered
// and reported so the sweep's error accounting stays honest.
func TestDeleteOrphanReportVerdicts(t *testing.T) {
	rk := sprawlKindRef{k8smeta.GVRVulnerabilityReport,
		"vulnerabilityreport", "vulnerabilityreports"}
	obj := sprawlReport(k8smeta.GVRVulnerabilityReport, "VulnerabilityReport",
		"apps", "vr-x", time.Hour, nil)
	dyn := sprawlDyn(obj).(*dynamicfake.FakeDynamicClient)
	p := &apiObjectSprawlReportGCCheck{Deps: &probefw.Deps{
		Name: "api-object-sprawl-report-gc", Dyn: dyn}}

	if !p.deleteOrphanReport(t.Context(), logr.Discard(), rk, obj) {
		t.Fatal("live orphan report delete must succeed")
	}
	if _, err := dyn.Resource(k8smeta.GVRVulnerabilityReport).Namespace("apps").
		Get(t.Context(), "vr-x", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("report not deleted: %v", err)
	}
	// Already gone — GC achieved, still counts as collected.
	if !p.deleteOrphanReport(t.Context(), logr.Discard(), rk, obj) {
		t.Fatal("NotFound delete must count as collected")
	}
	// Forbidden — the RBAC rollout pending shape: skip quietly.
	dyn.PrependReactor("delete", "vulnerabilityreports",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(
				rk.gvr.GroupResource(), "vr-y",
				fmt.Errorf("rbac pending"))
		})
	if p.deleteOrphanReport(t.Context(), logr.Discard(), rk,
		sprawlReport(k8smeta.GVRVulnerabilityReport, "VulnerabilityReport",
			"apps", "vr-y", time.Hour, nil)) {
		t.Fatal("forbidden delete must not count as collected")
	}
	// Any other failure — metered once, reported false.
	before := testutil.QueueErrorCount(t, "api-object-sprawl-report-gc")
	dyn.PrependReactor("delete", "vulnerabilityreports",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, fmt.Errorf("apiserver down")
		})
	if p.deleteOrphanReport(t.Context(), logr.Discard(), rk,
		sprawlReport(k8smeta.GVRVulnerabilityReport, "VulnerabilityReport",
			"apps", "vr-z", time.Hour, nil)) {
		t.Fatal("generic delete failure must report false")
	}
	if got := testutil.QueueErrorCount(t, "api-object-sprawl-report-gc") - before; got != 1 {
		t.Fatalf("delete failure metered %v times, want 1", got)
	}
}

// The informer side table serves the CRD census: kube.CRDSizeIndex
// holds the full-object size the manager's cache transform recorded,
// so the gauge carries the TABLE's number — the fixture's real size
// is tiny, so an over-threshold reading can only have come from the
// table, proving the census stopped re-reading full CRD bodies.
// (The fixture carries no resourceVersion, so the empty-RV key is the
// hit key — same as the production metadata list projects.)
func TestSprawlGCKineCRDSizeFromInformerTable(t *testing.T) {
	const name = "table-hit-crd"
	const tableSize = int64(kineLargeHelmAndCRDThreshold + 4096)
	kube.CRDSizeIndex.Record(name, "", tableSize)
	testutil.CleanupMetric(t, kineLargeObjectBytesGauge,
		"customresourcedefinition", "", name)

	crd := testutil.Unstructured(schema.GroupVersionKind{Group: "apiextensions.k8s.io",
		Version: "v1", Kind: "CustomResourceDefinition"}, "", name,
		map[string]any{"spec": map[string]any{"group": "table.example.com"}})
	p := probetest.NewDeps(fake.NewSimpleClientset(), sprawlDyn(crd))
	res := probetest.Drive(t, t.Context(), p, NewAPIObjectSprawlReportGCCheck(p))
	if res.Pass {
		t.Fatalf("the table-recorded large CRD must fail the check: %+v", res)
	}
	v, ok := testutil.GaugeSeriesValue(t, "node_automation_kine_large_object_bytes",
		map[string]string{"kind": "customresourcedefinition", "namespace": "", "name": name})
	if !ok {
		t.Fatal("gauge series missing for the table-served CRD")
	}
	if v != float64(tableSize) {
		t.Fatalf("gauge = %v, want the table-recorded %d — a live measure served the census", v, tableSize)
	}
}

func TestSprawlGCPodOwnerLookupViaPodIndex(t *testing.T) {
	livePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "live-pod", UID: "pod-uid-live"},
	}
	ownerLive := &metav1.OwnerReference{Kind: "Pod", Name: "live-pod", UID: "pod-uid-live", Controller: ptr.To(true)}
	ownerUIDMismatch := &metav1.OwnerReference{Kind: "Pod", Name: "live-pod", UID: "pod-uid-old", Controller: ptr.To(true)}
	ownerMissing := &metav1.OwnerReference{Kind: "Pod", Name: "gone-pod", UID: "pod-uid-gone", Controller: ptr.To(true)}

	repLive := sprawlReport(k8smeta.GVRVulnerabilityReport, "VulnerabilityReport", "apps", "vr-pod-live", 3*time.Hour, ownerLive)
	repMismatch := sprawlReport(k8smeta.GVRVulnerabilityReport, "VulnerabilityReport", "apps", "vr-pod-mismatch", 3*time.Hour, ownerUIDMismatch)
	repMissing := sprawlReport(k8smeta.GVRVulnerabilityReport, "VulnerabilityReport", "apps", "vr-pod-missing", 3*time.Hour, ownerMissing)

	cs := fake.NewSimpleClientset(livePod)
	var podLists int
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		podLists++
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, sprawlDyn(repLive, repMismatch, repMissing))
	res := probetest.Drive(t, t.Context(), p, NewAPIObjectSprawlReportGCCheck(p))
	if res.Pass {
		t.Fatalf("expected failing verdict for orphaned Pod reports: %+v", res)
	}
	if podLists != 1 {
		t.Fatalf("pods list count = %d, want 1 via sweep snapshot p.Pod", podLists)
	}
	if _, err := p.Dyn.Resource(k8smeta.GVRVulnerabilityReport).Namespace("apps").Get(t.Context(), "vr-pod-live", metav1.GetOptions{}); err != nil {
		t.Fatalf("live-pod report must survive: %v", err)
	}
	for _, gone := range []string{"vr-pod-mismatch", "vr-pod-missing"} {
		if _, err := p.Dyn.Resource(k8smeta.GVRVulnerabilityReport).Namespace("apps").Get(t.Context(), gone, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("orphaned report %s should be deleted, err=%v", gone, err)
		}
	}

	// Pod census error fails closed (owner presumed alive).
	csErr := fake.NewSimpleClientset()
	csErr.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("pods list failed")
	})
	repErr := sprawlReport(k8smeta.GVRVulnerabilityReport, "VulnerabilityReport", "apps", "vr-pod-err", 3*time.Hour, ownerMissing)
	pErr := probetest.NewDeps(csErr, sprawlDyn(repErr))
	chkErr := newSprawlTestHarness(pErr)
	if chkErr.reportOwnerGone(probetest.SweepCtx(t.Context(), pErr), repErr) {
		t.Fatal("reportOwnerGone must fail closed on p.Pod error")
	}
}

func TestSprawlGCReportAndCICensusUseRV0(t *testing.T) {
	gotRVs := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		rv := r.URL.Query().Get("resourceVersion")
		switch {
		case strings.HasSuffix(r.URL.Path, "/vulnerabilityreports"):
			gotRVs["vulnerabilityreports"] = rv
			_, _ = w.Write([]byte(`{"apiVersion":"aquasecurity.github.io/v1alpha1","kind":"VulnerabilityReportList","items":[]}`))
		case strings.HasSuffix(r.URL.Path, "/analysisruns"):
			gotRVs["analysisruns"] = rv
			_, _ = w.Write([]byte(`{"apiVersion":"argoproj.io/v1alpha1","kind":"AnalysisRunList","items":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dyn, err := dynamic.NewForConfig(&rest.Config{Host: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	chk := newSprawlTestHarness(p)
	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("unexpected result: %+v", res)
	}
	for _, resName := range []string{"vulnerabilityreports", "analysisruns"} {
		if got := gotRVs[resName]; got != "0" {
			t.Fatalf("%s resourceVersion = %q, want \"0\"", resName, got)
		}
	}
}

func TestSprawlGCAnalysisRunZeroNPlusOneGets(t *testing.T) {
	done := sprawlArgoCR(k8smeta.GVRArgoAnalysisRun, "AnalysisRun", "apps", "ar-done", 3*time.Hour, "Successful")
	dyn := sprawlDyn(done)
	p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	_ = probetest.Drive(t, t.Context(), p, NewAPIObjectSprawlReportGCCheck(p))
	for _, act := range dyn.(*dynamicfake.FakeDynamicClient).Actions() {
		if act.GetVerb() == "get" && act.GetResource().Resource == "analysisruns" {
			t.Fatalf("expected zero N+1 Get calls on analysisruns (R1a), got %v", act)
		}
	}
}

func TestSprawlKineCRDOpenAPIBudgetTier1AndTier2Correlation(t *testing.T) {
	resetKineCRDGauges := func() {
		kineLargeObjectBytesGauge.Reset()
		kineCRDGroupBytesGauge.Reset()
		kineCRDBudgetAlertGauge.Reset()
		kineCRDCountGauge.Set(0)
		kineCRDTotalBytesGauge.Set(0)
		kineOpenAPIV3BytesGauge.Set(0)
		kineOpenAPIV3LatencyMsGauge.Set(0)
	}
	t.Cleanup(resetKineCRDGauges)

	makeSmallCRD := func(name, rv string) *unstructured.Unstructured {
		crd := testutil.Unstructured(schema.GroupVersionKind{
			Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition",
		}, "", name, map[string]any{"spec": map[string]any{"group": crdGroupFromName(name)}})
		crd.SetResourceVersion(rv)
		return crd
	}

	t.Run("Tier 1 alerts on aggregate CRD budget on hosted-k0smotron child without RSS, emits top-N groups, escalates, and NEVER deletes CRDs", func(t *testing.T) {
		resetKineCRDGauges()
		t.Setenv(EnvKineCRDCountThreshold, "3")
		t.Setenv(EnvKineCRDTotalBytesThreshold, "10000")

		base := time.Date(2026, 12, 6, 17, 0, 0, 0, time.UTC)
		var escMu sync.Mutex
		var escEvts []heal.EscalationEvent
		escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var ev heal.EscalationEvent
			if json.UnmarshalRead(r.Body, &ev) == nil {
				escMu.Lock()
				escEvts = append(escEvts, ev)
				escMu.Unlock()
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer escSrv.Close()

		pol := heal.NewPolicy()
		if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL, Now: func() time.Time { return base }}); err != nil {
			t.Fatalf("configure escalation: %v", err)
		}

		crd1 := makeSmallCRD("widgets.example.io", "")
		crd2 := makeSmallCRD("gadgets.example.io", "")
		crd3 := makeSmallCRD("clusters.postgresql.cnpg.io", "")
		tbl := kube.NewCRDSizeTable(64)
		tbl.Record("widgets.example.io", "", 6000)
		tbl.Record("gadgets.example.io", "", 3000)
		tbl.Record("clusters.postgresql.cnpg.io", "", 2500)

		dyn := sprawlDyn(crd1, crd2, crd3).(*dynamicfake.FakeDynamicClient)
		var crdDeletes atomic.Int32
		dyn.PrependReactor("delete", "customresourcedefinitions", func(ktesting.Action) (bool, runtime.Object, error) {
			crdDeletes.Add(1)
			return false, nil, nil
		})

		cs := fake.NewSimpleClientset()
		var rssQueries atomic.Int32
		promSrv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
			if strings.Contains(q, "apiserver_request_total") {
				return []probetest.PromTestSample{{Value: 1}}
			}
			if strings.Contains(q, "container_memory_rss") || strings.Contains(q, "node_host_agent_k0scontroller_children_rss_bytes") || strings.Contains(q, "node_memory_MemTotal_bytes") {
				rssQueries.Add(1)
			}
			return nil
		})
		d := probetest.NewDeps(cs, dyn)
		d.Policy = pol
		d.CRDSize = tbl
		d.Cfg.HTTPContent.URL = promSrv.URL
		d.HTTPClient = promSrv.Client()
		d.Topology = kube.NewTopologyDetector(kube.TopologyOpts{Mode: kube.TopologyModeK0smotronChild, Now: func() time.Time { return base }})
		probetest.FreezeNow(d, base)

		chk := newSprawlTestHarness(d)
		chk.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
			return 2048, 25 * time.Millisecond, nil
		}

		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass {
			t.Fatal("expected Tier 1 aggregate CRD budget alert FAIL")
		}
		if crdDeletes.Load() != 0 {
			t.Fatalf("must NEVER delete CRDs, got %d deletes", crdDeletes.Load())
		}
		if rssQueries.Load() != 0 {
			t.Fatalf("hosted-k0smotron child must skip Tier 2 apiserver RSS PromQL queries cleanly, got %d", rssQueries.Load())
		}
		if got := ptestutil.ToFloat64(kineCRDCountGauge); got != 3 {
			t.Fatalf("kine_crd_count = %v, want 3", got)
		}
		if got := ptestutil.ToFloat64(kineCRDTotalBytesGauge); got != 11500 {
			t.Fatalf("kine_crd_total_bytes = %v, want 11500", got)
		}
		if got := ptestutil.ToFloat64(kineCRDGroupBytesGauge.WithLabelValues("example.io")); got != 9000 {
			t.Fatalf("example.io group bytes = %v, want 9000", got)
		}
		if got := ptestutil.ToFloat64(kineCRDBudgetAlertGauge.WithLabelValues("tier1_crd_budget")); got != 1 {
			t.Fatalf("tier1_crd_budget gauge = %v, want 1", got)
		}

		pol.ShutdownEscalation(context.Background())
		escMu.Lock()
		if len(escEvts) != 1 || escEvts[0].GuardrailReason != "kine_crd_openapi_budget_exceeded" {
			escMu.Unlock()
			t.Fatalf("expected 1 Tier 1 escalation, got %+v", escEvts)
		}
		escMu.Unlock()

		// Subsequent sweep with 403 Forbidden on CRD list preserves count/totalBytes and carries group/budget alerts!
		dyn403 := sprawlDyn().(*dynamicfake.FakeDynamicClient)
		dyn403.PrependReactor("list", "customresourcedefinitions", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "apiextensions.k8s.io", Resource: "customresourcedefinitions"}, "", errors.New("rbac pending"))
		})
		chk.Deps.Dyn = dyn403
		probetest.FreezeNow(d, base.Add(35*time.Minute))
		res403 := probetest.Drive(t, t.Context(), d, chk)
		if res403.Pass || res403.Infra != nil {
			t.Fatalf("CRD 403 with held budget alert must preserve Pass=false Infra=nil, got %+v", res403)
		}
		if got := ptestutil.ToFloat64(kineCRDCountGauge); got != 3 {
			t.Fatalf("CRD 403 must not wipe kine_crd_count to 0, got %v", got)
		}
		if got := ptestutil.ToFloat64(kineCRDTotalBytesGauge); got != 11500 {
			t.Fatalf("CRD 403 must not wipe kine_crd_total_bytes to 0, got %v", got)
		}
		if got := ptestutil.ToFloat64(kineCRDGroupBytesGauge.WithLabelValues("example.io")); got != 9000 {
			t.Fatalf("CRD 403 must carry example.io group bytes, got %v", got)
		}
		if got := ptestutil.ToFloat64(kineCRDBudgetAlertGauge.WithLabelValues("tier1_crd_budget")); got != 1 {
			t.Fatalf("CRD 403 must carry tier1_crd_budget, got %v", got)
		}
	})

	t.Run("Tier 2 correlates kube-apiserver RSS > 75% on non-hosted cluster without apiserver_request_total", func(t *testing.T) {
		resetKineCRDGauges()
		base := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)

		// 1. No RSS samples -> skips Tier 2 cleanly without failing.
		crdOK := makeSmallCRD("small.example.io", "1")
		tbl := kube.NewCRDSizeTable(64)
		tbl.Record("small.example.io", "1", 1024)
		dynNoMetrics := sprawlDyn(crdOK)
		promNoAPI, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample {
			return nil
		})
		dNoAPI := probetest.NewDeps(fake.NewSimpleClientset(), dynNoMetrics)
		dNoAPI.CRDSize = tbl
		dNoAPI.Cfg.HTTPContent.URL = promNoAPI.URL
		dNoAPI.HTTPClient = promNoAPI.Client()
		probetest.FreezeNow(dNoAPI, base)
		chkNoAPI := newSprawlTestHarness(dNoAPI)
		if res := probetest.Drive(t, t.Context(), dNoAPI, chkNoAPI); !res.Pass {
			t.Fatalf("below Tier 1 threshold with !HasAPIServerMetrics must pass, got %+v", res)
		}
		// Subsequent 403 on CRD list after a healthy sweep stays Pass=true, Infra=nil and preserves group bytes.
		dynHealthy403 := sprawlDyn().(*dynamicfake.FakeDynamicClient)
		dynHealthy403.PrependReactor("list", "customresourcedefinitions", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "apiextensions.k8s.io", Resource: "customresourcedefinitions"}, "", errors.New("rbac pending"))
		})
		chkNoAPI.Deps.Dyn = dynHealthy403
		probetest.FreezeNow(dNoAPI, base.Add(35*time.Minute))
		resHealthy403 := probetest.Drive(t, t.Context(), dNoAPI, chkNoAPI)
		if !resHealthy403.Pass || resHealthy403.Infra != nil {
			t.Fatalf("healthy below-budget cluster with CRD 403 must stay Pass=true Infra=nil, got %+v", resHealthy403)
		}
		if got := ptestutil.ToFloat64(kineCRDGroupBytesGauge.WithLabelValues("example.io")); got != 1024 {
			t.Fatalf("healthy CRD 403 must carry informational group bytes=1024, got %v", got)
		}

		// 2. HasAPIServerMetrics == true + RSS > 75% -> Tier 2 triggers + escalates!
		var escMu sync.Mutex
		var escEvts []heal.EscalationEvent
		escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var ev heal.EscalationEvent
			if json.UnmarshalRead(r.Body, &ev) == nil {
				escMu.Lock()
				escEvts = append(escEvts, ev)
				escMu.Unlock()
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer escSrv.Close()
		pol := heal.NewPolicy()
		if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL, Now: func() time.Time { return base }}); err != nil {
			t.Fatalf("configure escalation: %v", err)
		}

		promHighRSS, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			switch {
			case strings.Contains(query, "apiserver_request_total"):
				return []probetest.PromTestSample{{Value: 1}}
			case strings.Contains(query, "container_memory_rss"):
				return []probetest.PromTestSample{{
					Labels: map[string]string{"pod": "kube-apiserver-cp1"},
					Value:  float64(820 << 20), // 820Mi / 1Gi = 80% > 75%
				}}
			case strings.Contains(query, "kube_pod_container_resource_limits"):
				return []probetest.PromTestSample{{
					Labels: map[string]string{"pod": "kube-apiserver-cp1"},
					Value:  float64(1024 << 20),
				}}
			}
			return nil
		})

		dTier2 := probetest.NewDeps(fake.NewSimpleClientset(), sprawlDyn(crdOK))
		dTier2.Policy = pol
		dTier2.CRDSize = tbl
		dTier2.Cfg.HTTPContent.URL = promHighRSS.URL
		dTier2.HTTPClient = promHighRSS.Client()
		probetest.FreezeNow(dTier2, base)

		chkTier2 := newSprawlTestHarness(dTier2)
		chkTier2.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
			return 0, 0, errors.New("403 forbidden")
		}
		resTier2 := probetest.Drive(t, t.Context(), dTier2, chkTier2)
		if resTier2.Pass || !strings.Contains(resTier2.Why, "kube-apiserver RSS") {
			t.Fatalf("expected Tier 2 RSS correlation failure despite 403 /openapi/v3, got %+v", resTier2)
		}
		if got := ptestutil.ToFloat64(kineCRDBudgetAlertGauge.WithLabelValues("tier2_apiserver_rss")); got != 1 {
			t.Fatalf("tier2_apiserver_rss gauge = %v, want 1", got)
		}
		pol.ShutdownEscalation(context.Background())
		escMu.Lock()
		if len(escEvts) != 1 || escEvts[0].GuardrailReason != "kine_apiserver_rss_crd_correlation" {
			escMu.Unlock()
			t.Fatalf("expected 1 Tier 2 escalation, got %+v", escEvts)
		}
		escMu.Unlock()

		// Next sweep with container_memory_rss Prom error carries tier2_apiserver_rss=1 instead of wiping!
		promWithRSSErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query().Get("query")
			if strings.Contains(q, "apiserver_request_total") {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"1"]}]}}`))
				return
			}
			http.Error(w, "prom rss timeout", http.StatusInternalServerError)
		}))
		defer promWithRSSErr.Close()
		chkTier2.Deps.Cfg.HTTPContent.URL = promWithRSSErr.URL
		chkTier2.Deps.HTTPClient = promWithRSSErr.Client()
		probetest.FreezeNow(dTier2, base.Add(35*time.Minute))
		resCarry := probetest.Drive(t, t.Context(), dTier2, chkTier2)
		if resCarry.Pass || resCarry.Infra != nil {
			t.Fatalf("Tier 2 Prom RSS error must carry tier2_apiserver_rss keeping Pass=false Infra=nil, got %+v", resCarry)
		}
		if got := ptestutil.ToFloat64(kineCRDBudgetAlertGauge.WithLabelValues("tier2_apiserver_rss")); got != 1 {
			t.Fatalf("tier2_apiserver_rss carry gauge = %v, want 1", got)
		}
	})

	t.Run("Tier 2 falls back to k0scontroller kube-apiserver RSS vs node MemTotal on standalone k0s and k0smotron management", func(t *testing.T) {
		resetKineCRDGauges()
		base := time.Date(2026, 12, 6, 19, 0, 0, 0, time.UTC)

		crdOK := makeSmallCRD("small.example.io", "1")
		tbl := kube.NewCRDSizeTable(64)
		tbl.Record("small.example.io", "1", 1024)

		var escMu sync.Mutex
		var escEvts []heal.EscalationEvent
		escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var ev heal.EscalationEvent
			if json.UnmarshalRead(r.Body, &ev) == nil {
				escMu.Lock()
				escEvts = append(escEvts, ev)
				escMu.Unlock()
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer escSrv.Close()

		pol := heal.NewPolicy()
		if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL, Now: func() time.Time { return base }}); err != nil {
			t.Fatalf("configure escalation: %v", err)
		}

		// container_memory_rss is empty (k0scontroller runs kube-apiserver as a host child process, not a pod).
		// node_host_agent_k0scontroller_children_rss_bytes{node="cp1",child="kube-apiserver"} = 6.4 GiB / 8 GiB = 80% > 75%.
		promK0s, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			switch {
			case strings.Contains(query, "apiserver_request_total"):
				return []probetest.PromTestSample{{Value: 1}}
			case strings.Contains(query, "container_memory_rss"):
				return nil
			case strings.Contains(query, "node_host_agent_k0scontroller_children_rss_bytes"):
				return []probetest.PromTestSample{{
					Labels: map[string]string{"node": "cp1", "child": "kube-apiserver"},
					Value:  float64(6554 << 20), // ~6.4 GiB / 8 GiB = 80% > 75%
				}}
			case strings.Contains(query, "node_memory_MemTotal_bytes"):
				return []probetest.PromTestSample{{
					Labels: map[string]string{"node": "cp1"},
					Value:  float64(8192 << 20), // 8 GiB
				}}
			}
			return nil
		})

		d := probetest.NewDeps(fake.NewSimpleClientset(), sprawlDyn(crdOK))
		d.Policy = pol
		d.CRDSize = tbl
		d.Cfg.HTTPContent.URL = promK0s.URL
		d.HTTPClient = promK0s.Client()
		d.Topology = kube.NewTopologyDetector(kube.TopologyOpts{Mode: kube.TopologyModeK0smotronMgmt, Now: func() time.Time { return base }})
		probetest.FreezeNow(d, base)

		chk := newSprawlTestHarness(d)
		chk.kineCadence = probefw.HeavyCadence{Interval: 30 * time.Minute}
		chk.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
			return 1024, 10 * time.Millisecond, nil
		}
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass || !strings.Contains(res.Why, "kube-apiserver RSS") || !strings.Contains(res.Why, "k0scontroller/cp1") {
			t.Fatalf("expected Tier 2 k0scontroller RSS correlation failure, got %+v", res)
		}
		if got := ptestutil.ToFloat64(kineCRDBudgetAlertGauge.WithLabelValues("tier2_apiserver_rss")); got != 1 {
			t.Fatalf("tier2_apiserver_rss gauge = %v, want 1", got)
		}
		pol.ShutdownEscalation(context.Background())
		escMu.Lock()
		if len(escEvts) != 1 || escEvts[0].GuardrailReason != "kine_apiserver_rss_crd_correlation" ||
			escEvts[0].TargetKind != "Node" || escEvts[0].TargetName != "cp1" {
			escMu.Unlock()
			t.Fatalf("expected 1 Tier 2 Node escalation for cp1, got %+v", escEvts)
		}
		escMu.Unlock()

		// Standalone k0s below 75% (4 GiB / 8 GiB = 50%) on the same check instance clears tier2_apiserver_rss and passes.
		promHealthyK0s, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			switch {
			case strings.Contains(query, "apiserver_request_total"):
				return []probetest.PromTestSample{{Value: 1}}
			case strings.Contains(query, "container_memory_rss"):
				return nil
			case strings.Contains(query, "node_host_agent_k0scontroller_children_rss_bytes"):
				return []probetest.PromTestSample{{
					Labels: map[string]string{"node": "cp1", "child": "kube-apiserver"},
					Value:  float64(4096 << 20), // 50% <= 75%
				}}
			case strings.Contains(query, "node_memory_MemTotal_bytes"):
				return []probetest.PromTestSample{{
					Labels: map[string]string{"node": "cp1"},
					Value:  float64(8192 << 20),
				}}
			}
			return nil
		})
		chk.Deps.Cfg.HTTPContent.URL = promHealthyK0s.URL
		chk.Deps.HTTPClient = promHealthyK0s.Client()
		chk.Deps.Topology = kube.NewTopologyDetector(kube.TopologyOpts{Mode: kube.TopologyModeStandalone, Now: func() time.Time { return base }})
		probetest.FreezeNow(chk.Deps, base.Add(40*time.Minute))
		resHealthy := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if !resHealthy.Pass {
			t.Fatalf("expected Pass at 50%% standalone k0s RSS, got %+v", resHealthy)
		}
		if m := probetest.FindMetric(t, "node_automation_kine_crd_openapi_budget_exceeded", map[string]string{"tier": "tier2_apiserver_rss"}); m != nil {
			t.Fatalf("expected tier2_apiserver_rss metric cleared at 50%% RSS, got %v", m)
		}
	})
}

func sprawlResetKineCRDGauges() {
	kineLargeObjectBytesGauge.Reset()
	kineCRDGroupBytesGauge.Reset()
	kineCRDBudgetAlertGauge.Reset()
	kineCRDCountGauge.Set(0)
	kineCRDTotalBytesGauge.Set(0)
	kineOpenAPIV3BytesGauge.Set(0)
	kineOpenAPIV3LatencyMsGauge.Set(0)
}

func sprawlMakeSmallCRD(name, rv string) *unstructured.Unstructured {
	crd := testutil.Unstructured(schema.GroupVersionKind{
		Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition",
	}, "", name, map[string]any{"spec": map[string]any{"group": crdGroupFromName(name)}})
	crd.SetResourceVersion(rv)
	return crd
}

func TestKineLargeObjectsCRDFourOhThreeTier2LimitErrAndOpenAPITimeout(t *testing.T) {
	t.Run("CRD 403 Forbidden carries active customresourcedefinition large-object gauge", func(t *testing.T) {
		kineLargeObjectBytesGauge.Reset()
		sprawlResetKineCRDGauges()
		t.Cleanup(func() {
			kineLargeObjectBytesGauge.Reset()
			sprawlResetKineCRDGauges()
		})

		base := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)
		bigCRD := sprawlMakeSmallCRD("huge.example.io", "1")
		tbl := kube.NewCRDSizeTable(64)
		tbl.Record("huge.example.io", "1", 1200*1024) // > 1 MiB

		d := probetest.NewDeps(fake.NewSimpleClientset(), sprawlDyn(bigCRD))
		d.CRDSize = tbl
		probetest.FreezeNow(d, base)
		chk := newSprawlTestHarness(d)
		chk.kineCadence = probefw.HeavyCadence{Interval: 30 * time.Minute}
		chk.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
			return 1024, 10 * time.Millisecond, nil
		}

		res1 := probetest.Drive(t, t.Context(), d, chk)
		if res1.Pass {
			t.Fatalf("sweep 1 expected FAIL for >1MiB CRD, got %+v", res1)
		}
		if got := ptestutil.ToFloat64(kineLargeObjectBytesGauge.WithLabelValues("customresourcedefinition", "", "huge.example.io")); got != 1200*1024 {
			t.Fatalf("sweep 1 CRD row gauge = %v, want %d", got, 1200*1024)
		}

		// Sweep 2 past heavy cadence: CRD list returns 403 -> active CRD row-size gauge must carry!
		dyn403 := sprawlDyn().(*dynamicfake.FakeDynamicClient)
		dyn403.PrependReactor("list", "customresourcedefinitions", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "apiextensions.k8s.io", Resource: "customresourcedefinitions"}, "", errors.New("forbidden"))
		})
		chk.Deps.Dyn = dyn403
		probetest.FreezeNow(d, base.Add(35*time.Minute))
		res2 := probetest.Drive(t, t.Context(), d, chk)
		if res2.Pass || res2.Infra != nil {
			t.Fatalf("sweep 2 expected Pass=false Infra=nil with carried CRD row gauge, got %+v", res2)
		}
		if got := ptestutil.ToFloat64(kineLargeObjectBytesGauge.WithLabelValues("customresourcedefinition", "", "huge.example.io")); got != 1200*1024 {
			t.Fatalf("CRD 403 wiped active customresourcedefinition gauge: got %v, want %d", got, 1200*1024)
		}
	})

	t.Run("Tier 2 runs without apiserver_request_total and carries on memory-limit PromQL error", func(t *testing.T) {
		sprawlResetKineCRDGauges()
		t.Cleanup(sprawlResetKineCRDGauges)
		base := time.Date(2026, 12, 6, 20, 30, 0, 0, time.UTC)

		crdOK := sprawlMakeSmallCRD("small.example.io", "1")
		tbl := kube.NewCRDSizeTable(64)
		tbl.Record("small.example.io", "1", 1024)

		var limitErrMode atomic.Bool
		promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.FormValue("query")
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.Contains(q, "apiserver_request_total"):
				// Deliberately empty (HasAPIServerMetrics == false) to prove non-hosted Tier 2 does NOT gate on it!
				_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
			case strings.Contains(q, "container_memory_rss"):
				_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"pod":"kube-apiserver-cp1"},"value":[1,"%d"]}]}}`, 820<<20)
			case strings.Contains(q, "kube_pod_container_resource_limits"):
				if limitErrMode.Load() {
					http.Error(w, "limits query failed", http.StatusInternalServerError)
					return
				}
				_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"pod":"kube-apiserver-cp1"},"value":[1,"%d"]}]}}`, 1024<<20)
			default:
				_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
			}
		}))
		t.Cleanup(promSrv.Close)

		d := probetest.NewDeps(fake.NewSimpleClientset(), sprawlDyn(crdOK))
		d.CRDSize = tbl
		d.Cfg.HTTPContent.URL = promSrv.URL
		d.HTTPClient = promSrv.Client()
		probetest.FreezeNow(d, base)

		chk := newSprawlTestHarness(d)
		chk.kineCadence = probefw.HeavyCadence{Interval: 30 * time.Minute}
		chk.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
			return 1024, 10 * time.Millisecond, nil
		}

		// Sweep 1: triggers tier2_apiserver_rss=1 even without apiserver_request_total.
		res1 := probetest.Drive(t, t.Context(), d, chk)
		if res1.Pass {
			t.Fatalf("expected Tier 2 FAIL without apiserver_request_total, got %+v", res1)
		}
		if got := ptestutil.ToFloat64(kineCRDBudgetAlertGauge.WithLabelValues("tier2_apiserver_rss")); got != 1 {
			t.Fatalf("tier2_apiserver_rss = %v, want 1", got)
		}

		// Sweep 2: container_memory_rss succeeds, but kube_pod_container_resource_limits errors and no pod limits in CS -> carry!
		limitErrMode.Store(true)
		probetest.FreezeNow(d, base.Add(35*time.Minute))
		res2 := probetest.Drive(t, t.Context(), d, chk)
		if res2.Pass || res2.Infra != nil {
			t.Fatalf("expected carried FAIL with Infra=nil on limit PromQL error, got %+v", res2)
		}
		if got := ptestutil.ToFloat64(kineCRDBudgetAlertGauge.WithLabelValues("tier2_apiserver_rss")); got != 1 {
			t.Fatalf("tier2_apiserver_rss wiped on limit PromQL error: got %v, want 1", got)
		}
	})

	t.Run("/openapi/v3 timeout fires >=5s latency alert and transient 5xx does not zero gauges", func(t *testing.T) {
		sprawlResetKineCRDGauges()
		t.Cleanup(sprawlResetKineCRDGauges)
		base := time.Date(2026, 12, 6, 21, 0, 0, 0, time.UTC)

		crdOK := sprawlMakeSmallCRD("small.example.io", "1")
		tbl := kube.NewCRDSizeTable(64)
		tbl.Record("small.example.io", "1", 1024)

		d := probetest.NewDeps(fake.NewSimpleClientset(), sprawlDyn(crdOK))
		d.CRDSize = tbl
		probetest.FreezeNow(d, base)
		chk := newSprawlTestHarness(d)
		chk.kineCadence = probefw.HeavyCadence{Interval: 30 * time.Minute}

		// 1. Healthy baseline sets bytes=2048, latency=25ms.
		chk.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
			return 2048, 25 * time.Millisecond, nil
		}
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("healthy baseline failed: %+v", res)
		}

		// 2. Transient 503 error must NOT zero previously recorded bytes/latency gauges.
		chk.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
			return 0, 0, errors.New("503 service unavailable")
		}
		probetest.FreezeNow(d, base.Add(35*time.Minute))
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("transient 503 with healthy CRDs should pass, got %+v", res)
		}
		if got := ptestutil.ToFloat64(kineOpenAPIV3BytesGauge); got != 2048 {
			t.Fatalf("transient 503 zeroed bytes gauge: got %v, want 2048", got)
		}
		if got := ptestutil.ToFloat64(kineOpenAPIV3LatencyMsGauge); got != 25 {
			t.Fatalf("transient 503 zeroed latency gauge: got %v, want 25", got)
		}

		// 3. context.DeadlineExceeded reports elapsed latency and fires tier1_crd_budget >=5s alert without zeroing bytes.
		chk.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
			return 0, 10 * time.Second, context.DeadlineExceeded
		}
		probetest.FreezeNow(d, base.Add(70*time.Minute))
		resTimeout := probetest.Drive(t, t.Context(), d, chk)
		if resTimeout.Pass {
			t.Fatalf("expected Tier 1 latency FAIL on /openapi/v3 timeout, got %+v", resTimeout)
		}
		if got := ptestutil.ToFloat64(kineCRDBudgetAlertGauge.WithLabelValues("tier1_crd_budget")); got != 1 {
			t.Fatalf("tier1_crd_budget gauge = %v, want 1 on timeout", got)
		}
		if got := ptestutil.ToFloat64(kineOpenAPIV3LatencyMsGauge); got < 5000 {
			t.Fatalf("latency ms gauge = %v, want >= 5000", got)
		}
		if got := ptestutil.ToFloat64(kineOpenAPIV3BytesGauge); got != 2048 {
			t.Fatalf("timeout zeroed bytes gauge: got %v, want 2048", got)
		}

		// 4. Real RESTClient path distinguishes real DeadlineExceeded (elapsed >= timeout) from 403/503.
		var srvMode atomic.Int32
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch srvMode.Load() {
			case 1: // hang past probe timeout
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
				}
			case 2: // 503 transient
				http.Error(w, "upstream 503", http.StatusServiceUnavailable)
			case 3: // 403 unavailable
				http.Error(w, "forbidden", http.StatusForbidden)
			}
		}))
		t.Cleanup(apiSrv.Close)

		httpCS, err := kubernetes.NewForConfig(&rest.Config{Host: apiSrv.URL})
		if err != nil {
			t.Fatalf("kubernetes client: %v", err)
		}
		chkHTTP := newSprawlTestHarness(probetest.NewDeps(
			httpCS,
			sprawlDyn(crdOK),
		))
		chkHTTP.openAPIV3ProbeTimeout = 30 * time.Millisecond

		srvMode.Store(1)
		outTimeout := chkHTTP.probeOpenAPIV3Budget(t.Context())
		if !outTimeout.hasLatency || outTimeout.latency < 30*time.Millisecond || outTimeout.hasBytes {
			t.Fatalf("real HTTP timeout outcome = %+v, want hasLatency=true latency>=30ms hasBytes=false", outTimeout)
		}
		// Give fast 503/403 responses generous headroom so CPU contention never
		// turns a loopback HTTP response into a spurious DeadlineExceeded.
		chkHTTP.openAPIV3ProbeTimeout = 2 * time.Second
		srvMode.Store(2)
		out503 := chkHTTP.probeOpenAPIV3Budget(t.Context())
		if out503.hasBytes || out503.hasLatency {
			t.Fatalf("real HTTP 503 must not zero gauges, got %+v", out503)
		}
		srvMode.Store(3)
		out403 := chkHTTP.probeOpenAPIV3Budget(t.Context())
		if !out403.hasBytes || !out403.hasLatency || out403.bytes != 0 || out403.latency != 0 {
			t.Fatalf("real HTTP 403 outcome = %+v, want zeroed bytes+latency", out403)
		}
	})
}

func TestSprawlGCSkipsAnalysisRunStillReferencedByRollout(t *testing.T) {
	arBG := sprawlArgoCR(k8smeta.GVRArgoAnalysisRun, "AnalysisRun",
		"passiontech-production", "passiontech-auth-7f9fdbd46f-5", 3*time.Hour, "Successful")
	arStep := sprawlArgoCR(k8smeta.GVRArgoAnalysisRun, "AnalysisRun",
		"passiontech-production", "passiontech-step-1", 4*time.Hour, "Failed")
	arOrphan := sprawlArgoCR(k8smeta.GVRArgoAnalysisRun, "AnalysisRun",
		"passiontech-production", "passiontech-auth-old-1", 5*time.Hour, "Successful")

	ro := testutil.Unstructured(k8smeta.GVRArgoRollout.GroupVersion().WithKind("Rollout"),
		"passiontech-production", "passiontech-auth", map[string]any{
			"status": map[string]any{
				"canary": map[string]any{
					"currentBackgroundAnalysisRunStatus": map[string]any{
						"name":   "passiontech-auth-7f9fdbd46f-5",
						"status": "Successful",
					},
					"currentStepAnalysisRunStatus": map[string]any{
						"name":   "passiontech-step-1",
						"status": "Failed",
					},
				},
			},
		})

	testutil.CleanupMetric(t, ephemeralReportsOrphanedGauge, "analysisrun")
	testutil.CleanupMetric(t, apiObjectCountGauge, "analysisruns", "passiontech-production")

	p := probetest.NewDeps(fake.NewSimpleClientset(), sprawlDyn(arBG, arStep, arOrphan, ro))
	res := probetest.Drive(t, t.Context(), p, NewAPIObjectSprawlReportGCCheck(p))
	if res.Pass {
		t.Fatalf("unreferenced completed AnalysisRun arOrphan should fail while GC'ing, got %+v", res)
	}

	// Both Rollout-referenced AnalysisRuns must survive.
	for _, keep := range []string{"passiontech-auth-7f9fdbd46f-5", "passiontech-step-1"} {
		if _, err := p.Dyn.Resource(k8smeta.GVRArgoAnalysisRun).Namespace("passiontech-production").
			Get(t.Context(), keep, metav1.GetOptions{}); err != nil {
			t.Fatalf("Rollout-referenced AnalysisRun %s must survive: %v", keep, err)
		}
	}
	// Unreferenced aged terminal AnalysisRun must still be GC'd.
	if _, err := p.Dyn.Resource(k8smeta.GVRArgoAnalysisRun).Namespace("passiontech-production").
		Get(t.Context(), "passiontech-auth-old-1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("unreferenced completed AnalysisRun should be GC'd, err=%v", err)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ephemeral_reports_orphaned",
		map[string]string{"kind": "analysisrun"}); !ok || v != 1 {
		t.Fatalf("orphan gauge = %v,%v want 1,true (only unreferenced arOrphan)", v, ok)
	}

	// Second sweep with only Rollout-referenced AnalysisRuns left must pass cleanly (no false budget-exhausted finding).
	res2 := probetest.Drive(t, t.Context(), p, NewAPIObjectSprawlReportGCCheck(p))
	if !res2.Pass {
		t.Fatalf("sweep with only Rollout-referenced AnalysisRuns must pass, got %+v", res2)
	}
}

func TestSprawlGCArgoRollout403SkipsRemainingItemsWithoutRetryLoop(t *testing.T) {
	ar1 := sprawlArgoCR(k8smeta.GVRArgoAnalysisRun, "AnalysisRun", "apps", "ar-1", 4*time.Hour, "Successful")
	ar2 := sprawlArgoCR(k8smeta.GVRArgoAnalysisRun, "AnalysisRun", "apps", "ar-2", 4*time.Hour, "Successful")
	ar3 := sprawlArgoCR(k8smeta.GVRArgoAnalysisRun, "AnalysisRun", "apps", "ar-3", 4*time.Hour, "Successful")
	dyn := sprawlDyn(ar1, ar2, ar3).(*dynamicfake.FakeDynamicClient)
	var rolloutListCalls atomic.Int32
	dyn.PrependReactor("list", "rollouts", func(ktesting.Action) (bool, runtime.Object, error) {
		rolloutListCalls.Add(1)
		return true, nil, apierrors.NewForbidden(k8smeta.GVRArgoRollout.GroupResource(), "", errors.New("rbac"))
	})
	testutil.CleanupMetric(t, apiObjectCountGauge, "analysisruns", "apps")

	p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	res := probetest.Drive(t, t.Context(), p, NewAPIObjectSprawlReportGCCheck(p))
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass when Rollouts list returns 403, got %+v", res)
	}
	if got := rolloutListCalls.Load(); got != 1 {
		t.Fatalf("expected Rollouts list called once before setting argoRolloutsForbidden, got %d", got)
	}
}
