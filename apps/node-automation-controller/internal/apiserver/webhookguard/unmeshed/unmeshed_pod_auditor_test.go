// unmeshed_pod_auditor_test.go — coverage for the unmeshed-pod
// auditor duty: the injection opt-in matrix, the emitted gauge's
// ledger hygiene, the bounded eviction remediation and its
// fail-closed gates (injector health, maintenance mutex).
package unmeshed

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// ---------------------------------------------------------------------------
// Builders (up-prefixed to stay unique across sibling test files)
// ---------------------------------------------------------------------------

func upNamespace(name, inject string) *corev1.Namespace {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
	if inject != "" {
		ns.Annotations = map[string]string{kube.LinkerdInjectKey: inject}
	}
	return ns
}

func upOwner() metav1.OwnerReference {
	return metav1.OwnerReference{Kind: "ReplicaSet", Name: "rs-x",
		Controller: ptr.To(true)}
}

// upPod builds a Running, owned, old-enough pod in ns with one app
// container and no sidecar — the unmeshed candidate shape.
func upPod(ns, name string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: name,
			OwnerReferences:   []metav1.OwnerReference{upOwner()},
			CreationTimestamp: metav1.NewTime(time.Now().Add(-time.Hour)),
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app"}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

// upInjectorCfg builds a healthy MutatingWebhookConfiguration whose
// linkerd-proxy-injector entry fails closed against linkerd/linkerd-proxy-injector.
func upInjectorCfg() *admissionv1.MutatingWebhookConfiguration {
	return &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "linkerd-proxy-injector-webhook-config"},
		Webhooks: []admissionv1.MutatingWebhook{{
			Name:          "linkerd-proxy-injector.linkerd.io",
			FailurePolicy: ptr.To(admissionv1.Fail),
			ClientConfig: admissionv1.WebhookClientConfig{
				Service: wgSvcRef("linkerd", "linkerd-proxy-injector"),
			},
		}},
	}
}

// upReadySlice gives linkerd/linkerd-proxy-injector one Ready endpoint.
func upReadySlice() *discoveryv1.EndpointSlice {
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "linkerd", Name: "linkerd-proxy-injector-abc",
			Labels: map[string]string{
				discoveryv1.LabelServiceName: "linkerd-proxy-injector",
			},
		},
		Endpoints: []discoveryv1.Endpoint{{
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
		}},
	}
}

// upSeed builds the audit-sweep clientset: the baseline kube-system
// (unlabeled) and meshed (inject=enabled) namespaces, then thirdNS
// (nil omits it) and the scenario objects the test varies — each
// seed stays explicit about what it changes.
func upSeed(thirdNS *corev1.Namespace, extra ...runtime.Object) *fake.Clientset {
	objs := []runtime.Object{
		upNamespace("kube-system", ""),
		upNamespace("meshed", "enabled"),
	}
	if thirdNS != nil {
		objs = append(objs, thirdNS)
	}
	return fake.NewSimpleClientset(append(objs, extra...)...)
}

func upGuard(cs *fake.Clientset) (*Auditor, *guardstate.Guard) {
	return &Auditor{},
		&guardstate.Guard{CS: cs, Dyn: wgDyn(), Now: time.Now}
}

// upLogSink captures log MESSAGES so a test can assert the ABSENCE of
// a misleading line (e.g. a 404 census race logged as an eviction
// refusal). Values are ignored — the message is the contract here.
type upLogSink struct{ lines *[]string }

func (*upLogSink) Init(logr.RuntimeInfo)                 {}
func (*upLogSink) Enabled(int) bool                      { return true }
func (s *upLogSink) Info(_ int, msg string, _ ...any)    { *s.lines = append(*s.lines, msg) }
func (s *upLogSink) Error(_ error, msg string, _ ...any) { *s.lines = append(*s.lines, msg) }
func (s *upLogSink) WithValues(...any) logr.LogSink      { return s }
func (s *upLogSink) WithName(string) logr.LogSink        { return s }

func upCaptureLogs(t *testing.T) *[]string {
	t.Helper()
	lines := &[]string{}
	old := logf.Log
	logf.SetLogger(logr.New(&upLogSink{lines: lines}))
	t.Cleanup(func() { logf.SetLogger(old) })
	return lines
}

// ---------------------------------------------------------------------------
// Audit (gauge)
// ---------------------------------------------------------------------------

// A Running pod in an inject=enabled namespace without the sidecar
// exports the gauge; ns-level opt-in fires even when the pod carries
// no annotation at all.
func TestUnmeshedAuditFlagsUnmeshedPod(t *testing.T) {
	testutil.CleanupMetric(t, metrics.UnmeshedPods, "meshed", "web-abc")

	cs := upSeed(
		upNamespace("plain", ""),
		upPod("meshed", "web-abc"),
		upPod("plain", "other-abc"))
	a, g := upGuard(cs)

	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if got := ptestutil.ToFloat64(
		metrics.UnmeshedPods.WithLabelValues("meshed", "web-abc")); got != 1 {
		t.Fatalf("unmeshed gauge = %v, want 1", got)
	}
	if got := ptestutil.ToFloat64(
		metrics.UnmeshedPods.WithLabelValues("plain", "other-abc")); got != 0 {
		t.Fatalf("plain-namespace pod flagged: %v", got)
	}
}

// The skip matrix — hostNetwork, Job/CronJob children, explicit
// opt-out and sidecar'd pods are never flagged.
func TestUnmeshedAuditSkips(t *testing.T) {
	hostNet := upPod("meshed", "hostnet")
	hostNet.Spec.HostNetwork = true

	jobPod := upPod("meshed", "job-pod")
	jobPod.OwnerReferences = []metav1.OwnerReference{{
		Kind: "Job", Name: "j", Controller: ptr.To(true)}}

	optedOut := upPod("meshed", "opted-out")
	optedOut.Annotations = map[string]string{kube.LinkerdInjectKey: "disabled"}

	meshed := upPod("meshed", "meshed")
	meshed.Spec.Containers = append(meshed.Spec.Containers,
		corev1.Container{Name: kube.LinkerdProxyContainer})

	initMeshed := upPod("meshed", "init-meshed")
	initMeshed.Spec.InitContainers = []corev1.Container{{Name: kube.LinkerdProxyContainer}}

	cs := upSeed(
		nil,
		hostNet, jobPod, optedOut, meshed, initMeshed)
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if len(a.unmeshedEmitted.Last()) != 0 {
		t.Fatalf("skippable pods flagged: %v", a.unmeshedEmitted.Last())
	}
}

// Pod-level inject=enabled opts in even inside a plain namespace;
// pod-level inject=disabled opts out inside an enabled namespace.
func TestUnmeshedAuditPodDirectiveOverridesNamespace(t *testing.T) {
	podEnabled := upPod("plain", "pod-enabled")
	podEnabled.Annotations = map[string]string{kube.LinkerdInjectKey: "enabled"}
	nsEnabledPodDisabled := upPod("meshed", "ns-enabled-pod-disabled")
	nsEnabledPodDisabled.Annotations = map[string]string{kube.LinkerdInjectKey: "disabled"}

	testutil.CleanupMetric(t, metrics.UnmeshedPods, "plain", "pod-enabled")

	cs := upSeed(
		upNamespace("plain", ""),
		podEnabled, nsEnabledPodDisabled)
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if got := ptestutil.ToFloat64(
		metrics.UnmeshedPods.WithLabelValues("plain", "pod-enabled")); got != 1 {
		t.Fatalf("pod-level enabled not flagged: %v", got)
	}
	if _, ok := a.unmeshedEmitted.Last()["meshed/ns-enabled-pod-disabled"]; ok {
		t.Fatal("pod-level disabled flagged inside an enabled ns")
	}
}

// A pending pod is out of scope — only Running pods are audited.
func TestUnmeshedAuditSkipsNonRunning(t *testing.T) {
	pending := upPod("meshed", "pending")
	pending.Status.Phase = corev1.PodPending
	cs := upSeed(
		nil,
		pending)
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if len(a.unmeshedEmitted.Last()) != 0 {
		t.Fatalf("pending pod flagged: %v", a.unmeshedEmitted.Last())
	}
}

// ---------------------------------------------------------------------------
// Remediation
// ---------------------------------------------------------------------------

// Healthy injector + remediation on: unmeshed, owned, old pods are
// evicted — capped at 2 per cycle — and counted. Each pod gets its
// own ReplicaSet owner: the per-workload cooldown shares one stamp
// across a controller's pods, so same-owner pods would pace to a
// single eviction per window.
func TestUnmeshedRemediationDeletesUpToTwo(t *testing.T) {
	testutil.CleanupMetric(t, metrics.UnmeshedPodsRecreatedTotal, "meshed")

	ownedPod := func(name, rs string) *corev1.Pod {
		p := upPod("meshed", name)
		p.OwnerReferences = []metav1.OwnerReference{{
			Kind: "ReplicaSet", Name: rs, Controller: ptr.To(true)}}
		return p
	}
	cs := upSeed(
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		// Distinct Deployment names (RS = <deploy>-<hash>): the
		// cooldown key normalizes both RSs of a rollout onto one
		// Deployment slot (wave3.2/rs-cooldown-key).
		ownedPod("web-a", "web-a-7d9f8"), ownedPod("web-b", "web-b-5c4b1"),
		ownedPod("web-c", "web-c-2a8e6"))
	testutil.EmulateEviction(cs)
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	deleted := 0
	for _, n := range []string{"web-a", "web-b", "web-c"} {
		if !testutil.PodExists(t, cs, "meshed", n) {
			deleted++
		}
	}
	if deleted != unmeshedDeleteCap {
		t.Fatalf("deleted %d pods, want cap of %d", deleted, unmeshedDeleteCap)
	}
	if got := ptestutil.ToFloat64(
		metrics.UnmeshedPodsRecreatedTotal.WithLabelValues("meshed")); got != 2 {
		t.Fatalf("recreated counter = %v, want 2", got)
	}
}

// The per-workload cooldown: two unmeshed pods sharing one
// controller get ONE eviction per window — the sibling stays for
// the next sweep instead of the workload being drained pod-by-pod.
func TestUnmeshedRemediationWorkloadCooldown(t *testing.T) {
	testutil.CleanupMetric(t, metrics.UnmeshedPodsRecreatedTotal, "meshed")

	cs := upSeed(
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		upPod("meshed", "web-a"), upPod("meshed", "web-b")) // same rs-x owner
	testutil.EmulateEviction(cs)
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	deleted := 0
	for _, n := range []string{"web-a", "web-b"} {
		if !testutil.PodExists(t, cs, "meshed", n) {
			deleted++
		}
	}
	if deleted != 1 {
		t.Fatalf("same-workload pods deleted = %d, want 1 (cooldown)", deleted)
	}
}

// The cooldown key folds both ReplicaSets of one Deployment rollout
// onto one slot; a bare pod has no shared workload key
// (wave3.2/rs-cooldown-key).
func TestUnmeshedWorkloadKey(t *testing.T) {
	owned := func(kind, name string) *corev1.Pod {
		p := upPod("meshed", "pod")
		p.OwnerReferences = []metav1.OwnerReference{{
			Kind: kind, Name: name, Controller: ptr.To(true)}}
		return p
	}
	for _, tc := range []struct {
		name string
		pod  *corev1.Pod
		want string
	}{
		{"rs with hash", owned("ReplicaSet", "web-7d9f8c"), "meshed/Deployment/web"},
		{"second rs same rollout", owned("ReplicaSet", "web-5c4b1a"), "meshed/Deployment/web"},
		{"statefulset untouched", owned("StatefulSet", "pg"), "meshed/StatefulSet/pg"},
		{"short rs name", upPod("meshed", "bare"), "meshed/Deployment/rs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := unmeshedWorkloadKey(tc.pod); got != tc.want {
				t.Fatalf("unmeshedWorkloadKey = %q, want %q", got, tc.want)
			}
		})
	}
	bare := upPod("meshed", "bare")
	bare.OwnerReferences = nil
	if got := unmeshedWorkloadKey(bare); got != "" {
		t.Fatalf("bare pod workload key = %q, want empty", got)
	}
}

// Two ReplicaSets of the SAME Deployment mid-rollout share one
// per-workload cooldown slot — only one pod may be evicted this
// sweep even though their RS owners differ (wave3.2/rs-cooldown-key).
func TestUnmeshedRemediationRolloutSharesDeploymentCooldown(t *testing.T) {
	testutil.CleanupMetric(t, metrics.UnmeshedPodsRecreatedTotal, "meshed")

	owned := func(name, rs string) *corev1.Pod {
		p := upPod("meshed", name)
		p.OwnerReferences = []metav1.OwnerReference{{
			Kind: "ReplicaSet", Name: rs, Controller: ptr.To(true)}}
		return p
	}
	cs := upSeed(
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		owned("web-old", "web-7d9f8c"), owned("web-new", "web-5c4b1a"))
	testutil.EmulateEviction(cs)
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	deleted := 0
	for _, n := range []string{"web-old", "web-new"} {
		if !testutil.PodExists(t, cs, "meshed", n) {
			deleted++
		}
	}
	if deleted != 1 {
		t.Fatalf("mid-rollout pods deleted = %d, want 1 (shared Deployment cooldown)", deleted)
	}
}

// A sweep whose every candidate is still inside its workload cooldown
// takes NO heal gate at all (wave3.2/gate-order). Proof: break the
// maintenance check (fail the node list) — the OLD gate-first shape
// would call heal.Gate, read "unverifiable" and IncError the queue
// even though nothing was going to be evicted; the filtered sweep
// must never touch that gate.
func TestUnmeshedRemediationAllInCooldownDoesNotTakeGrant(t *testing.T) {
	now := time.Now()
	cs := upSeed(
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		upPod("meshed", "web-a"))
	a, g := upGuard(cs)
	g.Queue = "unmeshed-cooldown-test"
	snap := g.TakeSnapshot(ctx)
	a.evictCooldown.Stamp("meshed/Deployment/rs", now)
	cs.PrependReactor("list", "nodes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("node list boom")
		})
	before := testutil.QueueErrorCount(t, g.Queue)
	if err := a.Sweep(ctx, snap); err != nil {
		t.Fatal(err)
	}
	if !testutil.PodExists(t, cs, "meshed", "web-a") {
		t.Fatal("pod evicted while its workload was inside cooldown")
	}
	if got := testutil.QueueErrorCount(t, g.Queue) - before; got != 0 {
		t.Fatalf("queue errors = %v, want 0 — the heal gate was taken with nothing to do", got)
	}
}

// A circuit-broken injector (recorded in guardstate.CircuitBrokenAnno) means
// pods recreate unmeshed again — remediation must stay off on the
// annotation ALONE, even with failurePolicy still Fail and endpoints
// up. Isolated from the Ignore-policy guard so each half is proven
// sufficient by itself (the health check ORs them into one skip).
func TestUnmeshedRemediationSkipsCircuitBrokenInjector(t *testing.T) {
	broken := upInjectorCfg() // failurePolicy stays Fail
	broken.Annotations = map[string]string{
		guardstate.CircuitBrokenAnno: "linkerd-proxy-injector.linkerd.io"}
	cs := upSeed(
		upNamespace("linkerd", ""),
		broken, upReadySlice(),
		upPod("meshed", "web-a"))
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if !testutil.PodExists(t, cs, "meshed", "web-a") {
		t.Fatal("pod deleted while the injector is circuit-broken")
	}
}

// A fail-open injector (failurePolicy=Ignore — a tripped breaker
// leaves it behind, or an operator set it manually) means pod
// creation sails through unmeshed — remediation must stay off on the
// policy ALONE, with no circuit-breaker annotation present.
func TestUnmeshedRemediationSkipsIgnorePolicyInjector(t *testing.T) {
	failOpen := upInjectorCfg()
	failOpen.Webhooks[0].FailurePolicy = ptr.To(admissionv1.Ignore)
	cs := upSeed(
		upNamespace("linkerd", ""),
		failOpen, upReadySlice(),
		upPod("meshed", "web-a"))
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if !testutil.PodExists(t, cs, "meshed", "web-a") {
		t.Fatal("pod deleted while the injector fails open (Ignore)")
	}
}

// Zero Ready endpoints behind the injector Service — the webhook is
// not provably healthy, so nothing is deleted.
func TestUnmeshedRemediationSkipsDeadEndpoints(t *testing.T) {
	cs := upSeed(
		upNamespace("linkerd", ""),
		upInjectorCfg(), // no EndpointSlice at all
		upPod("meshed", "web-a"))
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if !testutil.PodExists(t, cs, "meshed", "web-a") {
		t.Fatal("pod deleted with 0 ready injector endpoints")
	}
}

// A lookalike webhook name must not satisfy the injector health
// check — the match is exact, not substring.
func TestUnmeshedInjectorHealthRequiresExactName(t *testing.T) {
	lookalike := upInjectorCfg()
	lookalike.Webhooks[0].Name = "acme-linkerd-proxy-injector.example.com"
	cs := upSeed(
		upNamespace("linkerd", ""),
		lookalike, upReadySlice(),
		upPod("meshed", "web-a"))
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if !testutil.PodExists(t, cs, "meshed", "web-a") {
		t.Fatal("pod deleted — a lookalike webhook name satisfied injector health")
	}
}

// UNMESHED_POD_REMEDIATION_ENABLED=false pins the auditor to
// gauge-only even with a healthy injector.
func TestUnmeshedRemediationDisabledByEnv(t *testing.T) {
	t.Setenv("UNMESHED_POD_REMEDIATION_ENABLED", "false")
	cs := upSeed(
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		upPod("meshed", "web-a"))
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if !testutil.PodExists(t, cs, "meshed", "web-a") {
		t.Fatal("pod deleted with remediation disabled")
	}
}

// Deletion requires a CONTROLLER owner AND >2m of age: a fresh
// unmeshed pod, an orphan (no ownerReferences) and a pod with only
// a bare (non-controller) ownerReference are flagged but never
// deleted.
func TestUnmeshedRemediationRequiresOwnerAndAge(t *testing.T) {
	fresh := upPod("meshed", "fresh")
	fresh.CreationTimestamp = metav1.NewTime(time.Now().Add(-time.Minute))
	orphan := upPod("meshed", "orphan")
	orphan.OwnerReferences = nil
	bareOwner := upPod("meshed", "bare-owner")
	bareOwner.OwnerReferences = []metav1.OwnerReference{
		{Kind: "ReplicaSet", Name: "rs-x"}} // controller flag unset

	cs := upSeed(
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		fresh, orphan, bareOwner)
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"fresh", "orphan", "bare-owner"} {
		if !testutil.PodExists(t, cs, "meshed", n) {
			t.Fatalf("pod %s deleted — age/owner gate failed", n)
		}
	}
	if len(a.unmeshedEmitted.Last()) != 3 {
		t.Fatalf("fresh/orphan/bare-owner pods not flagged: %v", a.unmeshedEmitted.Last())
	}
}

// A pod already terminating needs no second delete — its replacement
// re-admits meshed — and a mirror pod (controller ownerReference of
// kind Node) only reflects a static manifest: deleting it changes
// nothing. Both still count in the gauge but are never touched.
func TestUnmeshedRemediationSkipsTerminatingAndMirror(t *testing.T) {
	terminating := upPod("meshed", "terminating")
	termAt := metav1.NewTime(time.Now())
	terminating.DeletionTimestamp = &termAt

	mirror := upPod("meshed", "mirror")
	mirror.OwnerReferences = []metav1.OwnerReference{{
		Kind: "Node", Name: "worker-1", Controller: ptr.To(true)}}

	cs := upSeed(
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		terminating, mirror)
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"terminating", "mirror"} {
		if !testutil.PodExists(t, cs, "meshed", n) {
			t.Fatalf("pod %s deleted — terminating/mirror skip failed", n)
		}
	}
	// The mirror pod is still flagged (it is Running and opted in), but
	// a terminating pod is no longer an incident — only 1 tuple.
	got := a.unmeshedEmitted.Last()
	_, mirrorFlagged := got["meshed/mirror"]
	if len(got) != 1 || !mirrorFlagged {
		t.Fatalf("want only the mirror pod flagged, got %v", got)
	}
}

// The all-namespaces pod list pages through the apiserver's continue
// token: a first page that hands back Continue is followed until the
// server stops continuing — pods on a later page are still audited.
func TestUnmeshedAuditPaginatesPodList(t *testing.T) {
	testutil.CleanupMetric(t, metrics.UnmeshedPods, "meshed", "web-a")

	cs := upSeed(
		nil,
		upPod("meshed", "web-a"))
	calls := 0
	cs.PrependReactor("list", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			calls++
			if calls == 1 {
				// Page 1: empty, but continued — the tracker page
				// (with the pod) only arrives on the follow-up.
				return true, &corev1.PodList{
					ListMeta: metav1.ListMeta{Continue: "page-2"},
				}, nil
			}
			return false, nil, nil // passthrough — page 2 from the tracker
		})
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("pod list calls = %d, want 2 (continue followed)", calls)
	}
	if _, ok := a.unmeshedEmitted.Last()["meshed/web-a"]; !ok {
		t.Fatal("pod on the continued page was not audited")
	}
}

// The unmeshed eviction carries a UID precondition on the Eviction's
// DeleteOptions — a same-named pod recreated between the list
// snapshot and the evict (admitted after the injector recovered) is
// not the pod this sweep vetted.
func TestUnmeshedRemediationDeleteUIDPrecondition(t *testing.T) {
	cs := upSeed(
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		upPod("meshed", "web-a"))
	var gotUID *types.UID
	cs.PrependReactor("create", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			ca, ok := a.(ktesting.CreateAction)
			if !ok || ca.GetSubresource() != "eviction" {
				return false, nil, nil
			}
			ev := ca.GetObject().(*policyv1.Eviction)
			if ev.DeleteOptions != nil && ev.DeleteOptions.Preconditions != nil {
				gotUID = ev.DeleteOptions.Preconditions.UID
			}
			return true, ev, cs.Tracker().Delete(
				corev1.SchemeGroupVersion.WithResource("pods"),
				ca.GetNamespace(), ev.Name)
		})
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if gotUID == nil {
		t.Fatal("eviction missing the UID precondition")
	}
	if testutil.PodExists(t, cs, "meshed", "web-a") {
		t.Fatal("pod still exists — eviction never landed")
	}
}

// A persistently failing eviction must not storm the API: the sweep
// gives up after unmeshedDeleteAttempts and retries next cycle.
func TestUnmeshedRemediationCapsDeleteAttempts(t *testing.T) {
	objs := []runtime.Object{
		upNamespace("kube-system", ""),
		upNamespace("meshed", "enabled"),
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice()}
	for i := 0; i < 8; i++ {
		objs = append(objs, upPod("meshed", fmt.Sprintf("web-%d", i)))
	}
	cs := fake.NewSimpleClientset(objs...)
	evictions := 0
	cs.PrependReactor("create", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			ca, ok := a.(ktesting.CreateAction)
			if !ok || ca.GetSubresource() != "eviction" {
				return false, nil, nil
			}
			evictions++
			return true, nil, errors.New("apiserver wedged")
		})
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if evictions != unmeshedDeleteAttempts {
		t.Fatalf("eviction attempts = %d, want cap of %d",
			evictions, unmeshedDeleteAttempts)
	}
	for i := 0; i < 8; i++ {
		if !testutil.PodExists(t, cs, "meshed", fmt.Sprintf("web-%d", i)) {
			t.Fatalf("pod web-%d deleted through the failing reactor", i)
		}
	}
}

// ---------------------------------------------------------------------------
// unmeshed-pod-auditor — Eviction API, PDB deferral & maintenance mutex
// ---------------------------------------------------------------------------

// A PDB-refused eviction (HTTP 429 — disruptionsAllowed==0) is a
// deferral, not a failure: the pod is kept, no error counts, and the
// sweep moves on to the next candidate — which still evicts.
func TestUnmeshedRemediationPDBRefusalDefers(t *testing.T) {
	testutil.CleanupMetric(t, metrics.UnmeshedPodsRecreatedTotal, "meshed")

	cs := upSeed(
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		upPod("meshed", "web-a"), upPod("meshed", "web-b"))
	refused := false
	cs.PrependReactor("create", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			ca, ok := a.(ktesting.CreateAction)
			if !ok || ca.GetSubresource() != "eviction" {
				return false, nil, nil
			}
			ev := ca.GetObject().(*policyv1.Eviction)
			if ev.Name == "web-a" {
				refused = true
				return true, nil, apierrors.NewTooManyRequests(
					"pdb allows no disruptions", 0)
			}
			return true, ev, cs.Tracker().Delete(
				corev1.SchemeGroupVersion.WithResource("pods"),
				ca.GetNamespace(), ev.Name)
		})
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if !refused {
		t.Fatal("web-a eviction never attempted")
	}
	if !testutil.PodExists(t, cs, "meshed", "web-a") {
		t.Fatal("PDB-refused pod was deleted anyway")
	}
	if testutil.PodExists(t, cs, "meshed", "web-b") {
		t.Fatal("PDB refusal on web-a must not block web-b's eviction")
	}
	// The refusal is a deferral — web-b's eviction counted, web-a's
	// did not error.
	if got := ptestutil.ToFloat64(
		metrics.UnmeshedPodsRecreatedTotal.WithLabelValues("meshed")); got != 1 {
		t.Fatalf("recreated counter = %v, want 1 (only web-b)", got)
	}
}

// An ACTIVELY cordoned node means a drain is in flight — the
// maintenance mutex defers the whole remediation even though the
// injector is healthy. The fixture carries a fresh unschedulable
// taint: the canonical NodeActivelyCordoned check wants the cordon
// provably inside the 45m window, not just spec.unschedulable.
func TestUnmeshedRemediationMaintenanceDefers(t *testing.T) {
	fresh := metav1.NewTime(time.Now())
	cordoned := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Spec: corev1.NodeSpec{
			Unschedulable: true,
			Taints: []corev1.Taint{{
				Key:       kube.UnschedulableTaintKey,
				TimeAdded: &fresh,
			}},
		},
	}
	cs := fake.NewSimpleClientset(cordoned,
		upNamespace("kube-system", ""),
		upNamespace("meshed", "enabled"),
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		upPod("meshed", "web-a"))
	evictions := 0
	cs.PrependReactor("create", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			ca, ok := a.(ktesting.CreateAction)
			if ok && ca.GetSubresource() == "eviction" {
				evictions++
			}
			return true, nil, errors.New("must not evict")
		})
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if evictions != 0 {
		t.Fatalf("eviction attempted during maintenance: %d", evictions)
	}
	if !testutil.PodExists(t, cs, "meshed", "web-a") {
		t.Fatal("pod deleted during maintenance")
	}
}

// A STATICALLY cordoned node — unschedulable held past the 45m
// cordon window — is deliberate state, not maintenance: the
// canonical NodeActivelyCordoned check does not hold the mutex for
// it, so remediation still evicts. (The removed nil-dyn degraded
// copy checked spec.unschedulable alone and would have deferred
// forever — this is the regression test for that drift.)
func TestUnmeshedRemediationStaticCordonDoesNotDefer(t *testing.T) {
	stale := metav1.NewTime(time.Now().Add(-2 * time.Hour))
	cordoned := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Spec: corev1.NodeSpec{
			Unschedulable: true,
			Taints: []corev1.Taint{{
				Key:       kube.UnschedulableTaintKey,
				TimeAdded: &stale,
			}},
		},
	}
	cs := fake.NewSimpleClientset(cordoned,
		upNamespace("kube-system", ""),
		upNamespace("meshed", "enabled"),
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		upPod("meshed", "web-a"))
	testutil.EmulateEviction(cs)
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if testutil.PodExists(t, cs, "meshed", "web-a") {
		t.Fatal("static cordon held the mutex — remediation must not defer")
	}
}

// The kured reboot lock is the second mutex signal — honored like
// every other caller of the shared check.
func TestUnmeshedRemediationKuredLockDefers(t *testing.T) {
	kured := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system", Name: "kured",
			Annotations: map[string]string{
				"weave.works/kured-node-lock": "node-42"}},
	}
	cs := fake.NewSimpleClientset(kured,
		upNamespace("kube-system", ""),
		upNamespace("meshed", "enabled"),
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		upPod("meshed", "web-a"))
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if !testutil.PodExists(t, cs, "meshed", "web-a") {
		t.Fatal("pod deleted while kured holds the reboot lock")
	}
}

// With a real dyn wired the full mutex runs: an in-flight autopilot
// Plan (state neither Schedulable nor Completed) defers remediation
// even when no node is cordoned.
func TestUnmeshedRemediationAutopilotPlanDefers(t *testing.T) {
	plan := testutil.Unstructured(
		k8smeta.AutopilotPlanGVR.GroupVersion().WithKind("Plan"), "", "upgrade-1", nil)
	_ = unstructured.SetNestedField(plan.Object, "Running", "status", "state")
	dyn := wgDyn(plan)
	cs := upSeed(
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		upPod("meshed", "web-a"))
	a := &Auditor{}
	g := &guardstate.Guard{CS: cs, Dyn: dyn, Now: time.Now}
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if !testutil.PodExists(t, cs, "meshed", "web-a") {
		t.Fatal("pod deleted while an autopilot plan is in flight")
	}
}

// When every candidate eviction is PDB-refused (429), evictCandidates
// calls heal.RefundGrant(now) so the unused grant is returned to the
// fleet budget.
func TestUnmeshedRemediationAllPDBRefusedRefundsBudget(t *testing.T) {
	heal.ConfigureBudget(1, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	now := time.Now()
	cs := upSeed(
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		upPod("meshed", "web-a"))
	cs.PrependReactor("create", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			if ca, ok := a.(ktesting.CreateAction); ok && ca.GetSubresource() == "eviction" {
				return true, nil, apierrors.NewTooManyRequests("pdb floor", 0)
			}
			return false, nil, nil
		})
	a := &Auditor{}
	g := &guardstate.Guard{CS: cs, Dyn: wgDyn(), Now: func() time.Time { return now }}
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	proceed, unverifiable := heal.Gate(ctx, logr.Discard(), nil, cs, wgDyn(), "after-pdb", now)
	if !proceed || unverifiable {
		t.Fatalf("Gate after all-PDB-refused unmeshed sweep = (%v,%v), want (true,false) — grant not refunded",
			proceed, unverifiable)
	}
}

func TestUnmeshedRemediation403ForbiddenSkipsWithoutErrorAndRefundsBudget(t *testing.T) {
	heal.ConfigureBudget(1, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	now := time.Now()
	cs := upSeed(
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		upPod("meshed", "web-a"))
	cs.PrependReactor("create", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			if ca, ok := a.(ktesting.CreateAction); ok && ca.GetSubresource() == "eviction" {
				return true, nil, apierrors.NewForbidden(corev1.Resource("pods/eviction"), "web-a", errors.New("rbac"))
			}
			return false, nil, nil
		})
	a := &Auditor{}
	g := &guardstate.Guard{CS: cs, Dyn: wgDyn(), Queue: "admission-webhook-guard", Now: func() time.Time { return now }}
	before := testutil.QueueErrorCount(t, g.Queue)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if delta := testutil.QueueErrorCount(t, g.Queue) - before; delta != 0 {
		t.Fatalf("403 Forbidden eviction must NOT IncError, got delta=%v", delta)
	}
	proceed, unverifiable := heal.Gate(ctx, logr.Discard(), nil, cs, wgDyn(), "after-403", now)
	if !proceed || unverifiable {
		t.Fatalf("Gate after 403 Forbidden unmeshed sweep = (%v,%v), want (true,false) — grant not refunded",
			proceed, unverifiable)
	}
}

// The fleet heal grant is taken PER POD, not once for the whole
// batch: with a one-grant window only the first candidate may be
// evicted. The batch-gated shape spent one token and evicted both.
func TestUnmeshedRemediationBudgetGrantPerPod(t *testing.T) {
	testutil.CleanupMetric(t, metrics.UnmeshedPodsRecreatedTotal, "meshed")
	heal.ConfigureBudget(1, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	owned := func(name, rs string) *corev1.Pod {
		p := upPod("meshed", name)
		p.OwnerReferences = []metav1.OwnerReference{{
			Kind: "ReplicaSet", Name: rs, Controller: ptr.To(true)}}
		return p
	}
	cs := upSeed(
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		owned("web-a", "web-a-7d9f8"), owned("web-b", "web-b-5c4b1"))
	testutil.EmulateEviction(cs)
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	deleted := 0
	for _, n := range []string{"web-a", "web-b"} {
		if !testutil.PodExists(t, cs, "meshed", n) {
			deleted++
		}
	}
	if deleted != 1 {
		t.Fatalf("evictions with a 1-grant window = %d, want 1 (per-pod gate)", deleted)
	}
	if got := ptestutil.ToFloat64(
		metrics.UnmeshedPodsRecreatedTotal.WithLabelValues("meshed")); got != 1 {
		t.Fatalf("recreated counter = %v, want 1", got)
	}
}

// A 404 is an ordinary census race (the pod vanished before the
// evict), not a PDB/L1/quorum refusal — it must not emit a misleading
// "eviction refused" line, and it must not stop the next candidate.
func TestUnmeshedRemediationGonePodNotLoggedAsRefused(t *testing.T) {
	testutil.CleanupMetric(t, metrics.UnmeshedPodsRecreatedTotal, "meshed")
	lines := upCaptureLogs(t)

	owned := func(name, rs string) *corev1.Pod {
		p := upPod("meshed", name)
		p.OwnerReferences = []metav1.OwnerReference{{
			Kind: "ReplicaSet", Name: rs, Controller: ptr.To(true)}}
		return p
	}
	cs := upSeed(
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
		owned("web-gone", "web-gone-7d9f8"), owned("web-b", "web-b-5c4b1"))
	cs.PrependReactor("create", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			ca, ok := a.(ktesting.CreateAction)
			if !ok || ca.GetSubresource() != "eviction" {
				return false, nil, nil
			}
			ev := ca.GetObject().(*policyv1.Eviction)
			if ev.Name == "web-gone" {
				return true, nil, apierrors.NewNotFound(
					corev1.Resource("pods"), ev.Name)
			}
			return true, ev, cs.Tracker().Delete(
				corev1.SchemeGroupVersion.WithResource("pods"),
				ca.GetNamespace(), ev.Name)
		})
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	for _, line := range *lines {
		if strings.Contains(line, "eviction refused") {
			t.Fatalf("404 logged as an eviction refusal: %q\n%v", line, *lines)
		}
	}
	if testutil.PodExists(t, cs, "meshed", "web-b") {
		t.Fatal("404 on web-gone blocked web-b's eviction")
	}
}

// A terminating pod is already being replaced — it must not open an
// UnmeshedPods tuple (that would hold a false alert until Prune).
func TestUnmeshedAuditSkipsTerminatingPodInGauge(t *testing.T) {
	testutil.CleanupMetric(t, metrics.UnmeshedPods, "meshed", "web-term")
	now := metav1.Now()
	p := upPod("meshed", "web-term")
	p.DeletionTimestamp = &now
	cs := upSeed(nil, p)
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if got := ptestutil.ToFloat64(
		metrics.UnmeshedPods.WithLabelValues("meshed", "web-term")); got != 0 {
		t.Fatalf("terminating pod must not be gauged as unmeshed, got %v", got)
	}
}

func TestUnmeshedSweepNilSnapshotFailsClosed(t *testing.T) {
	a := &Auditor{}
	if err := a.Sweep(ctx, nil); err == nil {
		t.Fatal("nil snapshot must be a tolerated fail-closed error, not a pass")
	}
}

type podListOptsRecorder struct {
	kubernetes.Interface
	opts []metav1.ListOptions
}

func (r *podListOptsRecorder) CoreV1() corev1client.CoreV1Interface {
	return &recPodCoreV1{CoreV1Interface: r.Interface.CoreV1(), r: r}
}

type recPodCoreV1 struct {
	corev1client.CoreV1Interface
	r *podListOptsRecorder
}

func (c *recPodCoreV1) Pods(ns string) corev1client.PodInterface {
	return &recPods{PodInterface: c.CoreV1Interface.Pods(ns), r: c.r}
}

type recPods struct {
	corev1client.PodInterface
	r *podListOptsRecorder
}

func (p *recPods) List(ctx context.Context, opts metav1.ListOptions) (*corev1.PodList, error) {
	p.r.opts = append(p.r.opts, opts)
	return p.PodInterface.List(ctx, opts)
}

func TestUnmeshedPodsListStaysPagedWithoutRV0(t *testing.T) {
	cs := upSeed(nil)
	rec := &podListOptsRecorder{Interface: cs}
	a := &Auditor{}
	g := &guardstate.Guard{CS: rec, Dyn: wgDyn(), Now: time.Now}
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if len(rec.opts) != 1 {
		t.Fatalf("pods list calls = %d, want 1", len(rec.opts))
	}
	if rec.opts[0].ResourceVersion != "" || rec.opts[0].Limit != guardstate.ListPageSize {
		t.Fatalf("pods ListOptions = %+v, want ResourceVersion=\"\" Limit=%d",
			rec.opts[0], guardstate.ListPageSize)
	}
}

func TestUnmeshedRemediationCapsAttemptsAcrossRefusalsAndLogsOnlyActualEvict(t *testing.T) {
	lines := upCaptureLogs(t)
	objs := []runtime.Object{
		upNamespace("kube-system", ""),
		upNamespace("meshed", "enabled"),
		upNamespace("linkerd", ""),
		upInjectorCfg(), upReadySlice(),
	}
	for i := range 6 {
		objs = append(objs, upPod("meshed", fmt.Sprintf("web-%d", i)))
	}
	cs := fake.NewSimpleClientset(objs...)
	evictions := 0
	cs.PrependReactor("create", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			ca, ok := a.(ktesting.CreateAction)
			if !ok || ca.GetSubresource() != "eviction" {
				return false, nil, nil
			}
			evictions++
			return true, nil, apierrors.NewTooManyRequests("pdb allows no disruptions", 0)
		})
	a, g := upGuard(cs)
	if err := a.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	if evictions != unmeshedDeleteAttempts {
		t.Fatalf("eviction attempts across refusals = %d, want cap of %d",
			evictions, unmeshedDeleteAttempts)
	}
	for _, line := range *lines {
		if strings.Contains(line, "EVICT:") {
			t.Fatalf("logged EVICT before/on refused eviction: %q", line)
		}
	}
}
