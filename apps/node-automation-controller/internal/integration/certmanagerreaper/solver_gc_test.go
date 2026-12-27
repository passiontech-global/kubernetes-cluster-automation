package certmanagerreaper

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func solverPod(ns, name, chName string, chUID types.UID) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("pod-" + name),
			Labels:    map[string]string{"acme.cert-manager.io/http01-solver": "true"},
		},
	}
	if chName != "" {
		p.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "acme.cert-manager.io/v1",
			Kind:       "Challenge",
			Name:       chName,
			UID:        chUID,
		}}
	}
	return p
}

func solverSvc(ns, name, chName string, chUID types.UID) *corev1.Service {
	s := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("svc-" + name),
			Labels:    map[string]string{"acme.cert-manager.io/http01-solver": "true"},
		},
	}
	if chName != "" {
		s.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "acme.cert-manager.io/v1",
			Kind:       "Challenge",
			Name:       chName,
			UID:        chUID,
		}}
	}
	return s
}

func solverIngress(ns, name, chName string, chUID types.UID) *networkingv1.Ingress {
	ing := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("ing-" + name),
			Labels:    map[string]string{"acme.cert-manager.io/http01-solver": "true"},
		},
	}
	if chName != "" {
		ing.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "acme.cert-manager.io/v1",
			Kind:       "Challenge",
			Name:       chName,
			UID:        chUID,
		}}
	}
	return ing
}

func acmeChallengeObj(ns, name, uid, state string, transitionedAgo time.Duration) *unstructured.Unstructured {
	ch := testutil.Unstructured(challengeGVR.GroupVersion().WithKind("Challenge"), ns, name, nil)
	ch.SetUID(types.UID(uid))
	ch.SetCreationTimestamp(metav1.NewTime(time.Now().Add(-transitionedAgo)))
	if state != "" {
		_ = unstructured.SetNestedField(ch.Object, state, "status", "state")
		_ = unstructured.SetNestedField(ch.Object, time.Now().Add(-transitionedAgo).UTC().Format(time.RFC3339), "status", "lastTransitionTime")
	}
	return ch
}

func TestOrphanACMESolverGC(t *testing.T) {
	now := time.Now()
	cs := fake.NewSimpleClientset(
		// Missing Challenge -> delete Pod/Service/Ingress
		solverPod("ns-a", "cm-acme-http-solver-absent", "gone-ch", "uid-gone"),
		solverSvc("ns-a", "cm-acme-http-solver-absent", "gone-ch", "uid-gone"),
		solverIngress("ns-a", "cm-acme-http-solver-absent", "gone-ch", "uid-gone"),
		// Finished >1h -> delete
		solverPod("ns-a", "cm-acme-http-solver-done-old", "ch-valid-old", "uid-valid-old"),
		// Finished 20m ago (<1h) -> keep
		solverPod("ns-a", "cm-acme-http-solver-done-recent", "ch-valid-new", "uid-valid-new"),
		// Active pending Challenge -> keep
		solverPod("ns-a", "cm-acme-http-solver-active", "ch-pending", "uid-pending"),
		solverSvc("ns-a", "cm-acme-http-solver-active", "ch-pending", "uid-pending"),
		// Non-solver label -> keep
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "ns-a", Name: "regular-pod", UID: "pod-reg"}},
	)
	dyn := testutil.NewDynWithCRDs(
		acmeChallengeObj("ns-a", "ch-valid-old", "uid-valid-old", "valid", 90*time.Minute),
		acmeChallengeObj("ns-a", "ch-valid-new", "uid-valid-new", "invalid", 20*time.Minute),
		acmeChallengeObj("ns-a", "ch-pending", "uid-pending", "pending", 2*time.Hour),
	)

	podBefore := promtestutil.ToFloat64(metrics.ACMESolversCollectedTotal.WithLabelValues("Pod"))
	svcBefore := promtestutil.ToFloat64(metrics.ACMESolversCollectedTotal.WithLabelValues("Service"))
	ingBefore := promtestutil.ToFloat64(metrics.ACMESolversCollectedTotal.WithLabelValues("Ingress"))

	r := &certManagerReaper{cs: cs, dyn: dyn, queue: "certmanager-reaper", challengeCache: map[string]crListResult{}}
	r.sweepOrphanACMESolvers(context.Background(), now)

	pods, _ := cs.CoreV1().Pods("ns-a").List(context.Background(), metav1.ListOptions{})
	svcs, _ := cs.CoreV1().Services("ns-a").List(context.Background(), metav1.ListOptions{})
	ings, _ := cs.NetworkingV1().Ingresses("ns-a").List(context.Background(), metav1.ListOptions{})

	if len(pods.Items) != 3 {
		t.Fatalf("remaining Pods = %d, want 3 (recent, active, regular-pod)", len(pods.Items))
	}
	if len(svcs.Items) != 1 || svcs.Items[0].Name != "cm-acme-http-solver-active" {
		t.Fatalf("remaining Services = %+v, want only active solver", svcs.Items)
	}
	if len(ings.Items) != 0 {
		t.Fatalf("remaining Ingresses = %d, want 0", len(ings.Items))
	}
	if got := promtestutil.ToFloat64(metrics.ACMESolversCollectedTotal.WithLabelValues("Pod")) - podBefore; got != 2 {
		t.Fatalf("Pod counter delta = %v, want 2", got)
	}
	if got := promtestutil.ToFloat64(metrics.ACMESolversCollectedTotal.WithLabelValues("Service")) - svcBefore; got != 1 {
		t.Fatalf("Service counter delta = %v, want 1", got)
	}
	if got := promtestutil.ToFloat64(metrics.ACMESolversCollectedTotal.WithLabelValues("Ingress")) - ingBefore; got != 1 {
		t.Fatalf("Ingress counter delta = %v, want 1", got)
	}
}

func TestOrphanACMESolverGCFailsClosedAndToleratesIngress403AndCapsAt20(t *testing.T) {
	now := time.Now()
	var objs []runtime.Object
	objs = append(objs, solverPod("ns-err", "cm-acme-http-solver-kept", "gone", "u"))
	for i := 0; i < acmeSolverGCCap+5; i++ {
		objs = append(objs, solverPod("ns-cap", fmt.Sprintf("cm-acme-http-solver-%02d", i), "gone", "u"))
	}
	cs := fake.NewSimpleClientset(objs...)
	cs.PrependReactor("list", "ingresses", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, &apierrors.StatusError{ErrStatus: metav1.Status{
			Status: metav1.StatusFailure, Code: http.StatusForbidden, Reason: metav1.StatusReasonForbidden,
		}}
	})
	dyn := testutil.NewDynWithCRDs()
	dyn.PrependReactor("list", "challenges", func(act clienttesting.Action) (bool, runtime.Object, error) {
		if act.GetNamespace() == "ns-err" {
			return true, nil, errors.New("apiserver timeout")
		}
		return false, nil, nil
	})

	r := &certManagerReaper{cs: cs, dyn: dyn, queue: "certmanager-reaper", challengeCache: map[string]crListResult{}}
	r.sweepOrphanACMESolvers(context.Background(), now)

	errPods, _ := cs.CoreV1().Pods("ns-err").List(context.Background(), metav1.ListOptions{})
	if len(errPods.Items) != 1 {
		t.Fatalf("ns-err pods = %d, want 1 (must fail closed when Challenge list fails)", len(errPods.Items))
	}
	capPods, _ := cs.CoreV1().Pods("ns-cap").List(context.Background(), metav1.ListOptions{})
	if len(capPods.Items) != 5 {
		t.Fatalf("ns-cap remaining pods = %d, want 5 after cap=%d", len(capPods.Items), acmeSolverGCCap)
	}

	// Gate disabled via Setup.
	t.Setenv("CERTMANAGER_REAPER_SOLVER_GC_ENABLED", "false")
	mgr := testutil.NewStubManager()
	csGate := fake.NewSimpleClientset(solverPod("ns-a", "cm-acme-http-solver-absent", "gone", "u"))
	dynGate := testutil.NewDynWithCRDs()
	if err := Setup(shared.Deps{
		Name: "certmanager-reaper",
		Mgr:  mgr,
		CS:   csGate,
		Dyn:  dynGate,
	}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	p := mgr.Added[0].(*shared.Periodic)
	if err := p.Fn(context.Background()); err != nil {
		t.Fatalf("run: %v", err)
	}
	gatePods, _ := csGate.CoreV1().Pods("ns-a").List(context.Background(), metav1.ListOptions{})
	if len(gatePods.Items) != 1 {
		t.Fatalf("orphan solver deleted despite CERTMANAGER_REAPER_SOLVER_GC_ENABLED=false (dyn schemes: %v)", schema.GroupVersionResource{})
	}
}

func TestH5SolverGCNoDoubleIncErrorOnChallengeListFailure(t *testing.T) {
	t.Run("counts loadNSChallenges scan error once even across multiple solvers", func(t *testing.T) {
		now := time.Now()
		p1 := solverPod("ns-err-scan", "cm-acme-http-solver-1", "gone", "u1")
		p1.CreationTimestamp = metav1.NewTime(now.Add(-20 * time.Minute))
		p2 := solverPod("ns-err-scan", "cm-acme-http-solver-2", "gone", "u2")
		p2.CreationTimestamp = metav1.NewTime(now.Add(-20 * time.Minute))
		cs := fake.NewSimpleClientset(p1, p2)
		dyn := testutil.NewDynWithCRDs()
		dyn.PrependReactor("list", "challenges", func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api timeout")
		})
		const queue = "certmanager-reaper-h5-scan"
		r := &certManagerReaper{cs: cs, dyn: dyn, queue: queue, challengeCache: map[string]crListResult{}}
		before := testutil.QueueErrorCount(t, queue)
		r.sweepOrphanACMESolvers(context.Background(), now)
		if delta := testutil.QueueErrorCount(t, queue) - before; delta != 1 {
			t.Fatalf("scan Challenge list failure IncError delta = %v, want 1", delta)
		}
	})

	t.Run("counts confirmSolverOrphan Challenge list error once without double IncError", func(t *testing.T) {
		now := time.Now()
		// Solver with no Challenge ownerReference/annotation hits confirmSolverOrphan's loadNSChallenges fallback.
		unlinked := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ns-err-confirm",
				Name:              "cm-acme-http-solver-unlinked",
				UID:               "pod-unlinked",
				Labels:            map[string]string{"acme.cert-manager.io/http01-solver": "true"},
				CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
			},
		}
		cs := fake.NewSimpleClientset(unlinked)
		dyn := testutil.NewDynWithCRDs()
		var listCalls int
		dyn.PrependReactor("list", "challenges", func(clienttesting.Action) (bool, runtime.Object, error) {
			listCalls++
			if listCalls == 1 {
				// First list succeeds (empty -> orphan candidate queued).
				return false, nil, nil
			}
			// Second list inside confirmSolverOrphan fails.
			return true, nil, errors.New("confirm challenge list timeout")
		})
		const queue = "certmanager-reaper-h5-confirm"
		r := &certManagerReaper{cs: cs, dyn: dyn, queue: queue, challengeCache: map[string]crListResult{}}
		before := testutil.QueueErrorCount(t, queue)
		r.sweepOrphanACMESolvers(context.Background(), now)
		if delta := testutil.QueueErrorCount(t, queue) - before; delta != 1 {
			t.Fatalf("confirm Challenge list failure IncError delta = %v, want 1 (double IncError regression)", delta)
		}
	})
}

func TestH14SolverGCBypassStaleCacheConfirmLiveAndMinAge(t *testing.T) {
	now := time.Now()
	young := solverPod("ns-a", "cm-acme-http-solver-young", "gone-ch", "uid-gone")
	young.CreationTimestamp = metav1.NewTime(now.Add(-2 * time.Minute))

	aged := solverPod("ns-a", "cm-acme-http-solver-aged", "live-ch", "uid-live")
	aged.CreationTimestamp = metav1.NewTime(now.Add(-20 * time.Minute))

	cs := fake.NewSimpleClientset(young, aged)
	liveCh := acmeChallengeObj("ns-a", "live-ch", "uid-live", "pending", 5*time.Minute)
	dyn := testutil.NewDynWithCRDs(liveCh)

	// Pre-populate stale r.challengeCache[ns-a] missing live-ch (simulating post-reap creation).
	r := &certManagerReaper{
		cs:    cs,
		dyn:   dyn,
		queue: "certmanager-reaper",
		challengeCache: map[string]crListResult{
			"ns-a": {list: &unstructured.UnstructuredList{}},
		},
	}
	r.sweepOrphanACMESolvers(context.Background(), now)

	pods, _ := cs.CoreV1().Pods("ns-a").List(context.Background(), metav1.ListOptions{})
	if len(pods.Items) != 2 {
		t.Fatalf("remaining pods = %d, want 2 (young <10m and live Challenge bypassing stale cache)", len(pods.Items))
	}
}

func TestOrphanACMESolverGCReusesWarmSharedCensus(t *testing.T) {
	now := time.Now()
	orphanPod := solverPod("ns-a", "cm-acme-http-solver-orphan", "gone-ch", "uid-gone")
	orphanPod.CreationTimestamp = metav1.NewTime(now.Add(-time.Hour))
	orphanSvc := solverSvc("ns-a", "cm-acme-http-solver-orphan", "gone-ch", "uid-gone")
	orphanSvc.CreationTimestamp = metav1.NewTime(now.Add(-time.Hour))
	regularPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "ns-a", Name: "regular-pod", UID: "pod-reg",
		CreationTimestamp: metav1.NewTime(now.Add(-time.Hour)),
	}}
	regularSvc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{
		Namespace: "ns-a", Name: "regular-svc", UID: "svc-reg",
		CreationTimestamp: metav1.NewTime(now.Add(-time.Hour)),
	}}

	cs := fake.NewSimpleClientset(orphanPod, orphanSvc, regularPod, regularSvc)
	dyn := testutil.NewDynWithCRDs()

	var podLists, svcLists int
	cs.PrependReactor("list", "pods", func(clienttesting.Action) (bool, runtime.Object, error) {
		podLists++
		return false, nil, nil
	})
	cs.PrependReactor("list", "services", func(clienttesting.Action) (bool, runtime.Object, error) {
		svcLists++
		return false, nil, nil
	})

	census := kube.NewSharedCensus(time.Minute)
	census.Now = func() time.Time { return now }
	if _, err := census.Pods(t.Context(), cs); err != nil {
		t.Fatalf("warm census Pods: %v", err)
	}
	if _, err := census.Services(t.Context(), cs); err != nil {
		t.Fatalf("warm census Services: %v", err)
	}
	if podLists != 1 || svcLists != 1 {
		t.Fatalf("pre-warm list counts = (pods=%d, svcs=%d), want (1, 1)", podLists, svcLists)
	}

	r := &certManagerReaper{cs: cs, dyn: dyn, census: census, queue: "certmanager-reaper"}
	r.sweepOrphanACMESolvers(t.Context(), now)

	if podLists != 1 || svcLists != 1 {
		t.Fatalf("solver GC must reuse warm SharedCensus with 0 extra LISTs, got (pods=%d, svcs=%d)", podLists, svcLists)
	}
	// Orphan solver Pod and Service deleted; non-solver Pod and Service untouched.
	if _, err := cs.CoreV1().Pods("ns-a").Get(t.Context(), orphanPod.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("orphan solver pod not deleted: err=%v", err)
	}
	if _, err := cs.CoreV1().Services("ns-a").Get(t.Context(), orphanSvc.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("orphan solver service not deleted: err=%v", err)
	}
	if _, err := cs.CoreV1().Pods("ns-a").Get(t.Context(), regularPod.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("regular pod unexpectedly deleted: %v", err)
	}
	if _, err := cs.CoreV1().Services("ns-a").Get(t.Context(), regularSvc.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("regular service unexpectedly deleted: %v", err)
	}
	// SharedCensus must tombstone deleted Pod UID and invalidate Services.
	warmPods, ok := census.WarmPods()
	if !ok || len(warmPods) != 1 || warmPods[0].Name != regularPod.Name {
		t.Fatalf("warmPods after delete = (%d, ok=%v), want [regular-pod]", len(warmPods), ok)
	}
	if _, warm := census.WarmServices(); warm {
		t.Fatal("deleting solver Service must invalidate SharedCensus Services")
	}
}

func TestP2SolverGCMemoizesChallengeGetsAndSkips403WithoutIncError(t *testing.T) {
	now := time.Now()
	t.Run("memoizes Challenge GET across Pod, Service, and Ingress", func(t *testing.T) {
		p := solverPod("ns-memo", "cm-acme-http-solver-x", "ch-done", "uid-done")
		s := solverSvc("ns-memo", "cm-acme-http-solver-x", "ch-done", "uid-done")
		ing := solverIngress("ns-memo", "cm-acme-http-solver-x", "ch-done", "uid-done")
		for _, obj := range []metav1.Object{p, s, ing} {
			obj.SetCreationTimestamp(metav1.NewTime(now.Add(-2 * time.Hour)))
		}
		cs := fake.NewSimpleClientset(p, s, ing)
		dyn := testutil.NewDynWithCRDs(
			acmeChallengeObj("ns-memo", "ch-done", "uid-done", "valid", 2*time.Hour),
		)
		var getCalls int
		dyn.PrependReactor("get", "challenges", func(clienttesting.Action) (bool, runtime.Object, error) {
			getCalls++
			return false, nil, nil
		})
		r := &certManagerReaper{cs: cs, dyn: dyn, queue: "certmanager-reaper-memo"}
		r.sweepOrphanACMESolvers(context.Background(), now)
		if getCalls != 1 {
			t.Fatalf("Challenge GET calls for 3 sibling solver objects = %d, want 1 (memoized)", getCalls)
		}
		if _, err := cs.CoreV1().Pods("ns-memo").Get(context.Background(), p.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("solver Pod not deleted: %v", err)
		}
		if _, err := cs.CoreV1().Services("ns-memo").Get(context.Background(), s.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("solver Service not deleted: %v", err)
		}
		if _, err := cs.NetworkingV1().Ingresses("ns-memo").Get(context.Background(), ing.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("solver Ingress not deleted: %v", err)
		}
	})

	t.Run("403 Forbidden on Challenge GET skips without IncError and keeps solver", func(t *testing.T) {
		p := solverPod("ns-403", "cm-acme-http-solver-403", "ch-gone", "uid-403")
		p.CreationTimestamp = metav1.NewTime(now.Add(-2 * time.Hour))
		cs := fake.NewSimpleClientset(p)
		dyn := testutil.NewDynWithCRDs()
		dyn.PrependReactor("get", "challenges", func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "acme.cert-manager.io", Resource: "challenges"}, "ch-gone", errors.New("rbac"))
		})
		const queue = "certmanager-reaper-p2-403"
		r := &certManagerReaper{cs: cs, dyn: dyn, queue: queue}
		before := testutil.QueueErrorCount(t, queue)
		r.sweepOrphanACMESolvers(context.Background(), now)
		if delta := testutil.QueueErrorCount(t, queue) - before; delta != 0 {
			t.Fatalf("403 Challenge GET incremented IncError by %v, want 0", delta)
		}
		if _, err := cs.CoreV1().Pods("ns-403").Get(context.Background(), p.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("solver Pod deleted despite 403 Challenge GET (must fail closed): %v", err)
		}
	})
}
