package security

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func saTokenCertListKinds() map[schema.GroupVersionResource]string {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[saTokenCertPCRGVRs[0]] = "PodCertificateRequestList"
	kinds[saTokenCertPCRGVRs[1]] = "PodCertificateRequestList"
	return kinds
}

func saTokenCertPromServer(t *testing.T, fn func(query string) []map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res := fn(r.FormValue("query"))
		if res == nil {
			res = []map[string]any{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "vector",
				"result":     res,
			},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func saTokenCertMakePCR(version, ns, name string, createdAt time.Time, conds ...map[string]any) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "certificates.k8s.io/" + version,
		"kind":       "PodCertificateRequest",
		"metadata": map[string]any{
			"namespace":         ns,
			"name":              name,
			"uid":               "pcr-" + ns + "-" + name,
			"creationTimestamp": createdAt.UTC().Format(time.RFC3339),
		},
	}}
	if len(conds) > 0 {
		rawConds := make([]any, 0, len(conds))
		for _, c := range conds {
			rawConds = append(rawConds, c)
		}
		_ = unstructured.SetNestedSlice(obj.Object, rawConds, "status", "conditions")
	}
	return obj
}

func TestSATokenCertGuardPresenceGateAndPromUnavailable(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("CRD absent and Prometheus unconfigured passes with zero Pod lists", func(t *testing.T) {
		saTokenCertIssueGauge.Reset()
		cases := []struct {
			name string
			err  error
		}{
			{
				name: "404 NotFound",
				err:  apierrors.NewNotFound(schema.GroupResource{Group: "certificates.k8s.io", Resource: "podcertificaterequests"}, ""),
			},
			{
				name: "NoResourceMatch",
				err:  &meta.NoResourceMatchError{PartialResource: saTokenCertPCRGVRs[0]},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cs := fake.NewSimpleClientset()
				cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
					return true, nil, errors.New("AllPods must not be called when presence gates skip")
				})
				dyn := testutil.NewFakeDyn(saTokenCertListKinds())
				dyn.PrependReactor("list", "podcertificaterequests", func(ktesting.Action) (bool, runtime.Object, error) {
					return true, nil, tc.err
				})

				d := probetest.NewDeps(cs, dyn)
				d.Cfg.HTTPContent.URL = ""
				probetest.FreezeNow(d, now)
				chk := NewSATokenCertLifecycleGuardCheck(d)
				res := probetest.Drive(t, t.Context(), d, chk)
				if !res.Pass || res.Infra != nil {
					t.Fatalf("Run = %+v, want Pass=true Infra=nil", res)
				}
			})
		}
	})

	t.Run("configured Prometheus unreachable returns Infra without false Pass", func(t *testing.T) {
		saTokenCertIssueGauge.Reset()
		cs := fake.NewSimpleClientset()
		dyn := testutil.NewFakeDyn(saTokenCertListKinds())
		d := probetest.NewDeps(cs, dyn)
		d.Cfg.HTTPContent.URL = "http://127.0.0.1:1/"
		probetest.FreezeNow(d, now)
		chk := NewSATokenCertLifecycleGuardCheck(d)
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass || res.Infra == nil {
			t.Fatalf("expected Pass=false Infra!=nil when Prom configured & unreachable, got %+v", res)
		}
	})
}

func TestSATokenCertGuardPCRPendingDeniedAndRecovery(t *testing.T) {
	saTokenCertIssueGauge.Reset()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	pcrPendingStuck := saTokenCertMakePCR("v1beta1", "apps", "pcr-stuck", base.Add(-12*time.Minute))
	pcrPendingYoung := saTokenCertMakePCR("v1beta1", "apps", "pcr-young", base.Add(-5*time.Minute))
	pcrDenied := saTokenCertMakePCR("v1beta1", "apps", "pcr-denied", base.Add(-time.Minute), map[string]any{
		"type":   "Denied",
		"status": "True",
		"reason": "SignerDenied",
	})
	pcrIssued := saTokenCertMakePCR("v1beta1", "apps", "pcr-ok", base.Add(-20*time.Minute), map[string]any{
		"type":   "Issued",
		"status": "True",
	})

	cs := fake.NewSimpleClientset()
	dyn := testutil.NewFakeDyn(saTokenCertListKinds(), pcrPendingStuck, pcrPendingYoung, pcrDenied, pcrIssued)
	d := probetest.NewDeps(cs, dyn)
	d.Cfg.HTTPContent.URL = ""
	probetest.FreezeNow(d, base)

	chk := NewSATokenCertLifecycleGuardCheck(d)
	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected failure for stuck/denied PCRs, got %+v", res)
	}
	if strings.Contains(res.Why, "pcr-young") || strings.Contains(res.Why, "pcr-ok") {
		t.Fatalf("unexpected young/issued PCR in Why: %s", res.Why)
	}

	for _, want := range []struct{ name, reason string }{
		{"pcr-stuck", saTokenCertReasonPCRPending},
		{"pcr-denied", saTokenCertReasonPCRDenied},
	} {
		if m := probetest.FindMetric(t, "node_automation_sa_token_cert_issue", map[string]string{
			"namespace": "apps", "name": want.name, "reason": want.reason,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected gauge=1 for %+v, got %v", want, m)
		}
	}

	evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 2 {
		t.Fatalf("expected 2 PodCertificateRequestStuck events, got %d err=%v", len(evs.Items), err)
	}
	for _, ev := range evs.Items {
		if ev.Reason != saTokenCertEventReasonPCR {
			t.Fatalf("event reason = %q, want %q", ev.Reason, saTokenCertEventReasonPCR)
		}
	}

	// Mark stuck PCR Issued and delete denied PCR -> clean pass & gauge pruned.
	_ = dyn.Resource(saTokenCertPCRGVRs[0]).Namespace("apps").Delete(t.Context(), "pcr-denied", metav1.DeleteOptions{})
	pcrFixed := saTokenCertMakePCR("v1beta1", "apps", "pcr-stuck", base.Add(-12*time.Minute), map[string]any{
		"type":   "Issued",
		"status": "True",
	})
	_, _ = dyn.Resource(saTokenCertPCRGVRs[0]).Namespace("apps").Update(t.Context(), pcrFixed, metav1.UpdateOptions{})
	probetest.FreezeNow(d, base.Add(2*time.Minute))
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if !res2.Pass {
		t.Fatalf("expected pass after PCRs resolved, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_sa_token_cert_issue", map[string]string{
		"namespace": "apps", "name": "pcr-stuck", "reason": saTokenCertReasonPCRPending,
	}); m != nil {
		t.Fatalf("expected gauge deleted after recovery, got %v", m)
	}
}

func TestSATokenCertGuard401TrapAndOptInBounceAndGuardrails(t *testing.T) {
	saTokenCertIssueGauge.Reset()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	srv := saTokenCertPromServer(t, func(query string) []map[string]any {
		if strings.Contains(query, `code="401"`) {
			return []map[string]any{
				{
					"metric": map[string]string{"user": "system:serviceaccount:apps:api-sa"},
					"value":  []any{float64(base.Unix()), "2.5"},
				},
				{
					"metric": map[string]string{"user": "system:serviceaccount:kube-system:sys-sa"},
					"value":  []any{float64(base.Unix()), "1.5"},
				},
			}
		}
		return nil
	})

	mkPod := func(ns, name, sa, ownerKind, ownerName string, createdAt time.Time, labels, annos map[string]string) *corev1.Pod {
		var owners []metav1.OwnerReference
		if ownerKind != "" {
			owners = []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       ownerKind,
				Name:       ownerName,
				UID:        types.UID("owner-" + ns + "-" + ownerName),
				Controller: ptr.To(true),
			}}
		}
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         ns,
				Name:              name,
				UID:               types.UID("pod-" + ns + "-" + name),
				CreationTimestamp: metav1.NewTime(createdAt),
				Labels:            labels,
				Annotations:       annos,
				OwnerReferences:   owners,
			},
			Spec:   corev1.PodSpec{NodeName: "worker-1", ServiceAccountName: sa},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
	}

	// Standalone and Job pods must be excluded; oldest pod opted out; DB quorum pod excluded; system ns excluded; eligible old & new pods.
	podStandalone := mkPod("apps", "api-standalone", "api-sa", "", "", base.Add(-45*time.Minute), nil, map[string]string{saTokenCertAnnoAutoBounce: "true"})
	podJob := mkPod("apps", "api-job", "api-sa", "Job", "batch-job", base.Add(-42*time.Minute), nil, map[string]string{saTokenCertAnnoAutoBounce: "true"})
	podOptOut := mkPod("apps", "api-optout", "api-sa", "ReplicaSet", "api-optout-rs", base.Add(-40*time.Minute), nil, map[string]string{saTokenCertAnnoAutoBounce: "false"})
	podDB := mkPod("apps", "api-db", "api-sa", "StatefulSet", "api-db", base.Add(-35*time.Minute), map[string]string{"app.kubernetes.io/name": "dragonfly"}, nil)
	podSys := mkPod("kube-system", "sys-pod", "sys-sa", "DaemonSet", "sys-ds", base.Add(-50*time.Minute), nil, map[string]string{saTokenCertAnnoAutoBounce: "true"})
	podOldest := mkPod("apps", "api-old", "api-sa", "ReplicaSet", "api-old-rs", base.Add(-30*time.Minute), nil, map[string]string{saTokenCertAnnoAutoBounce: "true"})
	podNewer := mkPod("apps", "api-new", "api-sa", "ReplicaSet", "api-new-rs", base.Add(-10*time.Minute), nil, map[string]string{saTokenCertAnnoAutoBounce: "true"})

	cs := fake.NewSimpleClientset(podStandalone, podJob, podOptOut, podDB, podSys, podOldest, podNewer)
	var evictedPods []string
	cs.PrependReactor("create", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		ev := action.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
		evictedPods = append(evictedPods, ev.Namespace+"/"+ev.Name)
		return true, ev, nil
	})
	dyn := testutil.NewFakeDyn(saTokenCertListKinds())
	d := probetest.NewDeps(cs, dyn)
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()

	// Default bounceEnabled=false; annotation opt-in still enables eligible pod bounce.
	chk := NewSATokenCertLifecycleGuardCheck(d).(*saTokenCertGuardCheck)

	// Sweep 1: <15m -> Pass (warming up in FirstSeenLedger).
	probetest.FreezeNow(d, base)
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
		t.Fatalf("sweep 1 before 15m expected pass, got %+v", res)
	}

	// Sweep 2 (>=16m) under dry-run -> flags 401 trap + suppresses eviction.
	t2 := base.Add(16 * time.Minute)
	probetest.FreezeNow(d, t2)
	var drSignals []heal.DryRunSignal
	heal.SetDryRunHook(func(sig heal.DryRunSignal) { drSignals = append(drSignals, sig) })
	t.Cleanup(func() { heal.SetDryRunHook(nil) })

	sctxDR := heal.WithForceDryRun(probetest.SweepCtx(t.Context(), d))
	res2 := chk.Run(sctxDR)
	probetest.VerifySweep(sctxDR)
	if res2.Pass {
		t.Fatalf("sweep 2 expected failure >=15m")
	}
	if len(drSignals) != 1 || drSignals[0].Action != "evict-pod" {
		t.Fatalf("expected 1 evict-pod dry-run signal, got %+v", drSignals)
	}
	if len(evictedPods) != 0 {
		t.Fatalf("dry-run must not evict pods, got %v", evictedPods)
	}

	// Sweep 3 live -> evicts ONLY 1 oldest eligible controller-owned pod (api-old), leaving standalone, Job, api-new, api-optout, api-db, sys-pod untouched.
	t3 := base.Add(17 * time.Minute)
	probetest.FreezeNow(d, t3)
	res3 := probetest.Drive(t, t.Context(), d, chk)
	if res3.Pass {
		t.Fatalf("sweep 3 expected failure")
	}
	if len(evictedPods) != 1 || evictedPods[0] != "apps/api-old" {
		t.Fatalf("evictedPods = %v, want [apps/api-old]", evictedPods)
	}
	for _, act := range cs.Actions() {
		if act.GetVerb() == "delete" && act.GetResource().Resource == "pods" {
			t.Fatalf("must use Eviction API rather than raw Pod Delete, got %v", act)
		}
	}
	for _, kept := range []struct{ ns, name string }{
		{"apps", "api-new"},
		{"apps", "api-optout"},
		{"apps", "api-db"},
		{"kube-system", "sys-pod"},
	} {
		if _, err := cs.CoreV1().Pods(kept.ns).Get(t.Context(), kept.name, metav1.GetOptions{}); err != nil {
			t.Fatalf("pod %s/%s should not be deleted: %v", kept.ns, kept.name, err)
		}
	}

	// Verify SAToken401Trap event emitted.
	evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	found401Ev := false
	for _, ev := range evs.Items {
		if ev.Reason == saTokenCertEventReason401 {
			found401Ev = true
		}
	}
	if !found401Ev {
		t.Fatalf("expected %s event in apps namespace", saTokenCertEventReason401)
	}
}

func TestSATokenCertGuardEnvEnabledAndDefaultOff(t *testing.T) {
	saTokenCertIssueGauge.Reset()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	srv := saTokenCertPromServer(t, func(string) []map[string]any {
		return []map[string]any{{
			"metric": map[string]string{"user": "system:serviceaccount:apps:plain-sa"},
			"value":  []any{float64(base.Unix()), "1.0"},
		}}
	})
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "plain-pod", UID: "p-plain",
			CreationTimestamp: metav1.NewTime(base.Add(-20 * time.Minute)),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "plain-rs", UID: "rs-plain", Controller: ptr.To(true),
			}},
		},
		Spec:   corev1.PodSpec{NodeName: "worker-1", ServiceAccountName: "plain-sa"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	// Case 1: default off without annotation -> does NOT evict.
	csOff := fake.NewSimpleClientset(pod.DeepCopy())
	var evOff []string
	csOff.PrependReactor("create", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() == "eviction" {
			ev := action.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
			evOff = append(evOff, ev.Namespace+"/"+ev.Name)
			return true, ev, nil
		}
		return false, nil, nil
	})
	dOff := probetest.NewDeps(csOff, testutil.NewFakeDyn(saTokenCertListKinds()))
	dOff.Cfg.HTTPContent.URL = srv.URL
	dOff.HTTPClient = srv.Client()
	chkOff := NewSATokenCertLifecycleGuardCheck(dOff)
	probetest.FreezeNow(dOff, base)
	_ = probetest.Drive(t, t.Context(), dOff, chkOff)
	probetest.FreezeNow(dOff, base.Add(16*time.Minute))
	_ = probetest.Drive(t, t.Context(), dOff, chkOff)
	if len(evOff) != 0 {
		t.Fatalf("default bounce=false must not evict plain-pod: %v", evOff)
	}

	// Case 2: env enabled -> evicts plain-pod, and refunds budget/TargetBreaker on 429 PDB refusal.
	t.Setenv(saTokenCertBounceEnv, "true")
	heal.ConfigureBudget(1, 3*time.Hour)
	heal.ConfigureTargetBreaker(1, 3*time.Hour)
	t.Cleanup(func() {
		heal.ConfigureBudget(0, 0)
		heal.ConfigureTargetBreaker(0, 0)
	})

	csOn := fake.NewSimpleClientset(pod.DeepCopy())
	var pdbRefuse bool
	pdbRefuse = true
	var evOn []string
	csOn.PrependReactor("create", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		if pdbRefuse {
			return true, nil, apierrors.NewTooManyRequests("pdb active", 1)
		}
		ev := action.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
		evOn = append(evOn, ev.Namespace+"/"+ev.Name)
		return true, ev, nil
	})
	dOn := probetest.NewDeps(csOn, testutil.NewFakeDyn(saTokenCertListKinds()))
	dOn.Cfg.HTTPContent.URL = srv.URL
	dOn.HTTPClient = srv.Client()
	chkOn := NewSATokenCertLifecycleGuardCheck(dOn)
	probetest.FreezeNow(dOn, base)
	_ = probetest.Drive(t, t.Context(), dOn, chkOn)

	// Sweep 2: 429 PDB refusal -> refunds budget and TargetBreaker.
	probetest.FreezeNow(dOn, base.Add(16*time.Minute))
	_ = probetest.Drive(t, t.Context(), dOn, chkOn)
	if len(evOn) != 0 {
		t.Fatalf("expected 0 evictions on PDB 429, got %v", evOn)
	}

	// Sweep 3: PDB clears -> refunded budget & TargetBreaker allow eviction.
	pdbRefuse = false
	probetest.FreezeNow(dOn, base.Add(17*time.Minute))
	_ = probetest.Drive(t, t.Context(), dOn, chkOn)
	if len(evOn) != 1 || evOn[0] != "apps/plain-pod" {
		t.Fatalf("env bounce=true should evict plain-pod after PDB clears, got %v", evOn)
	}
}

func TestSATokenCertGuardPreservesFirstSeenWhenPromEndpointUnavailable(t *testing.T) {
	saTokenCertIssueGauge.Reset()
	t.Cleanup(saTokenCertIssueGauge.Reset)

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	srv := saTokenCertPromServer(t, func(string) []map[string]any {
		return []map[string]any{{
			"metric": map[string]string{"user": "system:serviceaccount:apps:sticky-sa"},
			"value":  []any{float64(base.Unix()), "2.0"},
		}}
	})

	cs := fake.NewSimpleClientset()
	dyn := testutil.NewFakeDyn(saTokenCertListKinds())
	d := probetest.NewDeps(cs, dyn)
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()

	chk := NewSATokenCertLifecycleGuardCheck(d).(*saTokenCertGuardCheck)

	// Sweep 1: observe SA 401 -> seeds "sa401/apps/sticky-sa" in firstSeen.
	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, t.Context(), d, chk)
	if _, ok := chk.firstSeen.Seen("sa401/apps/sticky-sa", base); !ok {
		t.Fatal("expected sa401/apps/sticky-sa seeded in firstSeen after sweep 1")
	}

	// Sweep 2: PromEndpointCtx fails (e.g., circuit open / temporarily unavailable) -> must NOT wipe sa401/ keys.
	d.Cfg.HTTPContent.URL = ""
	probetest.FreezeNow(d, base.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)
	if _, ok := chk.firstSeen.Seen("sa401/apps/sticky-sa", base.Add(5*time.Minute)); !ok {
		t.Fatal("PromEndpointCtx failure wiped sa401/ key from firstSeen (B15)")
	}

	// Sweep 3 at T+16m: Prom recovers -> immediately triggers 401 trap using preserved firstSeen!
	d.Cfg.HTTPContent.URL = srv.URL
	probetest.FreezeNow(d, base.Add(16*time.Minute))
	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass {
		t.Fatal("expected immediate 401 failure after Prom recovery with preserved firstSeen")
	}
}

func TestSATokenCertGuardM7SelfHealDisabledPodContinuesToNextCandidate(t *testing.T) {
	t.Setenv(saTokenCertBounceEnv, "true")
	saTokenCertIssueGauge.Reset()
	t.Cleanup(saTokenCertIssueGauge.Reset)

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	srv := saTokenCertPromServer(t, func(string) []map[string]any {
		return []map[string]any{{
			"metric": map[string]string{"user": "system:serviceaccount:apps:app-sa"},
			"value":  []any{float64(base.Unix()), "2.0"},
		}}
	})
	rsRef := []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-rs", UID: "rs-1", Controller: ptr.To(true)}}
	podDisabled := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "web-0", UID: "p-0",
			CreationTimestamp: metav1.NewTime(base.Add(-20 * time.Minute)),
			Annotations:       map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled},
			OwnerReferences:   rsRef,
		},
		Spec:   corev1.PodSpec{NodeName: "n1", ServiceAccountName: "app-sa"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	podEligible := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "web-1", UID: "p-1",
			CreationTimestamp: metav1.NewTime(base.Add(-15 * time.Minute)),
			OwnerReferences:   rsRef,
		},
		Spec:   corev1.PodSpec{NodeName: "n1", ServiceAccountName: "app-sa"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	cs := fake.NewSimpleClientset(podDisabled, podEligible)
	var evicted []string
	cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() == "eviction" {
			ca := a.(ktesting.CreateAction)
			evicted = append(evicted, ca.GetObject().(metav1.Object).GetNamespace()+"/"+ca.GetObject().(metav1.Object).GetName())
			return true, ca.GetObject(), nil
		}
		return false, nil, nil
	})
	d := probetest.NewDeps(cs, testutil.NewFakeDyn(saTokenCertListKinds()))
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	chk := NewSATokenCertLifecycleGuardCheck(d).(*saTokenCertGuardCheck)
	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, t.Context(), d, chk)
	probetest.FreezeNow(d, base.Add(16*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)
	if len(evicted) != 1 || evicted[0] != "apps/web-1" {
		t.Fatalf("expected M7 continue past self-heal=false pod to evict apps/web-1, got %v", evicted)
	}
}

func TestSATokenCertGuardPCR403CarriesGaugeAndFirstSeen(t *testing.T) {
	saTokenCertIssueGauge.Reset()
	t.Cleanup(saTokenCertIssueGauge.Reset)

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	pcrDenied := saTokenCertMakePCR("v1beta1", "apps", "pcr-403", base.Add(-15*time.Minute), map[string]any{
		"type":   "Failed",
		"status": "True",
		"reason": "SignerDenied",
	})
	pcrPendingZeroTS := saTokenCertMakePCR("v1beta1", "apps", "pcr-wait", time.Time{})
	cs := fake.NewSimpleClientset()
	dyn := testutil.NewFakeDyn(saTokenCertListKinds(), pcrDenied, pcrPendingZeroTS)
	var denyPCR atomic.Bool
	dyn.PrependReactor("list", "podcertificaterequests", func(ktesting.Action) (bool, runtime.Object, error) {
		if denyPCR.Load() {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "certificates.k8s.io", Resource: "podcertificaterequests"}, "", errors.New("forbidden"))
		}
		return false, nil, nil
	})
	d := probetest.NewDeps(cs, dyn)
	d.Cfg.HTTPContent.URL = ""
	chk := NewSATokenCertLifecycleGuardCheck(d).(*saTokenCertGuardCheck)

	probetest.FreezeNow(d, base)
	if res := probetest.Drive(t, t.Context(), d, chk); res.Pass {
		t.Fatal("sweep 1 expected denied PCR failure")
	}
	if _, ok := chk.firstSeen.Seen("pcr/apps/pcr-wait", base); !ok {
		t.Fatal("sweep 1 expected pcr/apps/pcr-wait recorded in firstSeen")
	}

	// Sweep 2 hits 403 on PodCertificateRequest -> active pcr_denied gauge and pcr/ firstSeen must be preserved without InfraErr.
	denyPCR.Store(true)
	probetest.FreezeNow(d, base.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if res2.Pass || res2.Infra != nil {
		t.Fatalf("sweep 2 expected carried failure without Infra error on 403, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_sa_token_cert_issue", map[string]string{
		"namespace": "apps", "name": "pcr-403", "reason": saTokenCertReasonPCRDenied,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("403 PCR list must carry active pcr_denied gauge=1, got %v", m)
	}
	if _, ok := chk.firstSeen.Seen("pcr/apps/pcr-wait", base.Add(5*time.Minute)); !ok {
		t.Fatal("403 PCR list must preserve pcr/ key in firstSeen")
	}
}
