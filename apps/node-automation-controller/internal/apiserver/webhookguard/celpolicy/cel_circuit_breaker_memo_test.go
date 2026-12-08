package celpolicy

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

type countingDiscovery struct {
	discovery.DiscoveryInterfaces
	calls *atomic.Int32
}

func (c *countingDiscovery) ServerResourcesForGroupVersion(groupVersion string) (*metav1.APIResourceList, error) {
	c.calls.Add(1)
	return c.DiscoveryInterfaces.ServerResourcesForGroupVersion(groupVersion)
}

type countingDiscoveryClientset struct {
	kubernetes.Interface
	disc discovery.DiscoveryInterfaces
}

func (c *countingDiscoveryClientset) Discovery() discovery.DiscoveryInterfaces {
	return c.disc
}

func TestSweepCircuitBreakerMemoizesParamDiscovery(t *testing.T) {
	pk := &admissionv1.ParamKind{APIVersion: "example.com/v1", Kind: "ClusterPolicyParam"}
	vap1 := testVAP("vap-param-1", ptr.To(admissionv1.Fail), critNSExcludedSelector())
	vap1.Spec.ParamKind = pk
	vapb1 := &admissionv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "vapb-param-1"},
		Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName: "vap-param-1",
			ParamRef:   &admissionv1.ParamRef{Name: "missing-1"},
		},
	}
	vap2 := testVAP("vap-param-2", ptr.To(admissionv1.Fail), critNSExcludedSelector())
	vap2.Spec.ParamKind = pk
	vapb2 := &admissionv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "vapb-param-2"},
		Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName: "vap-param-2",
			ParamRef:   &admissionv1.ParamRef{Name: "missing-2"},
		},
	}

	cs := fake.NewSimpleClientset(vap1, vapb1, vap2, vapb2)
	cs.Resources = []*metav1.APIResourceList{{
		GroupVersion: "example.com/v1",
		APIResources: []metav1.APIResource{{
			Name:       "clusterpolicyparams",
			Namespaced: false,
			Kind:       "ClusterPolicyParam",
		}},
	}}
	s, g, _ := newTestSweeperAndGuard(t, cs)
	var discCalls atomic.Int32
	g.CS = &countingDiscoveryClientset{
		Interface: cs,
		disc: &countingDiscovery{
			DiscoveryInterfaces: cs.Discovery(),
			calls:               &discCalls,
		},
	}

	ctx := t.Context()
	if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if got := discCalls.Load(); got != 1 {
		t.Fatalf("ServerResourcesForGroupVersion calls = %d, want 1 across 2 policies", got)
	}
}

func TestH7CELBreakerSkipsAllowlistedAndRestoresBrokenAllowlisted(t *testing.T) {
	pk := &admissionv1.ParamKind{APIVersion: "example.com/v1", Kind: "ClusterPolicyParam"}
	// Fresh allowlisted policy (AnnoWebhookNeverFailOpen) with missing ParamRef must never trip.
	vapNever := testVAP("vap-never", ptr.To(admissionv1.Fail), critNSExcludedSelector())
	vapNever.Annotations = map[string]string{kube.AnnoWebhookNeverFailOpen: "true"}
	vapNever.Spec.ParamKind = pk
	vapbNever := &admissionv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "vapb-never"},
		Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName: "vap-never",
			ParamRef:   &admissionv1.ParamRef{Name: "missing"},
		},
	}

	// Already-broken policy carrying SecurityCriticalAnnoKey
	// must stop re-asserting Ignore and restore to Fail even while ParamRef is still missing.
	vapSec := testVAP("vap-sec", ptr.To(admissionv1.Ignore), critNSExcludedSelector())
	vapSec.Annotations = map[string]string{
		guardstate.SecurityCriticalAnnoKey: "true",
		kube.AnnoCircuitBrokenCELPolicy:    "2026-12-01T00:00:00Z missing_param_ref",
	}
	vapSec.Spec.ParamKind = pk
	vapbSec := &admissionv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "vapb-sec"},
		Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName: "vap-sec",
			ParamRef:   &admissionv1.ParamRef{Name: "missing"},
		},
	}

	// Fresh policy named in Guard.SecurityAllowlist must never trip even with missing ParamRef.
	vapList := testVAP("vap-allowlisted", ptr.To(admissionv1.Fail), critNSExcludedSelector())
	vapList.Spec.ParamKind = pk
	vapbList := &admissionv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "vapb-allowlisted"},
		Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName: "vap-allowlisted",
			ParamRef:   &admissionv1.ParamRef{Name: "missing"},
		},
	}

	cs := fake.NewSimpleClientset(vapNever, vapbNever, vapSec, vapbSec, vapList, vapbList)
	cs.Resources = []*metav1.APIResourceList{{
		GroupVersion: "example.com/v1",
		APIResources: []metav1.APIResource{{Name: "clusterpolicyparams", Namespaced: false, Kind: "ClusterPolicyParam"}},
	}}
	s, g, now := newTestSweeperAndGuard(t, cs)
	g.SecurityAllowlist = map[string]bool{"vap-allowlisted": true}
	s.tripWindow = 5 * time.Minute
	s.minMissingCycles = 2
	s.recoverCycles = 2

	for i := range 3 {
		*now = now.Add(6 * time.Minute)
		if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
			t.Fatalf("sweep %d: %v", i+1, err)
		}
	}

	gotNever, _ := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, "vap-never", metav1.GetOptions{})
	if *gotNever.Spec.FailurePolicy != admissionv1.Fail || gotNever.Annotations[kube.AnnoCircuitBrokenCELPolicy] != "" {
		t.Fatalf("allowlisted vap-never was tripped: fp=%v annos=%v", *gotNever.Spec.FailurePolicy, gotNever.Annotations)
	}
	gotSec, _ := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, "vap-sec", metav1.GetOptions{})
	if *gotSec.Spec.FailurePolicy != admissionv1.Fail || gotSec.Annotations[kube.AnnoCircuitBrokenCELPolicy] != "" {
		t.Fatalf("already-broken allowlisted vap-sec was not restored: fp=%v annos=%v", *gotSec.Spec.FailurePolicy, gotSec.Annotations)
	}
	gotList, _ := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, "vap-allowlisted", metav1.GetOptions{})
	if *gotList.Spec.FailurePolicy != admissionv1.Fail || gotList.Annotations[kube.AnnoCircuitBrokenCELPolicy] != "" {
		t.Fatalf("SecurityAllowlist vap-allowlisted was tripped: fp=%v annos=%v", *gotList.Spec.FailurePolicy, gotList.Annotations)
	}
}

func TestM4CELBreakerPartialKindReadPreservesOtherKindLedgers(t *testing.T) {
	pk := &admissionv1.ParamKind{APIVersion: "example.com/v1", Kind: "ClusterPolicyParam"}
	vap := testVAP("vap-transient", ptr.To(admissionv1.Fail), critNSExcludedSelector())
	vap.Spec.ParamKind = pk
	vapb := &admissionv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "vapb-transient"},
		Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName: "vap-transient",
			ParamRef:   &admissionv1.ParamRef{Name: "missing"},
		},
	}
	cs := fake.NewSimpleClientset(vap, vapb)
	cs.Resources = []*metav1.APIResourceList{{
		GroupVersion: "example.com/v1",
		APIResources: []metav1.APIResource{{Name: "clusterpolicyparams", Namespaced: false, Kind: "ClusterPolicyParam"}},
	}}
	// MutatingAdmissionPolicy returns 403 Forbidden (c.skipped=true).
	cs.PrependReactor("list", "mutatingadmissionpolicies", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(
			schema.GroupResource{Group: "admissionregistration.k8s.io", Resource: "mutatingadmissionpolicies"},
			"", errors.New("forbidden"))
	})

	s, g, now := newTestSweeperAndGuard(t, cs)
	s.paramMissingStreak.Hit(KindMutatingPolicy + "/map-kept")
	if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
		t.Fatalf("sweep 1: %v", err)
	}
	if s.paramMissingStreak.Count(KindMutatingPolicy+"/map-kept") == 0 {
		t.Fatal("skipped MutatingAdmissionPolicy ledger was wrongly pruned")
	}
	if s.paramMissingStreak.Count(KindValidatingPolicy+"/vap-transient") != 1 {
		t.Fatal("readable ValidatingAdmissionPolicy missing paramRef streak not recorded")
	}

	// Remove missing paramRef from VAP -> readable VAP ledger MUST prune even while MAP is 403.
	vapGot, _ := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, "vap-transient", metav1.GetOptions{})
	vapGot.Spec.ParamKind = nil
	_, _ = cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Update(ctx, vapGot, metav1.UpdateOptions{})
	*now = now.Add(5 * time.Minute)
	if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
		t.Fatalf("sweep 2: %v", err)
	}
	if s.paramMissingStreak.Count(KindValidatingPolicy+"/vap-transient") != 0 {
		t.Fatal("readable ValidatingAdmissionPolicy ledger leaked when MutatingAdmissionPolicy was 403")
	}
	if s.paramMissingStreak.Count(KindMutatingPolicy+"/map-kept") == 0 {
		t.Fatal("skipped MutatingAdmissionPolicy ledger lost on sweep 2")
	}
}
