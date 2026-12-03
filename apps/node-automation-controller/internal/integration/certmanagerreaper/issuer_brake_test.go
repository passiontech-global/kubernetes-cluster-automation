package certmanagerreaper

import (
	"maps"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeBrakeDyn(objs ...runtime.Object) *certManagerReaper {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[k8smeta.GVRIssuer] = "IssuerList"
	kinds[k8smeta.GVRClusterIssuer] = "ClusterIssuerList"
	dyn := testutil.NewFakeDyn(kinds, objs...)
	return &certManagerReaper{
		dyn:        dyn,
		queue:      "certmanager-reaper-brake-test",
		crCache:    map[string]crListResult{},
		orderCache: map[string]*orderIndex{},
	}
}

func wedgedCertOrderChallenge(ns, certName, orderName, issuerKind, issuerName, orderReason, chalReason string) (
	*unstructured.Unstructured, *unstructured.Unstructured, *unstructured.Unstructured, *unstructured.Unstructured,
) {
	now := time.Now()
	cert := cmrCert(ns, certName, "False", "")
	_ = unstructured.SetNestedMap(cert.Object, map[string]any{
		"kind": issuerKind, "name": issuerName, "group": "cert-manager.io",
	}, "spec", "issuerRef")

	cr := testutil.Unstructured(certificateRequestGVR.GroupVersion().WithKind("CertificateRequest"), ns, certName+"-cr", nil)
	cr.SetOwnerReferences([]metav1.OwnerReference{{Kind: "Certificate", Name: certName}})

	ord := cmrOrder(ns, orderName, "pending", time.Hour)
	ord.SetOwnerReferences([]metav1.OwnerReference{{Kind: "CertificateRequest", Name: certName + "-cr"}})
	if orderReason != "" {
		_ = unstructured.SetNestedField(ord.Object, orderReason, "status", "reason")
	}

	ch := testutil.Unstructured(challengeGVR.GroupVersion().WithKind("Challenge"), ns, orderName+"-ch", nil)
	ch.SetCreationTimestamp(metav1.NewTime(now.Add(-time.Hour)))
	ch.SetOwnerReferences([]metav1.OwnerReference{{Kind: "Order", Name: orderName}})
	_ = unstructured.SetNestedField(ch.Object, true, "status", "presented")
	_ = unstructured.SetNestedField(ch.Object, true, "status", "processing")
	if chalReason != "" {
		_ = unstructured.SetNestedField(ch.Object, chalReason, "status", "reason")
	}
	return cert, cr, ord, ch
}

func TestCertManagerReaperSafetyBrakeNotReadyIssuerAndACME429(t *testing.T) {
	ctx := t.Context()

	t.Run("notready_clusterissuer_pauses_order_reap", func(t *testing.T) {
		ci := testutil.Unstructured(k8smeta.GVRClusterIssuer.GroupVersion().WithKind("ClusterIssuer"), "", "letsencrypt-prod", map[string]any{
			"status": map[string]any{
				"conditions": []any{map[string]any{"type": "Ready", "status": "False", "reason": "ErrRegister"}},
			},
		})
		cert, cr, ord, ch := wedgedCertOrderChallenge("apps", "web-tls", "ord-1", "ClusterIssuer", "letsencrypt-prod", "", "")
		r := makeBrakeDyn(ci, cert, cr, ord, ch)
		if err := r.run(ctx); err != nil {
			t.Fatalf("run: %v", err)
		}
		if _, err := r.dyn.Resource(orderGVR).Namespace("apps").Get(ctx, "ord-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("Order should NOT be deleted when ClusterIssuer is Ready=False: %v", err)
		}
	})

	t.Run("acme_429_ratelimit_on_challenge_pauses_reap_even_with_ready_issuer", func(t *testing.T) {
		iss := testutil.Unstructured(k8smeta.GVRIssuer.GroupVersion().WithKind("Issuer"), "apps", "acme-iss", map[string]any{
			"status": map[string]any{
				"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
			},
		})
		cert, cr, ord, ch := wedgedCertOrderChallenge("apps", "api-tls", "ord-2", "Issuer", "acme-iss", "", "429 urn:ietf:params:acme:error:rateLimited")
		r := makeBrakeDyn(iss, cert, cr, ord, ch)
		if err := r.run(ctx); err != nil {
			t.Fatalf("run: %v", err)
		}
		if _, err := r.dyn.Resource(orderGVR).Namespace("apps").Get(ctx, "ord-2", metav1.GetOptions{}); err != nil {
			t.Fatalf("Order should NOT be deleted on 429 rateLimited Challenge: %v", err)
		}
	})

	t.Run("opt_out_brake_allows_reap_when_ready_or_disabled", func(t *testing.T) {
		ci := testutil.Unstructured(k8smeta.GVRClusterIssuer.GroupVersion().WithKind("ClusterIssuer"), "", "letsencrypt-prod", map[string]any{
			"status": map[string]any{
				"conditions": []any{map[string]any{"type": "Ready", "status": "False"}},
			},
		})
		cert, cr, ord, ch := wedgedCertOrderChallenge("apps", "web-tls", "ord-3", "ClusterIssuer", "letsencrypt-prod", "", "")
		r := makeBrakeDyn(ci, cert, cr, ord, ch)
		r.issuerBrakeDisabled = true
		if err := r.run(ctx); err != nil {
			t.Fatalf("run: %v", err)
		}
		if _, err := r.dyn.Resource(orderGVR).Namespace("apps").Get(ctx, "ord-3", metav1.GetOptions{}); err == nil {
			t.Fatal("expected Order deletion when brake explicitly disabled")
		}
	})

	t.Run("M22_unrelated_issuer_challenge_429_does_not_poison_and_reapStuckCR_checks_challenge_429", func(t *testing.T) {
		issA := testutil.Unstructured(k8smeta.GVRIssuer.GroupVersion().WithKind("Issuer"), "apps", "iss-a", map[string]any{
			"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}},
		})
		certA, crA, ordA, chA := wedgedCertOrderChallenge("apps", "cert-a", "ord-a", "Issuer", "iss-a", "", "")
		// Unrelated Challenge on iss-b carrying 429 in the same namespace.
		chOther429 := testutil.Unstructured(challengeGVR.GroupVersion().WithKind("Challenge"), "apps", "other-ch", map[string]any{
			"spec":   map[string]any{"issuerRef": map[string]any{"kind": "Issuer", "name": "iss-b"}},
			"status": map[string]any{"reason": "429 urn:ietf:params:acme:error:rateLimited"},
		})

		r := makeBrakeDyn(issA, certA, crA, ordA, chA, chOther429)
		if err := r.run(ctx); err != nil {
			t.Fatalf("run: %v", err)
		}
		if _, err := r.dyn.Resource(orderGVR).Namespace("apps").Get(ctx, "ord-a", metav1.GetOptions{}); err == nil {
			t.Fatal("unrelated issuer iss-b Challenge 429 poisoned iss-a cert reap")
		}

		// Stuck CertificateRequest owning a pending Order whose Challenge has 429 must pause.
		certCR, crCR, ordCR, chCR := wedgedCertOrderChallenge("apps", "cert-cr", "ord-cr", "Issuer", "iss-a", "", "429 too many requests")
		crCR.SetCreationTimestamp(metav1.NewTime(time.Now().Add(-2 * time.Hour)))
		rCR := makeBrakeDyn(issA, certCR, crCR, ordCR, chCR)
		if rCR.reapStuckCR(ctx, certCR, time.Now()) {
			t.Fatal("reapStuckCR must pause on Challenge-level ACME 429")
		}
		if _, err := rCR.dyn.Resource(certificateRequestGVR).Namespace("apps").Get(ctx, "cert-cr-cr", metav1.GetOptions{}); err != nil {
			t.Fatalf("CR should not be deleted on Challenge 429: %v", err)
		}
	})
}
