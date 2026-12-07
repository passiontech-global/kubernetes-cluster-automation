package certmanagerreaper

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makePrecheckFixtures(now time.Time, chType, dnsName, token, keyAuth string) (
	*unstructured.Unstructured, *unstructured.Unstructured, *unstructured.Unstructured, *unstructured.Unstructured,
) {
	age := now.Add(-45 * time.Minute).UTC().Format(time.RFC3339)
	cert := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": certificateGVR.GroupVersion().String(),
		"kind":       "Certificate",
		"metadata":   map[string]any{"namespace": "apps", "name": "app-tls", "uid": "cert-1"},
		"status": map[string]any{
			"conditions": []any{map[string]any{"type": "Ready", "status": "False"}},
		},
	}}
	cr := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": certificateRequestGVR.GroupVersion().String(),
		"kind":       "CertificateRequest",
		"metadata": map[string]any{
			"namespace":         "apps",
			"name":              "app-tls-cr1",
			"creationTimestamp": age,
			"ownerReferences":   []any{map[string]any{"kind": "Certificate", "name": "app-tls"}},
		},
	}}
	ord := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": orderGVR.GroupVersion().String(),
		"kind":       "Order",
		"metadata": map[string]any{
			"namespace":         "apps",
			"name":              "app-tls-ord1",
			"uid":               "ord-1",
			"creationTimestamp": age,
			"ownerReferences":   []any{map[string]any{"kind": "CertificateRequest", "name": "app-tls-cr1"}},
		},
		"status": map[string]any{"state": "pending"},
	}}
	ch := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": challengeGVR.GroupVersion().String(),
		"kind":       "Challenge",
		"metadata": map[string]any{
			"namespace":         "apps",
			"name":              "app-tls-ch1",
			"creationTimestamp": age,
			"ownerReferences":   []any{map[string]any{"kind": "Order", "name": "app-tls-ord1"}},
		},
		"spec": map[string]any{
			"type":    chType,
			"dnsName": dnsName,
			"token":   token,
			"key":     keyAuth,
		},
		"status": map[string]any{
			"presented":          true,
			"processing":         true,
			"lastTransitionTime": age,
		},
	}}
	return cert, cr, ord, ch
}

func TestACMEPreCheckHTTP01AndDNS01(t *testing.T) {
	now := time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)

	t.Run("HTTP-01 NXDOMAIN vetoes Order reset and preserves budget", func(t *testing.T) {
		cert, cr, ord, ch := makePrecheckFixtures(now, "HTTP-01", "broken.example.com", "", "")
		dyn := testutil.NewDynamicClient(cert, cr, ord, ch)
		r := &certManagerReaper{
			cs:    fake.NewSimpleClientset(),
			dyn:   dyn,
			queue: "certmanager-reaper",
			now:   func() time.Time { return now },
			lookupHostFn: func(context.Context, string) ([]string, error) {
				return nil, &net.DNSError{Err: "no such host", Name: "broken.example.com", IsNotFound: true}
			},
		}
		if err := r.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := dyn.Resource(orderGVR).Namespace("apps").Get(t.Context(), "app-tls-ord1", metav1.GetOptions{}); err != nil {
			t.Fatalf("broken DNS must veto Order delete, got err=%v", err)
		}
		if st := r.resets["apps/app-tls"]; st != nil && st.total > 0 {
			t.Fatalf("vetoed Order must not burn reset budget, got total=%d", st.total)
		}
	})

	t.Run("HTTP-01 unreachable DNS fails gracefully and allows Order reset", func(t *testing.T) {
		cert, cr, ord, ch := makePrecheckFixtures(now, "HTTP-01", "app.example.com", "", "")
		dyn := testutil.NewDynamicClient(cert, cr, ord, ch)
		r := &certManagerReaper{
			cs:    fake.NewSimpleClientset(),
			dyn:   dyn,
			queue: "certmanager-reaper",
			now:   func() time.Time { return now },
			lookupHostFn: func(context.Context, string) ([]string, error) {
				return nil, &net.DNSError{Err: "i/o timeout", Name: "app.example.com", IsTimeout: true}
			},
		}
		if err := r.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := dyn.Resource(orderGVR).Namespace("apps").Get(t.Context(), "app-tls-ord1", metav1.GetOptions{}); err == nil {
			t.Fatal("unreachable DNS should fail gracefully and allow Order delete")
		}
	})

	t.Run("DNS-01 TXT mismatch vetoes reset; valid TXT digest allows reset", func(t *testing.T) {
		keyAuth := "tok.thumb"
		sum := sha256.Sum256([]byte(keyAuth))
		goodTXT := base64.RawURLEncoding.EncodeToString(sum[:])

		cert, cr, ord, ch := makePrecheckFixtures(now, "DNS-01", "*.wild.example.com", "tok", keyAuth)
		dyn := testutil.NewDynamicClient(cert, cr, ord, ch)
		r := &certManagerReaper{
			cs:    fake.NewSimpleClientset(),
			dyn:   dyn,
			queue: "certmanager-reaper",
			now:   func() time.Time { return now },
			lookupTXTFn: func(_ context.Context, fqdn string) ([]string, error) {
				if fqdn != "_acme-challenge.wild.example.com" {
					t.Fatalf("unexpected TXT lookup %q", fqdn)
				}
				return []string{"wrong-digest"}, nil
			},
		}
		if err := r.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := dyn.Resource(orderGVR).Namespace("apps").Get(t.Context(), "app-tls-ord1", metav1.GetOptions{}); err != nil {
			t.Fatal("DNS-01 TXT mismatch must veto Order delete")
		}

		r.lookupTXTFn = func(context.Context, string) ([]string, error) {
			return []string{goodTXT}, nil
		}
		if err := r.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := dyn.Resource(orderGVR).Namespace("apps").Get(t.Context(), "app-tls-ord1", metav1.GetOptions{}); err == nil {
			t.Fatal("valid DNS-01 TXT digest should allow Order delete")
		}
	})

	t.Run("opt-out precheckDisabled bypasses NXDOMAIN veto", func(t *testing.T) {
		cert, cr, ord, ch := makePrecheckFixtures(now, "HTTP-01", "broken.example.com", "", "")
		dyn := testutil.NewDynamicClient(cert, cr, ord, ch)
		r := &certManagerReaper{
			cs:               fake.NewSimpleClientset(),
			dyn:              dyn,
			queue:            "certmanager-reaper",
			now:              func() time.Time { return now },
			precheckDisabled: true,
			lookupHostFn: func(context.Context, string) ([]string, error) {
				return nil, &net.DNSError{Err: "no such host", Name: "broken.example.com", IsNotFound: true}
			},
		}
		if err := r.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := dyn.Resource(orderGVR).Namespace("apps").Get(t.Context(), "app-tls-ord1", metav1.GetOptions{}); err == nil {
			t.Fatal("precheckDisabled should bypass pre-check veto")
		}
	})
}
