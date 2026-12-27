package csrwatcher

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// csr builds a pending CertificateSigningRequest; decided=true adds a
// terminal Approved condition.
func csr(name, signer, username string, age time.Duration,
	decided bool) *certificatesv1.CertificateSigningRequest {
	o := &certificatesv1.CertificateSigningRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			CreationTimestamp: metav1.NewTime(time.Now().Add(-age)),
		},
		Spec: certificatesv1.CertificateSigningRequestSpec{
			SignerName: signer,
			Username:   username,
		},
	}
	if decided {
		o.Status.Conditions = append(o.Status.Conditions,
			certificatesv1.CertificateSigningRequestCondition{
				Type:   certificatesv1.CertificateApproved,
				Status: corev1.ConditionTrue,
			})
	}
	return o
}

// csrPEM mints a real, signature-valid PEM x509 CSR — the
// kubelet-serving validation parses spec.request, so test fixtures
// cannot fake it with placeholder bytes.
func csrPEM(t *testing.T, cn string, org, dnsNames, ips []string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cn, Organization: org},
		DNSNames: dnsNames,
	}
	for _, s := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(s))
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatalf("create csr: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// servingCSR builds a kubelet-serving CSR that passes every
// validNodeCSR check for the named node: correct username, the
// system:nodes group, the serving usage triple, and a PEM x509 CSR
// whose CN/O/SANs match. Tests mutate individual fields to probe a
// specific rejection path.
func servingCSR(t *testing.T, name, nodeName string, age time.Duration,
	dnsNames, ips []string) *certificatesv1.CertificateSigningRequest {
	c := csr(name, kubeletServingSigner, nodeUserPrefix+nodeName, age, false)
	c.Spec.Groups = []string{nodesGroup, "system:authenticated"}
	c.Spec.Usages = []certificatesv1.KeyUsage{
		certificatesv1.UsageDigitalSignature,
		certificatesv1.UsageKeyEncipherment,
		certificatesv1.UsageServerAuth,
	}
	c.Spec.Request = csrPEM(t, nodeUserPrefix+nodeName,
		[]string{nodesGroup}, dnsNames, ips)
	return c
}

// addressedNode is testutil.Node plus status.addresses — the SAN ⊆
// addresses check needs real addresses to match (or reject) against.
func addressedNode(name string, addrs ...corev1.NodeAddress) *corev1.Node {
	n := testutil.Node(name, corev1.ConditionTrue, nil)
	n.Status.Addresses = addrs
	return n
}

func newCSRWatcher(cs *fake.Clientset, approve bool) *csrWatcher {
	return &csrWatcher{cs: cs, approve: approve, queue: "csr-watcher"}
}

func csrApproved(t *testing.T, cs *fake.Clientset, name string) (approved bool, reason string) {
	t.Helper()
	got, err := cs.CertificatesV1().CertificateSigningRequests().
		Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get csr %s: %v", name, err)
	}
	for _, c := range got.Status.Conditions {
		if c.Type == certificatesv1.CertificateApproved {
			return true, c.Reason
		}
	}
	return false, ""
}

// Detect mode: warn-log once per CSR, take no action, never IncError.
func TestCSRWatcherDetectOnly(t *testing.T) {
	old := csr("csr-1", kubeletServingSigner, "system:node:n1", time.Hour, false)
	cs := fake.NewSimpleClientset(old)
	w := newCSRWatcher(cs, false)
	before := testutil.QueueErrorCount(t, "csr-watcher")
	for i := 0; i < 2; i++ { // warn-once set must not break the second run
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if ok, _ := csrApproved(t, cs, "csr-1"); ok {
		t.Fatal("detect mode approved a CSR")
	}
	if got := testutil.QueueErrorCount(t, "csr-watcher") - before; got != 0 {
		t.Fatalf("pending CSR in detect mode is not an error, delta %v", got)
	}
	if !w.warned.Has("csr-1") {
		t.Fatal("CSR not recorded in the warn-once set")
	}
}

// Approve mode happy path: a fully conformant kubelet-serving CSR —
// correct username + groups + usages, PEM CSR naming the node, SANs
// drawn from the node's own status.addresses.
func TestCSRWatcherApprovesValid(t *testing.T) {
	old := servingCSR(t, "csr-1", "n1", time.Hour,
		[]string{"n1.internal", "n1.example.com"}, []string{"10.0.0.1"})
	cs := fake.NewSimpleClientset(old,
		addressedNode("n1",
			corev1.NodeAddress{Type: corev1.NodeInternalIP, Address: "10.0.0.1"},
			corev1.NodeAddress{Type: corev1.NodeExternalIP, Address: "192.0.2.1"},
			corev1.NodeAddress{Type: corev1.NodeInternalDNS, Address: "n1.internal"},
			corev1.NodeAddress{Type: corev1.NodeHostName, Address: "n1.example.com"}))
	w := newCSRWatcher(cs, true)
	if err := w.run(ctx); err != nil {
		t.Fatal(err)
	}
	ok, reason := csrApproved(t, cs, "csr-1")
	if !ok {
		t.Fatal("valid kubelet-serving CSR not approved")
	}
	if reason != "NodeOpsAutoApprove" {
		t.Fatalf("unexpected approval reason %q", reason)
	}
	// In-tree approver parity: the Approved condition must stamp
	// LastTransitionTime, not just LastUpdateTime.
	got, err := cs.CertificatesV1().CertificateSigningRequests().
		Get(ctx, "csr-1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range got.Status.Conditions {
		if c.Type == certificatesv1.CertificateApproved &&
			c.LastTransitionTime.IsZero() {
			t.Fatal("approved condition missing LastTransitionTime")
		}
	}
}

// A SAN-less CSR is rejected (fail-closed hardening: kubelet-serving certs
// must carry at least one DNS or IP SAN matching the node's addresses).
func TestCSRWatcherRejectsSANlessCSR(t *testing.T) {
	old := servingCSR(t, "csr-1", "n1", time.Hour, nil, nil)
	cs := fake.NewSimpleClientset(old,
		addressedNode("n1", corev1.NodeAddress{Type: corev1.NodeHostName, Address: "n1"}))
	w := newCSRWatcher(cs, true)
	if err := w.run(ctx); err != nil {
		t.Fatal(err)
	}
	if ok, _ := csrApproved(t, cs, "csr-1"); ok {
		t.Fatal("SAN-less kubelet-serving CSR must be rejected")
	}
}

func TestCSRWatcherHardeningRequestCapAndExpirationBounds(t *testing.T) {
	node := func() *corev1.Node {
		return addressedNode("n1",
			corev1.NodeAddress{Type: corev1.NodeInternalIP, Address: "10.0.0.1"},
			corev1.NodeAddress{Type: corev1.NodeHostName, Address: "n1"})
	}

	t.Run("oversized spec.request rejected before pem.Decode", func(t *testing.T) {
		c := servingCSR(t, "csr-huge", "n1", time.Hour, []string{"n1"}, nil)
		c.Spec.Request = make([]byte, csrMaxRequestBytes+1)
		cs := fake.NewSimpleClientset(c, node())
		w := newCSRWatcher(cs, true)
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, _ := csrApproved(t, cs, "csr-huge"); ok {
			t.Fatal("oversized CSR request must be rejected")
		}
	})

	t.Run("expirationSeconds below minimum rejected", func(t *testing.T) {
		c := servingCSR(t, "csr-short-exp", "n1", time.Hour, []string{"n1"}, nil)
		exp := int32(csrMinExpirationSeconds - 1)
		c.Spec.ExpirationSeconds = &exp
		cs := fake.NewSimpleClientset(c, node())
		w := newCSRWatcher(cs, true)
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, _ := csrApproved(t, cs, "csr-short-exp"); ok {
			t.Fatal("CSR with expirationSeconds < min must be rejected")
		}
	})

	t.Run("expirationSeconds above maximum rejected", func(t *testing.T) {
		c := servingCSR(t, "csr-long-exp", "n1", time.Hour, []string{"n1"}, nil)
		exp := int32(csrMaxExpirationSeconds + 1)
		c.Spec.ExpirationSeconds = &exp
		cs := fake.NewSimpleClientset(c, node())
		w := newCSRWatcher(cs, true)
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, _ := csrApproved(t, cs, "csr-long-exp"); ok {
			t.Fatal("CSR with expirationSeconds > max must be rejected")
		}
	})

	t.Run("valid expirationSeconds approved", func(t *testing.T) {
		c := servingCSR(t, "csr-valid-exp", "n1", time.Hour, []string{"n1"}, []string{"10.0.0.1"})
		exp := int32(86400)
		c.Spec.ExpirationSeconds = &exp
		cs := fake.NewSimpleClientset(c, node())
		w := newCSRWatcher(cs, true)
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, _ := csrApproved(t, cs, "csr-valid-exp"); !ok {
			t.Fatal("valid CSR with bounded expirationSeconds was not approved")
		}
	})
}

// Every kubelet-serving validation wall rejects — and every rejection
// skips the CSR (fail closed) while IncError'ing exactly once.
func TestCSRWatcherValidationRejections(t *testing.T) {
	node := func() *corev1.Node {
		return addressedNode("n1",
			corev1.NodeAddress{Type: corev1.NodeInternalIP, Address: "10.0.0.1"},
			corev1.NodeAddress{Type: corev1.NodeInternalDNS, Address: "n1.internal"})
	}

	t.Run("client-auth usage is rejected", func(t *testing.T) {
		c := servingCSR(t, "csr-client", "n1", time.Hour, nil, nil)
		c.Spec.Usages = append(c.Spec.Usages, certificatesv1.UsageClientAuth)
		cs := fake.NewSimpleClientset(c, node())
		w := newCSRWatcher(cs, true)
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, _ := csrApproved(t, cs, "csr-client"); ok {
			t.Fatal("CSR with client-auth usage was approved")
		}
	})

	t.Run("strict-subset usages are rejected", func(t *testing.T) {
		// The in-tree approver requires the EXACT serving triple —
		// a CSR asking for only server auth is malformed, not
		// "allowed usages only".
		c := servingCSR(t, "csr-subset", "n1", time.Hour, nil, nil)
		c.Spec.Usages = []certificatesv1.KeyUsage{
			certificatesv1.UsageServerAuth}
		cs := fake.NewSimpleClientset(c, node())
		w := newCSRWatcher(cs, true)
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, _ := csrApproved(t, cs, "csr-subset"); ok {
			t.Fatal("CSR with a strict-subset usage list was approved")
		}
	})

	t.Run("empty usages are rejected", func(t *testing.T) {
		c := servingCSR(t, "csr-nousage", "n1", time.Hour, nil, nil)
		c.Spec.Usages = nil
		cs := fake.NewSimpleClientset(c, node())
		w := newCSRWatcher(cs, true)
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, _ := csrApproved(t, cs, "csr-nousage"); ok {
			t.Fatal("CSR with an empty usage list was approved")
		}
	})

	t.Run("requester outside system:nodes is rejected", func(t *testing.T) {
		c := servingCSR(t, "csr-groups", "n1", time.Hour, nil, nil)
		c.Spec.Groups = []string{"system:authenticated"}
		cs := fake.NewSimpleClientset(c, node())
		w := newCSRWatcher(cs, true)
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, _ := csrApproved(t, cs, "csr-groups"); ok {
			t.Fatal("CSR from a non-system:nodes requester was approved")
		}
	})

	t.Run("CN mismatch is rejected", func(t *testing.T) {
		c := servingCSR(t, "csr-cn", "n1", time.Hour, nil, nil)
		// Username says n1, the CSR asks for a DIFFERENT node —
		// classic serving-cert impersonation.
		c.Spec.Request = csrPEM(t, nodeUserPrefix+"n2",
			[]string{nodesGroup}, nil, nil)
		cs := fake.NewSimpleClientset(c, node())
		w := newCSRWatcher(cs, true)
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, _ := csrApproved(t, cs, "csr-cn"); ok {
			t.Fatal("CSR asking for another node's identity was approved")
		}
	})

	t.Run("missing O=system:nodes is rejected", func(t *testing.T) {
		c := servingCSR(t, "csr-org", "n1", time.Hour, nil, nil)
		c.Spec.Request = csrPEM(t, nodeUserPrefix+"n1", nil, nil, nil)
		cs := fake.NewSimpleClientset(c, node())
		w := newCSRWatcher(cs, true)
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, _ := csrApproved(t, cs, "csr-org"); ok {
			t.Fatal("CSR without O=system:nodes was approved")
		}
	})

	t.Run("foreign DNS SAN is rejected", func(t *testing.T) {
		c := servingCSR(t, "csr-dns", "n1", time.Hour,
			[]string{"n1.internal", "other.internal"}, nil)
		cs := fake.NewSimpleClientset(c, node())
		w := newCSRWatcher(cs, true)
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, _ := csrApproved(t, cs, "csr-dns"); ok {
			t.Fatal("CSR with a foreign DNS SAN was approved")
		}
	})

	t.Run("foreign IP SAN is rejected", func(t *testing.T) {
		c := servingCSR(t, "csr-ip", "n1", time.Hour,
			nil, []string{"10.0.0.1", "10.0.0.99"})
		cs := fake.NewSimpleClientset(c, node())
		w := newCSRWatcher(cs, true)
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, _ := csrApproved(t, cs, "csr-ip"); ok {
			t.Fatal("CSR with a foreign IP SAN was approved")
		}
	})

	t.Run("unparseable request fails closed", func(t *testing.T) {
		c := servingCSR(t, "csr-pem", "n1", time.Hour, nil, nil)
		c.Spec.Request = []byte("not a pem block")
		cs := fake.NewSimpleClientset(c, node())
		w := newCSRWatcher(cs, true)
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, _ := csrApproved(t, cs, "csr-pem"); ok {
			t.Fatal("CSR with a non-PEM request was approved")
		}
	})
}

// Skips: wrong signer, already-decided, too fresh.
func TestCSRWatcherSkipsNonCandidates(t *testing.T) {
	cs := fake.NewSimpleClientset(
		csr("wrong-signer", "kubernetes.io/kube-apiserver-client",
			"system:node:n1", time.Hour, false),
		csr("decided", kubeletServingSigner, "system:node:n1", time.Hour, true),
		csr("fresh", kubeletServingSigner, "system:node:n1", 5*time.Minute, false),
		testutil.Node("n1", corev1.ConditionTrue, nil))
	w := newCSRWatcher(cs, true)
	if err := w.run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"wrong-signer", "fresh"} {
		if ok, _ := csrApproved(t, cs, name); ok {
			t.Fatalf("csr %s wrongly approved", name)
		}
	}
	got, err := cs.CertificatesV1().CertificateSigningRequests().
		Get(ctx, "decided", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Status.Conditions) != 1 {
		t.Fatal("decided CSR gained a second condition")
	}
}

// Username mismatch (not system:node:*): warn+skip, IncError exactly
// once across repeated runs.
func TestCSRWatcherUsernameMismatch(t *testing.T) {
	bad := csr("csr-evil", kubeletServingSigner,
		"system:serviceaccount:kube-system:privesc", time.Hour, false)
	cs := fake.NewSimpleClientset(bad)
	w := newCSRWatcher(cs, true)
	before := testutil.QueueErrorCount(t, "csr-watcher")
	for i := 0; i < 2; i++ {
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if ok, _ := csrApproved(t, cs, "csr-evil"); ok {
		t.Fatal("CSR with non-node username was approved")
	}
	if got := testutil.QueueErrorCount(t, "csr-watcher") - before; got != 1 {
		t.Fatalf("expected exactly 1 IncError for bad username, delta %v", got)
	}
}

// Node named in the username does not exist -> validation fails.
func TestCSRWatcherNodeMissing(t *testing.T) {
	cs := fake.NewSimpleClientset(
		servingCSR(t, "csr-ghost", "ghost", time.Hour, nil, nil))
	w := newCSRWatcher(cs, true)
	before := testutil.QueueErrorCount(t, "csr-watcher")
	if err := w.run(ctx); err != nil {
		t.Fatal(err)
	}
	if ok, _ := csrApproved(t, cs, "csr-ghost"); ok {
		t.Fatal("CSR approved for a nonexistent node")
	}
	if got := testutil.QueueErrorCount(t, "csr-watcher") - before; got != 1 {
		t.Fatalf("expected IncError for missing node, delta %v", got)
	}
}

// Per-run cap: at most csrMaxApprovalsRun approvals per cycle; the
// remainder wait for the next run.
func TestCSRWatcherApprovalCap(t *testing.T) {
	objs := []runtime.Object{}
	for i := 0; i < csrMaxApprovalsRun+2; i++ {
		name := fmt.Sprintf("n%02d", i)
		objs = append(objs,
			servingCSR(t, "csr-"+name, name, time.Hour, []string{name}, nil),
			addressedNode(name, corev1.NodeAddress{Type: corev1.NodeHostName, Address: name}))
	}
	cs := fake.NewSimpleClientset(objs...)
	w := newCSRWatcher(cs, true)
	if err := w.run(ctx); err != nil {
		t.Fatal(err)
	}
	list, err := cs.CertificatesV1().CertificateSigningRequests().
		List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	approved := 0
	for _, c := range list.Items {
		if csrDecided(&c) {
			approved++
		}
	}
	if approved != csrMaxApprovalsRun {
		t.Fatalf("expected cap=%d approvals, got %d", csrMaxApprovalsRun, approved)
	}
}

// A vanished CSR is forgotten: the warn-once set must not pin a
// csr-xxxxx name forever — a same-named replacement warns again.
func TestCSRWatcherPrunesWarnedForDeletedCSR(t *testing.T) {
	old := csr("csr-1", kubeletServingSigner, "system:node:n1", time.Hour, false)
	cs := fake.NewSimpleClientset(old)
	w := newCSRWatcher(cs, false)
	if err := w.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !w.warned.Has("csr-1") {
		t.Fatal("pending CSR not recorded in the warn-once set")
	}
	if err := cs.CertificatesV1().CertificateSigningRequests().
		Delete(ctx, "csr-1", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.run(ctx); err != nil {
		t.Fatal(err)
	}
	if w.warned.Has("csr-1") {
		t.Fatal("deleted CSR still pinned in the warn-once set")
	}
	// Recreated under the same name: warns (re-records) again.
	if _, err := cs.CertificatesV1().CertificateSigningRequests().
		Create(ctx, old, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !w.warned.Has("csr-1") {
		t.Fatal("recreated CSR not re-warned — stale prune kept the name")
	}
}

// Same prune for the IncError-once set: a deleted CSR releases its
// reported slot so a same-named replacement may report once more.
func TestCSRWatcherPrunesReportedForDeletedCSR(t *testing.T) {
	bad := csr("csr-evil", kubeletServingSigner,
		"system:serviceaccount:kube-system:privesc", time.Hour, false)
	cs := fake.NewSimpleClientset(bad)
	w := newCSRWatcher(cs, true)
	before := testutil.QueueErrorCount(t, "csr-watcher")
	if err := w.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !w.reported.Has("csr-evil") {
		t.Fatal("validation failure not recorded in reported")
	}
	if err := cs.CertificatesV1().CertificateSigningRequests().
		Delete(ctx, "csr-evil", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.run(ctx); err != nil {
		t.Fatal(err)
	}
	if w.reported.Has("csr-evil") {
		t.Fatal("deleted CSR still pinned in reported")
	}
	if _, err := cs.CertificatesV1().CertificateSigningRequests().
		Create(ctx, bad, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := testutil.QueueErrorCount(t, "csr-watcher") - before; got != 2 {
		t.Fatalf("recreated CSR did not re-report once, total delta %v", got)
	}
}

func TestCSRWatcherListError(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "certificatesigningrequests",
		func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	w := newCSRWatcher(cs, true)
	if err := w.run(ctx); err == nil {
		t.Fatal("expected error when CSR list fails")
	}
}

// An UpdateApproval failure IncErrors + continues: the run stays nil
// and the sibling CSR is still approved.
func TestCSRWatcherApprovalErrorContinues(t *testing.T) {
	cs := fake.NewSimpleClientset(
		servingCSR(t, "csr-bad", "n1", time.Hour, []string{"n1"}, nil),
		servingCSR(t, "csr-good", "n2", time.Hour, []string{"n2"}, nil),
		addressedNode("n1", corev1.NodeAddress{Type: corev1.NodeHostName, Address: "n1"}),
		addressedNode("n2", corev1.NodeAddress{Type: corev1.NodeHostName, Address: "n2"}))
	cs.PrependReactor("update", "certificatesigningrequests",
		func(a clienttesting.Action) (bool, runtime.Object, error) {
			ua, ok := a.(clienttesting.UpdateAction)
			if !ok || ua.GetSubresource() != "approval" {
				return false, nil, nil
			}
			if ua.GetObject().(*certificatesv1.CertificateSigningRequest).Name == "csr-bad" {
				return true, nil, errors.New("approval write rejected")
			}
			return false, nil, nil
		})
	w := newCSRWatcher(cs, true)
	before := testutil.QueueErrorCount(t, "csr-watcher")
	if err := w.run(ctx); err != nil {
		t.Fatalf("an approval write failure must not error the run: %v", err)
	}
	if ok, _ := csrApproved(t, cs, "csr-bad"); ok {
		t.Fatal("csr-bad approved despite the failing UpdateApproval")
	}
	if ok, _ := csrApproved(t, cs, "csr-good"); !ok {
		t.Fatal("csr-good skipped after the sibling approval failed")
	}
	if got := testutil.QueueErrorCount(t, "csr-watcher") - before; got < 1 {
		t.Fatalf("approval write failure did not IncError, delta %v", got)
	}
}

// Package-wide test context shared by this package's _test files.
var ctx = context.Background()

func TestCSRWatcherDryRunAndSelfHealDisabled(t *testing.T) {
	t.Run("NODE_AUTOMATION_DRY_RUN_MODULES suppresses UpdateApproval", func(t *testing.T) {
		heal.ConfigureDryRun(false, map[string]bool{"csr-watcher": true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

		cs := fake.NewSimpleClientset(
			servingCSR(t, "csr-1", "n1", time.Hour, []string{"n1"}, nil),
			addressedNode("n1", corev1.NodeAddress{Type: corev1.NodeHostName, Address: "n1"}),
		)
		var approvals atomic.Int32
		cs.PrependReactor("update", "certificatesigningrequests", func(a clienttesting.Action) (bool, runtime.Object, error) {
			if ua, ok := a.(clienttesting.UpdateAction); ok && ua.GetSubresource() == "approval" {
				approvals.Add(1)
			}
			return false, nil, nil
		})
		w := newCSRWatcher(cs, true)
		if err := w.run(heal.WithModule(ctx, "csr-watcher")); err != nil {
			t.Fatalf("dry-run w.run: %v", err)
		}
		if approvals.Load() != 0 {
			t.Fatalf("expected 0 UpdateApproval calls under dry-run, got %d", approvals.Load())
		}
		if ok, _ := csrApproved(t, cs, "csr-1"); ok {
			t.Fatal("csr-1 approved despite dry-run")
		}
	})

	t.Run("passiontech.dev/self-heal disabled on CSR suppresses UpdateApproval", func(t *testing.T) {
		c := servingCSR(t, "csr-disabled", "n1", time.Hour, []string{"n1"}, nil)
		c.Annotations = map[string]string{kube.AnnoSelfHeal: "disabled"}
		cs := fake.NewSimpleClientset(
			c,
			addressedNode("n1", corev1.NodeAddress{Type: corev1.NodeHostName, Address: "n1"}),
		)
		var approvals atomic.Int32
		cs.PrependReactor("update", "certificatesigningrequests", func(a clienttesting.Action) (bool, runtime.Object, error) {
			if ua, ok := a.(clienttesting.UpdateAction); ok && ua.GetSubresource() == "approval" {
				approvals.Add(1)
			}
			return false, nil, nil
		})
		w := newCSRWatcher(cs, true)
		if err := w.run(heal.WithModule(ctx, "csr-watcher")); err != nil {
			t.Fatalf("self-heal=disabled w.run: %v", err)
		}
		if approvals.Load() != 0 {
			t.Fatalf("expected 0 UpdateApproval calls with self-heal=disabled, got %d", approvals.Load())
		}
		if ok, _ := csrApproved(t, cs, "csr-disabled"); ok {
			t.Fatal("csr-disabled approved despite passiontech.dev/self-heal=disabled")
		}
	})

	t.Run("UpdateApproval error or forced auditor dry-run does not poison same-sweep gcSupersededCSRs", func(t *testing.T) {
		base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
		oldCSR := servingCSR(t, "csr-old", "n1", 2*time.Hour, []string{"n1"}, nil)
		oldCSR.UID = "uid-old"
		oldCSR.CreationTimestamp = metav1.NewTime(base.Add(-2 * time.Hour))
		newCSR := servingCSR(t, "csr-new", "n1", 30*time.Minute, []string{"n1"}, nil)
		newCSR.UID = "uid-new"
		newCSR.CreationTimestamp = metav1.NewTime(base.Add(-30 * time.Minute))

		// Case 1: UpdateApproval fails on csr-old -> csr-old stays Pending in csrs slice so GC deletes it.
		csErr := fake.NewSimpleClientset(
			oldCSR.DeepCopy(),
			newCSR.DeepCopy(),
			addressedNode("n1", corev1.NodeAddress{Type: corev1.NodeHostName, Address: "n1"}),
		)
		csErr.PrependReactor("update", "certificatesigningrequests", func(a clienttesting.Action) (bool, runtime.Object, error) {
			if ua, ok := a.(clienttesting.UpdateAction); ok && ua.GetSubresource() == "approval" {
				return true, nil, errors.New("approval failed")
			}
			return false, nil, nil
		})
		wErr := &csrWatcher{
			cs:        csErr,
			dyn:       testutil.NewDynamicClient(),
			approve:   true,
			gcEnabled: true,
			queue:     "csr-watcher",
			now:       shared.NewClock(func() time.Time { return base }),
		}
		if err := wErr.run(ctx); err != nil {
			t.Fatalf("run: %v", err)
		}
		if _, err := csErr.CertificatesV1().CertificateSigningRequests().Get(ctx, "csr-old", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected superseded csr-old GC-deleted after UpdateApproval failure (slice not poisoned), got err=%v", err)
		}
		if _, err := csErr.CertificatesV1().CertificateSigningRequests().Get(ctx, "csr-new", metav1.GetOptions{}); err != nil {
			t.Fatalf("newest csr-new must be retained, got err=%v", err)
		}

		// Case 2: Forced global dry-run (-mode=auditor) suppresses both UpdateApproval and GC delete.
		pol := heal.NewPolicy()
		pol.ConfigureDryRun(true, nil)
		csDry := fake.NewSimpleClientset(
			oldCSR.DeepCopy(),
			newCSR.DeepCopy(),
			addressedNode("n1", corev1.NodeAddress{Type: corev1.NodeHostName, Address: "n1"}),
		)
		var mutations atomic.Int32
		csDry.PrependReactor("update", "certificatesigningrequests", func(clienttesting.Action) (bool, runtime.Object, error) {
			mutations.Add(1)
			return false, nil, nil
		})
		csDry.PrependReactor("delete", "certificatesigningrequests", func(clienttesting.Action) (bool, runtime.Object, error) {
			mutations.Add(1)
			return false, nil, nil
		})
		wDry := &csrWatcher{
			cs:        csDry,
			policy:    pol,
			approve:   true,
			gcEnabled: true,
			queue:     "csr-watcher",
			now:       shared.NewClock(func() time.Time { return base }),
		}
		if err := wDry.run(ctx); err != nil {
			t.Fatalf("auditor dry-run run: %v", err)
		}
		if mutations.Load() != 0 {
			t.Fatalf("expected 0 mutations under forced dry-run, got %d", mutations.Load())
		}
	})
}

func TestCSRWatcherECDSAAndHardeningH29M34R14(t *testing.T) {
	t.Run("ECDSA 2-usage CSR without KeyEncipherment is approved (H29)", func(t *testing.T) {
		c := servingCSR(t, "csr-ecdsa", "n1", time.Hour, nil, []string{"2001:db8::1"})
		c.Spec.Usages = []certificatesv1.KeyUsage{
			certificatesv1.UsageDigitalSignature,
			certificatesv1.UsageServerAuth,
		}
		// Non-canonical IPv6 on Node address must match canonical x509 IP SAN (M34).
		node := addressedNode("n1",
			corev1.NodeAddress{Type: corev1.NodeInternalIP, Address: "2001:0db8:0000:0000::1"})
		var fieldSel string
		cs := fake.NewSimpleClientset(c, node)
		cs.PrependReactor("list", "certificatesigningrequests", func(a clienttesting.Action) (bool, runtime.Object, error) {
			if la, ok := a.(clienttesting.ListAction); ok && la.GetListRestrictions().Fields != nil {
				fieldSel = la.GetListRestrictions().Fields.String()
			}
			return false, nil, nil
		})
		w := newCSRWatcher(cs, true)
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, _ := csrApproved(t, cs, "csr-ecdsa"); !ok {
			t.Fatal("ECDSA 2-usage kubelet-serving CSR was not approved")
		}
		// Census requires listing across all signers (no signer FieldSelector).
		if fieldSel != "" {
			t.Fatalf("expected unfiltered all-signer CSR list for census, got %q", fieldSel)
		}
	})

	t.Run("extra Subject.Organization rejected and CertificateFailed skipped (M34)", func(t *testing.T) {
		cExtraOrg := servingCSR(t, "csr-extra-org", "n1", time.Hour, nil, nil)
		cExtraOrg.Spec.Request = csrPEM(t, nodeUserPrefix+"n1",
			[]string{nodesGroup, "system:masters"}, nil, nil)

		cFailed := servingCSR(t, "csr-failed", "n1", time.Hour, nil, nil)
		cFailed.Status.Conditions = []certificatesv1.CertificateSigningRequestCondition{{
			Type:   certificatesv1.CertificateFailed,
			Status: corev1.ConditionTrue,
		}}

		cs := fake.NewSimpleClientset(cExtraOrg, cFailed, addressedNode("n1"))
		w := newCSRWatcher(cs, true)
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, _ := csrApproved(t, cs, "csr-extra-org"); ok {
			t.Fatal("CSR with extra Subject.Organization must be rejected")
		}
		if ok, _ := csrApproved(t, cs, "csr-failed"); ok {
			t.Fatal("CertificateFailed CSR must be skipped as decided")
		}
	})
}

func TestCSRWatcherCensusAndVolumeAlerts(t *testing.T) {
	csrTotalGauge.Reset()
	t.Cleanup(csrTotalGauge.Reset)

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	cApproved := csr("csr-approved", kubeletServingSigner, "system:node:n1", 30*time.Minute, true)
	cDenied := csr("csr-denied", kubeletServingSigner, "system:node:n2", 30*time.Minute, false)
	cDenied.Status.Conditions = []certificatesv1.CertificateSigningRequestCondition{{
		Type:   certificatesv1.CertificateDenied,
		Status: corev1.ConditionTrue,
	}}
	cFailed := csr("csr-failed", "example.com/custom-signer", "alice", 30*time.Minute, false)
	cFailed.Status.Conditions = []certificatesv1.CertificateSigningRequestCondition{{
		Type:   certificatesv1.CertificateFailed,
		Status: corev1.ConditionTrue,
	}}
	// Approved followed by Failed must classify as failed (Failed > Denied > Approved).
	cApprovedThenFailed := csr("csr-approved-failed", "example.com/custom-signer", "alice", 30*time.Minute, true)
	cApprovedThenFailed.Status.Conditions = append(cApprovedThenFailed.Status.Conditions,
		certificatesv1.CertificateSigningRequestCondition{
			Type:   certificatesv1.CertificateFailed,
			Status: corev1.ConditionTrue,
		})
	cPendingOther := csr("csr-client-pending", "kubernetes.io/kube-apiserver-client", "bob", 30*time.Minute, false)

	objs := []runtime.Object{cApproved, cDenied, cFailed, cApprovedThenFailed, cPendingOther}
	// 21 pending CSRs for one username triggers CSRUsernameVolumeHigh (>20).
	for i := range 21 {
		c := csr(fmt.Sprintf("csr-spam-%02d", i), "kubernetes.io/kube-apiserver-client", "system:serviceaccount:apps:spammer", 20*time.Minute, false)
		c.CreationTimestamp = metav1.NewTime(base.Add(-20 * time.Minute))
		objs = append(objs, c)
	}
	// Additional pending CSRs across distinct users to exceed >200 total pending (1 + 21 + 180 = 202).
	for i := range 180 {
		c := csr(fmt.Sprintf("csr-bulk-%03d", i), "kubernetes.io/kube-apiserver-client", fmt.Sprintf("user-%03d", i), 20*time.Minute, false)
		c.CreationTimestamp = metav1.NewTime(base.Add(-20 * time.Minute))
		objs = append(objs, c)
	}

	cs := fake.NewSimpleClientset(objs...)
	w := &csrWatcher{
		cs:    cs,
		queue: "csr-watcher",
		now:   shared.NewClock(func() time.Time { return base }),
	}

	if err := w.run(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	if got := promtestutil.ToFloat64(csrTotalGauge.WithLabelValues(kubeletServingSigner, csrStatusApproved)); got != 1 {
		t.Fatalf("kubelet-serving approved = %v, want 1", got)
	}
	if got := promtestutil.ToFloat64(csrTotalGauge.WithLabelValues(kubeletServingSigner, csrStatusDenied)); got != 1 {
		t.Fatalf("kubelet-serving denied = %v, want 1", got)
	}
	if got := promtestutil.ToFloat64(csrTotalGauge.WithLabelValues("example.com/custom-signer", csrStatusFailed)); got != 2 {
		t.Fatalf("custom-signer failed = %v, want 2", got)
	}
	if got := promtestutil.ToFloat64(csrTotalGauge.WithLabelValues("kubernetes.io/kube-apiserver-client", csrStatusPending)); got != 202 {
		t.Fatalf("kube-apiserver-client pending = %v, want 202", got)
	}

	evList, err := cs.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	var gotTotalEv, gotUserEv int
	for _, ev := range evList.Items {
		switch ev.Reason {
		case csrEventReasonVolumeHigh:
			gotTotalEv++
		case csrEventReasonUserVolHigh:
			gotUserEv++
			if !strings.Contains(ev.Note, "system:serviceaccount:apps:spammer") {
				t.Fatalf("unexpected user alert note: %s", ev.Note)
			}
		}
	}
	if gotTotalEv != 1 || gotUserEv != 1 {
		t.Fatalf("events: total=%d user=%d, want 1 and 1", gotTotalEv, gotUserEv)
	}

	// Second sweep within cooldown deduplicates both Warning Events.
	if err := w.run(ctx); err != nil {
		t.Fatalf("second run: %v", err)
	}
	evList2, err := cs.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events 2: %v", err)
	}
	if len(evList2.Items) != 2 {
		t.Fatalf("expected cooldown-deduped events to stay at 2, got %d", len(evList2.Items))
	}

	// Delete both failed CSRs and verify their gauge series is pruned.
	if err := cs.CertificatesV1().CertificateSigningRequests().Delete(ctx, "csr-failed", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete csr-failed: %v", err)
	}
	if err := cs.CertificatesV1().CertificateSigningRequests().Delete(ctx, "csr-approved-failed", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete csr-approved-failed: %v", err)
	}
	if err := w.run(ctx); err != nil {
		t.Fatalf("third run: %v", err)
	}
	if got := promtestutil.ToFloat64(csrTotalGauge.WithLabelValues("example.com/custom-signer", csrStatusFailed)); got != 0 {
		t.Fatalf("pruned failed CSR metric = %v, want 0", got)
	}
}

func TestCSRWatcherSupersededGC(t *testing.T) {
	csrTotalGauge.Reset()
	t.Cleanup(csrTotalGauge.Reset)

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	makeTimedCSR := func(name, signer, username string, age time.Duration, uid string) *certificatesv1.CertificateSigningRequest {
		c := csr(name, signer, username, age, false)
		c.UID = types.UID(uid)
		c.CreationTimestamp = metav1.NewTime(base.Add(-age))
		return c
	}

	t.Run("default off never deletes CSRs", func(t *testing.T) {
		t.Setenv(csrGCEnabledEnv, "")
		cfg := configFromEnv()
		if cfg.gcEnabled {
			t.Fatal("expected NODE_AUTOMATION_CSR_GC_ENABLED default false")
		}
		cs := fake.NewSimpleClientset(
			makeTimedCSR("csr-old", kubeletServingSigner, "system:node:n1", 2*time.Hour, "uid-1"),
			makeTimedCSR("csr-new", kubeletServingSigner, "system:node:n1", 90*time.Minute, "uid-2"),
		)
		w := &csrWatcher{
			cs:        cs,
			gcEnabled: cfg.gcEnabled,
			queue:     "csr-watcher",
			now:       shared.NewClock(func() time.Time { return base }),
		}
		if err := w.run(ctx); err != nil {
			t.Fatalf("run: %v", err)
		}
		list, err := cs.CertificatesV1().CertificateSigningRequests().List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		if len(list.Items) != 2 {
			t.Fatalf("expected 2 CSRs retained when GC disabled, got %d", len(list.Items))
		}
	})

	t.Run("retains newest per username, skips <=1h and non-serving, uses UIDDeleteOptions, caps 30/sweep", func(t *testing.T) {
		var objs []runtime.Object
		// n1: 35 old pending + 1 newest old pending (70m) -> 35 eligible, capped at 30 on first sweep; 70m ALWAYS retained.
		for i := range 35 {
			age := time.Duration(100+i) * time.Minute
			objs = append(objs, makeTimedCSR(fmt.Sprintf("n1-old-%02d", i), kubeletServingSigner, "system:node:n1", age, fmt.Sprintf("uid-n1-%02d", i)))
		}
		objs = append(objs, makeTimedCSR("n1-newest", kubeletServingSigner, "system:node:n1", 70*time.Minute, "uid-n1-newest"))
		// n2: single >1h pending CSR -> MUST be retained (newest for n2).
		objs = append(objs, makeTimedCSR("n2-only", kubeletServingSigner, "system:node:n2", 3*time.Hour, "uid-n2-only"))
		// n3: 2h pending + 30m pending -> 2h deleted, 30m retained.
		objs = append(objs, makeTimedCSR("n3-old", kubeletServingSigner, "system:node:n3", 2*time.Hour, "uid-n3-old"))
		objs = append(objs, makeTimedCSR("n3-fresh", kubeletServingSigner, "system:node:n3", 30*time.Minute, "uid-n3-fresh"))
		// n4: 50m pending + 20m pending -> both <=1h, both retained.
		objs = append(objs, makeTimedCSR("n4-50m", kubeletServingSigner, "system:node:n4", 50*time.Minute, "uid-n4-50m"))
		objs = append(objs, makeTimedCSR("n4-20m", kubeletServingSigner, "system:node:n4", 20*time.Minute, "uid-n4-20m"))
		// Other signer: old superseded CSRs -> NEVER deleted.
		objs = append(objs, makeTimedCSR("other-old", "kubernetes.io/kube-apiserver-client", "system:node:n1", 5*time.Hour, "uid-other-old"))
		objs = append(objs, makeTimedCSR("other-new", "kubernetes.io/kube-apiserver-client", "system:node:n1", 10*time.Minute, "uid-other-new"))

		cs := fake.NewSimpleClientset(objs...)
		var deletedUIDs []types.UID
		cs.PrependReactor("delete", "certificatesigningrequests", func(a clienttesting.Action) (bool, runtime.Object, error) {
			da := a.(clienttesting.DeleteAction)
			opts := da.GetDeleteOptions()
			if opts.Preconditions == nil || opts.Preconditions.UID == nil || *opts.Preconditions.UID == "" {
				return true, nil, fmt.Errorf("missing UIDDeleteOptions on %s", da.GetName())
			}
			deletedUIDs = append(deletedUIDs, *opts.Preconditions.UID)
			return false, nil, nil
		})

		w := &csrWatcher{
			cs:        cs,
			dyn:       testutil.NewDynamicClientWithCRDs(),
			gcEnabled: true,
			queue:     "csr-watcher",
			now:       shared.NewClock(func() time.Time { return base }),
		}
		if err := w.run(ctx); err != nil {
			t.Fatalf("sweep 1: %v", err)
		}
		if len(deletedUIDs) != csrMaxGCPerRun {
			t.Fatalf("sweep 1 deleted %d CSRs, want cap %d", len(deletedUIDs), csrMaxGCPerRun)
		}

		// Sweep 2 deletes the remaining 6 eligible (5 n1-old + 1 n3-old).
		deletedUIDs = nil
		if err := w.run(ctx); err != nil {
			t.Fatalf("sweep 2: %v", err)
		}
		if len(deletedUIDs) != 6 {
			t.Fatalf("sweep 2 deleted %d CSRs, want 6", len(deletedUIDs))
		}

		list, err := cs.CertificatesV1().CertificateSigningRequests().List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list after GC: %v", err)
		}
		remaining := map[string]bool{}
		for _, item := range list.Items {
			remaining[item.Name] = true
		}
		for _, wantKeep := range []string{"n1-newest", "n2-only", "n3-fresh", "n4-50m", "n4-20m", "other-old", "other-new"} {
			if !remaining[wantKeep] {
				t.Fatalf("expected CSR %q to be retained, remaining=%v", wantKeep, remaining)
			}
		}
		if len(remaining) != 7 {
			t.Fatalf("expected exactly 7 retained CSRs, got %d (%v)", len(remaining), remaining)
		}
	})

	t.Run("gated by dry-run, self-heal=disabled, and maintenance", func(t *testing.T) {
		c1 := makeTimedCSR("csr-old", kubeletServingSigner, "system:node:n1", 2*time.Hour, "uid-1")
		c2 := makeTimedCSR("csr-new", kubeletServingSigner, "system:node:n1", 30*time.Minute, "uid-2")

		// Dry-run blocks deletion.
		heal.ConfigureDryRun(false, map[string]bool{"csr-watcher": true})
		csDry := fake.NewSimpleClientset(c1.DeepCopy(), c2.DeepCopy())
		wDry := &csrWatcher{
			cs:        csDry,
			dyn:       testutil.NewDynamicClientWithCRDs(),
			gcEnabled: true,
			queue:     "csr-watcher",
			now:       shared.NewClock(func() time.Time { return base }),
		}
		if err := wDry.run(heal.WithModule(ctx, "csr-watcher")); err != nil {
			t.Fatalf("dry-run run: %v", err)
		}
		heal.ConfigureDryRun(false, nil)
		if list, _ := csDry.CertificatesV1().CertificateSigningRequests().List(ctx, metav1.ListOptions{}); len(list.Items) != 2 {
			t.Fatalf("dry-run deleted CSR, remaining=%d", len(list.Items))
		}

		// Maintenance (cordoned node) blocks deletion via heal.Allowed.
		cordoned := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w1"},
			Spec:       corev1.NodeSpec{Unschedulable: true},
		}
		csMaint := fake.NewSimpleClientset(c1.DeepCopy(), c2.DeepCopy(), cordoned)
		wMaint := &csrWatcher{
			cs:        csMaint,
			dyn:       testutil.NewDynamicClientWithCRDs(),
			verdict:   &maintenance.Verdict{},
			gcEnabled: true,
			queue:     "csr-watcher",
			now:       shared.NewClock(func() time.Time { return base }),
		}
		if err := wMaint.run(heal.WithModule(ctx, "csr-watcher")); err != nil {
			t.Fatalf("maint run: %v", err)
		}
		if list, _ := csMaint.CertificatesV1().CertificateSigningRequests().List(ctx, metav1.ListOptions{}); len(list.Items) != 2 {
			t.Fatalf("maintenance did not defer CSR GC, remaining=%d", len(list.Items))
		}

		// Per-CSR passiontech.dev/self-heal=disabled blocks deletion.
		c1Disabled := c1.DeepCopy()
		c1Disabled.Annotations = map[string]string{kube.AnnoSelfHeal: "disabled"}
		csSelf := fake.NewSimpleClientset(c1Disabled, c2.DeepCopy())
		wSelf := &csrWatcher{
			cs:        csSelf,
			dyn:       testutil.NewDynamicClientWithCRDs(),
			gcEnabled: true,
			queue:     "csr-watcher",
			now:       shared.NewClock(func() time.Time { return base }),
		}
		if err := wSelf.run(heal.WithModule(ctx, "csr-watcher")); err != nil {
			t.Fatalf("self-heal disabled run: %v", err)
		}
		if list, _ := csSelf.CertificatesV1().CertificateSigningRequests().List(ctx, metav1.ListOptions{}); len(list.Items) != 2 {
			t.Fatalf("self-heal=disabled did not protect CSR, remaining=%d", len(list.Items))
		}
	})
}

var _ = eventsv1.Event{}
