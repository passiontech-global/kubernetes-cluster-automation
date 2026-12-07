package guardstate

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func TestGuardClusterTopologyAndAPIMetrics(t *testing.T) {
	var nilGuard *Guard
	if top := nilGuard.ClusterTopology(t.Context()); top.CPHosting != kube.CPHostingSelfHosted {
		t.Fatalf("nil Guard ClusterTopology = %+v", top)
	}
	if has, err := nilGuard.HasAPIServerMetrics(t.Context()); err != nil || has {
		t.Fatalf("nil Guard HasAPIServerMetrics = (%v, %v)", has, err)
	}

	cctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (&Guard{}).HasAPIServerMetrics(cctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled HasAPIServerMetrics err = %v", err)
	}

	gUnreach := &Guard{PromUnreachable: true}
	if _, err := gUnreach.HasAPIServerMetrics(t.Context()); err == nil {
		t.Fatal("expected error when PromUnreachable=true")
	}

	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"1"]}]}}`))
	}))
	t.Cleanup(srv.Close)

	now := time.Unix(1_700_000_000, 0).UTC()
	cs := fake.NewSimpleClientset(&corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "cp-1",
			Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""},
		},
	})
	g := &Guard{
		CS:           cs,
		PromEndpoint: srv.URL,
		PromClient:   promq.Client{HTTP: srv.Client()},
		Now:          func() time.Time { return now },
		Topology:     kube.NewTopologyDetector(kube.TopologyOpts{CS: cs, Mode: kube.TopologyModeAuto}),
	}
	if run, err := g.ShouldRunAPIServerPromQL(t.Context()); err != nil || !run {
		t.Fatalf("self-hosted ShouldRunAPIServerPromQL = (%v, %v)", run, err)
	}
	has, err := g.HasAPIServerMetrics(t.Context())
	if err != nil || !has || calls != 1 {
		t.Fatalf("HasAPIServerMetrics = (%v, %v, calls=%d)", has, err, calls)
	}
	// Cached on second call within TTL.
	has2, err2 := g.HasAPIServerMetrics(t.Context())
	if err2 != nil || !has2 || calls != 1 {
		t.Fatalf("cached HasAPIServerMetrics = (%v, %v, calls=%d)", has2, err2, calls)
	}
	// Hosted child uses HasAPIServerMetrics.
	g.Topology = kube.NewTopologyDetector(kube.TopologyOpts{Mode: kube.TopologyModeK0smotronChild})
	if run, err := g.ShouldRunAPIServerPromQL(t.Context()); err != nil || !run {
		t.Fatalf("hosted ShouldRunAPIServerPromQL = (%v, %v)", run, err)
	}
}

func TestSecurityAllowlistAndProtectedMutatingWebhook(t *testing.T) {
	ctx := t.Context()
	objNever := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "mwc-never",
			Annotations: map[string]string{kube.AnnoWebhookNeverFailOpen: "true"},
		},
	}
	objSecCrit := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "mwc-sec",
			Annotations: map[string]string{SecurityCriticalAnnoKey: "true"},
		},
	}
	if !IsSecurityAllowlistedObject(ctx, nil, objNever, "mwc-never") {
		t.Fatal("expected AnnoWebhookNeverFailOpen to match")
	}
	if !IsSecurityAllowlistedObject(ctx, nil, objSecCrit, "mwc-sec") {
		t.Fatal("expected SecurityCriticalAnnoKey to match")
	}
	if !IsSecurityAllowlistedObject(ctx, map[string]bool{"custom-key": true}, nil, "", "custom-key") {
		t.Fatal("expected extraAllowlist to match")
	}
	if !IsSecurityAllowlistedObject(ctx, nil, nil, "psa-restricted") {
		t.Fatal("expected DefaultSecurityPolicyAllowlist to match")
	}
	if IsSecurityAllowlistedObject(ctx, nil, nil, "normal-policy") {
		t.Fatal("normal-policy must not be allowlisted")
	}

	snap := &Snapshot{
		G: &Guard{SecurityAllowlist: map[string]bool{"allow-cfg": true}},
		NS: &corev1.NamespaceList{Items: []corev1.Namespace{
			{ObjectMeta: metav1.ObjectMeta{Name: "tenant-cp", Labels: map[string]string{LabelK0smotronCP: "true"}}},
		}},
	}
	if !IsProtectedMutatingWebhook(ctx, snap, IfNeededWebhookEntry{CfgName: "allow-cfg", HookName: "h"}, nil) {
		t.Fatal("allowlisted config must be protected")
	}
	if !IsProtectedMutatingWebhook(ctx, snap, IfNeededWebhookEntry{
		CfgName: "k0s-hook",
		Rules:   []admissionv1.RuleWithOperations{{Rule: admissionv1.Rule{APIGroups: []string{"k0smotron.io"}}}},
	}, nil) {
		t.Fatal("k0smotron CRD-only webhook must be protected")
	}
	if !IsProtectedMutatingWebhook(ctx, snap, IfNeededWebhookEntry{CfgName: "kmc-x"}, nil) {
		t.Fatal("kmc-* config must be protected")
	}
	if !IsProtectedMutatingWebhook(ctx, snap, IfNeededWebhookEntry{CfgName: "tenant", SvcNS: "tenant-cp"}, nil) {
		t.Fatal("k0smotron tenant namespace webhook must be protected")
	}
	if IsProtectedMutatingWebhook(ctx, snap, IfNeededWebhookEntry{CfgName: "regular", HookName: "h", SvcNS: "apps"}, nil) {
		t.Fatal("regular webhook must not be protected")
	}
}
