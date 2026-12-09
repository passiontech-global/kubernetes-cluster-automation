// freeze_test.go — unit tests verifying hubsync halts binary/vars/unit pushes
// and remote restarts when node-ops/node-automation-freeze ConfigMap (or
// optional nodecoord maintenance annotation) is active, and resumes cleanly
// once expired or removed (W17-P0-4).
package hubsync

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func TestHubsyncCycleHeldByFreezeConfigMapAndResumesOnExpiry(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	cs := newClientsetWithSecret()
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "node-ops",
			Name:      nodecoord.FreezeConfigMapName,
		},
		Data: map[string]string{
			"freeze":    "true",
			"expiresAt": now.Add(2 * time.Minute).Format(time.RFC3339),
			"reason":    "incident-halt",
		},
	}
	if _, err := cs.CoreV1().ConfigMaps("node-ops").Create(context.Background(), cm, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	dialer := newFakeDialer()
	cfg := testConfig(t, cs, dialer, []byte("fake-agent-binary-v1"))
	cfg.Clock = timex.NewCell(func() time.Time { return now })
	reg := prometheus.NewRegistry()
	s, err := New(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)

	// 1. Frozen -> zero SSH dials, zero pushes, freeze_held counter incremented.
	s.Cycle(context.Background())
	if n := len(dialer.conns); n != 0 {
		t.Fatalf("expected 0 SSH connections while frozen, got %d", n)
	}
	if got := promtestutil.ToFloat64(s.cycles.WithLabelValues("all", "freeze_held")); got != 1 {
		t.Fatalf("cycles{target=all,result=freeze_held} = %v, want 1", got)
	}

	// 2. Advance past expiresAt -> freeze auto-expires and hubsync converges targets.
	now = now.Add(3 * time.Minute)
	s.Cycle(context.Background())
	if len(dialer.conns) == 0 {
		t.Fatal("expected hubsync to dial and converge targets once freeze expired")
	}
}

func TestHubsyncCycleHeldByOptionalCoordMaintenanceAnnotation(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	cs := newClientsetWithSecret()
	dialer := newFakeDialer()
	cfg := testConfig(t, cs, dialer, []byte("fake-agent-binary-v1"))
	cfg.Clock = timex.NewCell(func() time.Time { return now })
	cfg.Coord = &nodecoord.Coord{
		Now: cfg.Clock.Now,
		GetAnnos: func(context.Context) (map[string]string, error) {
			return map[string]string{
				nodecond.AnnoClusterMaintenanceUntil: now.Add(10 * time.Minute).UTC().Format(time.RFC3339),
			}, nil
		},
	}

	reg := prometheus.NewRegistry()
	s, err := New(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)

	s.Cycle(context.Background())
	if len(dialer.conns) != 0 {
		t.Fatalf("expected 0 SSH connections while Coord maintenance held, got %d", len(dialer.conns))
	}
	if got := promtestutil.ToFloat64(s.cycles.WithLabelValues("all", "freeze_held")); got != 1 {
		t.Fatalf("cycles{target=all,result=freeze_held} = %v, want 1", got)
	}
}

func TestHubsyncHoldsViaCoordWhenFreezeConfigMapReturns403(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	cs := newClientsetWithSecret()
	cs.PrependReactor("get", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, nodecoord.FreezeConfigMapName, errors.New("rbac denied"))
	})
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: "hub-node",
			Annotations: map[string]string{
				nodecond.AnnoClusterMaintenanceUntil: now.Add(10 * time.Minute).UTC().Format(time.RFC3339),
			},
		},
	}
	if _, err := cs.CoreV1().Nodes().Create(context.Background(), node, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	dialer := newFakeDialer()
	base := testConfig(t, cs, dialer, []byte("fake-agent-binary-v1"))
	coord := nodecoord.NewKube("hub-node", cs)
	coord.Now = func() time.Time { return now }
	cfg := ConfigFromEnv(EnvDeps{
		Client:      cs,
		Identity:    "pod-a",
		LocalBinary: base.LocalBinary,
		Coord:       coord,
	})
	cfg.VarsDir = base.VarsDir
	cfg.NebulaCertsDir = base.NebulaCertsDir
	cfg.SSHKeyPath = base.SSHKeyPath
	cfg.Dialer = dialer
	cfg.CanaryMode = base.CanaryMode
	cfg.Clock = timex.NewCell(func() time.Time { return now })

	reg := prometheus.NewRegistry()
	s, err := New(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)

	s.Cycle(context.Background())
	if len(dialer.conns) != 0 {
		t.Fatalf("expected 0 SSH dials when ConfigMap returns 403 and Coord holds maintenance annotation, got %d", len(dialer.conns))
	}
	if got := promtestutil.ToFloat64(s.cycles.WithLabelValues("all", "freeze_held")); got != 1 {
		t.Fatalf("cycles{target=all,result=freeze_held} = %v, want 1", got)
	}
}
