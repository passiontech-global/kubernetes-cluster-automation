package nodereporter

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestSpotIMDSPollerPresenceGateAndNotice(t *testing.T) {
	t.Run("env_defaults_true_and_opt_out_false", func(t *testing.T) {
		cs := testutil.FakeKube()
		def := ConfigFromEnv(EnvDeps{Client: cs})
		if !def.SpotIMDSEnabled {
			t.Fatal("expected SpotIMDSEnabled to default true when env is unset")
		}

		t.Setenv(envnames.EnvSpotIMDSEnabled, "false")
		optOut := ConfigFromEnv(EnvDeps{Client: cs})
		if optOut.SpotIMDSEnabled {
			t.Fatal("expected SpotIMDSEnabled=false when NODE_HOST_AGENT_SPOT_IMDS_ENABLED=false")
		}
	})

	t.Run("disabled_opt_out_zero_http", func(t *testing.T) {
		t.Setenv(envnames.EnvSpotIMDSEnabled, "false")
		cfg := ConfigFromEnv(EnvDeps{})
		if cfg.SpotIMDSEnabled {
			t.Fatal("expected SpotIMDSEnabled=false when opted out via env")
		}
		e := fixture(t)
		var calls atomic.Int32
		e.r.cfg.SpotIMDSEnabled = cfg.SpotIMDSEnabled
		e.r.cfg.SpotIMDSProvider = "aws"
		e.r.cfg.spotIMDSFetchFn = func(context.Context, *http.Request) (int, []byte, error) {
			calls.Add(1)
			return 200, nil, nil
		}
		e.cycle()
		if calls.Load() != 0 {
			t.Fatalf("expected 0 IMDS calls when SpotIMDSEnabled=false, got %d", calls.Load())
		}
	})

	t.Run("bare_metal_dmi_never_calls_http_even_when_enabled", func(t *testing.T) {
		e := fixture(t)
		dmiDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dmiDir, "sys_vendor"), []byte("Supermicro\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		e.r.cfg.SpotIMDSEnabled = true
		e.r.cfg.SpotIMDSDMIDir = dmiDir
		e.r.cfg.spotIMDSFetchFn = func(context.Context, *http.Request) (int, []byte, error) {
			calls.Add(1)
			return 200, nil, nil
		}
		e.cycle()
		if calls.Load() != 0 {
			t.Fatalf("expected 0 IMDS calls on bare-metal DMI vendor, got %d", calls.Load())
		}
	})

	t.Run("aws_dmi_termination_notice_emits_event_gauge_and_coord", func(t *testing.T) {
		var actionBody atomic.Value
		actionBody.Store("")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/latest/api/token":
				if r.Method != http.MethodPut {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				_, _ = w.Write([]byte("imds-tok"))
			case "/latest/meta-data/spot/instance-action":
				if r.Header.Get("X-aws-ec2-metadata-token") != "imds-tok" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				b := actionBody.Load().(string)
				if b == "" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_, _ = w.Write([]byte(b))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		e := fixture(t)
		var metadataPatchCount atomic.Int32
		e.cs.PrependReactor("patch", "nodes", func(action k8stesting.Action) (bool, runtime.Object, error) {
			pa := action.(k8stesting.PatchAction)
			if pa.GetSubresource() != "status" {
				metadataPatchCount.Add(1)
			}
			return false, nil, nil
		})
		dmiDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dmiDir, "sys_vendor"), []byte("Amazon EC2\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		e.r.cfg.SpotIMDSEnabled = true
		e.r.cfg.SpotIMDSDMIDir = dmiDir
		e.r.cfg.SpotIMDSEndpoint = srv.URL

		// No termination notice (404): gauge 0, no SpotTerminationNotice event.
		e.cycle()
		if got := promtestutil.ToFloat64(e.r.spotTerminationGauge); got != 0 {
			t.Fatalf("spotTerminationGauge = %v, want 0", got)
		}

		// Termination notice arrives: gauge 1 + SpotTerminationNotice Event + nodes/status condition (no nodes metadata patch).
		actionBody.Store(`{"action":"terminate","time":"2026-12-01T16:05:00Z"}`)
		e.cycle()
		if got := promtestutil.ToFloat64(e.r.spotTerminationGauge); got != 1 {
			t.Fatalf("spotTerminationGauge = %v, want 1", got)
		}
		evts, err := e.cs.EventsV1().Events(defaultEventNamespace).List(context.Background(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		foundSpot := false
		for _, ev := range evts.Items {
			if ev.Reason == "SpotTerminationNotice" {
				foundSpot = true
			}
		}
		if !foundSpot {
			t.Fatal("expected SpotTerminationNotice Warning Event")
		}
		if got := metadataPatchCount.Load(); got != 0 {
			t.Fatalf("expected 0 nodes metadata patches (RBAC forbids nodes patch), got %d", got)
		}
		node := e.node(t)
		if _, hasAnno := node.Annotations[nodecond.AnnoClusterMaintenanceUntil]; hasAnno {
			t.Fatalf("agent must not patch metadata annotation %s, got %q",
				nodecond.AnnoClusterMaintenanceUntil, node.Annotations[nodecond.AnnoClusterMaintenanceUntil])
		}
		var spotCond *corev1.NodeCondition
		for i := range node.Status.Conditions {
			if node.Status.Conditions[i].Type == nodecond.SpotTerminationPending {
				spotCond = &node.Status.Conditions[i]
				break
			}
		}
		if spotCond == nil || spotCond.Status != corev1.ConditionTrue || spotCond.Reason != "SpotTerminationNotice" {
			t.Fatalf("expected %s=True (Reason=SpotTerminationNotice) on nodes/status, got %+v",
				nodecond.SpotTerminationPending, spotCond)
		}
	})

	t.Run("status_patch_error_logs_warn_and_retries_next_cycle", func(t *testing.T) {
		e := fixture(t)
		e.r.cfg.SpotIMDSEnabled = true
		e.r.cfg.SpotIMDSProvider = "gcp"
		e.r.cfg.spotIMDSFetchFn = func(_ context.Context, _ *http.Request) (int, []byte, error) {
			return http.StatusOK, []byte("TRUE\n"), nil
		}

		var rejectSpotPatch atomic.Bool
		rejectSpotPatch.Store(true)
		e.cs.PrependReactor("patch", "nodes", func(action k8stesting.Action) (bool, runtime.Object, error) {
			pa := action.(k8stesting.PatchAction)
			if pa.GetSubresource() != "status" {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, pa.GetName(), nil)
			}
			if rejectSpotPatch.Load() && bytes.Contains(pa.GetPatch(), []byte(nodecond.SpotTerminationPending)) {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "nodes", Group: ""}, pa.GetName(), nil)
			}
			return false, nil, nil
		})

		var logBuf bytes.Buffer
		prevLog := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
		t.Cleanup(func() { slog.SetDefault(prevLog) })

		e.cycle()
		if !strings.Contains(logBuf.String(), "spot termination status condition patch failed") {
			t.Fatalf("expected Warn log on spot status condition patch failure, got %q", logBuf.String())
		}
		if !e.r.spotCoordUntil.IsZero() {
			t.Fatalf("spotCoordUntil must remain zero after failed status patch, got %v", e.r.spotCoordUntil)
		}

		// Clear failure and ensure next cycle retries and sets the condition.
		rejectSpotPatch.Store(false)
		e.cycle()
		node := e.node(t)
		found := false
		for _, c := range node.Status.Conditions {
			if c.Type == nodecond.SpotTerminationPending && c.Status == corev1.ConditionTrue {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected %s=True after retry cycle", nodecond.SpotTerminationPending)
		}
	})

	t.Run("cancelled_preemption_clears_condition_and_is_idempotent", func(t *testing.T) {
		e := fixture(t)
		e.r.cfg.SpotIMDSEnabled = true
		e.r.cfg.SpotIMDSProvider = "gcp"
		var imminent atomic.Bool
		imminent.Store(true)
		e.r.cfg.spotIMDSFetchFn = func(_ context.Context, _ *http.Request) (int, []byte, error) {
			if imminent.Load() {
				return http.StatusOK, []byte("TRUE\n"), nil
			}
			return http.StatusOK, []byte("FALSE\n"), nil
		}

		var spotPatches atomic.Int32
		var nodeGets atomic.Int32
		var nodePatches atomic.Int32
		e.cs.PrependReactor("get", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
			nodeGets.Add(1)
			return false, nil, nil
		})
		e.cs.PrependReactor("patch", "nodes", func(action k8stesting.Action) (bool, runtime.Object, error) {
			nodePatches.Add(1)
			pa := action.(k8stesting.PatchAction)
			if pa.GetSubresource() == "status" && bytes.Contains(pa.GetPatch(), []byte(nodecond.SpotTerminationPending)) {
				spotPatches.Add(1)
			}
			return false, nil, nil
		})

		// Cycle 1: notice arrives -> True with LTT = T0.
		t0 := e.now
		e.cycle()
		if got := nodeGets.Load(); got != 1 {
			t.Fatalf("nodeGets after cycle 1 = %d, want 1 (folded into syncConditions)", got)
		}
		if got := nodePatches.Load(); got != 1 {
			t.Fatalf("nodePatches after cycle 1 = %d, want 1 (folded into syncConditions)", got)
		}
		c1 := e.cond(t, nodecond.SpotTerminationPending)
		if c1.Status != corev1.ConditionTrue || c1.Reason != "SpotTerminationNotice" {
			t.Fatalf("cycle 1 cond = %+v, want True/SpotTerminationNotice", c1)
		}
		if !c1.LastTransitionTime.Time.Equal(t0) {
			t.Fatalf("cycle 1 LTT = %v, want %v", c1.LastTransitionTime.Time, t0)
		}
		if got := spotPatches.Load(); got != 1 {
			t.Fatalf("spotPatches after cycle 1 = %d, want 1", got)
		}

		// Cycle 2: still imminent past refresh window -> True preserved, LTT stays T0.
		e.now = t0.Add(3 * time.Minute)
		e.cycle()
		c2 := e.cond(t, nodecond.SpotTerminationPending)
		if c2.Status != corev1.ConditionTrue || !c2.LastTransitionTime.Time.Equal(t0) {
			t.Fatalf("cycle 2 cond = %+v, want True with preserved LTT=%v", c2, t0)
		}
		if got := spotPatches.Load(); got != 2 {
			t.Fatalf("spotPatches after refresh cycle 2 = %d, want 2", got)
		}

		// Cycle 3: notice cancelled -> True -> False, reason NoSpotTerminationNotice, LTT updated to T3.
		imminent.Store(false)
		t3 := t0.Add(4 * time.Minute)
		e.now = t3
		e.cycle()
		c3 := e.cond(t, nodecond.SpotTerminationPending)
		if c3.Status != corev1.ConditionFalse || c3.Reason != "NoSpotTerminationNotice" {
			t.Fatalf("cycle 3 cond = %+v, want False/NoSpotTerminationNotice", c3)
		}
		if !c3.LastTransitionTime.Time.Equal(t3) {
			t.Fatalf("cycle 3 LTT = %v, want updated %v on True->False", c3.LastTransitionTime.Time, t3)
		}
		if got := spotPatches.Load(); got != 3 {
			t.Fatalf("spotPatches after clear cycle 3 = %d, want 3", got)
		}

		// Cycle 4 & 5: still not imminent -> idempotent (zero extra status patches).
		e.now = t3.Add(30 * time.Second)
		e.cycle()
		e.now = t3.Add(60 * time.Second)
		e.cycle()
		if got := spotPatches.Load(); got != 3 {
			t.Fatalf("spotPatches after idempotent cycles = %d, want 3 (no churn)", got)
		}
	})

	t.Run("preexisting_true_on_node_cleared_after_restart", func(t *testing.T) {
		node := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "n1"},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{
					Type:               nodecond.SpotTerminationPending,
					Status:             corev1.ConditionTrue,
					Reason:             "SpotTerminationNotice",
					LastTransitionTime: metav1.NewTime(time.Unix(1700000000, 0)),
				}},
			},
		}
		e := fixture(t, node)
		e.r.cfg.SpotIMDSEnabled = true
		e.r.cfg.SpotIMDSProvider = "gcp"
		e.r.cfg.spotIMDSFetchFn = func(_ context.Context, _ *http.Request) (int, []byte, error) {
			return http.StatusOK, []byte("FALSE\n"), nil
		}

		e.cycle()
		c := e.cond(t, nodecond.SpotTerminationPending)
		if c.Status != corev1.ConditionFalse || c.Reason != "NoSpotTerminationNotice" {
			t.Fatalf("expected pre-existing True to clear to False/NoSpotTerminationNotice, got %+v", c)
		}
	})

	t.Run("spot_http_client_no_proxy_and_no_redirect", func(t *testing.T) {
		tr, ok := spotHTTPClient.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("spotHTTPClient.Transport = %T want *http.Transport", spotHTTPClient.Transport)
		}
		if tr.Proxy != nil {
			t.Fatal("spotHTTPClient transport Proxy must be nil (never route IMDS via HTTP_PROXY)")
		}
		if spotHTTPClient.CheckRedirect == nil {
			t.Fatal("spotHTTPClient.CheckRedirect must be set to reject redirects")
		}
		if err := spotHTTPClient.CheckRedirect(&http.Request{}, nil); !errors.Is(err, http.ErrUseLastResponse) {
			t.Fatalf("CheckRedirect err = %v want ErrUseLastResponse", err)
		}
	})

	t.Run("asrock_ec246d4u_does_not_match_aws_and_uuid_ec2_does", func(t *testing.T) {
		bareMetal := t.TempDir()
		_ = os.WriteFile(filepath.Join(bareMetal, "sys_vendor"), []byte("ASRock\n"), 0o644)
		_ = os.WriteFile(filepath.Join(bareMetal, "product_name"), []byte("EC246D4U\n"), 0o644)
		_ = os.WriteFile(filepath.Join(bareMetal, "board_vendor"), []byte("ASRockRack\n"), 0o644)
		_ = os.WriteFile(filepath.Join(bareMetal, "product_uuid"), []byte("03000200-0400-0500-0006-000700080009\n"), 0o644)
		if got := detectCloudVendorFromDMI(bareMetal); got != "" {
			t.Fatalf("ASRock EC246D4U falsely matched %q, want empty", got)
		}

		awsUUID := t.TempDir()
		_ = os.WriteFile(filepath.Join(awsUUID, "product_uuid"), []byte("EC212345-6789-ABCD-EF01-23456789ABCD\n"), 0o644)
		if got := detectCloudVendorFromDMI(awsUUID); got != "aws" {
			t.Fatalf("EC2 product_uuid matched %q, want aws", got)
		}
	})

	t.Run("azure_scheduled_events_filters_to_local_vm_resource", func(t *testing.T) {
		e := fixture(t)
		e.r.cfg.SpotIMDSEnabled = true
		e.r.cfg.SpotIMDSProvider = "azure"
		var eventsJSON atomic.Value
		eventsJSON.Store(`{"Events":[{"EventType":"Preempt","NotBefore":"2026-12-20T12:00:00Z","Resources":["peer-vm-other"]}]}`)
		e.r.cfg.spotIMDSFetchFn = func(_ context.Context, req *http.Request) (int, []byte, error) {
			switch {
			case strings.Contains(req.URL.Path, "/metadata/instance/compute/name"):
				return http.StatusOK, []byte("local-vm-1\n"), nil
			case strings.Contains(req.URL.Path, "/metadata/scheduledevents"):
				return http.StatusOK, []byte(eventsJSON.Load().(string)), nil
			default:
				return http.StatusNotFound, nil, nil
			}
		}

		// Peer VM event must NOT mark local node as Spot-preempting.
		e.cycle()
		if e.r.spotImminent {
			t.Fatal("peer VM Azure Scheduled Event falsely marked local node imminent")
		}

		// Local VM event MUST trigger SpotTerminationPending.
		eventsJSON.Store(`{"Events":[{"EventType":"Preempt","NotBefore":"2026-12-20T12:00:00Z","Resources":["peer-vm-other","local-vm-1"]}]}`)
		e.cycle()
		if !e.r.spotImminent {
			t.Fatal("local VM Azure Scheduled Event did not mark local node imminent")
		}
	})
}
