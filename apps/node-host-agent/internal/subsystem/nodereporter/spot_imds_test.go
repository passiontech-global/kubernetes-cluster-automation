package nodereporter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestSpotIMDSPollerPresenceGateAndNotice(t *testing.T) {
	t.Run("disabled_by_default_zero_http", func(t *testing.T) {
		e := fixture(t)
		var calls atomic.Int32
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

		// Termination notice arrives: gauge 1 + SpotTerminationNotice Event + maintenance anno.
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
		node := e.node(t)
		ts, ok := nodecond.ParseAnnoTime(node.Annotations[nodecond.AnnoClusterMaintenanceUntil])
		if !ok || ts.Sub(e.now) < 4*time.Minute {
			t.Fatalf("expected AnnoClusterMaintenanceUntil +5m, got %q (ok=%v)", node.Annotations[nodecond.AnnoClusterMaintenanceUntil], ok)
		}
	})
}
