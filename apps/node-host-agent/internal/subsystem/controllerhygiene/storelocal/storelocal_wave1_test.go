// storelocal_wave1_test.go — Wave 1 P1 #16 & P2 unit tests for kine_ttl
// (standalone kine.service + <2s fast-respawn guard), kinepool (url.Parse TLS
// DSN + --endpoint two-arg + pre-restart cooldown), and kine_seqhole_recover
// (distinct observe reason + EventsV1-only bounded pagination).
package storelocal_test

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestKineTTLStandaloneServiceHealAndFastRespawnGuard(t *testing.T) {
	t.Run("standalone_kine_service_ttl_dead_restarts_kine_service", func(t *testing.T) {
		e := fixture(t)
		e.MkProc(t, 3500, "kine", []string{"kine"}, 1000)
		testutil.WriteFile(t, filepath.Join(e.Proc, "3500", "cgroup"),
			"0::/system.slice/kine.service\n")
		var queriedKineUnit atomic.Bool
		origExec := e.H.Cfg.HostExecFn
		e.H.Cfg.HostExecFn = func(ctx context.Context, combined bool, budget time.Duration, name string, args ...string) (string, error) {
			if name == "journalctl" && strings.Contains(strings.Join(args, " "), "kine.service") {
				queriedKineUnit.Store(true)
				return "E TTL initial list failed: context deadline\n", nil
			}
			return origExec(ctx, combined, budget, name, args...)
		}

		e.H.Check(cdeps.CheckKineTTL).Run(context.Background())

		if !queriedKineUnit.Load() {
			t.Fatal("TTLCheck did not query kine.service journal for standalone kine.service")
		}
		if !e.HasState(cdeps.StateKineTTLDead) {
			t.Fatal("standalone kine.service TTL-dead did not latch StateKineTTLDead")
		}
		if e.RstN() != 1 || e.RstAt(0) != cdeps.KineServiceCgroupSubstr {
			t.Fatalf("expected restart of kine.service, got %v", e.Rst)
		}
	})

	t.Run("sub_2s_fast_respawned_pid_deferred_to_avoid_since_truncation_false_positive", func(t *testing.T) {
		e := fixture(t)
		// PID age = 1s (< 2s) — must NOT falsely attribute previous PID's TTL log.
		e.MkProc(t, 3600, "kine", []string{"kine"}, 1)
		e.Journal = "E TTL initial list failed\n"

		e.H.Check(cdeps.CheckKineTTL).Run(context.Background())

		if e.HasState(cdeps.StateKineTTLDead) {
			t.Fatal("fast-respawned <2s kine PID falsely latched StateKineTTLDead")
		}
		if len(e.Kills) != 0 {
			t.Fatalf("fast-respawned <2s kine PID killed: %v", e.Kills)
		}
	})
}

func TestKinePoolTLSDSNAndTwoArgEndpointPortParsing(t *testing.T) {
	cases := []struct {
		name     string
		cmdline  []string
		port     int
		wantConn float64
	}{
		{
			name:     "tls_query_params_port_5432",
			cmdline:  []string{"kine", "--endpoint=postgres://kine:secret@10.0.0.5:5432/kine?sslmode=verify-full&sslrootcert=/etc/kine/ca.crt"},
			port:     5432,
			wantConn: 1,
		},
		{
			name:     "two_arg_endpoint_port_5432",
			cmdline:  []string{"kine", "--endpoint", "postgres://kine:secret@10.0.0.5:5432/kine?sslmode=require"},
			port:     5432,
			wantConn: 1,
		},
		{
			name:     "pgbouncer_tls_port_6432",
			cmdline:  []string{"kine", "--endpoint=postgresql://kine@10.0.0.5:6432/kine?sslrootcert=/etc/kine/pki/ca.crt"},
			port:     6432,
			wantConn: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			e.MkProc(t, 4101, "kine", tc.cmdline, 500)
			e.MkSock(t, 4101, 5, "90001", tc.port)

			e.H.Check(cdeps.CheckKinePool).Run(context.Background())

			if got := promtest.ToFloat64(e.H.KineConns); got != tc.wantConn {
				t.Fatalf("KineConns=%v want %v for cmdline=%v", got, tc.wantConn, tc.cmdline)
			}
		})
	}
}

func TestKineSeqHoleObserveEventsDoNotBlindStormAndUsesEventsV1PaginationOnly(t *testing.T) {
	e, cs := setupSeqHoleFixture(t, "ctrl-1")
	e.H.Cfg.KineSeqHole.RecoverEnabled = true
	e.H.State.Enter(cdeps.StateCacheWedged, "gap=25000")

	var coreV1ListCount atomic.Int32
	var eventsV1ListCount atomic.Int32
	cs.PrependReactor("list", "events", func(action k8stesting.Action) (bool, runtime.Object, error) {
		listAction := action.(k8stesting.ListAction)
		if listAction.GetResource().Group == "" {
			coreV1ListCount.Add(1)
			return false, nil, nil
		}
		if listAction.GetNamespace() != "default" {
			return true, &eventsv1.EventList{}, nil
		}
		eventsV1ListCount.Add(1)
		cont := listAction.GetListRestrictions().Labels // unused; check raw action via page counter
		_ = cont
		if eventsV1ListCount.Load() == 1 {
			// Page 1: 15 stale events (> old Limit: 10) + Continue token!
			items := make([]eventsv1.Event, 0, 15)
			for i := range 15 {
				items = append(items, eventsv1.Event{
					ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("stale-%d", i), Namespace: "default"},
					EventTime:  metav1.NewMicroTime(e.Now.Add(-2 * time.Hour)),
					Reason:     "KineSequenceHoleBurnStorm",
					Type:       corev1.EventTypeWarning,
				})
			}
			return true, &eventsv1.EventList{
				ListMeta: metav1.ListMeta{Continue: "page-2"},
				Items:    items,
			}, nil
		}
		// Page 2: fresh storm event!
		return true, &eventsv1.EventList{
			Items: []eventsv1.Event{{
				ObjectMeta: metav1.ObjectMeta{Name: "fresh-storm", Namespace: "default"},
				EventTime:  metav1.NewMicroTime(e.Now.Add(-1 * time.Minute)),
				Reason:     "KineSequenceHoleBurnStorm",
				Type:       corev1.EventTypeWarning,
			}},
		}, nil
	})

	e.H.Check(cdeps.CheckKineTTL).Run(context.Background())

	if coreV1ListCount.Load() != 0 {
		t.Fatalf("unexpected CoreV1 Events LIST calls=%d, want 0 (EventsV1-only)", coreV1ListCount.Load())
	}
	if eventsV1ListCount.Load() < 2 {
		t.Fatalf("expected paginated EventsV1 LIST calls >= 2, got %d", eventsV1ListCount.Load())
	}
	if e.RstN() != 1 {
		t.Fatalf("expected k0scontroller restart after finding paginated fresh storm event, got %v", e.Rst)
	}
}
