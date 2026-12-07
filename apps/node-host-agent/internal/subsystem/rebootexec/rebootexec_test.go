// rebootexec_test.go — exhaustive unit tests for the P13 host-side reboot executor.
package rebootexec

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func strPtr(s string) *string { return &s }
func i32Ptr(v int32) *int32   { return &v }

func setupProcBootID(t *testing.T, bootID string) string {
	t.Helper()
	procDir := filepath.Join(t.TempDir(), "proc")
	dir := filepath.Join(procDir, "sys", "kernel", "random")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "boot_id"), []byte(bootID+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return procDir
}

func baseNode(name, nonce, bootID, lock string) *corev1.Node {
	annos := map[string]string{}
	if nonce != "" {
		annos[AnnoRebootRequestNonce] = nonce
	}
	if bootID != "" {
		annos[AnnoRebootRequestBootID] = bootID
	}
	if lock != "" {
		annos[AnnoRebootOrchestratorLock] = lock
	}
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Annotations: annos,
		},
	}
}

func baseLease(holder string, renew time.Time, durSec int32, nonce ...string) *coordinationv1.Lease {
	var annos map[string]string
	if len(nonce) > 0 && nonce[0] != "" {
		annos = map[string]string{
			AnnoRebootState: LeaseStateRebooting,
			AnnoRebootNonce: nonce[0],
		}
	}
	return &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   DefaultLeaseNamespace,
			Name:        DefaultLeaseName,
			Annotations: annos,
		},
		Spec: coordinationv1.LeaseSpec{
			HolderIdentity:       strPtr(holder),
			RenewTime:            &metav1.MicroTime{Time: renew},
			LeaseDurationSeconds: i32Ptr(durSec),
		},
	}
}

func captureLogger(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func newTestExecutor(t *testing.T, fc *k8sfake.Clientset, now time.Time, procRoot string) (*Executor, *[][]string, *timex.Cell) {
	t.Helper()
	clk := timex.NewCell(func() time.Time { return now })
	var calls [][]string
	runner := hostexec.New(hostexec.Config{
		HostRoot: "/host",
		RunCmd: func(_ context.Context, argv []string) (string, error) {
			calls = append(calls, argv)
			return "", nil
		},
	})
	cfg := Config{
		Base: subframe.Base{
			WatchdogStateDir: filepath.Join(t.TempDir(), "state"),
			ProcRoot:         procRoot,
			HostRoot:         t.TempDir(),
			HostExec:         runner,
			Clock:            clk,
		},
		Client:   fc,
		NodeName: "worker-1",
		Enabled:  true,
	}
	ex, err := New(cfg, prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return ex, &calls, clk
}

func TestConfigFromEnv(t *testing.T) {
	d := hostctx.Deps{NodeName: "worker-1", HostRoot: "/host"}
	cfg := ConfigFromEnv(EnvDeps{Deps: d, Client: k8sfake.NewClientset()})
	if cfg.Enabled || cfg.AllowCP || cfg.DryRun || cfg.Interval != defaultInterval {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	t.Setenv(envnames.EnvRebootExecEnabled, "true")
	t.Setenv(envnames.EnvRebootExecAllowCP, "true")
	t.Setenv(envnames.EnvRebootExecDryRun, "true")
	t.Setenv(envnames.EnvRebootExecInterval, "45s")

	cfg = ConfigFromEnv(EnvDeps{Deps: d, Client: k8sfake.NewClientset()})
	if !cfg.Enabled || !cfg.AllowCP || !cfg.DryRun || cfg.Interval != 45*time.Second {
		t.Fatalf("unexpected env overrides: %+v", cfg)
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Config{NodeName: "n"}, nil); err == nil {
		t.Fatal("expected error when Client is nil")
	}
	if _, err := New(Config{Client: k8sfake.NewClientset()}, nil); err == nil {
		t.Fatal("expected error when NodeName is empty")
	}
}

func TestRebootExecHappyPathAndDuplicateNonceReplay(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	procRoot := setupProcBootID(t, "boot-uuid-1")
	fc := k8sfake.NewClientset(
		baseNode("worker-1", "nonce-101", "boot-uuid-1", "worker-1"),
		baseLease("worker-1", now.Add(-10*time.Second), 60, "nonce-101"),
	)
	ex, calls, _ := newTestExecutor(t, fc, now, procRoot)

	if ex.Name() != "rebootexec" {
		t.Fatalf("Name() = %q, want rebootexec", ex.Name())
	}

	// First cycle: executes systemctl reboot through hostexec (nsenter wrapped).
	ex.Cycle(context.Background())
	if len(*calls) != 1 {
		t.Fatalf("reboot calls = %d, want 1 (%v)", len(*calls), *calls)
	}
	wantArgv := []string{"nsenter", "-t", "1", "-m", "-u", "-i", "-n", "-p", "--", "systemctl", "reboot"}
	if !reflect.DeepEqual((*calls)[0], wantArgv) {
		t.Fatalf("argv = %v, want %v", (*calls)[0], wantArgv)
	}

	// Second cycle on the same Executor: duplicate nonce replay is refused.
	ex.Cycle(context.Background())
	if len(*calls) != 1 {
		t.Fatalf("duplicate nonce executed again in same Executor: calls=%d", len(*calls))
	}

	// Fresh Executor sharing the same WatchdogStateDir: persisted nonce prevents replay.
	var freshCalls [][]string
	ex2, err := New(Config{
		Base: subframe.Base{
			WatchdogStateDir: ex.cfg.WatchdogStateDir,
			ProcRoot:         procRoot,
			HostRoot:         ex.cfg.HostRoot,
			Clock:            ex.cfg.Clock,
		},
		Client:   fc,
		NodeName: "worker-1",
		Enabled:  true,
		RebootFn: func(context.Context) error {
			freshCalls = append(freshCalls, []string{"reboot"})
			return nil
		},
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("New ex2: %v", err)
	}
	ex2.Cycle(context.Background())
	if len(freshCalls) != 0 {
		t.Fatalf("duplicate nonce executed after restart: calls=%d", len(freshCalls))
	}
}

func TestRebootExecLeaseHolderAndExpiryRefusals(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	procRoot := setupProcBootID(t, "boot-uuid-1")

	t.Run("holder mismatch", func(t *testing.T) {
		fc := k8sfake.NewClientset(
			baseNode("worker-1", "nonce-1", "boot-uuid-1", "true"),
			baseLease("worker-2", now.Add(-5*time.Second), 60),
		)
		ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
		ex.Cycle(context.Background())
		if len(*calls) != 0 {
			t.Fatalf("expected refusal on holder mismatch, got %v", *calls)
		}
	})

	t.Run("expired lease", func(t *testing.T) {
		fc := k8sfake.NewClientset(
			baseNode("worker-1", "nonce-1", "boot-uuid-1", "true"),
			baseLease("worker-1", now.Add(-61*time.Second), 60),
		)
		ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
		ex.Cycle(context.Background())
		if len(*calls) != 0 {
			t.Fatalf("expected refusal on expired lease, got %v", *calls)
		}
	})

	t.Run("missing timestamps or duration", func(t *testing.T) {
		lease := baseLease("worker-1", now, 60)
		lease.Spec.RenewTime = nil
		fc := k8sfake.NewClientset(
			baseNode("worker-1", "nonce-1", "boot-uuid-1", "true"),
			lease,
		)
		ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
		ex.Cycle(context.Background())
		if len(*calls) != 0 {
			t.Fatalf("expected refusal on untimestamped lease, got %v", *calls)
		}
	})
}

func TestRebootExecBootIDMismatchAndMissing(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	t.Run("boot_id mismatch after reboot", func(t *testing.T) {
		procRoot := setupProcBootID(t, "boot-uuid-new")
		fc := k8sfake.NewClientset(
			baseNode("worker-1", "nonce-1", "boot-uuid-old", "true"),
			baseLease("worker-1", now.Add(-5*time.Second), 60),
		)
		ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
		ex.Cycle(context.Background())
		if len(*calls) != 0 {
			t.Fatalf("expected refusal on boot_id mismatch, got %v", *calls)
		}
	})

	t.Run("empty local boot_id fails closed", func(t *testing.T) {
		fc := k8sfake.NewClientset(
			baseNode("worker-1", "nonce-1", "boot-uuid-1", "true"),
			baseLease("worker-1", now.Add(-5*time.Second), 60),
		)
		ex, calls, _ := newTestExecutor(t, fc, now, t.TempDir())
		ex.Cycle(context.Background())
		if len(*calls) != 0 {
			t.Fatalf("expected refusal when local boot_id unavailable, got %v", *calls)
		}
	})
}

func TestRebootExecControlPlaneGuard(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	procRoot := setupProcBootID(t, "boot-uuid-1")

	t.Run("refuses control-plane label by default", func(t *testing.T) {
		node := baseNode("worker-1", "nonce-cp-1", "boot-uuid-1", "true")
		node.Labels = map[string]string{"node-role.kubernetes.io/control-plane": ""}
		fc := k8sfake.NewClientset(node, baseLease("worker-1", now, 60))
		ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
		ex.Cycle(context.Background())
		if len(*calls) != 0 {
			t.Fatalf("expected CP refusal, got %v", *calls)
		}
	})

	t.Run("refuses k0scontroller unit host by default", func(t *testing.T) {
		node := baseNode("worker-1", "nonce-cp-2", "boot-uuid-1", "true")
		fc := k8sfake.NewClientset(node, baseLease("worker-1", now, 60))
		ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
		unitDir := filepath.Join(ex.cfg.HostRoot, "etc", "systemd", "system")
		if err := os.MkdirAll(unitDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(unitDir, "k0scontroller.service"), []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		ex.Cycle(context.Background())
		if len(*calls) != 0 {
			t.Fatalf("expected CP unit refusal, got %v", *calls)
		}
	})

	t.Run("AllowCP=true permits control-plane reboot", func(t *testing.T) {
		node := baseNode("worker-1", "nonce-cp-3", "boot-uuid-1", "true")
		node.Labels = map[string]string{"node-role.kubernetes.io/control-plane": ""}
		fc := k8sfake.NewClientset(node, baseLease("worker-1", now, 60, "nonce-cp-3"))
		ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
		ex.cfg.AllowCP = true
		ex.Cycle(context.Background())
		if len(*calls) != 1 {
			t.Fatalf("expected reboot with AllowCP=true, got %d calls", len(*calls))
		}
	})
}

func TestRebootExecMaintenanceHoldRefusal(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	procRoot := setupProcBootID(t, "boot-uuid-1")

	t.Run("cluster-maintenance-until annotation blocks reboot", func(t *testing.T) {
		node := baseNode("worker-1", "nonce-m1", "boot-uuid-1", "true")
		node.Annotations[nodecond.AnnoClusterMaintenanceUntil] = now.Add(10 * time.Minute).Format(time.RFC3339)
		fc := k8sfake.NewClientset(node, baseLease("worker-1", now, 60))
		ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
		ex.Cycle(context.Background())
		if len(*calls) != 0 {
			t.Fatalf("expected refusal during maintenance hold, got %v", *calls)
		}
	})

	t.Run("Coord HoldLocalAction error fails closed", func(t *testing.T) {
		node := baseNode("worker-1", "nonce-m2", "boot-uuid-1", "true")
		fc := k8sfake.NewClientset(node, baseLease("worker-1", now, 60))
		ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
		ex.cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return now },
			GetNode: func(context.Context) (map[string]string, []string, error) {
				return nil, nil, errors.New("api flap")
			},
		}
		ex.Cycle(context.Background())
		if len(*calls) != 0 {
			t.Fatalf("expected refusal when Coord fails closed, got %v", *calls)
		}
	})
}

func TestRebootExecDryRunAndIncompleteAndMissingOr403Lease(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	procRoot := setupProcBootID(t, "boot-uuid-1")

	t.Run("dry-run logs without rebooting or consuming nonce", func(t *testing.T) {
		logs := captureLogger(t)
		fc := k8sfake.NewClientset(
			baseNode("worker-1", "nonce-dry", "boot-uuid-1", "true"),
			baseLease("worker-1", now, 60, "nonce-dry"),
		)
		ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
		ex.cfg.DryRun = true
		ex.Cycle(context.Background())
		if len(*calls) != 0 {
			t.Fatalf("dry-run must not reboot, got %v", *calls)
		}
		if !strings.Contains(logs.String(), "[dry-run] would execute systemctl reboot") {
			t.Fatalf("dry-run log missing expected message:\n%s", logs.String())
		}
		if ex.store.HasRebootNonce("nonce-dry") {
			t.Fatal("dry-run must not persist nonce as executed")
		}
	})

	t.Run("missing Lease skips gracefully", func(t *testing.T) {
		fc := k8sfake.NewClientset(
			baseNode("worker-1", "nonce-nol", "boot-uuid-1", "true"),
		)
		ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
		ex.Cycle(context.Background())
		if len(*calls) != 0 {
			t.Fatalf("expected graceful skip on missing Lease, got %v", *calls)
		}
	})

	t.Run("403 Forbidden Lease skips gracefully", func(t *testing.T) {
		fc := k8sfake.NewClientset(
			baseNode("worker-1", "nonce-403", "boot-uuid-1", "true"),
		)
		fc.PrependReactor("get", "leases", func(_ k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"}, DefaultLeaseName, errors.New("rbac denied"))
		})
		ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
		ex.Cycle(context.Background())
		if len(*calls) != 0 {
			t.Fatalf("expected graceful skip on 403 Lease, got %v", *calls)
		}
	})

	t.Run("403 Forbidden Node skips gracefully", func(t *testing.T) {
		fc := k8sfake.NewClientset()
		fc.PrependReactor("get", "nodes", func(_ k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, &apierrors.StatusError{ErrStatus: metav1.Status{Status: metav1.StatusFailure, Code: http.StatusForbidden, Reason: metav1.StatusReasonForbidden}}
		})
		ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
		ex.Cycle(context.Background())
		if len(*calls) != 0 {
			t.Fatalf("expected graceful skip on 403 Node, got %v", *calls)
		}
	})

	t.Run("incomplete annotations refuse reboot", func(t *testing.T) {
		fc := k8sfake.NewClientset(
			baseNode("worker-1", "nonce-inc", "boot-uuid-1", ""),
			baseLease("worker-1", now, 60),
		)
		ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
		ex.Cycle(context.Background())
		if len(*calls) != 0 {
			t.Fatalf("expected refusal when lock annotation missing, got %v", *calls)
		}
	})

	t.Run("disabled Run idles cleanly until cancel", func(t *testing.T) {
		fc := k8sfake.NewClientset(
			baseNode("worker-1", "nonce-dis", "boot-uuid-1", "true"),
			baseLease("worker-1", now, 60),
		)
		ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
		ex.cfg.Enabled = false
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		ex.Run(ctx)
		if len(*calls) != 0 {
			t.Fatalf("disabled executor ran reboot: %v", *calls)
		}
	})

	t.Run("SUB-16: Lease without REBOOTING state or matching nonce is refused", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			annos map[string]string
		}{
			{"missing_annotations", nil},
			{"draining_state", map[string]string{AnnoRebootState: "DRAINING", AnnoRebootNonce: "nonce-sub16"}},
			{"stale_nonce", map[string]string{AnnoRebootState: LeaseStateRebooting, AnnoRebootNonce: "nonce-old"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				lease := baseLease("worker-1", now, 60)
				lease.Annotations = tc.annos
				fc := k8sfake.NewClientset(
					baseNode("worker-1", "nonce-sub16", "boot-uuid-1", "true"),
					lease,
				)
				ex, calls, _ := newTestExecutor(t, fc, now, procRoot)
				ex.Cycle(context.Background())
				if len(*calls) != 0 {
					t.Fatalf("expected refusal on %s, got %v", tc.name, *calls)
				}
			})
		}
	})
}
