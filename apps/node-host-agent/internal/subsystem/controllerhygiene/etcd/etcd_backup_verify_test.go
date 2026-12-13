package etcd_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/etcd"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

const realisticEtcdSnapshotStatusJSON = `{"hash":1394609172,"revision":42815,"totalKey":1240,"totalSize":2097152}`

func TestVerifyScheduledBackups(t *testing.T) {
	t.Run("healthy_backup_with_offnode_marker_and_hourly_throttle", func(t *testing.T) {
		e := fixture(t)
		cs := fake.NewClientset()
		e.H.Cfg.KubeClient = cs
		e.H.Cfg.NodeName = "ctl-01"
		snapDir := t.TempDir()
		e.H.Cfg.EtcdSnapshotDir = snapDir

		marker := filepath.Join(snapDir, ".offnode-synced")
		testutil.WriteFile(t, marker, "synced\n")
		e.H.Cfg.EtcdGuard.BackupOffNodeMarker = marker

		// Ignored files must not shadow or masquerade as scheduled backups.
		testutil.WriteFile(t, filepath.Join(snapDir, "premaint-9999999999.db"), "premaint")
		testutil.WriteFile(t, filepath.Join(snapDir, "quorum-forensic-9999999999.db"), "forensic")
		testutil.WriteFile(t, filepath.Join(snapDir, "etcd-new.db.tmp"), "tmp")

		snap := filepath.Join(snapDir, "etcd-snapshot-2026-12-13.db")
		testutil.WriteFile(t, snap, "valid-bolt-snapshot-bytes")
		mtime := e.Now.Add(-4 * time.Hour)
		if err := os.Chtimes(snap, mtime, mtime); err != nil {
			t.Fatal(err)
		}

		var statusCalls [][]string
		e.H.Cfg.EtcdctlFn = func(_ context.Context, args ...string) ([]byte, error) {
			statusCalls = append(statusCalls, append([]string{}, args...))
			return []byte(realisticEtcdSnapshotStatusJSON), nil
		}

		c := cdepstest.Check[*etcd.GuardCheck](e.H, cdeps.CheckEtcd)
		c.VerifyScheduledBackups(context.Background())

		if len(statusCalls) != 1 {
			t.Fatalf("statusCalls=%d want 1 (%v)", len(statusCalls), statusCalls)
		}
		gotArgs := strings.Join(statusCalls[0], " ")
		if !strings.Contains(gotArgs, "snapshot status "+snap+" --write-out=json") {
			t.Fatalf("unexpected etcdctl args: %q", gotArgs)
		}
		if got := promtest.ToFloat64(e.H.Deps.EtcdBackupValid); got != 1 {
			t.Fatalf("EtcdBackupValid=%v want 1", got)
		}
		if got := promtest.ToFloat64(e.H.Deps.EtcdBackupAgeSeconds); got < 14300 || got > 14500 {
			t.Fatalf("EtcdBackupAgeSeconds=%v want ~14400", got)
		}

		// Second call 10 minutes later is throttled by the 1h cadence.
		e.Now = e.Now.Add(10 * time.Minute)
		c.VerifyScheduledBackups(context.Background())
		if len(statusCalls) != 1 {
			t.Fatalf("expected hourly throttle inside 1h, got %d calls", len(statusCalls))
		}

		// Past 1h -> runs again cleanly.
		e.Now = e.Now.Add(55 * time.Minute)
		c.VerifyScheduledBackups(context.Background())
		if len(statusCalls) != 2 {
			t.Fatalf("expected second check past 1h, got %d calls", len(statusCalls))
		}

		evs, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(evs.Items) != 0 {
			t.Fatalf("unexpected Warning events on valid backup: %+v", evs.Items)
		}
	})

	t.Run("stale_empty_corrupt_and_marker_failures_emit_warning_events", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			setup      func(t *testing.T, e *env, snapDir string)
			wantReason string
			wantAgeMin float64
		}{
			{
				name: "missing_snapshot",
				setup: func(_ *testing.T, _ *env, _ string) {
				},
				wantReason: "EtcdBackupMissing",
			},
			{
				name: "stale_over_26h",
				setup: func(t *testing.T, e *env, snapDir string) {
					snap := filepath.Join(snapDir, "etcd-old.db")
					testutil.WriteFile(t, snap, "old-bytes")
					old := e.Now.Add(-27 * time.Hour)
					_ = os.Chtimes(snap, old, old)
				},
				wantReason: "EtcdBackupStale",
				wantAgeMin: 26 * 3600,
			},
			{
				name: "zero_byte_snapshot",
				setup: func(t *testing.T, e *env, snapDir string) {
					snap := filepath.Join(snapDir, "etcd-empty.db")
					testutil.WriteFile(t, snap, "")
				},
				wantReason: "EtcdBackupInvalid",
			},
			{
				name: "missing_offnode_marker",
				setup: func(t *testing.T, e *env, snapDir string) {
					snap := filepath.Join(snapDir, "etcd-fresh.db")
					testutil.WriteFile(t, snap, "fresh-bytes")
					e.H.Cfg.EtcdGuard.BackupOffNodeMarker = filepath.Join(snapDir, ".missing-marker")
				},
				wantReason: "EtcdBackupInvalid",
			},
			{
				name: "corrupt_snapshot_status_json",
				setup: func(t *testing.T, e *env, snapDir string) {
					snap := filepath.Join(snapDir, "etcd-corrupt.db")
					testutil.WriteFile(t, snap, "bad-bytes")
					e.H.Cfg.EtcdctlFn = func(_ context.Context, _ ...string) ([]byte, error) {
						return []byte(`{"hash":0,"revision":0,"totalKey":0,"totalSize":0}`), nil
					}
				},
				wantReason: "EtcdBackupInvalid",
			},
			{
				name: "etcdctl_snapshot_status_error",
				setup: func(t *testing.T, e *env, snapDir string) {
					snap := filepath.Join(snapDir, "etcd-err.db")
					testutil.WriteFile(t, snap, "bad-bytes")
					e.H.Cfg.EtcdctlFn = func(_ context.Context, _ ...string) ([]byte, error) {
						return nil, errors.New("bbolt: invalid page")
					}
				},
				wantReason: "EtcdBackupInvalid",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := fixture(t)
				cs := fake.NewClientset()
				e.H.Cfg.KubeClient = cs
				e.H.Cfg.NodeName = "ctl-01"
				snapDir := t.TempDir()
				e.H.Cfg.EtcdSnapshotDir = snapDir
				tc.setup(t, e, snapDir)

				c := cdepstest.Check[*etcd.GuardCheck](e.H, cdeps.CheckEtcd)
				c.VerifyScheduledBackups(context.Background())

				if got := promtest.ToFloat64(e.H.Deps.EtcdBackupValid); got != 0 {
					t.Fatalf("EtcdBackupValid=%v want 0", got)
				}
				if tc.wantAgeMin > 0 {
					if got := promtest.ToFloat64(e.H.Deps.EtcdBackupAgeSeconds); got < tc.wantAgeMin {
						t.Fatalf("EtcdBackupAgeSeconds=%v want >= %v", got, tc.wantAgeMin)
					}
				}
				evs, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if len(evs.Items) != 1 || evs.Items[0].Type != corev1.EventTypeWarning || evs.Items[0].Reason != tc.wantReason {
					t.Fatalf("events=%+v want Warning reason=%s", evs.Items, tc.wantReason)
				}
			})
		}
	})

	t.Run("kine_host_without_etcdctl_never_runs_backup_verify", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.K0sDir = t.TempDir() // no bin/etcdctl or pki/etcd/ca.crt
		snapDir := t.TempDir()
		e.H.Cfg.EtcdSnapshotDir = snapDir
		testutil.WriteFile(t, filepath.Join(snapDir, "stale.db"), "data")

		called := false
		e.H.Cfg.EtcdctlFn = func(_ context.Context, _ ...string) ([]byte, error) {
			called = true
			return []byte(realisticEtcdSnapshotStatusJSON), nil
		}

		cdepstest.Check[*etcd.GuardCheck](e.H, cdeps.CheckEtcd).Run(context.Background())
		if called {
			t.Fatal("non-embedded-etcd host must never invoke etcdctl")
		}
	})

	t.Run("runs_during_etcd_status_error_corrupt_and_nospace_paths", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			ctl  func(argsLine string) ([]byte, error)
		}{
			{
				name: "endpoint_status_error",
				ctl: func(argsLine string) ([]byte, error) {
					if strings.Contains(argsLine, "endpoint status") {
						return nil, errors.New("etcd unreachable")
					}
					return []byte(realisticEtcdSnapshotStatusJSON), nil
				},
			},
			{
				name: "corrupt_alarm_active",
				ctl: func(argsLine string) ([]byte, error) {
					switch {
					case strings.Contains(argsLine, "endpoint status"):
						return []byte(etcdStatusJSON(100<<20, 90<<20)), nil
					case strings.Contains(argsLine, "alarm list"):
						return []byte("memberID:1 alarm:CORRUPT\n"), nil
					default:
						return []byte(realisticEtcdSnapshotStatusJSON), nil
					}
				},
			},
			{
				name: "nospace_alarm_active",
				ctl: func(argsLine string) ([]byte, error) {
					switch {
					case strings.Contains(argsLine, "endpoint status"):
						return []byte(etcdStatusJSON(100<<20, 90<<20)), nil
					case strings.Contains(argsLine, "alarm list"):
						return []byte("memberID:1 alarm:NOSPACE\n"), nil
					default:
						return []byte(realisticEtcdSnapshotStatusJSON), nil
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := fixture(t)
				e.H.Cfg.K0sDir = e.MkEtcdHost(t)
				e.H.Cfg.EtcdBackupDir = t.TempDir()
				snapDir := t.TempDir()
				e.H.Cfg.EtcdSnapshotDir = snapDir
				snap := filepath.Join(snapDir, "etcd-snapshot-ok.db")
				testutil.WriteFile(t, snap, "valid-snapshot")
				mtime := e.Now.Add(-2 * time.Hour)
				if err := os.Chtimes(snap, mtime, mtime); err != nil {
					t.Fatal(err)
				}

				snapStatusSeen := false
				e.H.Cfg.EtcdctlFn = func(_ context.Context, args ...string) ([]byte, error) {
					line := strings.Join(args, " ")
					if strings.Contains(line, "snapshot status") {
						snapStatusSeen = true
						return []byte(realisticEtcdSnapshotStatusJSON), nil
					}
					return tc.ctl(line)
				}

				cdepstest.Check[*etcd.GuardCheck](e.H, cdeps.CheckEtcd).Run(context.Background())
				if !snapStatusSeen {
					t.Fatalf("VerifyScheduledBackups did not run on %s path", tc.name)
				}
				if got := promtest.ToFloat64(e.H.Deps.EtcdBackupValid); got != 1 {
					t.Fatalf("EtcdBackupValid=%v want 1 on %s", got, tc.name)
				}
			})
		}
	})
}
