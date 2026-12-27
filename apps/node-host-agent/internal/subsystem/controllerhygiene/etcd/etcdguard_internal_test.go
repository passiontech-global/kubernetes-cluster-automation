// etcdguard_internal_test.go — in-package coverage for the unexported
// premaint-snapshot dir scan: the timestamp sort (files without a
// parsable unix stamp sort last) and the malformed-glob bail-out.
// External tests can't reach the unexported helper.
package etcd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/etcdmaint"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

// The retention/verify code keys on premaintSnapshots order — the
// newest unix stamp must come first and a non-numeric stamp must
// never outrank a real one.
func TestPremaintSnapshotsNewestFirstJunkStampLast(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{
		"premaint-100.db", "premaint-200.db", "premaint-notanumber.db",
	} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("snap"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var names []string
	for _, p := range premaintSnapshots(dir) {
		names = append(names, filepath.Base(p))
	}
	want := []string{"premaint-200.db", "premaint-100.db", "premaint-notanumber.db"}
	if !slices.Equal(names, want) {
		t.Fatalf("premaintSnapshots=%v want %v — unparsable stamps must sort last",
			names, want)
	}
}

// A dir name whose trailing '[' never closes the glob character class
// makes filepath.Glob report ErrBadPattern — the scan must return nil
// instead of panicking or inventing candidates.
func TestPremaintSnapshotsBadGlobPattern(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "odd[")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := premaintSnapshots(dir); got != nil {
		t.Fatalf("premaintSnapshots=%v want nil on a malformed glob pattern", got)
	}
}

func TestMaybeRemoveDeadLearnerRespectsCorruptBlocked(t *testing.T) {
	called := false
	chk := &GuardCheck{
		d: &cdeps.Deps{
			Cfg: cdeps.Config{
				EtcdGuard: cdeps.EtcdGuardConfig{
					DeadLearnerRemoveEnabled: true,
				},
				EtcdctlFn: func(context.Context, ...string) ([]byte, error) {
					called = true
					return nil, nil
				},
			},
		},
	}
	chk.qt.corruptArmed = true
	chk.maybeRemoveDeadLearner(context.Background(), etcdStatusInfo{leader: 1})
	if called {
		t.Fatal("maybeRemoveDeadLearner must fail closed when corruptBlocked() is true")
	}
}

func TestPickHealthyFollowerForMoveLeaderFailsClosed(t *testing.T) {
	members := []etcdmaint.MemberInfo{
		{ID: 101, Name: "ctrl-1", ClientURLs: []string{"https://10.0.0.1:2379"}},
		{ID: 202, Name: "ctrl-2", ClientURLs: []string{"https://10.0.0.2:2379"}},
		{ID: 303, Name: "ctrl-3", ClientURLs: []string{"https://10.0.0.3:2379"}},
	}
	st := etcdStatusInfo{memberID: 101, leader: 101}

	t.Run("error_without_stdout_returns_zero", func(t *testing.T) {
		chk := &GuardCheck{d: &cdeps.Deps{Cfg: cdeps.Config{
			Seams: cdeps.Seams{Etcd: cdeps.Etcd{
				EtcdctlFn: func(context.Context, ...string) ([]byte, error) {
					return nil, errors.New("exit status 1")
				},
			}},
		}}}
		if got := chk.pickHealthyFollowerForMoveLeader(context.Background(), st, members); got != 0 {
			t.Fatalf("got=%d want 0 (fail-closed on health error)", got)
		}
	})

	t.Run("nonzero_exit_mixed_json_picks_only_healthy_peer", func(t *testing.T) {
		chk := &GuardCheck{d: &cdeps.Deps{Cfg: cdeps.Config{
			Seams: cdeps.Seams{Etcd: cdeps.Etcd{
				EtcdctlFn: func(context.Context, ...string) ([]byte, error) {
					return []byte(`[
						{"endpoint":"https://10.0.0.1:2379","health":true},
						{"endpoint":"https://10.0.0.2:2379","health":false,"error":"down"},
						{"endpoint":"https://10.0.0.3:2379","health":true}
					]`), errors.New("exit status 1")
				},
			}},
		}}}
		if got := chk.pickHealthyFollowerForMoveLeader(context.Background(), st, members); got != 303 {
			t.Fatalf("got=%d want 303 (healthy peer from non-zero stdout JSON)", got)
		}
	})

	t.Run("nonzero_exit_all_peers_unhealthy_returns_zero", func(t *testing.T) {
		chk := &GuardCheck{d: &cdeps.Deps{Cfg: cdeps.Config{
			Seams: cdeps.Seams{Etcd: cdeps.Etcd{
				EtcdctlFn: func(context.Context, ...string) ([]byte, error) {
					return []byte(`[
						{"endpoint":"https://10.0.0.1:2379","health":true},
						{"endpoint":"https://10.0.0.2:2379","health":false,"error":"down"},
						{"endpoint":"https://10.0.0.3:2379","health":false,"error":"down"}
					]`), errors.New("exit status 1")
				},
			}},
		}}}
		if got := chk.pickHealthyFollowerForMoveLeader(context.Background(), st, members); got != 0 {
			t.Fatalf("got=%d want 0 (all peers unhealthy)", got)
		}
	})
}
