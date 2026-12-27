// round2_fixes_test.go — Round 2 regression tests for controllerhygiene/etcd:
//   - Item 7: maybeFragDefrag blocks leader+learner (healthyFollowerID==0)
//     before leader deferral, Lease acquisition, or pre-maintenance snapshot.
//   - Item 8: stale premaint-*.db.tmp and quorum-forensic-*.db.tmp partials
//     are swept BEFORE StatFSFn headroom checks.
package etcd_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/etcd"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestMaybeFragDefragBlocksLeaderWithOnlyLearnerNoLeaseOrSnapshot(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	e.H.Cfg.EtcdGuard.DefragMinSizeMiB = 512
	e.H.Cfg.EtcdGuard.DefragFragRatio = 0.50
	e.H.Cfg.EtcdBackupDir = t.TempDir()
	e.H.Cfg.NodeName = "ctl-leader"

	cs := fake.NewClientset()
	e.H.Cfg.KubeClientFn = func() (kubernetes.Interface, error) { return cs, nil }

	var snapCalls atomic.Int32
	e.H.Cfg.EtcdctlFn = func(_ context.Context, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.HasPrefix(joined, "endpoint status"):
			// Leader dbSize=1GiB, dbSizeInUse=200MiB (80% frag), memberID=1, leader=1.
			if strings.Contains(joined, "--cluster") {
				return []byte(`[
					{"Endpoint":"https://10.0.0.1:2379","Status":{"header":{"member_id":1,"revision":100},"dbSize":1073741824,"dbSizeInUse":209715200,"leader":1,"raftIndex":100,"raftAppliedIndex":100}},
					{"Endpoint":"https://10.0.0.2:2379","Status":{"header":{"member_id":2,"revision":100},"dbSize":1073741824,"dbSizeInUse":209715200,"leader":1,"raftIndex":100,"raftAppliedIndex":100,"isLearner":true}}
				]`), nil
			}
			return []byte(`[{"Endpoint":"https://127.0.0.1:2379","Status":{"header":{"member_id":1,"revision":100},"dbSize":1073741824,"dbSizeInUse":209715200,"leader":1,"raftIndex":100,"raftAppliedIndex":100}}]`), nil
		case strings.HasPrefix(joined, "endpoint health"):
			return []byte(`[
				{"endpoint":"https://10.0.0.1:2379","health":true,"took":"1ms"},
				{"endpoint":"https://10.0.0.2:2379","health":true,"took":"1ms"}
			]`), nil
		case strings.HasPrefix(joined, "alarm list"):
			return []byte(`{}`), nil
		case strings.HasPrefix(joined, "member list"):
			return []byte(`{"members":[
				{"ID":1,"name":"ctl-leader","clientURLs":["https://10.0.0.1:2379"],"peerURLs":["https://10.0.0.1:2380"]},
				{"ID":2,"name":"ctl-learner","clientURLs":["https://10.0.0.2:2379"],"peerURLs":["https://10.0.0.2:2380"],"isLearner":true}
			]}`), nil
		case strings.HasPrefix(joined, "snapshot save"):
			snapCalls.Add(1)
			return nil, nil
		default:
			return nil, nil
		}
	}

	chk := cdepstest.Check[*etcd.GuardCheck](e.H, cdeps.CheckEtcd)
	for range 4 {
		chk.Run(context.Background())
	}

	if snapCalls.Load() != 0 {
		t.Fatalf("expected 0 snapshot saves on leader+learner cluster, got %d", snapCalls.Load())
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "ha_unhealthy")); got < 4 {
		t.Fatalf("ha_unhealthy cycles = %v, want >= 4", got)
	}
	if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckEtcd, "leader_defer")); got != 0 {
		t.Fatalf("leader_defer cycles = %v, want 0 (must block before deferring)", got)
	}
	for _, a := range cs.Actions() {
		if a.GetResource().Resource == "leases" {
			t.Fatalf("unexpected K8s Lease action on leader+learner cluster: %+v", a)
		}
	}
	if !strings.Contains(e.LogLines(), "no healthy follower available for move-leader") {
		t.Fatalf("expected no-healthy-follower guard log, got:\n%s", e.LogLines())
	}
}

func TestEtcdSnapshotsSweepStaleTmpsBeforeStatFS(t *testing.T) {
	t.Run("premaint_sweeps_stale_tmp_before_statfs", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.K0sDir = e.MkEtcdHost(t)
		backupDir := t.TempDir()
		e.H.Cfg.EtcdBackupDir = backupDir
		e.H.Cfg.EtcdGuard.DefragMinSizeMiB = 512
		e.H.Cfg.EtcdGuard.DefragFragRatio = 0.50

		staleTmp := filepath.Join(backupDir, "premaint-12345.db.tmp")
		testutil.WriteFile(t, staleTmp, "orphaned-partial")

		statfsSawTmp := true
		e.H.Cfg.StatFSFn = func(dir string) (int64, int64, error) {
			_, err := os.Stat(staleTmp)
			statfsSawTmp = !os.IsNotExist(err)
			return 0, 10 << 30, nil // return 0 free so check stops cleanly right after StatFSFn
		}
		e.H.Cfg.EtcdctlFn = func(_ context.Context, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case strings.HasPrefix(joined, "endpoint status"):
				return []byte(`[{"Endpoint":"https://127.0.0.1:2379","Status":{"header":{"member_id":1,"revision":100},"dbSize":1073741824,"dbSizeInUse":209715200,"leader":1}}]`), nil
			case strings.HasPrefix(joined, "endpoint health"):
				return []byte(`[
				{"endpoint":"https://10.0.0.1:2379","health":true,"took":"1ms"},
				{"endpoint":"https://10.0.0.2:2379","health":true,"took":"1ms"}
			]`), nil
			case strings.HasPrefix(joined, "alarm list"):
				return []byte(`{}`), nil
			case strings.HasPrefix(joined, "member list"):
				return []byte(`{"members":[{"ID":1,"name":"solo","clientURLs":["https://10.0.0.1:2379"],"peerURLs":["https://10.0.0.1:2380"]}]}`), nil
			default:
				return nil, nil
			}
		}

		cdepstest.Check[*etcd.GuardCheck](e.H, cdeps.CheckEtcd).Run(context.Background())
		if statfsSawTmp {
			t.Fatal("stale premaint-*.db.tmp was NOT swept before StatFSFn headroom check")
		}
	})

	t.Run("quorum_forensics_sweeps_stale_tmp_before_statfs", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.K0sDir = e.MkEtcdHost(t)
		backupDir := t.TempDir()
		e.H.Cfg.EtcdBackupDir = backupDir

		staleTmp := filepath.Join(backupDir, "quorum-forensic-12345.db.tmp")
		testutil.WriteFile(t, staleTmp, "orphaned-forensic-partial")

		statfsSawTmp := true
		e.H.Cfg.StatFSFn = func(string) (int64, int64, error) {
			_, err := os.Stat(staleTmp)
			statfsSawTmp = !os.IsNotExist(err)
			return 0, 10 << 30, nil
		}
		// leader == 0 triggers quorum-loss forensics path.
		e.H.Cfg.EtcdctlFn = func(_ context.Context, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case strings.HasPrefix(joined, "endpoint status"):
				return []byte(`[{"Endpoint":"https://127.0.0.1:2379","Status":{"header":{"member_id":1,"revision":100},"dbSize":1048576,"dbSizeInUse":524288,"leader":0}}]`), nil
			case strings.HasPrefix(joined, "endpoint health"):
				return []byte(`[
				{"endpoint":"https://10.0.0.1:2379","health":true,"took":"1ms"},
				{"endpoint":"https://10.0.0.2:2379","health":true,"took":"1ms"}
			]`), nil
			case strings.HasPrefix(joined, "alarm list"):
				return []byte(`{}`), nil
			case strings.HasPrefix(joined, "member list"):
				return []byte(`{"members":[{"ID":1,"name":"n1","clientURLs":["https://10.0.0.1:2379"],"peerURLs":["https://10.0.0.1:2380"]}]}`), nil
			default:
				return nil, nil
			}
		}

		cdepstest.Check[*etcd.GuardCheck](e.H, cdeps.CheckEtcd).Run(context.Background())
		if statfsSawTmp {
			t.Fatal("stale quorum-forensic-*.db.tmp was NOT swept before StatFSFn headroom check")
		}
	})
}
