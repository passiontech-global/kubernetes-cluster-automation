// round2_fixes_test.go — Round 2 regression tests for workerhygiene/ctr:
//   - Item 1: ExtractSnapshotBackingPathsFromCLI parses `mount -t bind <src> <dst>`,
//     and DetachedSnapshotGCCheck fails closed when backingPaths is empty or bind-mounted.
//   - Item 2: reconcileShimMountWedges refuses SIGKILL when stale RV=0 podLive
//     omits a pod that is live in quorumLiveUIDs or t.Live.
//   - Item 22: RuntimeClassCheck aborts without stamping lastAudit or zeroing
//     gauge on node GET error (when NodeSelector is present) or !foundConfig.
package ctr_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/ctr"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestSnapshotGCBindMountCLIAndEmptyBackingPathsFailClosed(t *testing.T) {
	// Pure CLI bind mount parser test.
	got := wdeps.ExtractSnapshotBackingPathsFromCLI(
		"mount -t bind /var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/fs /dev/null -o rw,rbind\n",
	)
	want := []string{"/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/fs"}
	if !slices.Equal(got, want) {
		t.Fatalf("ExtractSnapshotBackingPathsFromCLI(bind) = %v, want %v", got, want)
	}
	if empty := wdeps.ExtractSnapshotBackingPathsFromCLI("mount -t bind /dev/null /mnt -o rw\n"); len(empty) != 0 {
		t.Fatalf("expected /dev/null bind src ignored, got %v", empty)
	}

	for _, tc := range []struct {
		name      string
		mountsOut string
		mountinfo string
	}{
		{
			name:      "bind_mounted_active_snapshot_protected_under_cli_fallback",
			mountsOut: "mount -t bind /var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/77/fs /dev/null -o rw,rbind\n",
			mountinfo: "36 1 8:1 /var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/77/fs /run/k0s/containerd/rootfs rw - ext4 /dev/sda1 rw\n",
		},
		{
			name:      "empty_backing_paths_fails_closed",
			mountsOut: "\n",
			mountinfo: "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			e.H.Cfg.Ctr.DetachedSnapshotGCEnabled = true
			e.H.Cfg.Ctr.DetachedSnapshotGCMinAge = time.Hour
			e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
			testutil.WriteFile(t, e.H.Cfg.MountinfoFile, tc.mountinfo)

			snapKey := strings.Repeat("b", 64)
			var removed []string
			e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, argv ...string) (string, error) {
				line := strings.Join(argv, " ")
				switch {
				case strings.Contains(line, "snapshots ls"):
					return fmt.Sprintf("KEY PARENT KIND\n%s - Active\n", snapKey), nil
				case strings.Contains(line, "containers ls"):
					return "CONTAINER IMAGE RUNTIME\n", nil
				case strings.Contains(line, "snapshots mounts"):
					return tc.mountsOut, nil
				default:
					return "", nil
				}
			}
			e.H.Cfg.Seams.Ctr.Exec = func(_ context.Context, argv ...string) error {
				removed = append(removed, argv[len(argv)-1])
				return nil
			}

			chk := wdepstest.Check[*ctr.DetachedSnapshotGCCheck](e.H, wdeps.CheckCtrDetachedSnapshotGC)
			ce := &wdeps.CycleEnv{
				WorkerActive: true,
				APIOK:        true,
				TasksOnce:    func() (map[string][]wdeps.CtrTask, bool) { return map[string][]wdeps.CtrTask{}, true },
			}
			chk.Run(context.Background(), ce)
			e.Now = e.Now.Add(65 * time.Minute)
			chk.Run(context.Background(), ce)

			if len(removed) != 0 {
				t.Fatalf("%s: snapshot must NOT be removed, removed=%v", tc.name, removed)
			}
		})
	}
}

func TestShimMountWedgeRefusesSIGKILLWhenQuorumOrTaskLiveDespiteStalePodLive(t *testing.T) {
	liveUID := "newly-scheduled-live-uid"
	deadUID := "dead-pod-uid"
	shimID := strings.Repeat("c", 64)

	// Quorum API returns liveUID as a real running pod on node-a, even though
	// stale RV=0 CycleEnv.Pods omits liveUID!
	livePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "fresh-pod",
			Namespace: "default",
			UID:       types.UID(liveUID),
		},
		Spec: corev1.PodSpec{NodeName: "node-a"},
	}

	e := fixture(t, livePod)
	e.H.Cfg.ConsecNeeded = 1
	e.H.Cfg.NodeName = "node-a"
	// Leaving e.SDReply["umount"] unset makes umount fail, exercising the
	// fallback SIGKILL path where belongsToLivePod must refuse to kill.

	deadMount := filepath.Join(e.KubepodsDir, deadUID, "volumes", "kubernetes.io~empty-dir", "cache")
	writeMountinfo(t, e, []string{miLine(deadMount)})
	setupPinningProc(t, e, 42001, "containerd-shim", "S",
		"0::/system.slice/k0sworker.service\n",
		"Uid:\t0\t0\t0\t0\n",
		deadMount, miLine(deadMount))
	writeManagedShimCmdline(t, e, 42001, shimID, "")

	// Stale RV=0 e.Pods is EMPTY (podLive[liveUID] == false), but task tMap[shimID]
	// belongs to liveUID (present in quorumLiveUIDs AND t.Live == true).
	e.H.Check(wdeps.CheckMountinfo).Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         nil,
		TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
			return map[string][]wdeps.CtrTask{
				liveUID: {{ID: shimID, UID: liveUID, PID: 42001, Live: true}},
			}, true
		},
	})

	if len(e.Kills) != 0 {
		t.Fatalf("SIGKILL sent to live newly-scheduled pod's shim %v despite quorum/t.Live!", e.Kills)
	}
}

func TestCtrRuntimeClassNodeGetErrorDoesNotStampLastAuditOrClearGauge(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "node-a",
			Labels: map[string]string{"runtime": "kata"},
		},
	}
	rcKata := &nodev1.RuntimeClass{
		ObjectMeta: metav1.ObjectMeta{Name: "kata"},
		Handler:    "kata",
		Scheduling: &nodev1.Scheduling{NodeSelector: map[string]string{"runtime": "kata"}},
	}

	e := fixture(t, node, rcKata)
	cfgPath := filepath.Join(t.TempDir(), "containerd.toml")
	testutil.WriteFile(t, cfgPath, "version = 3\n[plugins.\"io.containerd.cri.v1.runtime\".containerd.runtimes.runc]\n")
	e.H.Cfg.Ctr.ConfigPath = cfgPath

	chk := e.H.Check(wdeps.CheckCtrRuntimeClass)
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}

	// Cycle 1: fails node GET -> must NOT stamp lastAudit and must NOT clear gauge to 0.
	failNodeGet := true
	e.CS.PrependReactor("get", "nodes", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		if failNodeGet {
			return true, nil, errors.New("transient apiserver timeout")
		}
		return false, nil, nil
	})
	e.H.Deps.RuntimeClassMissingHandlers.Set(1)

	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.RuntimeClassMissingHandlers); got != 1 {
		t.Fatalf("node GET error falsely cleared gauge to %v, want preserved 1", got)
	}

	// Cycle 2 immediately (1m later, < 10m cadence): node GET recovers -> MUST retry immediately!
	failNodeGet = false
	e.H.Deps.RuntimeClassMissingHandlers.Set(0)
	e.Now = e.Now.Add(time.Minute)
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.RuntimeClassMissingHandlers); got != 1 {
		t.Fatalf("transient node GET error stamped 10m lastAudit and suppressed immediate retry: gauge=%v want 1", got)
	}
}
