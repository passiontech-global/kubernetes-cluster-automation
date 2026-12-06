package ctr

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

type fakeDevFileInfo struct {
	os.FileInfo
	dev uint64
}

func (fi fakeDevFileInfo) Sys() any {
	return &syscall.Stat_t{Dev: fi.dev}
}

func TestOrphanPodVolsSameFilesystemBoundaryBlocksCrossDeviceRemoveAll(t *testing.T) {
	f := wdepstest.New(t)
	d := ctrDeps(t, f)
	uid := "123e4567-e89b-12d3-a456-426614174099"
	podDir := filepath.Join(f.KubepodsDir, uid)
	mountDir := filepath.Join(podDir, "volumes", "kubernetes.io~csi", "pvc-abc", "mount")
	if err := os.MkdirAll(mountDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stale := f.Now.Add(-61 * time.Minute)
	if err := os.Chtimes(podDir, stale, stale); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, d.Cfg.MountinfoFile, "1 1 0:1 / / rw - ext4 /dev/vda1 rw\n")
	wdepstest.WriteFile(t, filepath.Join(f.StateDir, "opv-seen-"+uid),
		"1\n")

	origLstat := opvLstat
	opvLstat = func(path string) (os.FileInfo, error) {
		info, err := origLstat(path)
		if err != nil {
			return nil, err
		}
		if filepath.Clean(path) == filepath.Clean(mountDir) {
			return fakeDevFileInfo{FileInfo: info, dev: 999999}, nil
		}
		return fakeDevFileInfo{FileInfo: info, dev: 100}, nil
	}
	t.Cleanup(func() { opvLstat = origLstat })

	chk := &OrphanPodVolsCheck{d: d}
	chk.Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
			return map[string][]wdeps.CtrTask{}, true
		},
	})
	if _, err := os.Stat(podDir); err != nil {
		t.Fatalf("RemoveAll crossed Stat_t.Dev filesystem boundary: %v", err)
	}
	if !strings.Contains(f.LogLines(t), "crosses filesystem boundary") {
		t.Fatalf("expected filesystem-boundary refusal log:\n%s", f.LogLines(t))
	}
}
