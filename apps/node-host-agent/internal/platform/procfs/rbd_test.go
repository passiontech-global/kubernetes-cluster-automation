package procfs

import (
	"os"
	"path/filepath"
	"testing"
)

func writeSysRBD(t *testing.T, sysRoot, id, maj, min string, parts ...string) string {
	t.Helper()
	sysRBD := filepath.Join(sysRoot, "sys", "bus", "rbd", "devices")
	devDir := filepath.Join(sysRBD, id)
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(devDir, "major"), []byte(maj+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(devDir, "minor"), []byte(min+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	blkDir := filepath.Join(sysRoot, "sys", "block", "rbd"+id)
	if err := os.MkdirAll(blkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blkDir, "dev"), []byte(maj+":"+min+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range parts {
		// p format: "p1=252:1"
		for idx := 0; idx < len(p); idx++ {
			if p[idx] == '=' {
				partName, mm := p[:idx], p[idx+1:]
				pDir := filepath.Join(blkDir, "rbd"+id+partName)
				if err := os.MkdirAll(pDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(pDir, "dev"), []byte(mm+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				break
			}
		}
	}
	return sysRBD
}

func TestCollectReferencedRBDDevices_RealSysfsAndVolumeModeBlock(t *testing.T) {
	root := t.TempDir()
	// rbd0: major=252 minor=0 (mounted via devtmpfs CSI volumeMode: Block)
	// rbd1: major=252 minor=16, partition rbd1p1=252:17 (referenced via mountinfo partition maj:min)
	// rbd2: major=252 minor=32 (referenced via volumeDevices st.Rdev)
	// rbd3: major=252 minor=48 (genuinely unreferenced)
	sysRBD := writeSysRBD(t, root, "0", "252", "0")
	writeSysRBD(t, root, "1", "252", "16", "p1=252:17")
	writeSysRBD(t, root, "2", "252", "32")
	writeSysRBD(t, root, "3", "252", "48")

	// Realistic Linux /proc/1/mountinfo:
	// - rbd0 bind-mounted as CSI volumeMode: Block: f[2]="0:5" (devtmpfs), f[3]="/rbd0", src="udev"
	// - rbd1p1 mounted as filesystem: f[2]="252:17", f[3]="/", src="devtmpfs" (without /dev/rbd1 in src!)
	mountinfo := "" +
		"36 1 8:1 / / rw - ext4 /dev/sda1 rw\n" +
		"901 29 0:5 /rbd0 /var/lib/kubelet/pods/pod-a/volumeDevices/kubernetes.io~csi/pvc-block/dev rw,nosuid - devtmpfs udev rw\n" +
		"902 29 252:17 / /var/lib/kubelet/pods/pod-b/volumes/kubernetes.io~csi/pvc-fs/mount rw - ext4 /dev/mapper/crypt rw\n"

	podsDir := filepath.Join(root, "pods")
	volDevPath := filepath.Join(podsDir, "pod-c", "volumeDevices", "kubernetes.io~csi", "pvc-raw", "dev")
	if err := os.MkdirAll(filepath.Dir(volDevPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(volDevPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	fakeRdev := func(p string) (uint32, uint32, bool) {
		if p == volDevPath {
			return 252, 32, true
		}
		return 0, 0, false
	}

	ref, ok := collectReferencedRBDDevicesWith(sysRBD, []byte(mountinfo), podsDir, []string{"0", "1", "2", "3"}, fakeRdev)
	if !ok {
		t.Fatal("collectReferencedRBDDevicesWith returned ok=false, want true")
	}
	if !ref["0"] {
		t.Fatal("rbd0 (CSI volumeMode: Block mountinfo f[3]=/rbd0) must be marked referenced")
	}
	if !ref["1"] {
		t.Fatal("rbd1 (partition rbd1p1 252:17 via /sys/block/rbd1/rbd1p1/dev) must be marked referenced")
	}
	if !ref["2"] {
		t.Fatal("rbd2 (CSI volumeDevices st.Rdev 252:32) must be marked referenced")
	}
	if ref["3"] {
		t.Fatal("rbd3 must NOT be marked referenced")
	}
}

func TestCollectReferencedRBDDevices_FailClosedOnPodReadDirError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	root := t.TempDir()
	sysRBD := writeSysRBD(t, root, "0", "252", "0")

	t.Run("unreadable_pod_volumes_dir", func(t *testing.T) {
		podsDir := filepath.Join(t.TempDir(), "pods")
		volsDir := filepath.Join(podsDir, "pod-1", "volumes")
		if err := os.MkdirAll(volsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(volsDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(volsDir, 0o755) })

		ref, ok := CollectReferencedRBDDevicesFromBytes(sysRBD, nil, podsDir, []string{"0"})
		if ok || ref != nil {
			t.Fatalf("expected fail-closed (nil, false) on EACCES pod volumes dir, got (%v, %v)", ref, ok)
		}
	})

	t.Run("unreadable_pod_volume_plugin_dir", func(t *testing.T) {
		podsDir := filepath.Join(t.TempDir(), "pods")
		pluginDir := filepath.Join(podsDir, "pod-1", "volumes", "kubernetes.io~csi")
		if err := os.MkdirAll(pluginDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(pluginDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(pluginDir, 0o755) })

		ref, ok := CollectReferencedRBDDevicesFromBytes(sysRBD, nil, podsDir, []string{"0"})
		if ok || ref != nil {
			t.Fatalf("expected fail-closed (nil, false) on EACCES plugin dir, got (%v, %v)", ref, ok)
		}
	})
}
