package procfs

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func seedProcTask(t *testing.T, root string, pid int, comm, state, wchan, stack string) {
	t.Helper()
	dir := filepath.Join(root, fmt.Sprintf("%d", pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	statLine := fmt.Sprintf("%d (%s) %s 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0", pid, comm, state)
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(statLine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if wchan != "" {
		if err := os.WriteFile(filepath.Join(dir, "wchan"), []byte(wchan+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if stack != "" {
		if err := os.WriteFile(filepath.Join(dir, "stack"), []byte(stack+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestClassifyWchan(t *testing.T) {
	cases := []struct {
		wchan string
		want  string
	}{
		{"nfs_wait_on_request", WchanClassRemoteStorage},
		{"rpc_sleep_on", WchanClassRemoteStorage},
		{"ceph_mdsc_do_request", WchanClassRemoteStorage},
		{"rbd_img_request_submit", WchanClassRemoteStorage},
		{"iscsi_eh_device_reset", WchanClassRemoteStorage},
		{"fuse_request_send", WchanClassRemoteStorage},
		{"ext4_sync_file", WchanClassLocalBlock},
		{"xfs_log_commit_cil", WchanClassLocalBlock},
		{"nvme_wait_ready", WchanClassLocalBlock},
		{"blk_mq_get_tag", WchanClassLocalBlock},
		{"futex_wait_queue", WchanClassKernelOther},
		{"0", WchanClassKernelOther},
	}
	for _, tc := range cases {
		if got := ClassifyWchan(tc.wchan); got != tc.want {
			t.Errorf("ClassifyWchan(%q) = %q, want %q", tc.wchan, got, tc.want)
		}
	}
}

func TestClassifyDStateWchanLockFreeAndSkipsNonD(t *testing.T) {
	root := t.TempDir()
	seedProcTask(t, root, 101, "kubelet", "D", "nfs_wait_on_request", "[<0>] nfs_wait_on_request+0x12/0x40")
	seedProcTask(t, root, 102, "app", "D", "rpc_sleep_on", "")
	seedProcTask(t, root, 103, "postgres", "D", "blk_mq_get_tag", "")
	seedProcTask(t, root, 104, "healthy", "S", "nfs_wait_on_request", "")
	// Poison mmap_lock-sensitive files (directory unreadable/unopened): must never be opened.
	for _, mmFile := range []string{"cmdline", "environ", "maps", "status"} {
		if err := os.MkdirAll(filepath.Join(root, "101", mmFile), 0o000); err != nil {
			t.Fatal(err)
		}
	}

	fs := New(root)
	rep := fs.ClassifyDStateWchan([]int{101, 102, 103, 104, 9999})
	if len(rep.Tasks) != 3 {
		t.Fatalf("got %d tasks, want 3: %+v", len(rep.Tasks), rep.Tasks)
	}
	if rep.DominantClass != WchanClassRemoteStorage {
		t.Fatalf("DominantClass = %q, want %q", rep.DominantClass, WchanClassRemoteStorage)
	}
	if !rep.HasRemoteStorage {
		t.Fatal("expected HasRemoteStorage=true")
	}
	if rep.Counts[WchanClassRemoteStorage] != 2 || rep.Counts[WchanClassLocalBlock] != 1 {
		t.Fatalf("unexpected counts: %+v", rep.Counts)
	}
	if got := fs.ReadStack(101, 200); got != "[<0>] nfs_wait_on_request+0x12/0x40" {
		t.Fatalf("ReadStack = %q", got)
	}

	// Missing stat (e.g. recycled PID) must be skipped even if wchan is readable.
	noStatDir := filepath.Join(root, "201")
	if err := os.MkdirAll(noStatDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(noStatDir, "wchan"), []byte("nfs_wait_on_request\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// D-state stat whose wchan vanished before read (IsGone) must be skipped.
	seedProcTask(t, root, 202, "vanished", "D", "", "")

	rep2 := fs.ClassifyDStateWchan([]int{201, 202})
	if len(rep2.Tasks) != 0 {
		t.Fatalf("expected 0 tasks for missing stat / vanished wchan, got %+v", rep2.Tasks)
	}
}
