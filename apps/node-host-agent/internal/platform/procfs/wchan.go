package procfs

import (
	"os"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
)

const (
	// WchanClassRemoteStorage classifies tasks blocked inside network/shared
	// storage kernel paths (NFS/RPC/Ceph/RBD/iSCSI/FUSE).
	WchanClassRemoteStorage = "remote_storage"
	// WchanClassLocalBlock classifies tasks blocked inside local filesystem or
	// block-device I/O paths (ext4/xfs/nvme/blk-mq).
	WchanClassLocalBlock = "local_block"
	// WchanClassKernelOther classifies all other kernel wait channels.
	WchanClassKernelOther = "kernel_other"
)

var (
	remoteStorageWchanPrefixes = []string{
		"nfs_", "nfs4_", "rpc_", "ceph_", "rbd_", "iscsi_", "fuse_",
	}
	localBlockWchanPrefixes = []string{
		"ext4_", "xfs_", "nvme_", "blk_",
	}
)

// DStateTask records lock-free wchan attribution for one D-state PID.
type DStateTask struct {
	PID   int
	Comm  string
	Wchan string
	Class string
}

// DStateWchanReport summarizes shared-vs-local I/O wait attribution across
// a set of blocked D-state PIDs.
type DStateWchanReport struct {
	Tasks            []DStateTask
	Counts           map[string]int
	DominantClass    string
	HasRemoteStorage bool
}

// ClassifyWchan maps a /proc/<pid>/wchan symbol to remote_storage, local_block,
// or kernel_other.
func ClassifyWchan(wchan string) string {
	w := strings.ToLower(strings.TrimSpace(wchan))
	for _, p := range remoteStorageWchanPrefixes {
		if strings.HasPrefix(w, p) {
			return WchanClassRemoteStorage
		}
	}
	for _, p := range localBlockWchanPrefixes {
		if strings.HasPrefix(w, p) {
			return WchanClassLocalBlock
		}
	}
	return WchanClassKernelOther
}

// ClassifyDStateWchan inspects the given PIDs using strictly lock-free procfs
// reads (/proc/<pid>/stat, /proc/<pid>/comm, and /proc/<pid>/wchan). It never
// opens cmdline, environ, maps, smaps, or status so D-state tasks stalled
// holding mmap_lock never stall the agent.
func (f FS) ClassifyDStateWchan(pids []int) DStateWchanReport {
	report := DStateWchanReport{
		Counts: make(map[string]int, 3),
	}
	for _, pid := range pids {
		if pid <= 0 {
			continue
		}
		st, hasStat := f.Stat(pid)
		if hasStat && len(st.Fields) > 0 && st.Fields[0] != "D" {
			continue
		}
		rawWchan, wchanErr := os.ReadFile(f.File(pid, "wchan"))
		if wchanErr != nil && !hasStat {
			continue
		}
		w := strings.TrimSpace(string(rawWchan))
		if w == "0" {
			w = ""
		}
		if !hasStat && w == "" {
			continue
		}
		comm := st.Comm
		if comm == "" {
			comm, _ = f.comm(pid)
		}
		cls := ClassifyWchan(w)
		report.Tasks = append(report.Tasks, DStateTask{
			PID:   pid,
			Comm:  comm,
			Wchan: w,
			Class: cls,
		})
		report.Counts[cls]++
	}
	report.DominantClass = dominantWchanClass(report.Counts)
	report.HasRemoteStorage = report.Counts[WchanClassRemoteStorage] > 0
	return report
}

// ClassifyDStateWchan classifies D-state PIDs under /proc.
func ClassifyDStateWchan(pids []int) DStateWchanReport {
	return New("/proc").ClassifyDStateWchan(pids)
}

func dominantWchanClass(counts map[string]int) string {
	bestClass := ""
	bestCount := 0
	for _, cls := range []string{
		WchanClassRemoteStorage,
		WchanClassLocalBlock,
		WchanClassKernelOther,
	} {
		if c := counts[cls]; c > bestCount {
			bestCount = c
			bestClass = cls
		}
	}
	return bestClass
}

// ReadStack reads lock-free /proc/<pid>/stack bounded to maxBytes. It returns
// an empty string on permission or vanished-PID errors.
func (f FS) ReadStack(pid, maxBytes int) string {
	if pid <= 0 || maxBytes <= 0 {
		return ""
	}
	data, err := os.ReadFile(f.File(pid, "stack"))
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(data))
	if s == "" {
		return ""
	}
	return logx.TruncateUTF8(s, maxBytes)
}
