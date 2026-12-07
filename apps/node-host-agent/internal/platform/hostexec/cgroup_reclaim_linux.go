// cgroup_reclaim_linux.go — cgroup v2 self-memcg slab reclaim for
// node-host-agent. Walking hundreds of thousands of cached CI files
// (/var/openebs/local/pvc-*) charges kernel dentry/ext4_inode slab
// (slab_reclaimable) to the walker's own memcg, which the kernel leaves
// pinned near memory.max when host MemAvailable is healthy.
package hostexec

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	// DefaultSelfSlabThreshold and DefaultSelfSlabKeep bound
	// slab_reclaimable inside node-host-agent's own cgroup without
	// affecting host or workload caches (never global drop_caches).
	DefaultSelfSlabThreshold int64 = 128 << 20
	DefaultSelfSlabKeep      int64 = 32 << 20

	defaultProcSelfCgroup = "/proc/self/cgroup"
	defaultProcMeminfo    = "/proc/meminfo"
	defaultCgroupV2Root   = "/sys/fs/cgroup"
)

// ReclaimSelfCgroupSlab checks this process's own cgroup v2 memory.stat
// and writes (slab_reclaimable - keepBytes) to its own memory.reclaim
// when slab_reclaimable exceeds thresholdBytes. Best-effort and
// strictly non-fatal: returns (0, false) off cgroup v2, on root
// cgroups, when swap is enabled on pre-6.11 kernels, or on kernel
// write errors (treating EAGAIN as partial reclaim progress).
func ReclaimSelfCgroupSlab(thresholdBytes, keepBytes int64) (int64, bool) {
	return reclaimSelfCgroupSlab(
		defaultProcSelfCgroup, defaultProcMeminfo, defaultCgroupV2Root,
		thresholdBytes, keepBytes)
}

func reclaimSelfCgroupSlab(procCgroupPath, procMeminfoPath, cgroupRoot string, thresholdBytes, keepBytes int64) (int64, bool) {
	return reclaimSelfCgroupSlabWith(procCgroupPath, procMeminfoPath, cgroupRoot, thresholdBytes, keepBytes, WriteSysctlDirect)
}

func reclaimSelfCgroupSlabWith(procCgroupPath, procMeminfoPath, cgroupRoot string, thresholdBytes, keepBytes int64, writeFn func(path, val string) error) (int64, bool) {
	rel, ok := selfCgroupV2RelPath(procCgroupPath)
	if !ok {
		return 0, false
	}
	cgDir := filepath.Join(cgroupRoot, filepath.FromSlash(rel))
	if !selfCgroupSwapDisabled(cgDir, procMeminfoPath) {
		return 0, false
	}
	slab, ok := readMemoryStatField(filepath.Join(cgDir, "memory.stat"), "slab_reclaimable")
	if !ok || slab <= thresholdBytes {
		return 0, false
	}
	keep := max(int64(0), keepBytes)
	want := slab - keep
	if want <= 0 {
		return 0, false
	}
	err := writeFn(filepath.Join(cgDir, "memory.reclaim"), strconv.FormatInt(want, 10)+"\n")
	if err == nil || errors.Is(err, syscall.EAGAIN) {
		return want, true
	}
	return 0, false
}

func selfCgroupV2RelPath(procCgroupPath string) (string, bool) {
	data, err := os.ReadFile(procCgroupPath)
	if err != nil {
		return "", false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if !strings.HasPrefix(line, "0::") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "0::"))
		if raw == "" {
			return "", false
		}
		cleaned := strings.TrimPrefix(path.Clean("/"+raw), "/")
		// Refuse empty/root/escaping paths — never write host-root memory.reclaim.
		if cleaned == "" || cleaned == "." || strings.HasPrefix(cleaned, "..") {
			return "", false
		}
		return cleaned, true
	}
	return "", false
}

func selfCgroupSwapDisabled(cgDir, procMeminfoPath string) bool {
	if data, err := os.ReadFile(filepath.Join(cgDir, "memory.swap.max")); err == nil {
		if strings.TrimSpace(string(data)) == "0" {
			return true
		}
	}
	swapKB, ok := readMeminfoFieldKB(procMeminfoPath, "SwapTotal:")
	return ok && swapKB == 0
}

func readMemoryStatField(statPath, key string) (int64, bool) {
	data, err := os.ReadFile(statPath)
	if err != nil {
		return 0, false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == key {
			v, perr := strconv.ParseInt(fields[1], 10, 64)
			return v, perr == nil
		}
	}
	return 0, false
}

func readMeminfoFieldKB(meminfoPath, prefix string) (int64, bool) {
	data, err := os.ReadFile(meminfoPath)
	if err != nil {
		return 0, false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			v, perr := strconv.ParseInt(fields[1], 10, 64)
			return v, perr == nil
		}
	}
	return 0, false
}
