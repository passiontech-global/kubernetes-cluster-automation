// meminfo.go — single-read per-tick /proc/meminfo parser shared across
// kernelfail checks (hardware, ebpf_pressure, swap_thrash, buddyinfo).
package kernelfail

import (
	"path/filepath"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
)

type meminfoSample struct {
	memTotalKB          uint64
	hasMemTotal         bool
	memAvailableKB      uint64
	hasMemAvailable     bool
	swapTotalKB         uint64
	hasSwapTotal        bool
	swapFreeKB          uint64
	hasSwapFree         bool
	hardwareCorruptedKB uint64
	hasHWCorrupted      bool
	dirtyKB             uint64
	hasDirty            bool
	writebackKB         uint64
	hasWriteback        bool
	readErr             bool
}

func fromProcfsMeminfo(m procfs.Meminfo) meminfoSample {
	return meminfoSample{
		memTotalKB:          m.MemTotalKB,
		hasMemTotal:         m.HasMemTotal,
		memAvailableKB:      m.MemAvailableKB,
		hasMemAvailable:     m.HasMemAvailable,
		swapTotalKB:         m.SwapTotalKB,
		hasSwapTotal:        m.HasSwapTotal,
		swapFreeKB:          m.SwapFreeKB,
		hasSwapFree:         m.HasSwapFree,
		hardwareCorruptedKB: m.HardwareCorruptedKB,
		hasHWCorrupted:      m.HasHWCorrupted,
		dirtyKB:             m.DirtyKB,
		hasDirty:            m.HasDirty,
		writebackKB:         m.WritebackKB,
		hasWriteback:        m.HasWriteback,
	}
}

func readMeminfoFile(path string) meminfoSample {
	m, err := procfs.ReadMeminfo(path)
	if err != nil {
		return meminfoSample{readErr: true}
	}
	return fromProcfsMeminfo(m)
}

func (r *Runner) readProcMeminfo() meminfoSample {
	if r.deps.ProcRoot == "" {
		return meminfoSample{}
	}
	if r.meminfoTickCached && r.meminfoTickValid {
		return r.meminfoTickSample
	}
	s := readMeminfoFile(filepath.Join(r.deps.ProcRoot, "meminfo"))
	if r.meminfoTickCached {
		r.meminfoTickSample = s
		r.meminfoTickValid = true
	}
	return s
}
