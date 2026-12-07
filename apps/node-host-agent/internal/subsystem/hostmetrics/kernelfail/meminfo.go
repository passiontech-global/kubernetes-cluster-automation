// meminfo.go — single-read per-tick /proc/meminfo parser shared across
// kernelfail checks (hardware, ebpf_pressure, swap_thrash, buddyinfo).
package kernelfail

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
}

func parseMeminfoData(data []byte) meminfoSample {
	var s meminfoSample
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			s.memTotalKB, s.hasMemTotal = v, true
		case "MemAvailable:":
			s.memAvailableKB, s.hasMemAvailable = v, true
		case "SwapTotal:":
			s.swapTotalKB, s.hasSwapTotal = v, true
		case "SwapFree:":
			s.swapFreeKB, s.hasSwapFree = v, true
		case "HardwareCorrupted:":
			s.hardwareCorruptedKB, s.hasHWCorrupted = v, true
		}
	}
	return s
}

func readMeminfoFile(path string) meminfoSample {
	if path == "" {
		return meminfoSample{}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return meminfoSample{}
	}
	return parseMeminfoData(data)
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
