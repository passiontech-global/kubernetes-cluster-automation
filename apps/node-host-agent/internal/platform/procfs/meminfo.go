// meminfo.go — unified /proc/meminfo parser shared across hostmetrics,
// kernelfail, workerhygiene, and hostexec.
package procfs

import (
	"errors"
	"os"
	"strconv"
	"strings"
)

// Meminfo holds kernel memory accounting counters (in KiB) parsed from
// /proc/meminfo. Each Has* flag records whether that line parsed cleanly as a
// non-negative integer so callers distinguish "0 kB" from "absent/unreadable".
type Meminfo struct {
	MemTotalKB          uint64
	HasMemTotal         bool
	MemAvailableKB      uint64
	HasMemAvailable     bool
	SwapTotalKB         uint64
	HasSwapTotal        bool
	SwapFreeKB          uint64
	HasSwapFree         bool
	SReclaimableKB      uint64
	HasSReclaimable     bool
	SUnreclaimKB        uint64
	HasSUnreclaim       bool
	PageTablesKB        uint64
	HasPageTables       bool
	SecPageTablesKB     uint64
	HasSecPageTables    bool
	HardwareCorruptedKB uint64
	HasHWCorrupted      bool
	DirtyKB             uint64
	HasDirty            bool
	WritebackKB         uint64
	HasWriteback        bool
}

// ParseMeminfo parses raw /proc/meminfo contents into Meminfo.
func ParseMeminfo(data []byte) Meminfo {
	var m Meminfo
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
			m.MemTotalKB, m.HasMemTotal = v, true
		case "MemAvailable:":
			m.MemAvailableKB, m.HasMemAvailable = v, true
		case "SwapTotal:":
			m.SwapTotalKB, m.HasSwapTotal = v, true
		case "SwapFree:":
			m.SwapFreeKB, m.HasSwapFree = v, true
		case "SReclaimable:":
			m.SReclaimableKB, m.HasSReclaimable = v, true
		case "SUnreclaim:":
			m.SUnreclaimKB, m.HasSUnreclaim = v, true
		case "PageTables:":
			m.PageTablesKB, m.HasPageTables = v, true
		case "SecPageTables:":
			m.SecPageTablesKB, m.HasSecPageTables = v, true
		case "HardwareCorrupted:":
			m.HardwareCorruptedKB, m.HasHWCorrupted = v, true
		case "Dirty:":
			m.DirtyKB, m.HasDirty = v, true
		case "Writeback:":
			m.WritebackKB, m.HasWriteback = v, true
		}
	}
	return m
}

// ReadMeminfo reads and parses path (typically /proc/meminfo).
func ReadMeminfo(path string) (Meminfo, error) {
	if path == "" {
		return Meminfo{}, errors.New("procfs: empty meminfo path")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Meminfo{}, err
	}
	return ParseMeminfo(data), nil
}
