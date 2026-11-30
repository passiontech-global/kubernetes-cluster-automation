// buddyinfo.go — Wave-9 #16B: Proactive memory fragmentation guard.
//
// Parses /proc/buddyinfo and /proc/meminfo to detect severe high-order page
// fragmentation (a Normal zone with 0 free blocks at order >= 4 while
// MemAvailable > 15%) BEFORE kmsg reports KernelPageAllocFailure.
package kernelfail

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

const proactiveCompactMinAvailRatio = 0.15

// NeedsProactiveCompaction reports whether any NUMA Normal zone in buddyinfoPath
// has zero free blocks at order >= 4 while MemAvailable in meminfoPath exceeds
// 15% of MemTotal. Missing or unparseable files return (false, "").
func NeedsProactiveCompaction(buddyinfoPath, meminfoPath string) (bool, string) {
	if buddyinfoPath == "" || meminfoPath == "" {
		return false, ""
	}
	availRatio, ok := parseMeminfoAvailRatio(meminfoPath)
	if !ok || availRatio <= proactiveCompactMinAvailRatio {
		return false, ""
	}
	data, err := os.ReadFile(buddyinfoPath)
	if err != nil {
		return false, ""
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		node, zone, orders, parsed := parseBuddyinfoLine(line)
		if !parsed || zone != "Normal" || len(orders) <= 4 {
			continue
		}
		var highOrderFree uint64
		for _, n := range orders[4:] {
			highOrderFree += n
		}
		if highOrderFree == 0 {
			return true, fmt.Sprintf("node=%s zone=Normal order>=4_free=0 mem_avail=%.1f%%",
				node, availRatio*100)
		}
	}
	return false, ""
}

func parseMeminfoAvailRatio(path string) (float64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	var total, avail uint64
	var haveTotal, haveAvail bool
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			if v, perr := strconv.ParseUint(f[1], 10, 64); perr == nil {
				total, haveTotal = v, true
			}
		case "MemAvailable:":
			if v, perr := strconv.ParseUint(f[1], 10, 64); perr == nil {
				avail, haveAvail = v, true
			}
		}
		if haveTotal && haveAvail {
			break
		}
	}
	if !haveTotal || !haveAvail || total == 0 {
		return 0, false
	}
	return float64(avail) / float64(total), true
}

// parseBuddyinfoLine parses one /proc/buddyinfo row:
// "Node 0, zone   Normal    10   20   30   40   0   0   0   0   0   0   0"
func parseBuddyinfoLine(line string) (node, zone string, orders []uint64, ok bool) {
	f := strings.Fields(line)
	// Minimum: Node <id>, zone <name> <order0>
	if len(f) < 5 || f[0] != "Node" || f[2] != "zone" {
		return "", "", nil, false
	}
	node = strings.TrimSuffix(f[1], ",")
	zone = f[3]
	orders = make([]uint64, 0, len(f)-4)
	for _, tok := range f[4:] {
		v, err := strconv.ParseUint(tok, 10, 64)
		if err != nil {
			return "", "", nil, false
		}
		orders = append(orders, v)
	}
	return node, zone, orders, true
}
