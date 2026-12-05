// sysinfo.go — the host-level /proc + sysfs readers ported verbatim
// from platform/hostutil when that package was retired onto
// libs/hostkit/fsx: uptime parsing, per-interface sysfs MTU, the
// cilium agent-runtime-config MTU fallback, the recursive JSON key
// scan, the pod lxc* MTU census and the all-digits predicate.
// Package-level (path-argument) forms live here; the FS-rooted
// /proc view keeps its own methods in procfs.go.
package procfs

import (
	json "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// UptimeSeconds parses the first field of a /proc/uptime-format file
// (seconds since boot, fractional part ignored by callers that cast).
func UptimeSeconds(path string) (float64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, fmt.Errorf("empty uptime file %s", path)
	}
	return strconv.ParseFloat(fields[0], 64)
}

// BootID reads <procRoot>/sys/kernel/random/boot_id trimmed. Returns
// "" when procRoot is empty or the file is missing/unreadable — callers
// treat "" as inconclusive (no reboot detected) so unit tests without
// a seeded /proc fixture never wipe state.
func BootID(procRoot string) string {
	if procRoot == "" {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(procRoot, "sys", "kernel", "random", "boot_id"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// JSONFindInts collects EVERY numeric value of a key named in keys
// (case-insensitive) under decoded JSON — maps AND arrays are
// descended. The cilium runtime config nests its MTU differently
// across agent versions and may carry several `mtu` keys; a
// "first match" walk is nondeterministic because Go map iteration
// order is random.
func JSONFindInts(v any, out *[]int64, keys ...string) {
	want := make(map[string]bool, len(keys))
	for _, k := range keys {
		want[strings.ToLower(k)] = true
	}
	var walk func(n any)
	walk = func(n any) {
		switch t := n.(type) {
		case map[string]any:
			for k, val := range t {
				if want[strings.ToLower(k)] {
					if f, ok := val.(float64); ok {
						*out = append(*out, int64(f))
					}
				}
				walk(val)
			}
		case []any:
			for _, val := range t {
				walk(val)
			}
		}
	}
	walk(v)
}

// MTUOfIface reads <sysnet>/<iface>/mtu — the sysfs MTU of one
// interface.
func MTUOfIface(sysnet, iface string) (int64, bool) {
	data, err := os.ReadFile(filepath.Join(sysnet, iface, "mtu"))
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// RuntimeConfigMTU reads the cilium MTU out of
// agent-runtime-config.json — the fallback when the datapath iface
// has no sysfs entry. With several `mtu` keys the MAX wins —
// deterministic (Go map order makes a "first match" walk unstable),
// and the drift checks want the worst-case datapath MTU anyway.
func RuntimeConfigMTU(path string) (int64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	var v any
	if json.Unmarshal(data, &v) != nil {
		return 0, false
	}
	var vals []int64
	JSONFindInts(v, &vals, "mtu")
	if len(vals) == 0 {
		return 0, false
	}
	return slices.Max(vals), true
}

// lxcIfaceRe matches the Cilium host-side pod veth names —
// "lxc" + hex. lxc_health (the health-probe endpoint) is not a pod
// veth and must not vote on pod MTU drift; it is excluded by the
// explicit name check below.
var lxcIfaceRe = regexp.MustCompile(`^lxc[0-9a-f]+$`)

// MaxPodLxcMTU scans <sysClassNet> for pod lxc* interfaces and
// returns the MAX MTU among them — worst-case pod MTU, the same
// MAX-wins convention as RuntimeConfigMTU. ok=false when no lxc*
// interface (or none with a readable mtu file) exists: absent pods
// must not vote. lxc_health is skipped.
func MaxPodLxcMTU(sysClassNet string) (max int64, ok bool) {
	entries, err := os.ReadDir(sysClassNet)
	if err != nil {
		return 0, false
	}
	for _, e := range entries {
		name := e.Name()
		if name == "lxc_health" || !lxcIfaceRe.MatchString(name) {
			continue
		}
		v, read := MTUOfIface(sysClassNet, name)
		if !read {
			continue
		}
		if !ok || v > max {
			max, ok = v, true
		}
	}
	return max, ok
}

// IsDigits reports whether s is non-empty and all ASCII digits —
// the cheap scan replacing a ^[0-9]+$ regex on hot paths.
func IsDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// PSIMemoryStats holds parsed `some` and `full` averages from a
// /proc/pressure/* or cgroup *.pressure file.
type PSIMemoryStats struct {
	SomeAvg10  float64
	SomeAvg60  float64
	SomeAvg300 float64
	FullAvg10  float64
	FullAvg60  float64
	FullAvg300 float64
	HasSome    bool
	HasFull    bool
}

// ParsePSIMemory reads a /proc/pressure/* or cgroup *.pressure file and
// extracts both `some` and `full` avg10/avg60/avg300 values. HasSome /
// HasFull are true iff their respective line had a valid `avg60=`;
// ok is true iff at least one of HasSome or HasFull is true.
func ParsePSIMemory(path string) (PSIMemoryStats, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PSIMemoryStats{}, false
	}
	var st PSIMemoryStats
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		isSome := f[0] == "some"
		isFull := f[0] == "full"
		if !isSome && !isFull {
			continue
		}
		for _, kv := range f[1:] {
			k, v, cut := strings.Cut(kv, "=")
			if !cut {
				continue
			}
			x, err := strconv.ParseFloat(v, 64)
			if err != nil {
				continue
			}
			if isSome {
				switch k {
				case "avg10":
					st.SomeAvg10 = x
				case "avg60":
					st.SomeAvg60, st.HasSome = x, true
				case "avg300":
					st.SomeAvg300 = x
				}
			} else {
				switch k {
				case "avg10":
					st.FullAvg10 = x
				case "avg60":
					st.FullAvg60, st.HasFull = x, true
				case "avg300":
					st.FullAvg300 = x
				}
			}
		}
	}
	return st, st.HasSome || st.HasFull
}

// ParsePSIFull reads a /proc/pressure/* or cgroup *.pressure file and
// extracts the `full` line's avg60 and avg300 values. ok is true iff
// `full` and `avg60=` were parsed.
func ParsePSIFull(path string) (avg60, avg300 float64, ok bool) {
	st, parsed := ParsePSIMemory(path)
	if !parsed || !st.HasFull {
		return 0, 0, false
	}
	return st.FullAvg60, st.FullAvg300, true
}

// CiliumKPREnabled parses a Cilium /v1/config or agent-runtime-config.json
// payload to determine whether full kube-proxy replacement (KPR) is enabled.
// It prefers status.realized / realized configuration when present and treats
// "true" / "strict" (case-insensitive) or boolean true as enabled, while
// "false" / "disabled" / "none" / "partial" / "probe" report known=true,
// enabled=false.
func CiliumKPREnabled(data []byte) (enabled, known bool) {
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return false, false
	}
	parseVal := func(v any) (en, ok bool) {
		switch t := v.(type) {
		case bool:
			return t, true
		case string:
			switch strings.ToLower(strings.TrimSpace(t)) {
			case "true", "strict":
				return true, true
			case "false", "disabled", "none", "partial", "probe":
				return false, true
			}
		}
		return false, false
	}
	findKey := func(node any) (en, ok bool) {
		m, isMap := node.(map[string]any)
		if !isMap {
			return false, false
		}
		for _, key := range []string{"kube-proxy-replacement", "kubeProxyReplacement", "enable-kube-proxy-replacement"} {
			if val, exists := m[key]; exists {
				if en, ok := parseVal(val); ok {
					return en, true
				}
			}
		}
		return false, false
	}
	if m, ok := root.(map[string]any); ok {
		if status, ok := m["status"].(map[string]any); ok {
			if en, k := findKey(status["realized"]); k {
				return en, true
			}
			if en, k := findKey(status); k {
				return en, true
			}
		}
		if en, k := findKey(m["realized"]); k {
			return en, true
		}
		if en, k := findKey(m); k {
			return en, true
		}
	}
	return false, false
}
