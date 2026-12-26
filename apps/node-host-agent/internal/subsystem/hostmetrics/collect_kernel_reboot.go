// collect_kernel_reboot.go — exports node_host_agent_kernel_reboot_pending
// (1 when /var/run/reboot-required or /run/reboot-required exists, OR when
// running `uname -r` is older than the newest /boot/vmlinuz-* installed;
// else 0). Missing /boot or empty vmlinuz list does not false-positive.
package hostmetrics

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sys/unix"
)

var descKernelRebootPending = prometheus.NewDesc(
	"node_host_agent_kernel_reboot_pending",
	"1 when a host reboot is pending (/var/run/reboot-required exists or running uname -r differs from a newer /boot/vmlinuz-*), else 0.",
	[]string{"node"}, nil)

func defaultKernelRelease() (string, error) {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return "", err
	}
	var b []byte
	for _, c := range uts.Release {
		if c == 0 {
			break
		}
		b = append(b, c)
	}
	return strings.TrimSpace(string(b)), nil
}

// compareKernelVersions compares Debian/Ubuntu kernel release strings such as
// "6.8.0-155-generic" and "6.8.0-163-generic" numerically per dot/dash segment.
func compareKernelVersions(a, b string) int {
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool {
			return r == '.' || r == '-' || r == '_'
		})
	}
	pa, pb := split(a), split(b)
	n := max(len(pa), len(pb))
	for i := range n {
		if i >= len(pa) {
			return -1
		}
		if i >= len(pb) {
			return 1
		}
		sa, sb := pa[i], pb[i]
		na, erra := strconv.Atoi(sa)
		nb, errb := strconv.Atoi(sb)
		if erra == nil && errb == nil {
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
			continue
		}
		if sa != sb {
			if sa < sb {
				return -1
			}
			return 1
		}
	}
	return 0
}

func newestBootKernel(bootDir string) (string, bool) {
	if bootDir == "" {
		return "", false
	}
	entries, err := os.ReadDir(bootDir)
	if err != nil {
		return "", false
	}
	newest := ""
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasPrefix(name, "vmlinuz-") || strings.HasSuffix(name, ".old") {
			continue
		}
		ver := strings.TrimPrefix(name, "vmlinuz-")
		if ver == "" {
			continue
		}
		if newest == "" || compareKernelVersions(ver, newest) > 0 {
			newest = ver
		}
	}
	return newest, newest != ""
}

func rebootMarkerExists(hostRoot string) bool {
	if hostRoot == "" {
		hostRoot = "/"
	}
	for _, rel := range []string{"var/run/reboot-required", "run/reboot-required"} {
		fi, err := os.Stat(filepath.Join(hostRoot, rel))
		if err == nil && !fi.IsDir() {
			return true
		}
	}
	return false
}

func (c *Collector) kernelRebootPending() bool {
	if rebootMarkerExists(c.cfg.HostRoot) {
		return true
	}
	newest, ok := newestBootKernel(c.cfg.BootDir)
	if !ok {
		return false
	}
	relFn := c.cfg.KernelReleaseFn
	if relFn == nil {
		relFn = defaultKernelRelease
	}
	running, err := relFn()
	if err != nil || running == "" {
		return false
	}
	return compareKernelVersions(newest, running) > 0
}

func (c *Collector) collectKernelReboot(ch chan<- prometheus.Metric) {
	val := 0.0
	if c.kernelRebootPending() {
		val = 1.0
	}
	emitConstMetric(ch, descKernelRebootPending,
		prometheus.GaugeValue, val, c.cfg.NodeName)
}
