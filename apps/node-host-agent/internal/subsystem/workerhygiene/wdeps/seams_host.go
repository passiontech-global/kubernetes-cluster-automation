// seams_host — the Host host-primitive group of the Seams test-seam surface, split out of
// seams.go (which keeps the Seams aggregate + applyDefaults
// orchestration).
package wdeps

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/journalwatch"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// Host holds the host-primitive seams — the calls that touch the
// host itself rather than a remote endpoint: signal delivery, the
// clock, fs usage, CPU/IO scheduling drops, the journald reads and
// the deleted-fd stat.
type Host struct {
	// KillFn delivers signals — seam for tests (SIGKILL on pause /
	// proxy-agent/shim/cilium pids, and signal-0 liveness probes).
	KillFn func(pid int, sig syscall.Signal) error
	// Clock supplies the current time — the shared timex.Cell seam.
	Clock *timex.Cell
	// JournalFn returns the k0sworker journal window — the runner's
	// shared -10min snapshot (05/06). nil → Systemd.Journal.
	JournalFn func(ctx context.Context) (string, error)
	// JournalAnyFn is the A5 second probe — `journalctl -n 1
	// --no-pager` with NO unit filter. An empty k0sworker window is
	// only corruption evidence when journald ITSELF has nothing (or
	// only corrupt warnings) to say — a quiet unit on a healthy
	// journald must not trigger the rotate+vacuum remedy. nil →
	// Systemd.ExecCombined (stderr folded in — journald's own
	// diagnostics, e.g. "File ... is corrupt", never reach stdout).
	JournalAnyFn func(ctx context.Context) (string, error)
	// StatfsFn reads fs usage for the ingest-GC disk trigger (A3).
	// Seam for tests (default unix.Statfs).
	StatfsFn func(string, *unix.Statfs_t) error
	// StatFn stats one host path — the spegel stale-containerd-sock
	// staleness read (/run/k0s/containerd.sock lives on the HOST, a
	// path tests cannot create). Default os.Stat; tests point it at
	// a temp file. Seam.
	StatFn func(path string) (os.FileInfo, error)
	// ReniceFn drops one pid to the lowest CPU scheduling priority
	// (renice +19) — the io-pressure throttler's CPU half. Default
	// syscall.Setpriority; tests record instead of renicing.
	ReniceFn func(pid int) error
	// IoniceIdleFn puts one pid in the idle I/O scheduling class
	// (ionice -c 3) — the io-pressure throttler's I/O half. Default
	// the ioprio_set syscall (ionice_other.go reports unsupported
	// off-Linux). Seam.
	IoniceIdleFn func(pid int) error
	// DeletedFDStatFn stats a /proc/<pid>/fd link whose readlink
	// target ends in " (deleted)" — the kernel resolves the magic
	// link to the still-open inode, so the fd's dev/ino/size are
	// readable even though the path is gone (the
	// unlinked-open-files guard's evidence source and (dev,ino)
	// dedup key). ok=false when the fd vanished mid-walk or isn't
	// a regular file. Seam.
	DeletedFDStatFn func(path string) (dev, ino uint64, size int64, ok bool)
	// LinkDelFn deletes one host-netns interface by name — the
	// calico orphan-veth GC's `ip link delete` replacement
	// (netlinkx.LinkDel on pid 1, the host init — same target the
	// old systemd Exec ran in). Default the netlink call; tests
	// record instead of touching real links.
	LinkDelFn func(name string) error
	// InotifyFDIno returns the open-file-description identity of one
	// /proc/<pid>/fd/<fdName> entry when explicitly stubbed by a test;
	// on Linux all anon_inode:inotify fds share one kernel singleton inode, so
	// ApplyDefaults leaves InotifyFDIno nil and uses InotifyCmpOFDFn
	// (unix.Kcmp KCMP_FILE 3-way ordering) on pressured RUIDs instead.
	InotifyFDIno     func(pid int, fdName string) (ino uint64, ok bool)
	InotifySameOFDFn func(pid1, fd1, pid2, fd2 int) bool
	InotifyCmpOFDFn  func(pid1, fd1, pid2, fd2 int) (cmp int, ok bool)
	// TCPTablesFn overrides netlinkx.TCPTables for tests that cannot
	// read host proc/netlink sockets.
	TCPTablesFn func(pid int) (netlinkx.TCPCensus, error)
	// CalicoHostRoutesFn reads IPv4 /32 main-table host routes mapped from
	// destination IP string to outgoing interface name in pid's netns. Seam.
	CalicoHostRoutesFn func(pid int) (map[string]string, error)
	// CalicoMainRoutesFn reads IPv4 routes in RT_TABLE_MAIN resolved with
	// outgoing interface name in pid's netns (cross-node CIDR check). Seam.
	CalicoMainRoutesFn func(pid int) ([]netlinkx.MainRoute, error)
	// CalicoWGPeersFn dumps WireGuard peers for iface in pid's netns via
	// NETLINK_GENERIC WG_CMD_GET_DEVICE. Seam.
	CalicoWGPeersFn func(pid int, iface string) ([]netlinkx.WGPeer, error)
	// Wave-3 #3: connected-UDP socket dump + SOCK_DESTROY seams.
	// DestroyUDPSocketFn's bool is "kernel actually destroyed it" —
	// ENOENT returns (false, nil) and must not be counted as a kill.
	DumpConnectedUDPFn func(pid int) ([]netlinkx.ConnectedUDPSocket, error)
	// UDPBoundPortsFn reports the UDP ports bound in a pod netns —
	// the `ss -lun` UNCONN rows. A connected socket whose SrcPort is
	// one of them is a local server replying to a client, NOT a
	// dead-Service-backend blackhole. Fail closed when it errors.
	UDPBoundPortsFn    func(pid int) (map[uint16]bool, error)
	DestroyUDPSocketFn func(pid int, family uint8, id [48]byte) (bool, error)
	// Wave-3 #4b: orphan /dev/loop* detach seam. The default runs
	// `losetup -d <devPath>` through Systemd.ExecBounded so the ioctl lands
	// in the HOST namespace (devPath is the plain /dev/loopN host path);
	// tests re-stub it to record the request without touching loop devices.
	DetachLoopFn func(ctx context.Context, devPath string) error
	// Wave-4 #9: JournalExecFn runs `journalctl <args...>` against the host
	// journal — low-level transport seam for journalwatch.Multiplexer
	// consumers (systemd-oomd). nil → Systemd.Exec("journalctl", ...).
	JournalExecFn journalwatch.ExecFunc
	// Wave-4 #10: HostExecFn runs `name args...` on the host with a bounded
	// timeout (nil → Systemd.ExecBounded; nil Systemd → "no systemd client wired").
	// Low-level transport seam.
	HostExecFn func(ctx context.Context, budget time.Duration, name string, args ...string) (string, error)
	// HostNeighListFn dumps kernel netlink neighbors + linkIndex->ifaceName map
	// in pid's network namespace (default netlinkx.InNetNS + netlink.NeighList).
	HostNeighListFn func(pid int) ([]netlink.Neigh, map[int]string, error)
}

// loopDetachBudget bounds the host-namespace losetup call — far below the
// shared 30s systemd default so a wedged device can never stall a cycle.
const loopDetachBudget = 30 * time.Second

// IsDefaultInotifySameOFD reports whether InotifySameOFDFn is nil or
// still points at the built-in default (not overridden by a test stub).
func (s *Host) IsDefaultInotifySameOFD() bool {
	if s == nil || s.InotifySameOFDFn == nil {
		return true
	}
	return reflect.ValueOf(s.InotifySameOFDFn).Pointer() == reflect.ValueOf(inotifySameOFD).Pointer()
}

// IsDefaultInotifyCmpOFD reports whether InotifyCmpOFDFn is nil or still
// points at the built-in default (not overridden by a test stub).
func (s *Host) IsDefaultInotifyCmpOFD() bool {
	if s == nil || s.InotifyCmpOFDFn == nil {
		return true
	}
	return reflect.ValueOf(s.InotifyCmpOFDFn).Pointer() == reflect.ValueOf(inotifyCmpOFD).Pointer()
}

// mountStatTimeout bounds the host-namespace `stat -f` mount probe.
const mountStatTimeout = 3 * time.Second

// StatfsSubprocess probes mountpoint via `stat -f -- <mountpoint>` in a
// bounded host-namespace subprocess so an uninterruptible D-state network
// mount never blocks an OS thread inside the agent process.
func (s *Host) StatfsSubprocess(ctx context.Context, mountpoint string) error {
	if s.HostExecFn == nil {
		return errors.New("workerhygiene: HostExecFn is nil")
	}
	out, err := s.HostExecFn(ctx, mountStatTimeout, "stat", "-f", "--", mountpoint)
	if err != nil {
		if msg := strings.TrimSpace(out); msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

func (s *Host) applyDefaults(c *Config) {
	if s.KillFn == nil {
		s.KillFn = func(pid int, sig syscall.Signal) error {
			return syscall.Kill(pid, sig)
		}
	}
	if s.Clock == nil {
		if c.Base.Clock != nil {
			s.Clock = c.Base.Clock
		} else {
			s.Clock = timex.NewCell(nil)
		}
	}
	if c.Base.Clock == nil {
		c.Base.Clock = s.Clock
	}
	if s.JournalFn == nil {
		sd := c.Systemd
		s.JournalFn = func(ctx context.Context) (string, error) {
			if sd == nil {
				// Fail, not empty: a nil client fed the unreadable
				// tracker a fake "journald-wide empty reply" verdict.
				return "", errors.New("no systemd client wired")
			}
			return sd.Journal(ctx, "k0sworker.service", journalWindow)
		}
	}
	if s.JournalAnyFn == nil {
		hx := c.HostExec
		s.JournalAnyFn = func(ctx context.Context) (string, error) {
			if hx == nil {
				return "", errors.New("no hostexec runner wired")
			}
			return hx.ExecCombined(ctx, hostexec.NSAll,
				"journalctl", "-n", "1", "--no-pager")
		}
	}
	if s.StatfsFn == nil {
		s.StatfsFn = unix.Statfs
	}
	if s.StatFn == nil {
		s.StatFn = os.Stat
	}
	if s.ReniceFn == nil {
		s.ReniceFn = func(pid int) error {
			return syscall.Setpriority(syscall.PRIO_PROCESS, pid, 19)
		}
	}
	if s.IoniceIdleFn == nil {
		s.IoniceIdleFn = ioniceIdle // build-tag split: linux ioprio_set
	}
	if s.DeletedFDStatFn == nil {
		s.DeletedFDStatFn = deletedFDStat
	}
	if s.LinkDelFn == nil {
		s.LinkDelFn = func(name string) error {
			return netlinkx.LinkDel(1, name)
		}
	}
	// Do NOT default InotifyFDIno to os.Stat(st.Ino): all
	// anon_inode:inotify fds share one kernel singleton inode.
	if s.InotifySameOFDFn == nil {
		s.InotifySameOFDFn = inotifySameOFD
	}
	if s.InotifyCmpOFDFn == nil {
		s.InotifyCmpOFDFn = inotifyCmpOFD
	}
	if s.TCPTablesFn == nil {
		s.TCPTablesFn = netlinkx.TCPTables
	}
	if s.CalicoHostRoutesFn == nil {
		s.CalicoHostRoutesFn = netlinkx.MainHostRouteIfaces
	}
	if s.CalicoMainRoutesFn == nil {
		s.CalicoMainRoutesFn = netlinkx.MainIPv4Routes
	}
	if s.CalicoWGPeersFn == nil {
		s.CalicoWGPeersFn = netlinkx.WGDevicePeers
	}
	if s.DumpConnectedUDPFn == nil {
		s.DumpConnectedUDPFn = netlinkx.DumpConnectedUDP
	}
	if s.UDPBoundPortsFn == nil {
		s.UDPBoundPortsFn = netlinkx.UDPBoundPorts
	}
	if s.DestroyUDPSocketFn == nil {
		s.DestroyUDPSocketFn = netlinkx.DestroyUDPSocket
	}
	if s.DetachLoopFn == nil {
		hx := c.HostExec
		s.DetachLoopFn = func(ctx context.Context, devPath string) error {
			if hx == nil {
				return errors.New("workerhygiene: no hostexec runner for loop detach")
			}
			_, err := hx.ExecBounded(ctx, hostexec.NSAll, loopDetachBudget,
				"losetup", "-d", "--", devPath)
			return err
		}
	}
	if s.JournalExecFn == nil {
		hx := c.HostExec
		s.JournalExecFn = func(ctx context.Context, args ...string) (string, error) {
			if hx == nil {
				return "", errors.New("no hostexec runner wired")
			}
			return hx.Exec(ctx, hostexec.NSAll, "journalctl", args...)
		}
	}
	if s.HostExecFn == nil {
		hx := c.HostExec
		s.HostExecFn = func(ctx context.Context, budget time.Duration, name string, args ...string) (string, error) {
			if hx == nil {
				return "", errors.New("no hostexec runner wired")
			}
			return hx.ExecCombinedBounded(ctx, hostexec.NSAll, budget, name, args...)
		}
	}
	if s.HostNeighListFn == nil {
		s.HostNeighListFn = defaultHostNeighList
	}
}

func defaultHostNeighList(pid int) ([]netlink.Neigh, map[int]string, error) {
	var (
		neighs     []netlink.Neigh
		ifaceByIdx map[int]string
	)
	err := netlinkx.InNetNS(pid, func() error {
		links, lerr := netlink.LinkList()
		if lerr != nil {
			return lerr
		}
		ifaceByIdx = make(map[int]string, len(links))
		for _, l := range links {
			if attrs := l.Attrs(); attrs != nil {
				ifaceByIdx[attrs.Index] = attrs.Name
			}
		}
		ns, nerr := netlink.NeighList(0, netlink.FAMILY_ALL)
		if nerr != nil {
			return nerr
		}
		neighs = ns
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return neighs, ifaceByIdx, nil
}

// applyDefaults fills the Ctr group's production implementation —
// the one exec seam: a full-argv passthrough onto Systemd.Exec,
// nil-safe the same way the three per-command defaults were (the
// named methods carry the argv each old default hardcoded).
