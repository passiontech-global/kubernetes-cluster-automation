//go:build linux

// netlinkx_linux.go — the agent's Go-native host-network reader:
// the replacement for `nsenter ip route/rule/link` and
// `ss`-style socket-state probes that used to fork per cycle. It
// reads the ROUTE TABLE, POLICY RULES, LINK STATE and TCP
// socket-state counts through vishvananda/netlink +
// NETLINK_SOCK_DIAG, plus the cheap /proc/<pid>/net/sockstat{,6}
// aggregates (sockstat_linux.go).
//
// Netns contract: the agent pod runs in its OWN network namespace
// unless it is hostNetwork — its netlink view would show pod routes,
// not the host's. SameNetNS compares (dev,ino) of
// /proc/self/ns/net vs /proc/<pid>/ns/net (hostPID:true makes
// /proc the HOST proc, so pid 1 is host init). Route/rule/link
// reads bind a netlink.Handle inside the target ns once via
// netlink.NewHandleAt (vishvananda/netns) — the kernel keeps the
// socket in that ns, so the calling thread NEVER carries a foreign
// netns between calls. The raw NETLINK_SOCK_DIAG dump in
// sockdiag_linux.go still needs a scoped setns; InNetNS runs it on
// a dedicated OS thread that is quarantined (never UnlockOSThread)
// when the restore fails or fn panics — a dirty M returned to the
// scheduler pool would hand the host netns to unrelated goroutines.
//
// linux-only by construction — the agent only builds for linux.
package netlinkx

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// netNSPath is /proc/<pid>/ns/net under the HOST proc view
// (hostPID:true mounts host /proc at /proc even when HostRoot is
// /host — the nsenter wrap covers commands, not this file).
func netNSPath(pid int) string {
	return fmt.Sprintf("/proc/%d/ns/net", pid)
}

func statThreadSelfNetNS() (os.FileInfo, error) {
	if st, err := os.Stat("/proc/thread-self/ns/net"); err == nil {
		return st, nil
	}
	return os.Stat(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()))
}

func openThreadSelfNetNS() (*os.File, error) {
	if f, err := os.Open("/proc/thread-self/ns/net"); err == nil {
		return f, nil
	}
	return os.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()))
}

// SameNetNS reports whether the process's network namespace is the
// same inode as pid's — hostNetwork pods share it (direct netlink
// calls cost nothing extra); regular pods must bind into it first.
// Locks the calling OS thread and reads /proc/thread-self/ns/net so
// a concurrent InNetNS call on M0 never corrupts the verdict.
func SameNetNS(pid int) (bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	self, err := statThreadSelfNetNS()
	if err != nil {
		return false, fmt.Errorf("stat self netns: %w", err)
	}
	other, err := os.Stat(netNSPath(pid))
	if err != nil {
		return false, fmt.Errorf("stat pid %d netns: %w", pid, err)
	}
	return os.SameFile(self, other), nil
}

// sameNetNS1 memoizes SameNetNS(1) for the process lifetime — every
// caller here targets pid 1 (host init under hostPID:true), and a
// pod's hostNetwork status is fixed at start, so the two /proc stat
// reads per InNetNS/routeHandle call re-bought the same verdict
// every 15s cycle. sync.OnceValues caches the (bool, error) pair;
// an error result is sticky exactly like a pod whose netns view
// broke mid-run would be.
var sameNetNS1 = sync.OnceValues(func() (bool, error) { return SameNetNS(1) })

// sameNetNSFor resolves the pid-1 verdict through the cache; other
// pids stat fresh.
func sameNetNSFor(pid int) (bool, error) {
	if pid == 1 {
		return sameNetNS1()
	}
	return SameNetNS(pid)
}

// InNetNS runs fn with the calling thread's network namespace set
// to pid's — a no-op wrapper when already shared. fn executes on a
// dedicated goroutine locked to its OS thread for the setns window;
// the original ns fd is restored before the thread unlocks. When
// the restore fails or fn panics the thread is QUARANTINED: the
// goroutine parks forever without UnlockOSThread, so a possibly
// foreign-netns M never re-enters the scheduler pool — leaking one
// thread is cheaper than polluting every goroutine that lands on it.
func InNetNS(pid int, fn func() error) error {
	same, err := sameNetNSFor(pid)
	if err != nil {
		return err
	}
	if same {
		return fn()
	}
	type outcome struct{ err error }
	done := make(chan outcome, 1)
	go func() {
		runtime.LockOSThread()
		// dirty flips true the moment setns(target) succeeds —
		// from there on the thread MUST NOT return to the pool
		// unless the original ns is provably restored.
		dirty := false
		defer func() {
			if dirty {
				// Return without UnlockOSThread: Go terminates the locked OS
				// thread cleanly instead of leaking both goroutine and M.
				return
			}
			runtime.UnlockOSThread()
		}()
		defer func() {
			if r := recover(); r != nil {
				done <- outcome{err: fmt.Errorf("netns fn panic: %v\n%s", r, debug.Stack())}
			}
		}()

		self, err := openThreadSelfNetNS()
		if err != nil {
			done <- outcome{err: fmt.Errorf("open self netns: %w", err)}
			return
		}
		defer func() { _ = self.Close() }()
		target, err := os.Open(netNSPath(pid))
		if err != nil {
			done <- outcome{err: fmt.Errorf("open pid %d netns: %w", pid, err)}
			return
		}
		defer func() { _ = target.Close() }()

		if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
			done <- outcome{err: fmt.Errorf("setns pid %d netns: %w", pid, err)}
			return // still in the original ns — safe to unlock
		}
		dirty = true
		fnErr := fn()
		// Restore unconditionally — even on fn error the thread
		// must not carry the host ns into unrelated work.
		if rerr := unix.Setns(int(self.Fd()), unix.CLONE_NEWNET); rerr != nil {
			if fnErr != nil {
				done <- outcome{err: fmt.Errorf("restore netns: %w (fn err: %w)", rerr, fnErr)}
			} else {
				done <- outcome{err: fmt.Errorf("restore netns: %w", rerr)}
			}
			return // dirty stays true — the M is quarantined
		}
		dirty = false
		done <- outcome{err: fnErr}
	}()
	return (<-done).err
}

// routeHandle returns a NETLINK_ROUTE handle bound to pid's netns.
// NewHandleAt setns'es only for the socket bind (inside
// nl.GetNetlinkSocketAt's own locked thread window) — the sockets
// then live in the target ns permanently, so Routes/Rules/Links/
// LinkByName never touch the calling thread's netns at all.
func routeHandle(pid int) (*netlink.Handle, error) {
	same, err := sameNetNSFor(pid)
	if err != nil {
		return nil, err
	}
	if same {
		return netlink.NewHandle(unix.NETLINK_ROUTE)
	}
	ns, err := netns.GetFromPid(pid)
	if err != nil {
		return nil, fmt.Errorf("open pid %d netns: %w", pid, err)
	}
	defer func() { _ = ns.Close() }()
	h, err := netlink.NewHandleAt(ns, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("netlink handle in pid %d netns: %w", pid, err)
	}
	return h, nil
}

const defaultRouteHandleTimeout = 5 * time.Second

func withRouteHandle(pid int, fn func(*netlink.Handle) error) error {
	h, err := routeHandle(pid)
	if err != nil {
		return err
	}
	defer h.Close()
	if err := h.SetSocketTimeout(defaultRouteHandleTimeout); err != nil {
		return fmt.Errorf("netlink set socket timeout: %w", err)
	}
	return fn(h)
}

// Rules returns the policy routing rules of pid's netns —
// `ip rule show` parity.
func Rules(pid int) ([]netlink.Rule, error) {
	var out []netlink.Rule
	err := withRouteHandle(pid, func(h *netlink.Handle) error {
		var rerr error
		out, rerr = h.RuleList(netlink.FAMILY_ALL)
		return rerr
	})
	return out, err
}

// RulesV4 returns the IPv4 policy routing rules of pid's netns —
// `ip -4 rule show` parity — filtered to unix.AF_INET.
func RulesV4(pid int) ([]netlink.Rule, error) {
	var out []netlink.Rule
	err := withRouteHandle(pid, func(h *netlink.Handle) error {
		var rerr error
		out, rerr = h.RuleList(netlink.FAMILY_V4)
		return rerr
	})
	if err != nil {
		return nil, err
	}
	return FilterIPv4Rules(out), nil
}

// LinkAddrs lists every address bound to the named link in pid's
// netns — `ip -o addr show dev <name>` parity without the fork.
// A missing link surfaces the LinkByName error, the same
// non-zero-exit shape the ip CLI gave callers.
func LinkAddrs(pid int, name string) ([]netlink.Addr, error) {
	var out []netlink.Addr
	err := withRouteHandle(pid, func(h *netlink.Handle) error {
		link, lerr := h.LinkByName(name)
		if lerr != nil {
			return lerr
		}
		var aerr error
		out, aerr = h.AddrList(link, netlink.FAMILY_ALL)
		return aerr
	})
	return out, err
}

// LinkDel deletes one interface by name in pid's netns —
// `ip link delete <name>` parity for the calico orphan-veth GC,
// minus the fork+exec the shell-out cost every confirmed delete.
// Refuses empty names and the loopback interface ("lo").
func LinkDel(pid int, name string) error {
	if IsProtectedLink(name) {
		return fmt.Errorf("link del: refusing to delete protected interface %q", name)
	}
	return withRouteHandle(pid, func(h *netlink.Handle) error {
		l, err := h.LinkByName(name)
		if err != nil {
			return err
		}
		return h.LinkDel(l)
	})
}

// RouteGetVia resolves the gateway IP selected for dst with fwmark in
// pid's netns — `ip -o route get <dst> mark <mark>` parity without
// forking. Returns nil gateway when the route is directly connected.
func RouteGetVia(pid int, dst net.IP, mark uint32) (net.IP, error) {
	if dst == nil {
		return nil, errors.New("route get: nil destination")
	}
	var via net.IP
	err := withRouteHandle(pid, func(h *netlink.Handle) error {
		routes, rerr := h.RouteGetWithOptions(dst, &netlink.RouteGetOptions{Mark: mark})
		if rerr != nil {
			return rerr
		}
		if len(routes) > 0 && len(routes[0].Gw) > 0 {
			via = routes[0].Gw
		}
		return nil
	})
	return via, err
}

func nudStateBit(nud string) (int, bool) {
	switch nud {
	case "failed":
		return netlink.NUD_FAILED, true
	case "stale":
		return netlink.NUD_STALE, true
	case "reachable":
		return netlink.NUD_REACHABLE, true
	default:
		return 0, false
	}
}

// FlushNeighbors deletes neighbor-table entries matching nud ("failed",
// "stale", "reachable") in pid's netns (`ip -4/-6 neigh flush nud <nud>`
// parity without forking).
func FlushNeighbors(pid int, ipv6 bool, nud string) (int, error) {
	bit, ok := nudStateBit(nud)
	if !ok {
		return 0, fmt.Errorf("flush neighbors: unsupported nud state %q", nud)
	}
	family := unix.AF_INET
	if ipv6 {
		family = unix.AF_INET6
	}
	deleted := 0
	err := withRouteHandle(pid, func(h *netlink.Handle) error {
		neighs, lerr := h.NeighList(0, family)
		if lerr != nil {
			return lerr
		}
		var firstErr error
		for i := range neighs {
			if neighs[i].State&bit == 0 {
				continue
			}
			if derr := h.NeighDel(&neighs[i]); derr != nil {
				if errors.Is(derr, unix.ENOENT) {
					continue
				}
				if firstErr == nil {
					firstErr = derr
				}
				continue
			}
			deleted++
		}
		return firstErr
	})
	return deleted, err
}
