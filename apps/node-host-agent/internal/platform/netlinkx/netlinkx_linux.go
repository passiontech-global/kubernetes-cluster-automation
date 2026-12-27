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
	"io"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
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

// sameNetNS1Cache memoizes a successful SameNetNS(1) verdict for the
// process lifetime — every caller here targets pid 1 (host init under
// hostPID:true), and a pod's hostNetwork status is fixed at start.
// Unlike sync.OnceValues, transient startup errors are NOT cached so
// subsequent calls can recover once /proc is ready.
type sameNetNS1Cache struct {
	mu     sync.Mutex
	cached bool
	val    bool
}

func (c *sameNetNS1Cache) get(probe func() (bool, error)) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cached {
		return c.val, nil
	}
	v, err := probe()
	if err != nil {
		return false, err
	}
	c.val = v
	c.cached = true
	return v, nil
}

var sameNetNS1 sameNetNS1Cache

// sameNetNSFor resolves the pid-1 verdict through the cache; other
// pids stat fresh.
func sameNetNSFor(pid int) (bool, error) {
	if pid == 1 {
		return sameNetNS1.get(func() (bool, error) { return SameNetNS(1) })
	}
	return SameNetNS(pid)
}

const maxDumpInterruptedAttempts = 3

// retryDumpInterrupted retries netlink dump calls up to
// maxDumpInterruptedAttempts when the kernel signals NLM_F_DUMP_INTR
// (netlink.ErrDumpInterrupted) due to concurrent table churn.
func retryDumpInterrupted[T any](fn func() (T, error)) (T, error) {
	var zero T
	for attempt := range maxDumpInterruptedAttempts {
		v, err := fn()
		if err == nil {
			return v, nil
		}
		if !errors.Is(err, netlink.ErrDumpInterrupted) || attempt+1 >= maxDumpInterruptedAttempts {
			return zero, err
		}
	}
	return zero, nil
}

type netnsOps struct {
	sameNetNS    func(int) (bool, error)
	openSelf     func() (io.Closer, int, error)
	openTarget   func(int) (io.Closer, int, error)
	setns        func(fd, nstype int) error
	lockThread   func()
	unlockThread func()
}

func defaultNetnsOps() netnsOps {
	return netnsOps{
		sameNetNS: sameNetNSFor,
		openSelf: func() (io.Closer, int, error) {
			f, err := openThreadSelfNetNS()
			if err != nil {
				return nil, -1, err
			}
			return f, int(f.Fd()), nil
		},
		openTarget: func(pid int) (io.Closer, int, error) {
			f, err := os.Open(netNSPath(pid))
			if err != nil {
				return nil, -1, err
			}
			return f, int(f.Fd()), nil
		},
		setns:        unix.Setns,
		lockThread:   runtime.LockOSThread,
		unlockThread: runtime.UnlockOSThread,
	}
}

// InNetNS runs fn with the calling thread's network namespace set
// to pid's — a no-op wrapper when already shared. fn executes on a
// dedicated goroutine locked to its OS thread for the setns window;
// the original ns fd is restored before the thread unlocks. When
// the restore fails or fn panics the thread is QUARANTINED: the
// goroutine returns without calling UnlockOSThread, so the Go
// runtime terminates that locked OS thread cleanly instead of
// returning a possibly foreign-netns M to the scheduler pool or
// leaking the goroutine.
func InNetNS(pid int, fn func() error) error {
	return inNetNSWith(pid, defaultNetnsOps(), fn)
}

func inNetNSWith(pid int, ops netnsOps, fn func() error) error {
	same, err := ops.sameNetNS(pid)
	if err != nil {
		return err
	}
	if same {
		return fn()
	}
	type outcome struct{ err error }
	done := make(chan outcome, 1)
	go func() {
		var res outcome
		// Send res LAST, after self.Close / target.Close / unlockThread defers complete.
		defer func() {
			done <- res
		}()
		ops.lockThread()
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
			ops.unlockThread()
		}()
		defer func() {
			if r := recover(); r != nil {
				res = outcome{err: fmt.Errorf("netns fn panic: %v\n%s", r, debug.Stack())}
			}
		}()

		self, selfFd, err := ops.openSelf()
		if err != nil {
			res = outcome{err: fmt.Errorf("open self netns: %w", err)}
			return
		}
		defer func() { _ = self.Close() }()
		target, targetFd, err := ops.openTarget(pid)
		if err != nil {
			res = outcome{err: fmt.Errorf("open pid %d netns: %w", pid, err)}
			return
		}
		defer func() { _ = target.Close() }()

		if err := ops.setns(targetFd, unix.CLONE_NEWNET); err != nil {
			res = outcome{err: fmt.Errorf("setns pid %d netns: %w", pid, err)}
			return // still in the original ns — safe to unlock
		}
		dirty = true
		fnErr := fn()
		// Restore unconditionally — even on fn error the thread
		// must not carry the host ns into unrelated work.
		if rerr := ops.setns(selfFd, unix.CLONE_NEWNET); rerr != nil {
			if fnErr != nil {
				res = outcome{err: fmt.Errorf("restore netns: %w (fn err: %w)", rerr, fnErr)}
			} else {
				res = outcome{err: fmt.Errorf("restore netns: %w", rerr)}
			}
			return // dirty stays true — the M is quarantined
		}
		dirty = false
		res = outcome{err: fnErr}
	}()
	return (<-done).err
}

const defaultRouteHandleTimeout = 5 * time.Second

type routeHandleOps interface {
	LinkByName(name string) (netlink.Link, error)
	LinkList() ([]netlink.Link, error)
	LinkDel(link netlink.Link) error
	LinkSetTxQLen(link netlink.Link, txqlen int) error
	AddrList(link netlink.Link, family int) ([]netlink.Addr, error)
	RouteListFiltered(family int, filter *netlink.Route, filterMask uint64) ([]netlink.Route, error)
	RouteDel(route *netlink.Route) error
	RouteReplace(route *netlink.Route) error
	RouteGetWithOptions(destination net.IP, options *netlink.RouteGetOptions) ([]netlink.Route, error)
	RuleList(family int) ([]netlink.Rule, error)
	RuleAdd(rule *netlink.Rule) error
	RuleDel(rule *netlink.Rule) error
	NeighList(linkIndex, family int) ([]netlink.Neigh, error)
	NeighDel(neigh *netlink.Neigh) error
	QdiscList(link netlink.Link) ([]netlink.Qdisc, error)
	QdiscReplace(qdisc netlink.Qdisc) error
	SetSocketTimeout(to time.Duration) error
	Close()
}

var errClosedRouteSession = errors.New("netlinkx: closed or uninitialized route session")

// RouteSession holds a single NETLINK_ROUTE handle bound to pid's
// network namespace with the 5s socket timeout. Callers performing
// multiple route/rule/link reads and mutations reuse the handle via
// WithRouteSession (or OpenRouteSession + Close), paying LockOSThread/setns
// and socket setup once instead of per operation. All reserved-table,
// protected-rule, and loopback guards apply identically.
type RouteSession struct {
	h routeHandleOps
}

func openRouteHandleInNS(pid int, nsOps netnsOps, newHandle func() (routeHandleOps, error)) (routeHandleOps, error) {
	var h routeHandleOps
	err := inNetNSWith(pid, nsOps, func() error {
		var herr error
		h, herr = newHandle()
		return herr
	})
	if err != nil {
		if h != nil {
			h.Close()
		}
		return nil, fmt.Errorf("netlink handle in pid %d netns: %w", pid, err)
	}
	if h == nil {
		return nil, fmt.Errorf("netlink handle in pid %d netns: nil handle", pid)
	}
	if err := h.SetSocketTimeout(defaultRouteHandleTimeout); err != nil {
		h.Close()
		return nil, fmt.Errorf("netlink set socket timeout: %w", err)
	}
	return h, nil
}

// OpenRouteSession opens a NETLINK_ROUTE session bound to pid's network namespace.
func OpenRouteSession(pid int) (*RouteSession, error) {
	return openRouteSessionWith(pid, defaultNetnsOps(), func() (routeHandleOps, error) {
		return netlink.NewHandle(unix.NETLINK_ROUTE)
	})
}

func openRouteSessionWith(pid int, nsOps netnsOps, newHandle func() (routeHandleOps, error)) (*RouteSession, error) {
	h, err := openRouteHandleInNS(pid, nsOps, newHandle)
	if err != nil {
		return nil, err
	}
	return &RouteSession{h: h}, nil
}

// Close releases the underlying NETLINK_ROUTE handle. Safe on nil or closed sessions.
func (s *RouteSession) Close() error {
	if s == nil || s.h == nil {
		return nil
	}
	h := s.h
	s.h = nil
	h.Close()
	return nil
}

func (s *RouteSession) handle() (routeHandleOps, error) {
	if s == nil || s.h == nil {
		return nil, errClosedRouteSession
	}
	return s.h, nil
}

// WithRouteSession opens a scoped RouteSession for pid's netns, invokes fn,
// and closes the session handle unconditionally on return or panic.
func WithRouteSession(pid int, fn func(*RouteSession) error) error {
	sess, err := OpenRouteSession(pid)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()
	if fn == nil {
		return nil
	}
	return fn(sess)
}

// Rules returns the policy routing rules of pid's netns —
// `ip rule show` parity.
func Rules(pid int) ([]netlink.Rule, error) {
	var out []netlink.Rule
	err := WithRouteSession(pid, func(s *RouteSession) error {
		var rerr error
		out, rerr = s.Rules()
		return rerr
	})
	return out, err
}

// Rules returns all policy routing rules visible to this session.
func (s *RouteSession) Rules() ([]netlink.Rule, error) {
	h, err := s.handle()
	if err != nil {
		return nil, err
	}
	return retryDumpInterrupted(func() ([]netlink.Rule, error) {
		return h.RuleList(netlink.FAMILY_ALL)
	})
}

// RulesV4 returns the IPv4 policy routing rules of pid's netns —
// `ip -4 rule show` parity — filtered to unix.AF_INET.
func RulesV4(pid int) ([]netlink.Rule, error) {
	var out []netlink.Rule
	err := WithRouteSession(pid, func(s *RouteSession) error {
		var rerr error
		out, rerr = s.RulesV4()
		return rerr
	})
	return out, err
}

// RulesV4 returns the IPv4 policy routing rules visible to this session.
func (s *RouteSession) RulesV4() ([]netlink.Rule, error) {
	h, err := s.handle()
	if err != nil {
		return nil, err
	}
	out, err := retryDumpInterrupted(func() ([]netlink.Rule, error) {
		return h.RuleList(netlink.FAMILY_V4)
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
	err := WithRouteSession(pid, func(s *RouteSession) error {
		var aerr error
		out, aerr = s.LinkAddrs(name)
		return aerr
	})
	return out, err
}

// LinkAddrs lists every address bound to the named link in this session's netns.
func (s *RouteSession) LinkAddrs(name string) ([]netlink.Addr, error) {
	h, err := s.handle()
	if err != nil {
		return nil, err
	}
	link, lerr := h.LinkByName(name)
	if lerr != nil {
		return nil, lerr
	}
	return retryDumpInterrupted(func() ([]netlink.Addr, error) {
		return h.AddrList(link, netlink.FAMILY_ALL)
	})
}

func validateLinkDel(name string) error {
	if IsProtectedLink(name) {
		return fmt.Errorf("link del: refusing to delete protected interface %q", name)
	}
	return nil
}

// LinkDel deletes one interface by name in pid's netns —
// `ip link delete <name>` parity for the calico orphan-veth GC,
// minus the fork+exec the shell-out cost every confirmed delete.
// Refuses empty names and the loopback interface ("lo").
// Missing interfaces surface LinkNotFoundError (matching `ip link delete`).
func LinkDel(pid int, name string) error {
	if err := validateLinkDel(name); err != nil {
		return err
	}
	return WithRouteSession(pid, func(s *RouteSession) error {
		return s.LinkDel(name)
	})
}

// LinkDel deletes one interface by name in this session's netns.
func (s *RouteSession) LinkDel(name string) error {
	if err := validateLinkDel(name); err != nil {
		return err
	}
	h, err := s.handle()
	if err != nil {
		return err
	}
	l, err := h.LinkByName(name)
	if err != nil {
		return err
	}
	return h.LinkDel(l)
}

func validateRouteGetVia(dst net.IP) error {
	if dst == nil {
		return errors.New("route get: nil destination")
	}
	return nil
}

// RouteGetVia resolves the gateway IP selected for dst with fwmark in
// pid's netns — `ip -o route get <dst> mark <mark>` parity without
// forking. Returns nil gateway when the route is directly connected.
func RouteGetVia(pid int, dst net.IP, mark uint32) (net.IP, error) {
	if err := validateRouteGetVia(dst); err != nil {
		return nil, err
	}
	var via net.IP
	err := WithRouteSession(pid, func(s *RouteSession) error {
		var gerr error
		via, gerr = s.RouteGetVia(dst, mark)
		return gerr
	})
	return via, err
}

// RouteGetVia resolves the gateway IP selected for dst with fwmark in this session's netns.
func (s *RouteSession) RouteGetVia(dst net.IP, mark uint32) (net.IP, error) {
	if err := validateRouteGetVia(dst); err != nil {
		return nil, err
	}
	h, err := s.handle()
	if err != nil {
		return nil, err
	}
	routes, rerr := h.RouteGetWithOptions(dst, &netlink.RouteGetOptions{Mark: mark})
	if rerr != nil {
		return nil, rerr
	}
	if len(routes) > 0 && len(routes[0].Gw) > 0 {
		return routes[0].Gw, nil
	}
	return nil, nil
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
	if _, ok := nudStateBit(nud); !ok {
		return 0, fmt.Errorf("flush neighbors: unsupported nud state %q", nud)
	}
	var deleted int
	err := WithRouteSession(pid, func(s *RouteSession) error {
		var ferr error
		deleted, ferr = s.FlushNeighbors(ipv6, nud)
		return ferr
	})
	return deleted, err
}

// FlushNeighbors deletes neighbor-table entries matching nud in this session's netns.
func (s *RouteSession) FlushNeighbors(ipv6 bool, nud string) (int, error) {
	bit, ok := nudStateBit(nud)
	if !ok {
		return 0, fmt.Errorf("flush neighbors: unsupported nud state %q", nud)
	}
	h, err := s.handle()
	if err != nil {
		return 0, err
	}
	family := unix.AF_INET
	if ipv6 {
		family = unix.AF_INET6
	}
	neighs, lerr := retryDumpInterrupted(func() ([]netlink.Neigh, error) {
		return h.NeighList(0, family)
	})
	if lerr != nil {
		return 0, lerr
	}
	deleted := 0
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
	return deleted, firstErr
}
