// routeguard_monitor.go — the bound-socket monitor: a reader
// goroutine turns netlink datagrams into event signals and closes
// done on exit (read error, EOF or fd close), a watcher closes the
// fd on ctx cancel to unblock Read, and the debounce loop collapses
// bursts into one rate-capped restore. done is BROADCAST via
// close() so the reader's exit reaches BOTH the watcher and the
// debounce loop.
package nethealth

import (
	"context"
	"errors"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// routeGuardRead monitors fd: wraps fd in a non-blocking *os.File so
// Go's refcounted netpoller drives Read and SetReadDeadline+Close
// unblocks it cleanly on cancel without FD-reuse hijacking. A reader
// goroutine turns datagrams into event signals and closes done on
// exit (read error, EOF or fd close), a watcher closes the file on ctx
// cancel, and the debounce loop drives the restore. Returns on reader
// exit or cancel (the outer loop then reopens after the backoff).
func (n *NetHealth) routeGuardRead(ctx context.Context, fd int,
	debounce, minRestore time.Duration) {
	if fd < 0 {
		return
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		logger().Debug("route-guard: setnonblock failed — closing socket", "error", err)
		_ = unix.Close(fd)
		return
	}
	f := os.NewFile(uintptr(fd), "netlink-route")
	if f == nil {
		_ = unix.Close(fd)
		return
	}
	// The delete filter arms once per socket session: a rebuilt
	// nebula dev (tun recreate) or a watchdog-conf table renumber
	// only re-reads on the next socket reopen. The ifindex read
	// failing is NOT fatal — matching then falls back to
	// tables+prefs.
	filter := n.nebulaRouteFilter()
	events := make(chan struct{}, 16)
	done := make(chan struct{})
	var closeOnce sync.Once
	closeFile := func() {
		closeOnce.Do(func() {
			_ = f.SetReadDeadline(time.Now())
			_ = f.Close()
		})
	}
	var wg sync.WaitGroup
	// LIFO defers: closeFile unblocks f.Read first, then wg.Wait
	// ensures both goroutines finish before routeGuardRead returns.
	defer wg.Wait()
	defer closeFile()
	wg.Add(2)
	go func() {
		defer wg.Done()
		// Registered before close(done) so it runs AFTER close(done) on
		// panic unwind — done and the file close first so the monitor
		// still unwinds, then the panic is logged and swallowed.
		defer func() {
			if r := recover(); r != nil {
				logger().Error("route-guard: netlink reader panicked — "+
					"monitor exits, socket will reopen",
					"panic", r, "stack", string(debug.Stack()))
			}
		}()
		defer close(done)
		defer closeFile()
		buf := make([]byte, 64*1024)
		enobufs := 0 // overruns seen on THIS socket — warn throttle
		for {
			nr, err := f.Read(buf)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.ENOBUFS) {
				enobufs++
				if enobufs == 1 || enobufs%routeGuardErrEvery == 0 {
					logger().Warn("route-guard: netlink receive queue "+
						"overrun — events lost, forcing a restore",
						"overruns", enobufs)
				}
				select {
				case events <- struct{}{}:
				default:
				}
				continue
			}
			if err != nil || nr == 0 {
				if err != nil && ctx.Err() == nil {
					logger().Debug("route-guard: netlink read failed — "+
						"socket will reopen",
						"error", err)
				}
				return
			}
			if filter.scanDeleteEvents(buf[:nr]) {
				select {
				case events <- struct{}{}:
				default:
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				logger().Error("route-guard: cancel watcher panicked",
					"panic", r, "stack", string(debug.Stack()))
			}
		}()
		select {
		case <-ctx.Done():
			closeFile() // unblock f.Read via SetReadDeadline+Close → reader exits → done closes
		case <-done:
		}
	}()
	// bash parity: restore once up front — the guard must catch rules
	// lost while it was down (boot race), not only fresh deletes.
	n.restoreRouteGuard(ctx)
	routeGuardDebounceLoop(ctx, events, done, debounce, minRestore,
		n.restoreRouteGuard)
}

// routeGuardDebounceLoop collapses event bursts into one restore:
// trailing-edge debounce after the last event, plus a minimum
// interval between restores — the exec-storm cap (Cilium pod-route
// churn emits IPv4 DEL events for minutes at a time and each restore
// runs ~20 subcommands). A fire inside the interval is re-armed for
// the window's end rather than dropped, so the last burst of a flap
// still lands exactly one restore. done (reader exit) aborts the
// monitor.
func routeGuardDebounceLoop(ctx context.Context, events <-chan struct{},
	done <-chan struct{}, debounce, minRestore time.Duration,
	reconcile func(context.Context)) {
	var lastRestore time.Time // zero → the first burst restores at once
	var timer *time.Timer
	var fire <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-events:
			if timer == nil {
				timer = time.NewTimer(debounce)
			} else {
				// Go 1.23+ Timer.Reset stops and discards any unreceived stale tick.
				timer.Reset(debounce)
			}
			fire = timer.C
		case <-fire:
			fire = nil // disarm until the next event/re-arm
			if wait := minRestore - time.Since(lastRestore); wait > 0 {
				timer.Reset(wait)
				fire = timer.C
				continue
			}
			lastRestore = time.Now()
			reconcile(ctx)
		}
	}
}
