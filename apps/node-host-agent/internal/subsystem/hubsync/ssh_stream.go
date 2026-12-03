// ssh_stream.go — streaming stdin upload over an SSH session (streamCmd)
// with unified idleWatch bounding both direct DeadlineConn links and
// shared-bastion links without mutating shared Bastion.Net deadlines.
package hubsync

import (
	"context"
	"fmt"
	"io"
	"sync/atomic"
	"time"
)

// deadlineWriter re-arms the idle watchdog after every successful write —
// the sliding bound streamCmd's upload rides.
type deadlineWriter struct {
	w   io.Writer
	arm func()
}

func (d *deadlineWriter) Write(p []byte) (int, error) {
	n, err := d.w.Write(p)
	if n > 0 {
		d.arm()
	}
	return n, err
}

// idleWatch unifies the sliding idle deadline across direct links
// (DeadlineConn.SetDeadline) and shared-bastion links (local atomic
// timestamp + timer so Bastion.Net's shared deadline stays untouched).
type idleWatch struct {
	idle       time.Duration
	arm        func()
	timer      *time.Timer
	lastActive atomic.Pointer[time.Time]
}

func newIdleWatch(c *sshConn, idle time.Duration, capDL time.Time) *idleWatch {
	w := &idleWatch{idle: idle}
	if !c.link.JumpShared {
		dc := c.link.DeadlineConn()
		w.arm = func() {
			dl := time.Now().Add(idle)
			if !capDL.IsZero() && capDL.Before(dl) {
				dl = capDL
			}
			_ = dc.SetDeadline(dl)
		}
		w.arm()
		return w
	}
	now := time.Now()
	w.lastActive.Store(&now)
	w.arm = func() {
		t := time.Now()
		w.lastActive.Store(&t)
	}
	w.timer = time.NewTimer(idle)
	return w
}

func (w *idleWatch) C() <-chan time.Time {
	if w.timer == nil {
		return nil
	}
	return w.timer.C
}

// expired reports whether the idle window has genuinely elapsed since
// the last arm; if activity happened after the timer was set, it resets
// the timer for the remaining slice and returns false.
func (w *idleWatch) expired() bool {
	elapsed := time.Since(*w.lastActive.Load())
	if elapsed < w.idle {
		w.timer.Reset(w.idle - elapsed)
		return false
	}
	return true
}

func (w *idleWatch) stop() {
	if w.timer != nil {
		w.timer.Stop()
	}
}

// streamCmd runs cmd on one session with r piped to its stdin —
// the shared body of Write and PutAtomic.
func (c *sshConn) streamCmd(ctx context.Context, cmd string, r io.Reader) error {
	sess, unbind, err := c.link.NewSession(ctx, c.log, c.timeout)
	if err != nil {
		return err
	}
	defer unbind()
	defer func() { _ = sess.Close() }()
	stdin, err := sess.StdinPipe()
	if err != nil {
		return err
	}
	idle := c.timeout
	if idle <= 0 {
		idle = 15 * time.Second
	}
	runCtx := ctx
	var cancelRun context.CancelFunc
	if c.opTimeout > 0 {
		runCtx, cancelRun = context.WithTimeout(ctx, c.opTimeout)
		defer cancelRun()
	}
	var capDL time.Time
	if dl, ok := runCtx.Deadline(); ok {
		capDL = dl
	}
	watch := newIdleWatch(c, idle, capDL)
	defer watch.stop()

	done := make(chan error, 1)
	go func() {
		if err := sess.Start(cmd); err != nil {
			done <- err
			return
		}
		_, cerr := io.Copy(&deadlineWriter{w: stdin, arm: watch.arm}, r)
		_ = stdin.Close()
		if cerr != nil {
			done <- cerr
			return
		}
		// Re-arm once for the remote tail (chmod/sync/mv after the
		// last stdin byte) — same idle quantum, still under capDL.
		watch.arm()
		done <- sess.Wait()
	}()

	for {
		select {
		case <-runCtx.Done():
			if werr := c.link.CloseWait(done, 0); werr != nil {
				c.log.Debug("hubsync: ssh write wait failed after cancel", "error", werr)
			}
			return streamCtxErr(ctx, runCtx)
		case <-watch.C():
			if !watch.expired() {
				continue
			}
			if werr := c.link.CloseWait(done, 0); werr != nil {
				c.log.Debug("hubsync: ssh write wait failed after idle timeout", "error", werr)
			}
			return fmt.Errorf("ssh stream idle timeout after %s: %w", idle, context.DeadlineExceeded)
		case err := <-done:
			if err != nil {
				if cerr := streamCtxErr(ctx, runCtx); cerr != nil {
					return cerr
				}
			}
			return err
		}
	}
}

func streamCtxErr(ctx, runCtx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return runCtx.Err()
}
