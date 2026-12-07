// bastion_pool.go — cached ssh_proxyjump Bastion lifecycle for sshDialer:
// on-demand open, single retry with eviction on channel/handshake failure,
// and coordinated close/invalidation on ctx cancel or lease loss.
package hubsync

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/sshclient"
)

func isBastionTargetChannelErr(err error) bool {
	var oce *ssh.OpenChannelError
	return errors.As(err, &oce) && oce.Reason == ssh.ConnectionFailed
}

// dialViaBastion resolves (or opens) the cached Bastion for the
// target's ssh_proxyjump spec and dials the target through it. A
// bastion transport/prohibited failure evicts the cached bastion and
// retries once on a fresh one — a blackholed jump conn would
// otherwise fail every remaining target of the cycle. A target-side
// ssh.ConnectionFailed proves the bastion itself is healthy, so it is
// kept cached without redial churn.
func (d *sshDialer) dialViaBastion(ctx context.Context,
	cfg *sshclient.Config, t Target) (*sshclient.Link, error) {
	b, err := d.bastion(ctx, cfg, t.ProxyJump)
	if err != nil {
		return nil, err
	}
	link, err := cfg.DialVia(ctx, t.SSHUser, t.IP, b)
	if err == nil {
		return link, nil
	}
	if isBastionTargetChannelErr(err) {
		return nil, err
	}
	d.dropBastion(t.ProxyJump, b)
	b2, err2 := d.bastion(ctx, cfg, t.ProxyJump)
	if err2 != nil {
		return nil, fmt.Errorf("%w (bastion redial: %w)", err, err2)
	}
	link2, err3 := cfg.DialVia(ctx, t.SSHUser, t.IP, b2)
	if err3 != nil {
		if !isBastionTargetChannelErr(err3) {
			d.dropBastion(t.ProxyJump, b2)
		}
		return nil, fmt.Errorf("%w (after bastion redial: %w)", err, err3)
	}
	return link2, nil
}

// bastion returns the cached Bastion for spec, opening it on first
// use. The open itself runs outside the mutex (a WAN handshake must
// not serialize unrelated specs); closed bastions are evicted, and a
// concurrent closeBastions() (jumpGen bump) or cancelled ctx closes
// the newly opened bastion before returning.
func (d *sshDialer) bastion(ctx context.Context,
	cfg *sshclient.Config, spec string) (*sshclient.Bastion, error) {
	d.mu.Lock()
	if b := d.jumps[spec]; b != nil {
		if !b.Closed() {
			d.mu.Unlock()
			return b, nil
		}
		delete(d.jumps, spec)
	}
	gen := d.jumpGen
	d.mu.Unlock()
	b, err := cfg.OpenBastion(ctx, spec)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	if d.jumpGen != gen || ctx.Err() != nil {
		d.mu.Unlock()
		_ = b.Close()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}
	if d.jumps == nil {
		d.jumps = map[string]*sshclient.Bastion{}
	}
	if old := d.jumps[spec]; old != nil && !old.Closed() {
		d.mu.Unlock()
		_ = b.Close()
		return old, nil
	}
	d.jumps[spec] = b
	d.mu.Unlock()
	return b, nil
}

// dropBastion evicts b for spec — only when the cache still holds
// THIS conn (a concurrent redial may already have replaced it).
func (d *sshDialer) dropBastion(spec string, b *sshclient.Bastion) {
	d.mu.Lock()
	if d.jumps[spec] == b {
		delete(d.jumps, spec)
	}
	d.mu.Unlock()
	_ = b.Close()
}

// closeBastions closes and drops all cached bastions (e.g. on ctx
// cancellation or lease loss) and bumps jumpGen so any in-flight
// OpenBastion does not repopulate the cache.
func (d *sshDialer) closeBastions() {
	d.mu.Lock()
	d.jumpGen++
	if len(d.jumps) == 0 {
		d.jumps = nil
		d.mu.Unlock()
		return
	}
	toClose := make([]*sshclient.Bastion, 0, len(d.jumps))
	for _, b := range d.jumps {
		if b != nil {
			toClose = append(toClose, b)
		}
	}
	d.jumps = nil
	d.mu.Unlock()
	for _, b := range toClose {
		_ = b.Close()
	}
}
