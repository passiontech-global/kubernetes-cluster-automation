package hubsync

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/sshclient"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

// Conn is the remote-host seam — one SSH session channel to a target.
// Run executes a shell command and returns its trimmed combined
// output; a non-zero remote exit is an error carrying ExitStatus
// (see ExitError). Write streams content into a remote path (NOT
// atomic — callers stage to a tmp path then chmod+mv via Run).
type Conn interface {
	Run(ctx context.Context, cmd string) (string, error)
	Write(ctx context.Context, remotePath string, r io.Reader) error
	Close() error
	// StageSuffix is the per-connection staging nonce appended to
	// putAtomic's tmp path — "" keeps the deterministic
	// `.<name>.tmp` (test fakes); the real dialer returns a
	// per-dial nonce so two overlapping converge runs can never
	// write the same staging inode.
	StageSuffix() string
}

// Dialer opens a Conn to a target — the unit-test seam (fakes record
// commands/writes instead of doing SSH).
type Dialer interface {
	Dial(ctx context.Context, t Target) (Conn, error)
}

// ExitError is the non-zero-remote-exit contract — *ssh.ExitError
// satisfies it, and test fakes implement it to simulate "file absent"
// (sha256sum exit 1) vs transport failures.
type ExitError interface {
	error
	ExitStatus() int
}

// tmpPath is the staging path for an atomic write:
// /usr/local/bin/node-host-agent → /usr/local/bin/.node-host-agent.tmp
// (+ ".<nonce>" when the conn carries a StageSuffix — the real
// dialer stamps one per run so overlapping syncs never share a
// staging inode; the deterministic form stays for fakes).
func tmpPath(p, suffix string) string {
	tmp := path.Dir(p) + "/." + path.Base(p) + ".tmp"
	if suffix != "" {
		tmp += "." + suffix
	}
	return tmp
}

// newSSHDialer only records the dial config — nothing touches the
// key path until Dial (see sshDialer above). stateDir parents the
// TOFU known_hosts (<stateDir>/hubsync_known_hosts); "" disables
// TOFU. The operator known_hosts is the file next to the converge
// key (/etc/node-converge-ssh/known_hosts by default).
func newSSHDialer(keyPath string, port int, timeout, opTimeout time.Duration,
	hostKeySpec string, allowInsecureHostKey bool, stateDir string,
	log *slog.Logger) (*sshDialer, error) {
	if log == nil {
		log = logger()
	}
	knownHosts := sshclient.KnownHostsPath(keyPath)
	tofu := ""
	if stateDir != "" {
		tofu = filepath.Join(stateDir, "hubsync_known_hosts")
	}
	return &sshDialer{
		cfg: sshclient.Config{
			KeyPath: keyPath,
			Port:    port,
			Timeout: timeout,
			// hubsync audit-logs every accepted host key — Log set.
			Log: log,
		},
		opTimeout: opTimeout,
		policy: newHostKeyPolicy(hostKeySpec, knownHosts, tofu,
			port, allowInsecureHostKey, log),
		log: log,
	}, nil
}

func (d *sshDialer) Dial(ctx context.Context, t Target) (Conn, error) {
	// Fail closed when NO trust source exists — pins, a readable
	// known_hosts, a TOFU state dir, or the explicit insecure opt-out.
	// With TOFU configured an empty pin spec is no longer fatal:
	// first contact records the key instead of breaking prod.
	if d.policy == nil || !d.policy.active() {
		return nil, fmt.Errorf("ssh host key verification unavailable "+
			"(%s unset, no known_hosts next to the converge key, "+
			"no watchdog state dir for TOFU) — set the fingerprint, "+
			"mount known_hosts, or %s=1 to allow insecure acceptance "+
			"explicitly",
			envnames.EnvHubsyncSSHHostKeyFingerprint,
			envnames.EnvHubsyncSSHAllowInsecureHostKey)
	}
	// cfg is a per-dial copy: HostKeyVerify is policy state and
	// d.cfg is shared across concurrent target dials — mutating it
	// here would race.
	cfg := d.cfg
	cfg.HostKeyVerify = d.policy.verify
	var link *sshclient.Link
	var err error
	if t.ProxyJump == "" {
		link, err = cfg.Dial(ctx, t.SSHUser, t.IP, "")
	} else {
		link, err = d.dialViaBastion(ctx, &cfg, t)
	}
	if err != nil {
		return nil, err
	}
	return &sshConn{link: link, sudo: needsSudo(t.SSHUser),
		timeout: cfg.Timeout, opTimeout: d.opTimeout, log: d.log,
		nonce: nextStageNonce()}, nil
}

// stageNonceSeq hands out per-dial staging suffixes — pid+counter
// keeps them unique across overlapping runs AND across agent
// restarts on the same target dir.
var stageNonceSeq atomic.Uint64

func nextStageNonce() string {
	return fmt.Sprintf("%d-%d", os.Getpid(), stageNonceSeq.Add(1))
}

// needsSudo reports whether remote ops on the target must escalate —
// hub_converge ran every task with become:true, so a resolved SSH
// user other than root (registry ssh_user / site-map entries like
// lanit→ubuntu) wraps every command in `sudo -n` and streams writes
// through `sudo -n tee`.
func needsSudo(user string) bool { return user != "" && user != "root" }

// sshConn is hubsync's Conn over an established sshclient.Link —
// the sudo wrap, streaming Write and per-op conn bound are the
// converge-specific parts that stayed.
type sshConn struct {
	link    *sshclient.Link
	sudo    bool          // non-root SSH user → wrap ops in sudo -n
	timeout time.Duration // dial/handshake/channel-open budget
	// opTimeout caps one session body's absolute lifetime
	// (TargetTimeout); the body itself rides a sliding idle
	// deadline re-armed per written chunk (streamCmd).
	opTimeout time.Duration
	log       *slog.Logger
	nonce     string // per-dial staging suffix (StageSuffix)
}

func (c *sshConn) Close() error { return c.link.Close() }

// StageSuffix returns this dial's staging nonce — putAtomic appends
// it to the tmp path so concurrent runs never share a staging inode.
func (c *sshConn) StageSuffix() string { return c.nonce }

// commandTimeout returns the SSH command budget for rawCmd. Systemd unit
// mutations (restart, enable --now, daemon-reload) block until ExecStartPost
// finishes (<=45s initial /readyz poll + <=36s soak = <=81s worst-case in
// unit.go), so bounding them by the 15s SSH dial timeout falsely trips the
// Canary-1 rollout breaker while the 90s fallback leaves headroom.
func (c *sshConn) commandTimeout(rawCmd string) time.Duration {
	if strings.HasPrefix(rawCmd, "systemctl ") {
		op := c.opTimeout
		if op <= 0 {
			op = 90 * time.Second
		} else if op > 180*time.Second {
			op = 180 * time.Second
		}
		if op > c.timeout {
			return op
		}
	}
	return c.timeout
}

func (c *sshConn) Run(ctx context.Context, cmd string) (string, error) {
	timeout := c.commandTimeout(cmd)
	if c.sudo {
		cmd = "sudo -n " + cmd
	}
	out, runErr := c.link.CombinedOutputCapped(ctx, c.log, timeout, cmd,
		sshclient.DefaultMaxOutputBytes)
	if runErr != nil && ctx.Err() != nil {
		return "", runErr
	}
	if c.sudo && runErr != nil {
		// A `sudo -n` failure is otherwise a bare "exit status 1" —
		// attach the remote stderr ("sudo: a password is required")
		// so the converge log says WHY escalation failed.
		if o := strings.TrimSpace(string(out)); o != "" {
			runErr = fmt.Errorf("%w — remote: %s", runErr, o)
		}
	}
	return strings.TrimRight(string(out), "\n"), runErr
}

// Write streams r into remotePath via `cat >` — avoids pulling an
// sftp dependency; the converge only needs whole-file puts. Non-root
// targets escalate through `sudo -n tee` instead (a `>` redirect
// can't elevate — the shell opens the file as the SSH user).
func (c *sshConn) Write(ctx context.Context, remotePath string, r io.Reader) error {
	cmd := "cat > " + fsx.ShellQuote(remotePath)
	if c.sudo {
		cmd = "sudo -n tee " + fsx.ShellQuote(remotePath) + " >/dev/null"
	}
	return c.streamCmd(ctx, cmd, r)
}

// PutAtomic is putAtomic's single-session fast path: ONE ssh
// session runs the whole stage→chmod→sync→mv chain under a shell
// `trap 'rm -f "$tmp"' EXIT` cleanup — the four separate c.Run
// sessions the fallback pays per file collapse into one, and an
// interrupted upload no longer leaves its staging file behind
// (the trap fires on every shell exit, success included — after
// mv the tmp path is already gone so rm -f is a no-op).
//
// Secret material keeps the old pre-create contract INSIDE the
// same script: `install -m 600 /dev/null "$tmp"` runs before cat
// so the staging inode is never world-readable during upload and
// a stale tmp from an interrupted run is re-moded first — cat >
// only truncates, preserving the 0600 inode.
//
// sudo targets wrap the whole script in `sudo -n sh -c` — one
// escalation for the chain replaces the per-op `sudo -n` wraps,
// and stdin still reaches cat through sudo+sh.
func (c *sshConn) PutAtomic(ctx context.Context, remotePath string,
	r io.Reader, mode string) error {
	tmp := tmpPath(remotePath, c.nonce)
	script := "tmp=" + fsx.ShellQuote(tmp) +
		"; trap 'rm -f \"$tmp\"' EXIT; "
	if mode == "0600" || isKeyMaterial(path.Base(remotePath)) {
		script += "install -m 600 /dev/null \"$tmp\" && "
	}
	script += "cat > \"$tmp\" && chmod " + mode +
		" \"$tmp\" && sync \"$tmp\" && mv \"$tmp\" " +
		fsx.ShellQuote(remotePath)
	cmd := "sh -c " + fsx.ShellQuote(script)
	if c.sudo {
		cmd = "sudo -n " + cmd
	}
	if err := c.streamCmd(ctx, cmd, r); err != nil {
		return fmt.Errorf("putAtomic %s: %w", remotePath, err)
	}
	return nil
}
