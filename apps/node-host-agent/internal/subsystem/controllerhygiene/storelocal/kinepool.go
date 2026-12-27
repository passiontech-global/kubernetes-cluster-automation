package storelocal

// kinepool.go — port of scripts/k0s-kine-pool-probe.sh (60s timer):
// the kine -> datastore connection-spiral backstop.
//
// Incident 2026-10-01: kine defaults to
// --datastore-max-open-connections=0 (UNLIMITED) so a slow Postgres
// behind PgBouncer made every slow query open ANOTHER client
// connection instead of queueing in the Go pool — 312 conns on one
// controller into an ~40-80 slot pool → cl_waiting>300 → "Slow SQL"
// → apiserver handler timeouts → controller restart cascade. The
// k0sctl.yaml cap is the real fix; this probe is the backstop for an
// unapplied/broken cap: kine's own TCP connections to the DB port
// exceeding KinePoolMaxConns for KinePoolCycles consecutive cycles →
// SIGTERM the kine pid (the k0s supervisor respawns it with a clean
// pool, draining all conns queued at pgbouncer).
//
// No peer fence: the signal is per-node. Rate-limit: one kill per
// KinePoolMinRestart (1200s) via last-kinepool-kill.
//
// Port detail: `ss -Htnp "dport = :$db_port" | grep -c "pid=$kpid,"`
// is realised by intersecting the socket inodes of
// /proc/<kine-pid>/fd with the remote-port column of
// /proc/<kine-pid>/net/tcp(6) — the identical socket set, no ss
// dependency. DB port is parsed from kine's --endpoint argv with the
// same 6432 fallback.

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

var (
	// sockInodeRe matches socket:[<inode>] fd symlink targets.
	sockInodeRe = regexp.MustCompile(`^socket:\[([0-9]+)\]$`)
)

// kineRetransmitStuck is the retrnsmt column floor that reads
// as "retransmitting abnormally" — occasional loss retries sit
// at 1-2; a socket past 3 has stopped making progress.
// (The LISTEN "0A" / FIN_WAIT2 "05" / CLOSE_WAIT "08" st spellings
// are byte-compared below; the tests carry them as consts.)
const kineRetransmitStuck = 3

// PoolCheck is the kine->DB connection-spiral backstop as a
// Check — it keeps no in-memory state: the spiral streak lives in
// consecutive-kine-pool (the cross-process shell contract).
type PoolCheck struct {
	d *cdeps.Deps
}

// Name returns the check label / log context.
func (c *PoolCheck) Name() string { return cdeps.CheckKinePool }

// Run executes one pool-guard cycle. ctx is honored at the two
// points where aborting is cheap and safe: between the kine
// discovery scan and the fd/net-table scan, and before the kill —
// a SIGTERM delivered on a cancelled context races the supervisor's
// own shutdown stop.
func (c *PoolCheck) Run(ctx context.Context) {
	// HA-gated kine RSS leak guard runs before the in-unit kine early
	// return so both embedded kine (k0scontroller) and split standalone
	// kine.service hosts are covered without altering subframe order.
	c.checkKineRSS(ctx)

	// cgroup-scoped lookup covering both embedded kine (k0scontroller) and
	// Phase-3 split standalone kine.service.
	kpid, standalone, kstart := c.findKineForRSS()
	if kpid == 0 {
		// No kine process: etcd controller or k0s not initialised —
		// the probe is a silent no-op (the shell exited the same way).
		c.d.Cycles.WithLabelValues(cdeps.CheckKinePool, "no_kine").Inc()
		return
	}
	kcomm, idStart, _ := c.d.Proc.Identity(kpid)
	if kstart == "" {
		kstart = idStart
	}
	// Shutdown between the discovery scan and the fd/net-table scan:
	// an aborted cycle must not publish half-read gauges.
	if err := ctx.Err(); err != nil {
		c.d.Cycles.WithLabelValues(cdeps.CheckKinePool, "aborted").Inc()
		return
	}
	dbPort := c.kineDBPort(kpid)
	// kine-orphaned-conn-watch — one inode∩port scan yields BOTH the conn count and
	// the stuck subset: CLOSE_WAIT/FIN_WAIT2 rows are connections the
	// peer already closed that kine never reaped, and a climbing
	// retrnsmt counter is a socket retransmitting into a dead
	// PgBouncer/Postgres. The count alone cannot see them — surface
	// the stuck set on its own gauge + suspect line as early warning
	// before the orphans starve the pool. (Scanning /proc twice per
	// cycle for the two numbers would double the fd/net-table read
	// for zero extra signal.)
	conns, stuck := c.kineDBConnStats(kpid, dbPort)
	c.d.KineConns.Set(float64(conns))
	c.d.KineStuckConns.Set(float64(stuck))
	if stuck > 0 {
		c.d.State.SuspectLog(cdeps.StateKinePoolRunaway, fmt.Sprintf(
			"suspect: kine db conns stuck — %d socket(s) CLOSE_WAIT/FIN_WAIT2 or retransmitting (kine->pgbouncer/postgres orphaned-conn signature)",
			stuck), c.d.Cfg.SuspectLogCadence)
	}

	if conns <= c.d.Cfg.KinePool.MaxConns {
		c.d.State.ResetCounter(cdeps.FileCtrPool)
		if c.d.State.Exists(cdeps.StateKinePoolRunaway) {
			c.d.StateExit(cdeps.StateKinePoolRunaway)
			c.d.State.ClearSuspect(cdeps.CheckKinePool + "-hold")
		}
		c.d.Cycles.WithLabelValues(cdeps.CheckKinePool, "ok").Inc()
		return
	}

	n := c.d.State.Incr(cdeps.FileCtrPool)
	if n < c.d.Cfg.KinePool.Cycles {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: kine conns-to-db=%d > %d — pool spiral?%s",
			conns, c.d.Cfg.KinePool.MaxConns,
			subframe.Progress(n, c.d.Cfg.KinePool.Cycles)))
		c.d.Cycles.WithLabelValues(cdeps.CheckKinePool, "ok").Inc()
		return
	}

	// --- spiral confirmed ---
	c.d.State.Enter(cdeps.StateKinePoolRunaway, fmt.Sprintf(
		"conns=%d>%d x%d pid=%d", conns, c.d.Cfg.KinePool.MaxConns, n, kpid))

	if !c.d.State.RateOK(cdeps.FileRatePoolKill, c.d.Cfg.KinePool.MinRestart) {
		c.d.State.SuspectLog(cdeps.StateKinePoolRunaway, fmt.Sprintf(
			"kine-pool-runaway conns=%d (%dx) but in kill cooldown (<%dm), skip",
			conns, n, int(c.d.Cfg.KinePool.MinRestart.Minutes())),
			c.d.Cfg.SuspectLogCadence)
		c.d.Cycles.WithLabelValues(cdeps.CheckKinePool, "ok").Inc()
		return
	}

	// The kill gate: cancellation is checked AFTER the evidence is
	// persisted (the latch + spiral counter files survive the abort
	// and re-arm the next cycle) but BEFORE any budget spend or
	// signal — an aborted cycle must not spend the kill budget on a
	// SIGTERM it never delivers.
	if err := ctx.Err(); err != nil {
		c.d.Cycles.WithLabelValues(cdeps.CheckKinePool, "aborted").Inc()
		return
	}

	if c.d.HoldEmergencyHeal(ctx) {
		c.d.State.SuspectLog(cdeps.CheckKinePool+"-hold", fmt.Sprintf(
			"suspect: kine-pool-runaway conns=%d (%dx) but cluster maintenance in progress — holding kill",
			conns, n), c.d.Cfg.SuspectLogCadence)
		c.d.Actions.WithLabelValues(cdeps.CheckKinePool, "maint_hold").Inc()
		c.d.Cycles.WithLabelValues(cdeps.CheckKinePool, "maint_hold").Inc()
		return
	}

	switch c.d.Cfg.KinePool.Mode {
	case cdeps.ModeEnforce:
		if standalone {
			// Spend cooldown BEFORE the blocking 90s systemctl restart so a
			// timeout or concurrent cycle cannot double-restart kine.service.
			c.d.State.RateSpend(cdeps.FileRatePoolKill)
			if err := c.d.Restart(ctx, cdeps.KineServiceCgroupSubstr); err != nil {
				c.d.State.AppendLogWarn(fmt.Sprintf(
					"suspect: restart %s failed: %v", cdeps.KineServiceCgroupSubstr, err))
				break
			}
			c.d.State.ResetCounter(cdeps.FileCtrPool)
			c.d.State.AppendLog(fmt.Sprintf(
				"ACTION: restart %s (pid=%d) — conns-to-db=%d > %d x%d",
				cdeps.KineServiceCgroupSubstr, kpid, conns, c.d.Cfg.KinePool.MaxConns, n))
			c.d.Actions.WithLabelValues(cdeps.CheckKinePool, "kill_kine").Inc()
		} else {
			if err := c.d.KillPIDVerified(kpid, syscall.SIGTERM, kcomm, kstart); err != nil {
				c.d.State.AppendLogWarn(fmt.Sprintf(
					"suspect: kill kine pid=%d failed: %v", kpid, err))
				break
			}
			c.d.State.RateSpend(cdeps.FileRatePoolKill)
			c.d.State.ResetCounter(cdeps.FileCtrPool)
			c.d.State.AppendLog(fmt.Sprintf(
				"ACTION: kill kine pid=%d — conns-to-db=%d > %d x%d (k0s supervisor respawns with a clean pool)",
				kpid, conns, c.d.Cfg.KinePool.MaxConns, n))
			c.d.Actions.WithLabelValues(cdeps.CheckKinePool, "kill_kine").Inc()
		}
	case cdeps.ModeDryRun:
		if standalone {
			c.d.State.AppendLog(fmt.Sprintf(
				"DRY-RUN: would restart %s (pid=%d) — conns-to-db=%d > %d x%d",
				cdeps.KineServiceCgroupSubstr, kpid, conns, c.d.Cfg.KinePool.MaxConns, n))
		} else {
			c.d.State.AppendLog(fmt.Sprintf(
				"DRY-RUN: would kill kine pid=%d — conns-to-db=%d > %d x%d",
				kpid, conns, c.d.Cfg.KinePool.MaxConns, n))
		}
		c.d.Actions.WithLabelValues(cdeps.CheckKinePool, "dryrun_kill").Inc()
	}
	c.d.Cycles.WithLabelValues(cdeps.CheckKinePool, "ok").Inc()
}

// kineDBPort parses the datastore port out of kine's --endpoint argv
// (both `--endpoint=<dsn>` and `--endpoint <dsn>`, including TLS query
// params such as `?sslrootcert=/etc/...`). Falls back to DBPortFallback
// (default 6432) when absent or unparseable.
func (c *PoolCheck) kineDBPort(kpid int) int {
	return parseKineEndpointPort(c.d.Proc.Cmdline(kpid), c.d.Cfg.KinePool.DBPortFallback)
}

func parseKineEndpointPort(argv []string, fallback int) int {
	for i := 0; i < len(argv); i++ {
		var raw string
		switch {
		case strings.HasPrefix(argv[i], "--endpoint="):
			raw = strings.TrimPrefix(argv[i], "--endpoint=")
		case argv[i] == "--endpoint" && i+1 < len(argv):
			i++
			raw = argv[i]
		default:
			continue
		}
		raw = strings.Trim(strings.TrimSpace(raw), `"'`)
		if raw == "" {
			continue
		}
		if u, err := url.Parse(raw); err == nil && u.Port() != "" {
			if p, perr := strconv.Atoi(u.Port()); perr == nil && p > 0 && p <= 65535 {
				return p
			}
		}
		// Fallback for DSNs with unescaped characters in userinfo that fail
		// strict url.Parse: strip query/fragment and inspect host:port before '/'.
		noQuery, _, _ := strings.Cut(raw, "?")
		noQuery, _, _ = strings.Cut(noQuery, "#")
		if _, afterScheme, ok := strings.Cut(noQuery, "://"); ok {
			authority, _, _ := strings.Cut(afterScheme, "/")
			if at := strings.LastIndexByte(authority, '@'); at >= 0 {
				authority = authority[at+1:]
			}
			if colon := strings.LastIndexByte(authority, ':'); colon >= 0 {
				if p, perr := strconv.Atoi(authority[colon+1:]); perr == nil && p > 0 && p <= 65535 {
					return p
				}
			}
		}
	}
	return fallback
}

// kineDBConnStats counts pid's TCP sockets whose remote port is
// dbPort AND how many of those are stuck — the `ss -Htnp dport =
// :PORT | grep pid=` set intersected with the kine-orphaned-conn-watch orphan
// signature, from ONE pass over the pid's socket inodes (fd links)
// and its /proc/net/tcp(+tcp6) view. stuck is always a subset of
// conns: every stuck row is a non-LISTEN conn to dbPort.
func (c *PoolCheck) kineDBConnStats(pid, dbPort int) (conns, stuck int) {
	inodes := c.socketInodes(pid)
	if len(inodes) == 0 {
		return 0, 0
	}
	for _, f := range []string{"net/tcp", "net/tcp6"} {
		fp, err := os.Open(c.d.Proc.File(pid, f))
		if err != nil {
			continue
		}
		// Stream line-by-line — os.ReadFile + string() would pull the
		// WHOLE host TCP table (kine shares the host netns; 15-25 MiB
		// on busy nodes) into heap twice, every 60s cycle. sc.Bytes +
		// the []byte classifier keep the per-row cost at zero allocs
		// (~200k fewer heap allocs/min on a busy controller than the
		// old sc.Text + strings.Fields shape).
		sc := bufio.NewScanner(fp)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		header := true
		for sc.Scan() {
			if header {
				header = false
				continue // header row
			}
			isConn, isStuck := classifyConnLine(sc.Bytes(), dbPort, inodes)
			if isConn {
				conns++
			}
			if isStuck {
				stuck++
			}
		}
		_ = fp.Close()
	}
	return conns, stuck
}

// socketInodes returns the socket inode set of a process — the fd
// symlinks of the form socket:[<inode>].
func (c *PoolCheck) socketInodes(pid int) map[uint64]bool {
	entries, err := os.ReadDir(c.d.Proc.File(pid, "fd"))
	if err != nil {
		return nil
	}
	set := make(map[uint64]bool, len(entries))
	for _, e := range entries {
		link, err := os.Readlink(c.d.Proc.File(pid, "fd", e.Name()))
		if err != nil {
			continue
		}
		if m := sockInodeRe.FindStringSubmatch(link); m != nil {
			if ino, err := strconv.ParseUint(m[1], 10, 64); err == nil {
				set[ino] = true
			}
		}
	}
	return set
}

// classifyConnLine classifies one /proc/net/tcp(6) data row:
// isConn when its remote port is dbPort, it is not LISTEN and its
// inode belongs to the watched process (the `ss dport` set);
// isStuck when that conn additionally shows the kine-orphaned-conn-watch orphan
// signature — FIN_WAIT2/CLOSE_WAIT state or a retrnsmt counter
// past the stuck floor. stuck ⊆ conn by construction.
//
// The row arrives as a []byte subslice of the scanner buffer and is
// parsed field-by-field with NO allocation — strings.Fields used to
// allocate a []string plus a header per row over a 15-25 MiB table.
//
// Table columns (0-indexed; tx_queue:rx_queue and tr:tm->when are
// each ONE colon-joined field):
//
//	sl local rem st tx:rx tr:tm retrnsmt uid timeout inode ...
//	0  1     2   3  4     5     6        7   8       9
func classifyConnLine(line []byte, dbPort int,
	inodes map[uint64]bool) (isConn, isStuck bool) {

	remAddr, state, retr, inode, ok := connFields(line)
	if !ok {
		return false, false
	}
	// st is two uppercase hex digits — byte compares replace the
	// string consts (tcpStateListen "0A", FIN_WAIT2 "05",
	// CLOSE_WAIT "08").
	if len(state) == 2 && state[0] == '0' && state[1] == 'A' {
		return false, false
	}
	port, ok := tcpRemotePort(remAddr)
	if !ok || port != dbPort {
		return false, false
	}
	ino, ok := decUint(inode)
	if !ok || !inodes[ino] {
		return false, false
	}
	if len(state) == 2 && state[0] == '0' &&
		(state[1] == '5' || state[1] == '8') {
		return true, true
	}
	// retrnsmt is %08X — HEX, not decimal (tcp_ipv4.c seq_printf).
	// Atoi would fail on "0000000A" (10 retries) and misread
	// "00000010" as ten instead of sixteen.
	retrV, ok := hexUint(retr, 8)
	return true, ok && retrV > kineRetransmitStuck
}

// connFields extracts the /proc/net/tcp(6) columns the classifier
// reads — rem_address(2), st(3), retrnsmt(6), inode(9) — as subslices
// of line, allocation-free. ok=false when the row carries fewer
// than the 10 leading columns.
func connFields(line []byte) (remAddr, state, retr, inode []byte, ok bool) {
	n, i := 0, 0
	for n <= 9 {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		start := i
		for i < len(line) && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		if start == i {
			break
		}
		switch n {
		case 2:
			remAddr = line[start:i]
		case 3:
			state = line[start:i]
		case 6:
			retr = line[start:i]
		case 9:
			inode = line[start:i]
		}
		n++
	}
	if n < 10 {
		return nil, nil, nil, nil, false
	}
	return remAddr, state, retr, inode, true
}

// tcpRemotePort parses the remote port out of a /proc/net/tcp(6)
// row's rem_address — hex "0100007F:1538". The port field is %04X
// (up to 4 significant hex digits after leading zeros); anything
// else is not a parseable address:port.
func tcpRemotePort(rem []byte) (int, bool) {
	j := bytes.LastIndexByte(rem, ':')
	if j < 0 {
		return 0, false
	}
	return hexPort(rem[j+1:])
}

// hexPort parses 1-4 hex digits (leading zeros allowed, value must
// fit 16 bits — strconv.ParseUint(s,16,16) parity) without a string
// allocation.
func hexPort(s []byte) (int, bool) {
	if len(s) == 0 {
		return 0, false // ParseUint("") errors — an empty port field is not 0
	}
	s = bytes.TrimLeft(s, "0")
	if len(s) == 0 {
		return 0, true // all zeros — ParseUint yields 0, no error
	}
	if len(s) > 4 {
		return 0, false
	}
	v, ok := hexUint(s, 4)
	return int(v), ok
}

// hexUint parses up to maxDigits hex digits — the retrnsmt column is
// %08X fixed-width but leading-zero trims keep short forms legal.
// ok=false on a non-hex byte or overflow past maxDigits.
func hexUint(s []byte, maxDigits int) (uint64, bool) {
	if len(s) == 0 {
		return 0, false
	}
	s = bytes.TrimLeft(s, "0")
	if len(s) == 0 {
		return 0, true
	}
	if len(s) > maxDigits {
		return 0, false
	}
	var v uint64
	for _, c := range s {
		var d uint64
		switch {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint64(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint64(c-'A') + 10
		default:
			return 0, false
		}
		v = v<<4 | d
	}
	return v, true
}

// decUint parses a decimal field (the inode column) without a string
// allocation.
func decUint(s []byte) (uint64, bool) {
	if len(s) == 0 {
		return 0, false
	}
	var v uint64
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + uint64(c-'0')
	}
	return v, true
}
