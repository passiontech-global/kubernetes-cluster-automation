// selfheal.go — the probe-cadence half of the kine-DB
// self-healing block (was kine_self_healing.go):
//
//  1. Session reaper — every probe round terminates stuck kine
//     sessions (idle-in-transaction >5m, non-maintenance active
//     queries >10m) so they stop holding locks/snapshots the
//     compact guard needs.
//  2. PgBouncer wedge restart — cl_waiting > WaitMax, or e2e_auth
//     failing PGBWedgeCycles consecutive probes while the raw
//     backend login (backend_env) still works, means the pooler
//     itself is the wedge → `runtime restart kine-pgbouncer`
//     under the GuardStateDir last-pgb-restart budget (15m).
//     pgbouncer-pool-starvation rides the same check: a starved wait queue
//     (maxwait > 10s, cl_waiting with sv_active == 0, or — half-open-pool-starvation —
//     cl_waiting with sv_active > 0 while the backend runs zero
//     queries) while
//     the backend runs FEWER active queries than the
//     pool holds server conns means stalled half-open conns →
//     `RECONNECT` on the admin console (restart fallback),
//     2 consecutive probes, same 15m budget.
//
// (Item 3 of the old file — the pg_repack headroom gate — moved
// with the maint loop it gates to maint/freeze.go.)
package probe

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdeps"
)

const (
	// pgbWedgeRestartBudget — the last-pgb-restart cooldown file
	// under GuardStateDir (15m between pooler restarts).
	pgbWedgeRestartBudget = 15 * time.Minute
	// pgbE2EFailFile counts consecutive e2e-auth failures under
	// GuardStateDir (cross-restart persistence).
	pgbE2EFailFile = "e2e-auth-fails"
	// pgbStarveFile counts consecutive server-pool-starvation probes
	// (pgbouncer-pool-starvation) under GuardStateDir — same cross-restart contract.
	pgbStarveFile = "pgb-starve-cycles"
	// pgbMaxWaitStarveSecs — a client queue older than this marks
	// starvation; a healthy pool drains its queue in milliseconds.
	pgbMaxWaitStarveSecs = 10
	// pgbStarveCycles — consecutive starved probes before the
	// RECONNECT fires (same "two probes" convention as e2e-auth).
	pgbStarveCycles = 2
	pgbRestartFile  = "last-pgb-restart"
)

// reapStuckSessions terminates stuck kine sessions — kinedb-maintenance item 1.
// The kine TABLE lives inside the database named 'postgres' (the
// PsqlArgs -d postgres contract), so datname='kine' alone matched
// nothing: the IN list covers both the real backend database and
// stacks that did create a dedicated kine database. Best-effort: a
// failed query only notes, never fails the probe.
// stuckSessionPredicate is the reaper's pg_stat_activity WHERE
// clause — shared by the terminate query and the read-only COUNT
// so the two paths can never disagree on what "stuck" means.
// Maintenance tooling is exempt ONLY up to maintSessionMaxAge:
// pg_repack/pg_dump copy the whole table inside one long
// transaction (their sessions legitimately sit active >10m or
// idle-in-transaction >5m between cursor fetches), and
// node_host_agent_maint is the maint block's own marker — reaping
// those would abort the very remediation that fixes the bloat. But
// a maintenance session older than 45 minutes cannot be legitimate
// work: every maint exec runs under the ~15m long budget, so an
// older session is an orphan left behind by a killed docker exec —
// the cap reaps it instead of letting it hold the advisory lock or
// a repack shadow table forever. The query ILIKE guards catch the
// same tools' VACUUM/ANALYZE/REINDEX/DROP INDEX statements that
// carry no application_name (psql -qc children of our own maint
// block).
const maintSessionMaxAge = "45 minutes"

const stuckSessionPredicate = "WHERE datname IN ('postgres', 'kine') " +
	"AND ((" +
	// Pooled nha_* connections legitimately sit state='idle' past 45m
	// under pgxpool; only reap them when stuck non-idle past the cap.
	"application_name IN ('nha_probe', 'nha_compact', 'nha_maint') " +
	"AND state <> 'idle' " +
	"AND state_change < now() - interval '" + maintSessionMaxAge + "') OR " +
	// Dedicated single-shot maintenance tools and pgwire advisory-lock
	// holders (nha_%-hold-% sit state='idle' while holding a session
	// advisory lock) must still be reaped by backend_start regardless of state.
	"((application_name IN ('pg_repack', 'pg_dump') " +
	"OR application_name LIKE 'nha_%-hold-%') " +
	"AND backend_start < now() - interval '" + maintSessionMaxAge + "') OR " +
	"(application_name NOT IN ('pg_repack', 'pg_dump', 'nha_probe', 'nha_compact', 'nha_maint') " +
	"AND application_name NOT LIKE 'nha_%-hold-%' " +
	"AND ((state IN ('idle in transaction', 'idle in transaction (aborted)') " +
	"AND state_change < now() - interval '5 minutes') OR " +
	"(state = 'active' AND query_start < now() - interval '10 minutes' " +
	"AND query NOT ILIKE '%VACUUM%' AND query NOT ILIKE '%REINDEX%' " +
	"AND query NOT ILIKE '%pg_repack%' " +
	"AND query NOT ILIKE '%repack.%' AND query NOT ILIKE '%ANALYZE%' " +
	"AND query NOT ILIKE '%DROP INDEX%')))) " +
	"AND pid <> pg_backend_pid()"

func (p *Probe) reapStuckSessions(ctx context.Context, pg, user, pass string,
	note func(string)) {
	if p.d.Cfg.ReadOnly {
		// COUNT what the reaper WOULD kill — diagnostics only.
		out, err := p.d.PsqlDirectQuery(ctx, pg, user, pass, kdeps.AppNameProbe,
			"SELECT COUNT(pid) FROM pg_stat_activity "+stuckSessionPredicate)
		if err != nil {
			note(fmt.Sprintf("reap-sessions-fail: %v", err))
			return
		}
		if n := strings.TrimSpace(kdeps.FirstLine(out)); n != "0" {
			note(fmt.Sprintf("read-only: %s stuck kine session(s) would be reaped", n))
		}
		return
	}
	out, err := p.d.PsqlDirectQuery(ctx, pg, user, pass, kdeps.AppNameProbe,
		"SELECT pg_terminate_backend(pid) FROM pg_stat_activity "+
			stuckSessionPredicate)
	if err != nil {
		note(fmt.Sprintf("reap-sessions-fail: %v", err))
		return
	}
	// -tA returns one 't' per terminated backend — and a trailing
	// newline on every row. pg_terminate_backend also answers 'f'
	// for a backend it could NOT kill (insufficient privilege,
	// already gone): counting every non-empty line reported those
	// failures as reaped sessions. Count the 't' rows only.
	n := 0
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		if strings.TrimSpace(line) == "t" {
			n++
		}
	}
	if n > 0 {
		p.d.M.IdleTxTerm.Add(float64(n))
		p.d.M.IdleTermTotal.Add(int64(n)) // textfile mirror of the counter
		note(fmt.Sprintf("reaped %d stuck kine session(s)", n))
		logger().Warn("kinedb: terminated stuck kine sessions", "count", n)
	}
}

// activeBackendQueries counts backends currently running a query on
// the postgres/kine databases (self excluded). The pgbouncer-pool-starvation
// starvation detector compares this against the pooler's held server
// conns: far fewer active queries than server conns means the conns
// sit in a stalled half-open state (sv_login/sv_tested wedge), not
// real backend load — a RECONNECT flushes them, not a backend fix.
func (p *Probe) activeBackendQueries(ctx context.Context, pg, user, pass string,
	note func(string)) (int64, bool) {
	out, err := p.d.PsqlDirectQuery(ctx, pg, user, pass, kdeps.AppNameProbe,
		"SELECT COUNT(pid) FROM pg_stat_activity "+
			"WHERE datname IN ('postgres', 'kine') AND state = 'active' "+
			"AND pid <> pg_backend_pid()")
	if err != nil {
		note(fmt.Sprintf("active-queries-fail: %v", err))
		return 0, false
	}
	v, perr := strconv.ParseInt(kdeps.FirstLine(out), 10, 64)
	if perr != nil {
		note(fmt.Sprintf("active-queries-unparsed: %v", perr))
		return 0, false
	}
	return v, true
}

// pgbStarveShape classifies the pool-side starvation shapes — pure
// for tests. classic: the wait queue is too old (maxwait > 10s) or
// clients wait with NO active server conn at all (pgbouncer-pool-starvation).
// halfOpen (half-open-pool-starvation): clients wait while server conns exist AND
// appear active — but the backend runs zero queries, the
// PgBouncer-side sv_active bookkeeping being half-open on a wedged
// socket. Either shape plus the backend query evidence below is
// starvation evidence.
func pgbStarveShape(maxWaitSec, clWaiting, svActive int64) (classic, halfOpen bool) {
	classic = maxWaitSec > pgbMaxWaitStarveSecs ||
		(clWaiting > 0 && svActive == 0)
	halfOpen = clWaiting > 0 && svActive > 0
	return classic, halfOpen
}

// starveVerdict combines the pool shape with the pg_stat_activity
// evidence — pure for tests. classic needs "fewer active queries
// than the pool holds server conns"; halfOpen needs the stricter
// "zero active queries" (half-open-pool-starvation's half-open sv_active starvation).
func starveVerdict(classic, halfOpen bool, activeQueries, serverConns int64) bool {
	switch {
	case classic:
		return activeQueries < serverConns
	case halfOpen:
		return activeQueries == 0
	}
	return false
}

// checkPGBWedge remediates the pooler on saturation/auth wedge —
// kinedb-maintenance item 2 + pgbouncer-pool-starvation starvation. Fire conditions:
//   - cl_waiting > WaitMax this cycle (hard saturation) → restart;
//   - e2e_auth failed 2 consecutive probes while the raw backend
//     login (backend_env) is still ok — postgres itself is healthy,
//     so the wedge lives in pgbouncer → restart;
//   - pgbouncer-pool-starvation: the wait queue starved (maxwait > 10s, or cl_waiting
//     > 0 with sv_active == 0; half-open-pool-starvation adds cl_waiting > 0 with
//     sv_active > 0 while the backend runs ZERO queries — the
//     half-open sv_active bookkeeping shape) for 2 consecutive
//     probes while
//     backend_env == 1 and pg_stat_activity runs fewer active
//     queries than the pool holds open server conns — the conns are
//     stalled half-open, not busy → RECONNECT on the admin console
//     (drops+reopens the backend conns without bouncing client
//     sockets), falling back to the container restart when the
//     console itself is unreachable.
//
// All three share the last-pgb-restart budget (15m) so the paths
// cannot double-fire inside one cooldown window.
func (p *Probe) checkPGBWedge(ctx context.Context, pg, pgb, user, pass string,
	res *Result, note func(string)) {
	dir := p.d.Cfg.GuardStateDir
	failPath := filepath.Join(dir, pgbE2EFailFile)

	// Gate saturation on backend_env==1 just like authWedge and starved:
	// when direct Postgres login fails (e.g. a non-kine client exhausted
	// max_connections on :5432), restarting PgBouncer drops live kine
	// sessions without freeing Postgres slots (nonprod .15 incident
	// 2026-11-26).
	saturated := res.poolSeen && res.pool.clWaiting > p.d.Cfg.WaitMax &&
		res.Checks[CheckBackendEnv] == 1
	// e2e failed AND the raw backend env login still succeeded —
	// backend_env==0 means postgres itself is broken and a pooler
	// restart can't help.
	authWedge := res.Checks[CheckE2EAuth] == 0 &&
		res.Checks[CheckBackendEnv] == 1

	// pgbouncer-pool-starvation + half-open-pool-starvation: server-pool starvation evaluation. The
	// backend-env gate is required like the auth wedge's — a broken
	// postgres can legitimately starve the queue and RECONNECT
	// cannot fix it. The active-query count is only asked for once
	// the SHOW POOLS pre-conditions hold (a failed read is
	// inconclusive → resets the streak, never evidence). Evaluated
	// before the state files below so the ReadOnly path reports it
	// too.
	starved := false
	if res.poolSeen && res.Checks[CheckBackendEnv] == 1 &&
		res.pool.serverConns > 0 {
		classic, halfOpen := pgbStarveShape(
			res.pool.maxWaitSec, res.pool.clWaiting, res.pool.svActive)
		if classic || halfOpen {
			if n, ok := p.activeBackendQueries(ctx, pg, user, pass, note); ok {
				starved = starveVerdict(classic, halfOpen, n, res.pool.serverConns)
			}
		}
	}

	if p.d.Cfg.ReadOnly {
		// Diagnostics only — the streak files, the 15m budget
		// spend, RECONNECT and the container restart all stay
		// untouched.
		switch {
		case saturated:
			note(fmt.Sprintf("read-only: pgbouncer saturated cl_waiting=%d>%d — restart suppressed",
				res.pool.clWaiting, p.d.Cfg.WaitMax))
		case starved:
			note(fmt.Sprintf("read-only: pgbouncer server-pool starvation (maxwait=%ds cl_waiting=%d sv_active=%d sv=%d) — RECONNECT suppressed",
				res.pool.maxWaitSec, res.pool.clWaiting, res.pool.svActive,
				res.pool.serverConns))
		case authWedge:
			note("read-only: pgbouncer auth wedge (e2e_auth fail, backend_env ok) — restart suppressed")
		}
		return
	}

	prevFail, prevFailErr := kdeps.ReadIntFile(failPath)
	fails := 0
	if authWedge {
		if prevFailErr == nil {
			fails = int(prevFail) + 1
		} else {
			fails = 1
		}
		kdeps.WriteIntFile(failPath, int64(fails))
	} else if prevFailErr != nil || prevFail != 0 {
		kdeps.WriteIntFile(failPath, 0)
	}
	starvePath := filepath.Join(dir, pgbStarveFile)
	prevStarve, prevStarveErr := kdeps.ReadIntFile(starvePath)
	streaks := 0
	if starved {
		if prevStarveErr == nil {
			streaks = int(prevStarve) + 1
		} else {
			streaks = 1
		}
		kdeps.WriteIntFile(starvePath, int64(streaks))
	} else if prevStarveErr != nil || prevStarve != 0 {
		kdeps.WriteIntFile(starvePath, 0)
	}

	fires := 2 // e2e_auth + starvation must persist two consecutive probes
	starveFire := streaks >= pgbStarveCycles
	if !saturated && fails < fires && !starveFire {
		return
	}
	// last-pgb-restart is a last-* rate budget — the shared
	// hoststate rateOK/rateSpend parity (absent/garbage/expired
	// → ok; the spend lands on the remediation ATTEMPT).
	if !p.d.State.RateOK(pgbRestartFile, pgbWedgeRestartBudget) {
		note(fmt.Sprintf("pgb-wedge but in restart cooldown (<15m) cl_waiting=%d e2e_fails=%d starve_streak=%d",
			res.pool.clWaiting, fails, streaks))
		return
	}
	reason := fmt.Sprintf("auth wedge (e2e fail %dx, backend_env ok)", fails)
	switch {
	case saturated:
		reason = fmt.Sprintf("cl_waiting=%d>%d", res.pool.clWaiting, p.d.Cfg.WaitMax)
	case starveFire:
		reason = fmt.Sprintf("server-pool starvation (maxwait=%ds cl_waiting=%d sv_active=%d sv=%d, streak=%d)",
			res.pool.maxWaitSec, res.pool.clWaiting, res.pool.svActive,
			res.pool.serverConns, streaks)
	}
	note(fmt.Sprintf("pgbouncer wedge: %s — remediating %s", reason, pgb))
	logger().Warn("kinedb: pgbouncer wedge — remediating pooler",
		"reason", reason, "container", pgb)
	p.d.GuardRateSpend(pgbRestartFile)

	// A starvation-only wedge gets RECONNECT first: it closes and
	// reopens every backend conn — the half-open conns are the
	// wedge — without dropping the client sockets a `runtime
	// restart` would kill. Saturation/auth wedges skip it: a queue
	// past WaitMax or a broken auth path wants the full bounce.
	if starveFire && !saturated && fails < fires {
		poolerSSL := p.d.ExplicitPoolerSSLMode()
		_, err := p.execPoolerPsql(ctx, pg, poolerSSL,
			kdeps.PsqlPassEnv(pass, kdeps.AppNameProbe), []string{"PGPASSWORD", "PGAPPNAME"},
			"-h", pgb, "-p", p.d.Cfg.PoolerPort,
			"-U", user, "-d", pgbAdminDB, "-Aqc", "RECONNECT")
		if err != nil {
			if u, pw, ok := p.pgbouncerCreds(ctx, pgb, "admin_users"); ok {
				_, err = p.execPoolerPsql(ctx, pgb, poolerSSL,
					[]string{"PGPASSWORD=" + pw}, []string{"PGPASSWORD"},
					"-h", "127.0.0.1", "-p", "5432",
					"-U", u, "-d", pgbAdminDB, "-Aqc", "RECONNECT")
			}
		}
		if err == nil {
			p.d.M.Cycles.WithLabelValues("probe", "pgb_reconnect").Inc()
			return
		}
		note(fmt.Sprintf("pgb-reconnect-fail: %v — falling back to restart", err))
	}
	if _, err := p.d.Exec(ctx,
		[]string{p.d.Cfg.Runtime, "restart", pgb}, ""); err != nil {
		note(fmt.Sprintf("pgb-restart-fail: %v", err))
		return
	}
	p.d.M.Cycles.WithLabelValues("probe", "pgb_restart").Inc()
}
