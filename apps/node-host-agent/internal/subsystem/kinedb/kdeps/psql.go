// psql.go — psql argument/env builders, PsqlQuery/PsqlScript runners,
// ReapOrphanedMaintSessions, and HoldAdvisoryLock for kinedb loops.
// Split out of exec.go.
package kdeps

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
)

// PsqlArgs builds `RT exec [-i] -e PGPASSWORD <pg> psql -h 127.0.0.1
// -U <user> -d postgres <extra...>` — every backend query goes through
// the container like the bash originals. The password is NOT on argv:
// `-e PGPASSWORD` forwards the var from the docker/podman client's
// own environment (PsqlPassEnv on the child), keeping it off
// /proc/<pid>/cmdline where any host process could read it.
func (d *Deps) PsqlArgs(pg, user string, interactive bool, extra ...string) []string {
	return d.psqlExecArgsDB(pg, user, "postgres", interactive,
		[]string{"PGPASSWORD", "PGAPPNAME"}, extra...)
}

// PsqlMaintArgs is PsqlArgs plus the `-e PGOPTIONS` forward —
// REQUIRED pairing with PsqlMaintEnv: `docker exec -e VAR` (no
// value) injects VAR from the docker client's own environment into
// the container, but ONLY for names listed on argv. PGOPTIONS set
// in PsqlMaintEnv reaches the docker exec process yet would never
// reach psql/libpq inside the container without this flag — the
// server-side statement/lock timeouts would silently never apply.
func (d *Deps) PsqlMaintArgs(pg, user string, interactive bool, extra ...string) []string {
	return d.PsqlMaintArgsDB(pg, user, "postgres", interactive, extra...)
}

// PsqlMaintArgsDB is PsqlMaintArgs targeting an explicit database db
// (defaulting to "postgres" when empty).
func (d *Deps) PsqlMaintArgsDB(pg, user, db string, interactive bool, extra ...string) []string {
	return d.psqlExecArgsDB(pg, user, db, interactive,
		[]string{"PGPASSWORD", "PGAPPNAME", "PGOPTIONS"}, extra...)
}

// ExecEnvArgs builds `<runtime> exec [-i] [-e VAR ...] <container> <cmd...>`
// so every container exec site shares one flag-ordering implementation.
func (d *Deps) ExecEnvArgs(container string, interactive bool, envVars []string, cmd ...string) []string {
	argv := make([]string, 0, 4+2*len(envVars)+len(cmd))
	argv = append(argv, d.Cfg.Runtime, "exec")
	if interactive {
		argv = append(argv, "-i")
	}
	for _, v := range envVars {
		argv = append(argv, "-e", v)
	}
	argv = append(argv, container)
	return append(argv, cmd...)
}

func (d *Deps) psqlExecArgsDB(pg, user, db string, interactive bool,
	envForward []string, extra ...string) []string {
	if db == "" {
		db = "postgres"
	}
	var envVars []string
	if d.explicitPGSSLMode() != "" {
		envVars = append(envVars, "PGSSLMODE")
	}
	if d.explicitPGSSLRootCert() != "" {
		envVars = append(envVars, "PGSSLROOTCERT")
	}
	envVars = append(envVars, envForward...)
	cmd := make([]string, 0, 7+len(extra))
	cmd = append(cmd, "psql", "-h", "127.0.0.1", "-U", user, "-d", db)
	cmd = append(cmd, extra...)
	return d.ExecEnvArgs(pg, interactive, envVars, cmd...)
}

// Per-loop application_name markers every psql session presents in
// pg_stat_activity. One name per loop (probe/compact/maint) so the
// orphan-session reaper kills only ITS OWN loop's timed-out
// backends — a shared name let the compact guard terminate a
// healthy maint pg_repack (and vice versa). The probe's
// stuck-session reaper exempts all three (stuckSessionPredicate's
// application_name NOT IN list); without them our own psql children
// show up as application_name='psql' and the reaper would terminate
// the very maintenance/remediation sessions it shares the DB with.
const (
	AppNameProbe   = "nha_probe"
	AppNameCompact = "nha_compact"
	AppNameMaint   = "nha_maint"
)

// PsqlPassEnv is the env half of the password hand-off — paired with
// the bare `-e PGPASSWORD` in PsqlArgs/the exec call sites. It also
// pins PGAPPNAME (see the AppName* consts): the env is the only
// channel a dynamic value may take, and the application_name marker
// must ride every session built from this helper.
func PsqlPassEnv(pass, appName string) []string {
	return []string{"PGPASSWORD=" + pass, "PGAPPNAME=" + appName}
}

const (
	// maintStmtTimeoutMargin keeps the server-side statement bound
	// just under the client kill so postgres aborts a wedged
	// statement with a clean error (and releases its locks) BEFORE
	// ExecLongEnv's context deadline SIGKILLs the docker exec and
	// orphans the backend.
	maintStmtTimeoutMargin = time.Minute
	// maintLockTimeout bounds any single lock wait inside a
	// maintenance session — a wedged lock must fail fast and retry
	// next cycle, not burn the whole long budget.
	maintLockTimeout = 2 * time.Minute
	// maintMinStatementTimeout floors the derived statement bound so
	// a tiny configured LongCmdTimeout cannot produce a nonsense
	// (or negative) PGOPTIONS value.
	maintMinStatementTimeout = 30 * time.Second
	queryStmtTimeoutMargin   = 15 * time.Second
	queryMinStmtTimeout      = 10 * time.Second
)

func (d *Deps) queryPGOptions() string {
	stmt := d.Cfg.CmdTimeout
	if stmt > queryMinStmtTimeout {
		stmt -= queryStmtTimeoutMargin
		if stmt < queryMinStmtTimeout {
			stmt = queryMinStmtTimeout
		}
	}
	if stmt <= 0 {
		stmt = queryMinStmtTimeout
	}
	return fmt.Sprintf("-c statement_timeout=%d", stmt.Milliseconds())
}

// WithPGSSLMode returns a copy of env with PGSSLMODE=mode set (replacing any
// prior PGSSLMODE entry so child processes never see duplicates).
func WithPGSSLMode(env []string, mode string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, "PGSSLMODE=") {
			out = append(out, kv)
		}
	}
	return append(out, "PGSSLMODE="+mode)
}

// WithPGSSLRootCert returns a copy of env with PGSSLROOTCERT=cert set
// (replacing any prior PGSSLROOTCERT entry).
func WithPGSSLRootCert(env []string, cert string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, "PGSSLROOTCERT=") {
			out = append(out, kv)
		}
	}
	return append(out, "PGSSLROOTCERT="+cert)
}

// PsqlQueryEnv is PsqlPassEnv plus the query PGOPTIONS statement_timeout
// bound derived from CmdTimeout (and PGSSLMODE/PGSSLROOTCERT when configured).
func (d *Deps) PsqlQueryEnv(pass, appName string) []string {
	env := append(PsqlPassEnv(pass, appName), "PGOPTIONS="+d.queryPGOptions())
	if m := d.explicitPGSSLMode(); m != "" {
		env = append(env, "PGSSLMODE="+m)
	}
	if rc := d.explicitPGSSLRootCert(); rc != "" {
		env = append(env, "PGSSLROOTCERT="+rc)
	}
	return env
}

// maintPGOptions renders the PGOPTIONS value every long-budget
// maintenance psql session carries. Derived from LongCmdTimeout so
// the server bound always lands inside the client budget.
func (d *Deps) maintPGOptions() string {
	stmt := d.Cfg.LongCmdTimeout - maintStmtTimeoutMargin
	if stmt < maintMinStatementTimeout {
		stmt = maintMinStatementTimeout
	}
	lock := maintLockTimeout
	if lock > stmt {
		lock = stmt
	}
	return fmt.Sprintf("-c statement_timeout=%d -c lock_timeout=%d",
		stmt.Milliseconds(), lock.Milliseconds())
}

// PsqlMaintEnv is PsqlPassEnv plus the PGOPTIONS maintenance psql
// sessions carry (statement/lock timeouts — the kinedb statement-
// timeout hardening) and PGSSLMODE when explicitly configured.
// Restricted to psql: pg_dump is also a libpq client but its per-table
// COPY streams must not inherit a statement cap, so backup.go keeps PsqlPassEnv.
func (d *Deps) PsqlMaintEnv(pass, appName string) []string {
	env := append(PsqlPassEnv(pass, appName), "PGOPTIONS="+d.maintPGOptions())
	if m := d.explicitPGSSLMode(); m != "" {
		env = append(env, "PGSSLMODE="+m)
	}
	if rc := d.explicitPGSSLRootCert(); rc != "" {
		env = append(env, "PGSSLROOTCERT="+rc)
	}
	return env
}

// ensureSQLStdin terminates sql with a semicolon and newline so `psql -f -`
// always executes the final statement even when callers omit a trailing `;`.
func ensureSQLStdin(sql string) string {
	trimmed := strings.TrimRight(sql, " \t\r\n")
	if trimmed == "" {
		return ""
	}
	if strings.HasSuffix(trimmed, ";") {
		if strings.HasSuffix(sql, "\n") {
			return sql
		}
		return sql + "\n"
	}
	return trimmed + "\n;\n"
}

// PsqlQuery runs one statement (or multi-statement read batch) with -tA
// (unaligned, tuples only), using PsqlPoolQuery (pgwire over WireAddr when
// available, falling back to `runtime exec psql -f -` via stdin).
func (d *Deps) PsqlQuery(ctx context.Context, pg, user, pass, appName, sql string) (string, error) {
	return d.PsqlPoolQuery(ctx, pg, user, pass, appName, sql)
}

// PsqlPoolQuery runs sql against the default database using the pgwire pool
// (DirectWireAddr for non-tx queries when set, else WireAddr) and falls back
// to `runtime exec psql -tA -v ON_ERROR_STOP=1 -f -` via stdin.
func (d *Deps) PsqlPoolQuery(ctx context.Context, pg, user, pass, appName, sql string) (string, error) {
	return d.PsqlQueryDB(ctx, pg, user, pass, pgWireDatabase, appName, sql)
}

// PsqlQueryDB runs sql against db using the pgwire pool and falls back to
// `runtime exec psql -d <db> -tA -v ON_ERROR_STOP=1 -f -` via stdin.
func (d *Deps) PsqlQueryDB(ctx context.Context, pg, user, pass, db, appName, sql string) (string, error) {
	if db == "" {
		db = pgWireDatabase
	}
	if out, used, err := d.wireQueryDB(ctx, db, user, pass, appName, sql); used {
		return out, err
	}
	return d.ExecEnv(ctx, d.PsqlQueryEnv(pass, appName),
		d.PsqlMaintArgsDB(pg, user, db, true, "-tA", "-v", "ON_ERROR_STOP=1", "-f", "-"),
		ensureSQLStdin(sql))
}

// PsqlDirectQuery bypasses PgBouncer (WireAddr) completely, using DirectWireAddr
// when configured or direct `runtime exec psql -h 127.0.0.1` inside pg via stdin.
// Backend-health probes, session reapers, and advisory-lock polling must use
// this so a wedged PgBouncer pooler cannot mask healthy or wedged Postgres.
func (d *Deps) PsqlDirectQuery(ctx context.Context, pg, user, pass, appName, sql string) (string, error) {
	return d.PsqlDirectQueryDB(ctx, pg, user, pass, pgWireDatabase, appName, sql)
}

// PsqlDirectQueryDB runs sql directly against db (bypassing PgBouncer WireAddr),
// using DirectWireAddr when configured or direct `runtime exec psql -d <db>` via stdin.
func (d *Deps) PsqlDirectQueryDB(ctx context.Context, pg, user, pass, db, appName, sql string) (string, error) {
	if db == "" {
		db = pgWireDatabase
	}
	if out, used, err := d.wireDirectQuery(ctx, db, user, pass, appName, sql); used {
		return out, err
	}
	return d.ExecEnv(ctx, d.PsqlQueryEnv(pass, appName),
		d.PsqlMaintArgsDB(pg, user, db, true, "-tA", "-v", "ON_ERROR_STOP=1", "-f", "-"),
		ensureSQLStdin(sql))
}

// PsqlScript runs a multi-statement script in ONE psql session —
// via the direct pgx/v5 wire pool over WireAddr when available and
// falling back to `runtime exec psql` via stdin otherwise.
func (d *Deps) PsqlScript(ctx context.Context, pg, user, pass, appName, script string) (string, error) {
	if out, used, err := d.wireScript(ctx, user, pass, appName, script); used {
		return out, err
	}
	return d.ExecLongEnv(ctx, d.PsqlMaintEnv(pass, appName), d.PsqlMaintArgs(pg, user, true,
		"-v", "ON_ERROR_STOP=1", "-f", "-"), script)
}

// LongBudgetExceeded reports whether a failed long-budget exec
// consumed (essentially) the whole LongCmdTimeout — i.e. the client
// was killed by its own deadline rather than failing fast, which is
// the case where the server-side session can outlive the exec.
// The fake clock never advances inside one call, so tests see false.
func (d *Deps) LongBudgetExceeded(start time.Time, err error) bool {
	if err == nil || d.Cfg.LongCmdTimeout < 2*time.Second {
		return false
	}
	return d.Cfg.Clock.Now().Sub(start)+time.Second >= d.Cfg.LongCmdTimeout
}

// ReapOrphanedMaintSessions terminates maintenance backends carrying
// the CALLING loop's own application_names that are at least a
// minute old — the exec-timeout backstop: when `runtime exec` is
// killed client-side the server-side psql/pg_repack session can
// survive it (the runtime does not always propagate the kill),
// still holding the advisory lock or a pg_repack shadow table.
// apps scopes the kill to the caller's loop: the maint loop passes
// its own name plus the child binaries it spawns (pg_repack,
// pg_dump), the compact loop passes its own — a shared name let one
// loop's timeout reap a sibling's healthy session. The age guard
// spares a session that started after the timeout, and
// pid<>pg_backend_pid() spares the reaper query itself.
// Best-effort: callers note the error.
// isPooledAppName reports whether appName identifies a pooled pgxpool
// nha_* connection (nha_probe/nha_compact/nha_maint) that legitimately sits
// state='idle' between cycles, as opposed to dedicated single-shot tools
// (pg_repack, pg_dump) or advisory-lock holders (nha_%-hold-%).
func isPooledAppName(appName string) bool {
	return strings.HasPrefix(appName, "nha_") && !strings.Contains(appName, "-hold-")
}

func (d *Deps) ReapOrphanedMaintSessions(ctx context.Context, pg, user, pass string, apps ...string) (int, error) {
	if len(apps) == 0 {
		return 0, nil
	}
	var pooled, singleShot []string
	for _, a := range apps {
		q := "'" + strings.ReplaceAll(a, "'", "''") + "'"
		if isPooledAppName(a) {
			pooled = append(pooled, q)
		} else {
			singleShot = append(singleShot, q)
		}
	}
	var clauses []string
	if len(pooled) > 0 {
		clauses = append(clauses,
			"(application_name IN ("+strings.Join(pooled, ", ")+") "+
				"AND state <> 'idle' "+
				"AND state_change < now() - interval '1 minute')")
	}
	if len(singleShot) > 0 {
		clauses = append(clauses,
			"(application_name IN ("+strings.Join(singleShot, ", ")+") "+
				"AND backend_start < now() - interval '1 minute')")
	}
	out, err := d.PsqlDirectQuery(ctx, pg, user, pass, AppNameMaint,
		"SELECT pg_terminate_backend(pid) FROM pg_stat_activity "+
			"WHERE datname IN ('postgres', 'kine') "+
			"AND ("+strings.Join(clauses, " OR ")+") "+
			"AND pid <> pg_backend_pid()")
	if err != nil {
		return 0, err
	}
	n := 0
	for l := range strings.SplitSeq(out, "\n") {
		if strings.TrimSpace(l) == "t" {
			n++
		}
	}
	return n, nil
}

// holdStmtTimeoutMargin keeps the hold session's server-side
// statement bound ABOVE LongCmdTimeout: the session's pg_sleep is
// a single 86400s statement that must outlive the caller's whole
// work window (pg_repack runs up to LongCmdTimeout) — the
// maintenance margin (LongCmdTimeout-1m) would abort the sleep
// BEFORE the work budget ends and drop the advisory lock while
// pg_repack is still running.
const holdStmtTimeoutMargin = 5 * time.Minute

// holdNonce disambiguates concurrent HoldAdvisoryLock sessions —
// each hold presents application_name "<app>-hold-<pid>-<n>" so the
// confirmation poll and release()'s pg_terminate_backend hit OUR
// backend exactly, never a sibling loop's session.
var holdNonce atomic.Uint64

// holdPGOptions is maintPGOptions with statement_timeout lifted
// past LongCmdTimeout (see holdStmtTimeoutMargin).
func (d *Deps) holdPGOptions() string {
	stmt := d.Cfg.LongCmdTimeout + holdStmtTimeoutMargin
	return fmt.Sprintf("-c statement_timeout=%d -c lock_timeout=%d",
		stmt.Milliseconds(), maintLockTimeout.Milliseconds())
}

// HoldAdvisoryLock takes the shared maintenance advisory lock
// (Cfg.AdvisoryLockID, 20260921) on a DEDICATED psql session and
// returns a release func — for work that cannot carry the lock
// inside its own session script (pg_repack/pg_dump are separate
// binaries, not psql statements). The hold session runs
// `pg_try_advisory_lock` + `pg_sleep(86400)` under a nonce
// application_name: try_lock never creates a granted=false
// pg_locks row (unlike the blocking pg_advisory_lock, whose
// pending row previously read as "held" to the poll and let a
// second maint run pg_repack ON TOP of the compact guard), and a
// busy lock exits the session immediately instead of queueing
// server-side. Acquisition is confirmed by polling pg_locks for
// OUR backend's GRANTED row (classid=0/objsubid=1 pin the
// single-bigint lock form) before returning held=true — callers
// must skip, not queue. The poll is bounded by holdTimeout;
// release() terminates the hold backend by application_name so
// the lock drops NOW rather than whenever the orphaned psql's
// pg_sleep statement_timeout would fire.
func (d *Deps) HoldAdvisoryLock(ctx context.Context, pg, user, pass,
	appName string, holdTimeout time.Duration) (release func(), held bool, err error) {
	return d.holdAdvisoryLock(ctx, pg, user, pass, appName, holdTimeout, nil)
}

func (d *Deps) holdAdvisoryLock(ctx context.Context, pg, user, pass,
	appName string, holdTimeout time.Duration,
	beforePoll func(done <-chan struct{})) (release func(), held bool, err error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if beforePoll == nil {
		if rel, ok, used, werr := d.wireHoldAdvisoryLock(ctx, user, pass, appName); used {
			return rel, ok, werr
		}
	}

	holdApp := fmt.Sprintf("%s-hold-%d-%d", appName, os.Getpid(),
		holdNonce.Add(1))
	script := fmt.Sprintf(
		"SELECT CASE WHEN pg_try_advisory_lock(%d) THEN 'on' ELSE 'off' END AS hold_got\n"+
			"\\gset\n\\if :hold_got\n"+
			"SELECT pg_sleep(86400);\n"+
			"\\else\n\\echo 'advisory-lock-busy'\n\\endif\n",
		d.Cfg.AdvisoryLockID)

	var holdOut string
	var holdErr error
	holdCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		// The hold must outlive the caller's whole work window —
		// ExecLongEnv's fixed LongCmdTimeout budget would expire
		// FIRST (the hold starts before the work it guards) and
		// drop the lock early, so the session gets its own
		// LongCmdTimeout+margin ctx with the same heartbeat
		// liveness stamp.
		cctx, ccancel := context.WithTimeout(holdCtx,
			d.Cfg.LongCmdTimeout+holdStmtTimeoutMargin)
		defer ccancel()
		cycle.RunWithHeartbeat(cctx, time.Minute, func(hctx context.Context) {
			holdEnv := append(PsqlPassEnv(pass, holdApp),
				"PGOPTIONS="+d.holdPGOptions())
			if m := d.explicitPGSSLMode(); m != "" {
				holdEnv = append(holdEnv, "PGSSLMODE="+m)
			}
			if rc := d.explicitPGSSLRootCert(); rc != "" {
				holdEnv = append(holdEnv, "PGSSLROOTCERT="+rc)
			}
			holdOut, holdErr = d.Cfg.Run(hctx,
				holdEnv,
				d.PsqlMaintArgs(pg, user, true, "-f", "-"), script)
		})
	}()

	// terminateHold terminates our server-side hold backend by its
	// unique application_name under a non-canceled bounded ctx so an
	// expired or canceled caller ctx never leaves pg_sleep(86400)
	// holding the advisory lock on the server.
	terminateHold := func() {
		tctx, tcancel := context.WithTimeout(context.WithoutCancel(ctx), d.Cfg.CmdTimeout)
		defer tcancel()
		_, _ = d.PsqlDirectQuery(tctx, pg, user, pass,
			AppNameMaint, fmt.Sprintf(
				"SELECT pg_terminate_backend(pid) FROM pg_stat_activity "+
					"WHERE application_name = '%s' AND pid <> pg_backend_pid()",
				strings.ReplaceAll(holdApp, "'", "''")))
	}

	releaseFn := func() {
		// Terminate OUR hold backend BEFORE cancelling the exec —
		// cancel alone kills only the host-side docker/podman
		// exec; the server-side psql would keep sleeping until its
		// statement_timeout and squat on the advisory lock the
		// whole time, blocking compact and emergency VACUUM.
		terminateHold()
		cancel()
		<-done
	}

	abortHold := func() {
		cancel()
		<-done
		terminateHold()
	}

	// lockHeld reports whether OUR nonce-named backend holds the
	// GRANTED advisory lock — pg_locks splits bigint AdvisoryLockID
	// into unsigned 32-bit classid (upper) and objid (lower) with
	// objsubid=1; granted excludes waiters.
	lockKey := uint64(d.Cfg.AdvisoryLockID)
	classID := uint32(lockKey >> 32)
	objID := uint32(lockKey)
	lockHeld := func(qctx context.Context) bool {
		out, qerr := d.PsqlDirectQuery(qctx, pg, user, pass, AppNameMaint, fmt.Sprintf(
			"SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a "+
				"ON l.pid = a.pid WHERE l.locktype = 'advisory' "+
				"AND l.classid = %d AND l.objid = %d AND l.objsubid = 1 "+
				"AND l.granted AND a.application_name = '%s'",
			classID, objID, strings.ReplaceAll(holdApp, "'", "''")))
		if qerr != nil {
			return false
		}
		n := strings.TrimSpace(FirstLine(out))
		return n != "" && n != "0"
	}

	// onDone must only be called after <-done has fired so reading
	// holdOut/holdErr is race-free. Because the hold session has already
	// exited, onDone NEVER returns held=true (H-12).
	onDone := func() (func(), bool, error) {
		cancel()
		<-done
		if err := ctx.Err(); err != nil {
			if holdErr != nil || !strings.Contains(holdOut, "advisory-lock-busy") {
				terminateHold()
			}
			return nil, false, err
		}
		if holdErr == nil && strings.Contains(holdOut, "advisory-lock-busy") {
			return nil, false, nil
		}
		terminateHold()
		if holdErr != nil {
			return nil, false, holdErr
		}
		return nil, false, nil
	}

	if beforePoll != nil {
		beforePoll(done)
	}

	// Bound the wait by BOTH wall-clock holdTimeout (so slow/hung
	// PsqlDirectQuery probes cannot stretch polls*CmdTimeout into a
	// multi-hour stall holding MaintMu) AND iteration count (so a
	// frozen test clock cannot turn the wait into an infinite loop).
	pollCtx, pollCancel := context.WithTimeout(ctx, holdTimeout)
	defer pollCancel()

	polls := int(holdTimeout / (500 * time.Millisecond))
	if polls < 1 {
		polls = 1
	}
	for i := 0; i < polls; i++ {
		// A dead hold session can never hold the lock — check the
		// lock row once more (a just-released row can linger a
		// poll) then bail instead of sleeping out the budget.
		select {
		case <-done:
			return onDone()
		default:
		}
		if err := pollCtx.Err(); err != nil {
			abortHold()
			if cerr := ctx.Err(); cerr != nil {
				return nil, false, cerr
			}
			return nil, false, nil
		}
		heldNow := lockHeld(pollCtx)
		if err := ctx.Err(); err != nil {
			abortHold()
			return nil, false, err
		}
		if heldNow {
			return releaseFn, true, nil
		}
		if pollCtx.Err() != nil {
			abortHold()
			return nil, false, nil
		}
		timer := time.NewTimer(500 * time.Millisecond)
		select {
		case <-pollCtx.Done():
			timer.Stop()
			abortHold()
			if cerr := ctx.Err(); cerr != nil {
				return nil, false, cerr
			}
			return nil, false, nil
		case <-done:
			timer.Stop()
			return onDone()
		case <-timer.C:
		}
	}
	select {
	case <-done:
		return onDone()
	default:
	}
	abortHold()
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	return nil, false, nil
}
