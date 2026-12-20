// pgwire.go — pure-Go pgx/v5 PostgreSQL wire query/script/advisory-lock
// execution for kinedb. Pool management and SQL splitting/classification live
// in pgwire_pool.go and pgwire_sql.go.
package kdeps

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
)

var wireStaleCloseTimeout = pgWireDialTimeout

func (d *Deps) wireDirectQuery(ctx context.Context, db, user, pass, appName, sql string) (string, bool, error) {
	if !d.directWireEnabled() {
		return "", false, nil
	}
	return d.wireQueryTo(ctx, d.Cfg.DirectWireAddr, db, true, user, pass, appName, sql)
}

// WirePoolQuery runs a read-only statement over pgwire against WireAddr
// (PgBouncer pooler) on db without wrapping in BEGIN/SET LOCAL, so both
// standard reads ("select 1") and PgBouncer admin commands ("SHOW POOLS" on
// db "pgbouncer") execute directly. Returns (output, used=true, err) when
// pgwire handled the attempt, or ("", false, nil) when WireAddr is disabled or
// a connection/pooler error warrants `exec psql` fallback.
func (d *Deps) WirePoolQuery(ctx context.Context, db, user, pass, appName, sql string, includeHeaders bool) (string, bool, error) {
	if !d.wireEnabled() {
		return "", false, nil
	}
	if db == "" {
		db = pgWireDatabase
	}
	maxAttempts := 1
	if db == "pgbouncer" {
		// ShouldPing is disabled on the pgbouncer admin DB; retry once on a
		// fresh pooled conn if an idle conn died with a non-server error.
		maxAttempts = 2
	}
	for attempt := range maxAttempts {
		out, used, retry, err := d.wirePoolQueryOnce(ctx, db, user, pass, appName, sql, includeHeaders, attempt < maxAttempts-1)
		if retry {
			continue
		}
		return out, used, err
	}
	return "", false, nil
}

func (d *Deps) wirePoolQueryOnce(ctx context.Context, db, user, pass, appName, sql string, includeHeaders, allowStaleRetry bool) (string, bool, bool, error) {
	acqCtx, acqCancel := context.WithTimeout(ctx, d.wireAttemptTimeout(d.Cfg.CmdTimeout))
	defer acqCancel()

	conn, err := d.pgAcquireDB(acqCtx, d.Cfg.WireAddr, db, user, pass, appName, false, false)
	if err != nil {
		if ctx.Err() != nil {
			return "", true, false, ctx.Err()
		}
		if wireShouldFallbackConn(ctx, false, err) {
			d.warnWireFallback(err)
			return "", false, false, nil
		}
		return "", true, false, err
	}

	qctx, qcancel := context.WithTimeout(ctx, d.Cfg.CmdTimeout)
	results, qerr := conn.Conn().PgConn().Exec(qctx, sql).ReadAll()
	if qerr != nil {
		if allowStaleRetry && !isWireQueryServerErr(qerr) && ctx.Err() == nil && qctx.Err() == nil {
			qcancel()
			closeCtx, cancel := context.WithTimeout(context.Background(), wireStaleCloseTimeout)
			defer cancel()
			_ = conn.Conn().Close(closeCtx)
			conn.Release()
			return "", false, true, nil
		}
		cancelAndCloseTimedOutConn(qctx, conn)
		qcancel()
		conn.Release()
		if wireShouldFallbackConn(ctx, false, qerr) {
			d.warnWireFallback(qerr)
			return "", false, false, nil
		}
		out, used, herr := d.wireHandleErr(ctx, qerr)
		return out, used, false, herr
	}
	qcancel()
	conn.Release()
	if includeHeaders {
		return formatPGResultsWithHeaders(results), true, false, nil
	}
	return formatPGResults(results), true, false, nil
}

func (d *Deps) wireQueryDB(ctx context.Context, db, user, pass, appName, sql string) (string, bool, error) {
	nonTx := hasNonTxSQL(sql)
	if nonTx {
		if !d.directWireEnabled() {
			return "", false, nil
		}
		return d.wireQueryTo(ctx, d.Cfg.DirectWireAddr, db, true, user, pass, appName, sql)
	}
	if !d.wireEnabled() {
		return "", false, nil
	}
	return d.wireQueryTo(ctx, d.Cfg.WireAddr, db, false, user, pass, appName, sql)
}

func (d *Deps) wireQueryTo(ctx context.Context, addr, db string, isDirect bool, user, pass, appName, sql string) (string, bool, error) {
	nonTx := hasNonTxSQL(sql)
	if nonTx && !isDirect {
		return "", false, nil
	}
	acqCtx, acqCancel := context.WithTimeout(ctx, d.wireAttemptTimeout(d.Cfg.CmdTimeout))
	defer acqCancel()

	conn, err := d.pgAcquireDB(acqCtx, addr, db, user, pass, appName, false, isDirect)
	if err != nil {
		if ctx.Err() != nil {
			return "", true, ctx.Err()
		}
		if wireShouldFallbackConn(ctx, isDirect, err) {
			d.warnWireFallback(err)
			return "", false, nil
		}
		return "", true, err
	}
	defer conn.Release()

	qctx, qcancel := context.WithTimeout(ctx, d.Cfg.CmdTimeout)
	defer qcancel()

	if nonTx {
		setSQL := fmt.Sprintf("SET statement_timeout = '%d'", d.queryTimeoutMS())
		if _, serr := conn.Conn().PgConn().Exec(qctx, setSQL).ReadAll(); serr != nil {
			cancelAndCloseTimedOutConn(qctx, conn)
			return d.wireHandleErr(ctx, serr)
		}
		results, qerr := conn.Conn().PgConn().Exec(qctx, sql).ReadAll()
		if qerr != nil {
			cancelAndCloseTimedOutConn(qctx, conn)
			return d.wireHandleErr(ctx, qerr)
		}
		return formatPGResults(results), true, nil
	}

	tx, err := conn.Begin(acqCtx)
	if err != nil {
		cancelAndCloseTimedOutConn(acqCtx, conn)
		if wireShouldFallbackConn(ctx, isDirect, err) {
			d.warnWireFallback(err)
			return "", false, nil
		}
		return d.wireHandleErr(ctx, err)
	}
	setSQL := fmt.Sprintf("SET LOCAL statement_timeout = '%d'", d.queryTimeoutMS())
	if _, serr := tx.Conn().PgConn().Exec(qctx, setSQL).ReadAll(); serr != nil {
		rollbackOrCloseTx(ctx, qctx, conn, tx)
		return d.wireHandleErr(ctx, serr)
	}
	results, qerr := tx.Conn().PgConn().Exec(qctx, sql).ReadAll()
	if qerr != nil {
		rollbackOrCloseTx(ctx, qctx, conn, tx)
		return d.wireHandleErr(ctx, qerr)
	}
	if cerr := tx.Commit(qctx); cerr != nil {
		rollbackOrCloseTx(ctx, qctx, conn, tx)
		return d.wireHandleErr(ctx, cerr)
	}
	return formatPGResults(results), true, nil
}

// wireScript executes a multi-statement maintenance/compaction script.
// Advisory-locked scripts (`hasLock`) NEVER route over PgBouncer WireAddr
// because transaction pooling detaches/resets backends between statements;
// they fall back to `exec psql` unless DirectWireAddr is explicitly configured.
func (d *Deps) wireScript(ctx context.Context, user, pass, appName, script string) (string, bool, error) {
	lockID, body, hasLock := parseAdvisoryLockScript(script)
	if hasLock {
		if !d.directWireEnabled() || hasPsqlMetaCommand(body) {
			return "", false, nil
		}
		return d.wireDirectLockedScript(ctx, user, pass, appName, lockID, body)
	}

	if hasPsqlMetaCommand(script) {
		return "", false, nil
	}
	stmts := splitSQLStatements(script)
	hasNonTx := false
	hasSet := false
	for _, stmt := range stmts {
		if isNonTxStmt(stmt) {
			hasNonTx = true
		}
		if isSessionSetStmt(stmt) {
			hasSet = true
		}
	}
	// Never run non-tx statements (VACUUM/REINDEX) or session SET over
	// PgBouncer transaction pooling (AfterConnect skips session-level
	// statement_timeout/lock_timeout on WireAddr) — require DirectWireAddr
	// without pooled-session SET mutation, else fall back to `exec psql`.
	addr, isDirect := d.Cfg.WireAddr, false
	if hasNonTx {
		if !d.directWireEnabled() || hasSet {
			return "", false, nil
		}
		addr, isDirect = d.Cfg.DirectWireAddr, true
	} else if !d.wireEnabled() {
		return "", false, nil
	}

	var (
		resOut  string
		resUsed bool
		resErr  error
	)
	cycle.RunWithHeartbeat(ctx, time.Minute, func(hctx context.Context) {
		acqCtx, acqCancel := context.WithTimeout(hctx, d.wireAttemptTimeout(d.Cfg.LongCmdTimeout))
		defer acqCancel()

		conn, err := d.pgAcquire(acqCtx, addr, user, pass, appName, true, isDirect)
		if err != nil {
			if hctx.Err() != nil {
				resOut, resUsed, resErr = "", true, hctx.Err()
				return
			}
			if wireShouldFallbackConn(hctx, isDirect, err) {
				d.warnWireFallback(err)
				return
			}
			resOut, resUsed, resErr = "", true, err
			return
		}
		defer conn.Release()

		cctx, cancel := context.WithTimeout(hctx, d.Cfg.LongCmdTimeout)
		defer cancel()

		if hasNonTx {
			var out strings.Builder
			for _, stmt := range stmts {
				if err := cctx.Err(); err != nil {
					cancelAndCloseTimedOutConn(cctx, conn)
					resOut, resUsed, resErr = out.String(), true, err
					return
				}
				results, serr := conn.Conn().PgConn().Exec(cctx, stmt).ReadAll()
				if serr != nil {
					cancelAndCloseTimedOutConn(cctx, conn)
					resOut, resUsed, resErr = out.String(), true, serr
					return
				}
				out.WriteString(formatPGResults(results))
			}
			resOut, resUsed, resErr = out.String(), true, nil
			return
		}

		tx, err := conn.Begin(acqCtx)
		if err != nil {
			cancelAndCloseTimedOutConn(acqCtx, conn)
			if wireShouldFallbackConn(hctx, isDirect, err) {
				d.warnWireFallback(err)
				return
			}
			resOut, resUsed, resErr = d.wireHandleErr(hctx, err)
			return
		}
		stmtMS, lockMS := d.maintTimeoutsMS()
		setSQL := fmt.Sprintf("SET LOCAL statement_timeout = '%d'; SET LOCAL lock_timeout = '%d';", stmtMS, lockMS)
		if _, serr := tx.Conn().PgConn().Exec(cctx, setSQL).ReadAll(); serr != nil {
			rollbackOrCloseTx(hctx, cctx, conn, tx)
			resOut, resUsed, resErr = d.wireHandleErr(hctx, serr)
			return
		}

		var out strings.Builder
		for _, stmt := range stmts {
			if err := cctx.Err(); err != nil {
				rollbackOrCloseTx(hctx, cctx, conn, tx)
				resOut, resUsed, resErr = d.wireHandleErr(hctx, err)
				return
			}
			stmt = rewriteSetToLocal(stmt)
			results, serr := tx.Conn().PgConn().Exec(cctx, stmt).ReadAll()
			if serr != nil {
				rollbackOrCloseTx(hctx, cctx, conn, tx)
				resOut, resUsed, resErr = d.wireHandleErr(hctx, serr)
				return
			}
			out.WriteString(formatPGResults(results))
		}
		if cerr := tx.Commit(cctx); cerr != nil {
			rollbackOrCloseTx(hctx, cctx, conn, tx)
			resOut, resUsed, resErr = d.wireHandleErr(hctx, cerr)
			return
		}
		resOut, resUsed, resErr = out.String(), true, nil
	})
	return resOut, resUsed, resErr
}

// wireDirectLockedScript runs an advisory-locked multi-statement script on a
// dedicated non-pooled pgx.Conn that is always closed on return so session
// state (TEMP TABLE kcg_deleted, SET statement_timeout, advisory locks) can
// never leak across callers (H-10).
func (d *Deps) wireDirectLockedScript(ctx context.Context, user, pass, appName string, lockID int64, body string) (string, bool, error) {
	connCfg, err := d.buildConnConfigDB(d.Cfg.DirectWireAddr, pgWireDatabase, user, pass, appName, true)
	if err != nil {
		d.warnWireFallback(err)
		return "", false, nil
	}
	var (
		resOut  string
		resUsed bool
		resErr  error
	)
	cycle.RunWithHeartbeat(ctx, time.Minute, func(hctx context.Context) {
		acqCtx, acqCancel := context.WithTimeout(hctx, d.wireAttemptTimeout(d.Cfg.LongCmdTimeout))
		defer acqCancel()

		conn, cerr := pgx.ConnectConfig(acqCtx, connCfg)
		if cerr != nil {
			if hctx.Err() != nil {
				resOut, resUsed, resErr = "", true, hctx.Err()
				return
			}
			d.warnWireFallback(cerr)
			return
		}
		defer func() {
			closeCtx, closeCancel := context.WithTimeout(context.WithoutCancel(hctx), wireStaleCloseTimeout)
			defer closeCancel()
			_ = conn.Close(closeCtx)
		}()

		cctx, cancel := context.WithTimeout(hctx, d.Cfg.LongCmdTimeout)
		defer cancel()

		var cancelSent bool
		cancelOnce := func() {
			if !cancelSent && cctx.Err() != nil {
				cancelSent = true
				cancelTimedOutPGXConn(cctx, conn)
			}
		}

		stmtMS, lockMS := d.maintTimeoutsMS()
		setSQL := fmt.Sprintf("SET statement_timeout = '%d'; SET lock_timeout = '%d';", stmtMS, lockMS)
		if _, serr := conn.PgConn().Exec(cctx, setSQL).ReadAll(); serr != nil {
			cancelOnce()
			if hctx.Err() != nil && !isWireQueryServerErr(serr) {
				resOut, resUsed, resErr = "", true, hctx.Err()
				return
			}
			resOut, resUsed, resErr = "", true, serr
			return
		}

		lres, lerr := conn.PgConn().Exec(cctx, fmt.Sprintf("SELECT pg_try_advisory_lock(%d)", lockID)).ReadAll()
		if lerr != nil {
			cancelOnce()
			if hctx.Err() != nil && !isWireQueryServerErr(lerr) {
				resOut, resUsed, resErr = "", true, hctx.Err()
				return
			}
			resOut, resUsed, resErr = "", true, lerr
			return
		}
		if !pgResultBoolTrue(lres) {
			resOut, resUsed, resErr = LockBusyMarker+"\n", true, nil
			return
		}
		defer func() {
			if cctx.Err() != nil {
				cancelOnce()
				return
			}
			uctx, ucancel := context.WithTimeout(context.WithoutCancel(hctx), d.Cfg.CmdTimeout)
			defer ucancel()
			_, _ = conn.PgConn().Exec(uctx, fmt.Sprintf("SELECT pg_advisory_unlock(%d)", lockID)).ReadAll()
		}()

		var out strings.Builder
		for _, stmt := range splitSQLStatements(body) {
			if err := cctx.Err(); err != nil {
				cancelOnce()
				resOut, resUsed, resErr = out.String(), true, err
				return
			}
			results, serr := conn.PgConn().Exec(cctx, stmt).ReadAll()
			if serr != nil {
				cancelOnce()
				resOut, resUsed, resErr = out.String(), true, serr
				return
			}
			out.WriteString(formatPGResults(results))
		}
		resOut, resUsed, resErr = out.String(), true, nil
	})
	return resOut, resUsed, resErr
}

func cancelTimedOutPGXConn(cctx context.Context, conn *pgx.Conn) {
	if cctx.Err() == nil || conn == nil {
		return
	}
	cancelCtx, cancel := context.WithTimeout(context.Background(), pgWireDialTimeout)
	defer cancel()
	_ = conn.PgConn().CancelRequest(cancelCtx)
}

// wireHoldAdvisoryLock holds Cfg.AdvisoryLockID on a dedicated direct pgx.Conn
// until release() runs. Only runs when DirectWireAddr is explicitly configured;
// PgBouncer transaction pooling (WireAddr) cannot hold session advisory locks,
// so production falls back directly to `exec psql` inside `kine-postgres`.
func (d *Deps) wireHoldAdvisoryLock(ctx context.Context, user, pass, appName string) (func(), bool, bool, error) {
	if !d.directWireEnabled() {
		return nil, false, false, nil
	}
	holdApp := fmt.Sprintf("%s-hold-%d-%d", appName, os.Getpid(), holdNonce.Add(1))
	connCfg, err := d.buildConnConfig(d.Cfg.DirectWireAddr, user, pass, holdApp)
	if err != nil {
		d.warnWireFallback(err)
		return nil, false, false, nil
	}
	dctx, dcancel := context.WithTimeout(ctx, d.wireAttemptTimeout(d.Cfg.CmdTimeout))
	defer dcancel()
	conn, err := pgx.ConnectConfig(dctx, connCfg)
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, true, ctx.Err()
		}
		d.warnWireFallback(err)
		return nil, false, false, nil
	}

	lctx, lcancel := context.WithTimeout(ctx, d.Cfg.CmdTimeout)
	defer lcancel()
	res, err := conn.PgConn().Exec(lctx, fmt.Sprintf("SELECT pg_try_advisory_lock(%d)", d.Cfg.AdvisoryLockID)).ReadAll()
	if err != nil {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), pgWireDialTimeout)
		_ = conn.Close(closeCtx)
		closeCancel()
		if ctx.Err() != nil && !isWireQueryServerErr(err) {
			return nil, false, true, ctx.Err()
		}
		return nil, false, true, err
	}
	if !pgResultBoolTrue(res) {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), pgWireDialTimeout)
		_ = conn.Close(closeCtx)
		closeCancel()
		return nil, false, true, nil
	}

	var released atomic.Bool
	releaseFn := func() {
		if released.Swap(true) {
			return
		}
		tctx, tcancel := context.WithTimeout(context.WithoutCancel(ctx), d.Cfg.CmdTimeout)
		defer tcancel()
		_, _ = conn.PgConn().Exec(tctx, fmt.Sprintf("SELECT pg_advisory_unlock(%d)", d.Cfg.AdvisoryLockID)).ReadAll()
		_ = conn.Close(tctx)
	}
	return releaseFn, true, true, nil
}
