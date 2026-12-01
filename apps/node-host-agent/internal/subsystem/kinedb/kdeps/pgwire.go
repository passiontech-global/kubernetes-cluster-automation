// pgwire.go — pure-Go pgx/v5 PostgreSQL wire client for kinedb:
// routes PsqlQuery, PsqlScript, HoldAdvisoryLock, and
// ReapOrphanedMaintSessions directly over Config.WireAddr with a
// bounded connection pool (max 4 conns, per-loop application_name,
// statement_timeout/lock_timeout) and falls back to `runtime exec
// psql` when WireAddr is empty/unreachable or when tests use Run stubs.
package kdeps

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	pgWireMaxConns    int32 = 4
	pgWireDialTimeout       = 5 * time.Second
)

type pgPoolKey struct {
	addr    string
	user    string
	pass    string
	appName string
	isMaint bool
}

func (d *Deps) wireEnabled() bool {
	return d != nil && !d.Cfg.useCLIOnly && d.Cfg.WireAddr != ""
}

func (d *Deps) closePGPools() {
	if d == nil {
		return
	}
	d.pgMu.Lock()
	pools := d.pgPools
	d.pgPools = nil
	d.pgMu.Unlock()
	for _, p := range pools {
		p.Close()
	}
}

func (d *Deps) queryTimeoutMS() int64 {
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
	return stmt.Milliseconds()
}

func (d *Deps) maintTimeoutsMS() (stmtMS, lockMS int64) {
	stmt := d.Cfg.LongCmdTimeout - maintStmtTimeoutMargin
	if stmt < maintMinStatementTimeout {
		stmt = maintMinStatementTimeout
	}
	lock := maintLockTimeout
	if lock > stmt {
		lock = stmt
	}
	return stmt.Milliseconds(), lock.Milliseconds()
}

func (d *Deps) buildConnConfig(user, pass, appName string) (*pgx.ConnConfig, error) {
	host, portStr, err := net.SplitHostPort(d.Cfg.WireAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, err
	}
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return nil, err
	}
	cfg.Host = host
	cfg.Port = uint16(port)
	cfg.User = user
	cfg.Password = pass
	cfg.Database = "postgres"
	cfg.ConnectTimeout = pgWireDialTimeout
	// Simple protocol matches `psql -tAc`: no server prepared statement
	// state (PgBouncer transaction-pool safe) and raw PostgreSQL wire
	// text column values.
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	cfg.RuntimeParams = map[string]string{
		"application_name": appName,
	}
	return cfg, nil
}

func (d *Deps) pgPool(user, pass, appName string, isMaint bool) (*pgxpool.Pool, error) {
	key := pgPoolKey{
		addr:    d.Cfg.WireAddr,
		user:    user,
		pass:    pass,
		appName: appName,
		isMaint: isMaint,
	}
	d.pgMu.Lock()
	if p, ok := d.pgPools[key]; ok {
		d.pgMu.Unlock()
		return p, nil
	}
	d.pgMu.Unlock()

	connCfg, err := d.buildConnConfig(user, pass, appName)
	if err != nil {
		return nil, err
	}
	poolCfg, err := pgxpool.ParseConfig("")
	if err != nil {
		return nil, err
	}
	poolCfg.ConnConfig = connCfg
	poolCfg.MaxConns = pgWireMaxConns
	poolCfg.MinConns = 0
	poolCfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		var sql string
		if isMaint {
			stmtMS, lockMS := d.maintTimeoutsMS()
			sql = fmt.Sprintf("SET statement_timeout = '%d'; SET lock_timeout = '%d';", stmtMS, lockMS)
		} else {
			sql = fmt.Sprintf("SET statement_timeout = '%d';", d.queryTimeoutMS())
		}
		_, aerr := conn.PgConn().Exec(ctx, sql).ReadAll()
		return aerr
	}

	pool, err := pgxpool.NewWithConfig(context.Background(), poolCfg)
	if err != nil {
		return nil, err
	}

	d.pgMu.Lock()
	if d.pgPools == nil {
		d.pgPools = make(map[pgPoolKey]*pgxpool.Pool)
	}
	if existing, ok := d.pgPools[key]; ok {
		d.pgMu.Unlock()
		pool.Close()
		return existing, nil
	}
	d.pgPools[key] = pool
	d.pgMu.Unlock()
	return pool, nil
}

func (d *Deps) warnWireFallback(err error) {
	if d.wireWarnOnce != nil {
		d.wireWarnOnce.Do(func() {
			logger().Warn("kinedb: pgwire unavailable — falling back to runtime exec psql",
				"addr", d.Cfg.WireAddr, "error", err)
		})
	}
}

func isWireQueryServerErr(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr)
}

func formatPGResults(results []*pgconn.Result) string {
	var sb strings.Builder
	for _, res := range results {
		for _, row := range res.Rows {
			for i, col := range row {
				if i > 0 {
					sb.WriteByte('|')
				}
				sb.Write(col)
			}
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

// wireQuery runs one SQL query (or semicolon-separated read batch) over
// the pgwire pool. Returns (out, true, err) when pgwire answered or
// returned a server SQL error; returns ("", false, nil) when WireAddr is
// unavailable and the caller should fall back to `runtime exec psql`.
func (d *Deps) wireQuery(ctx context.Context, user, pass, appName, sql string) (string, bool, error) {
	if !d.wireEnabled() {
		return "", false, nil
	}
	pool, err := d.pgPool(user, pass, appName, false)
	if err != nil {
		d.warnWireFallback(err)
		return "", false, nil
	}
	cctx, cancel := context.WithTimeout(ctx, d.Cfg.CmdTimeout)
	defer cancel()

	conn, err := pool.Acquire(cctx)
	if err != nil {
		if ctx.Err() != nil {
			return "", true, ctx.Err()
		}
		d.warnWireFallback(err)
		return "", false, nil
	}
	defer conn.Release()

	results, err := conn.Conn().PgConn().Exec(cctx, sql).ReadAll()
	if err != nil {
		if isWireQueryServerErr(err) || ctx.Err() != nil || cctx.Err() != nil {
			return "", true, err
		}
		d.warnWireFallback(err)
		return "", false, nil
	}
	return formatPGResults(results), true, nil
}

// wireScript executes a multi-statement maintenance/compaction script (or
// WrapAdvisoryLockScript) on a single acquired session connection.
func (d *Deps) wireScript(ctx context.Context, user, pass, appName, script string) (string, bool, error) {
	if !d.wireEnabled() {
		return "", false, nil
	}
	lockID, body, hasLock := parseAdvisoryLockScript(script)
	if !hasLock {
		if hasPsqlMetaCommand(script) {
			return "", false, nil
		}
		body = script
	}
	if hasPsqlMetaCommand(body) {
		return "", false, nil
	}

	pool, err := d.pgPool(user, pass, appName, true)
	if err != nil {
		d.warnWireFallback(err)
		return "", false, nil
	}
	cctx, cancel := context.WithTimeout(ctx, d.Cfg.LongCmdTimeout)
	defer cancel()

	conn, err := pool.Acquire(cctx)
	if err != nil {
		if ctx.Err() != nil {
			return "", true, ctx.Err()
		}
		d.warnWireFallback(err)
		return "", false, nil
	}
	defer conn.Release()

	if hasLock {
		lres, lerr := conn.Conn().PgConn().Exec(cctx, fmt.Sprintf("SELECT pg_try_advisory_lock(%d)", lockID)).ReadAll()
		if lerr != nil {
			if isWireQueryServerErr(lerr) || ctx.Err() != nil || cctx.Err() != nil {
				return "", true, lerr
			}
			d.warnWireFallback(lerr)
			return "", false, nil
		}
		if !pgResultBoolTrue(lres) {
			return LockBusyMarker + "\n", true, nil
		}
		defer func() {
			uctx, ucancel := context.WithTimeout(context.WithoutCancel(ctx), d.Cfg.CmdTimeout)
			defer ucancel()
			_, _ = conn.Conn().PgConn().Exec(uctx, fmt.Sprintf("SELECT pg_advisory_unlock(%d)", lockID)).ReadAll()
		}()
	}

	var out strings.Builder
	for _, stmt := range splitSQLStatements(body) {
		if err := cctx.Err(); err != nil {
			return out.String(), true, err
		}
		results, serr := conn.Conn().PgConn().Exec(cctx, stmt).ReadAll()
		if serr != nil {
			return out.String(), true, serr
		}
		out.WriteString(formatPGResults(results))
	}
	return out.String(), true, nil
}

// wireHoldAdvisoryLock holds Cfg.AdvisoryLockID on a dedicated pgx.Conn
// until release() runs (no pg_sleep child session needed).
func (d *Deps) wireHoldAdvisoryLock(ctx context.Context, user, pass, appName string) (func(), bool, bool, error) {
	if !d.wireEnabled() {
		return nil, false, false, nil
	}
	holdApp := fmt.Sprintf("%s-hold-%d-%d", appName, os.Getpid(), holdNonce.Add(1))
	connCfg, err := d.buildConnConfig(user, pass, holdApp)
	if err != nil {
		d.warnWireFallback(err)
		return nil, false, false, nil
	}
	dctx, dcancel := context.WithTimeout(ctx, d.Cfg.CmdTimeout)
	defer dcancel()
	conn, err := pgx.ConnectConfig(dctx, connCfg)
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, true, ctx.Err()
		}
		d.warnWireFallback(err)
		return nil, false, false, nil
	}

	res, err := conn.PgConn().Exec(dctx, fmt.Sprintf("SELECT pg_try_advisory_lock(%d)", d.Cfg.AdvisoryLockID)).ReadAll()
	if err != nil {
		_ = conn.Close(context.Background())
		if isWireQueryServerErr(err) || ctx.Err() != nil || dctx.Err() != nil {
			return nil, false, true, err
		}
		d.warnWireFallback(err)
		return nil, false, false, nil
	}
	if !pgResultBoolTrue(res) {
		_ = conn.Close(context.Background())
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

func pgResultBoolTrue(results []*pgconn.Result) bool {
	if len(results) == 0 || len(results[0].Rows) == 0 || len(results[0].Rows[0]) == 0 {
		return false
	}
	v := strings.TrimSpace(string(results[0].Rows[0][0]))
	return v == "t" || v == "true" || v == "1"
}

func parseAdvisoryLockScript(script string) (lockID int64, body string, ok bool) {
	const prefix = "SELECT CASE WHEN pg_try_advisory_lock("
	if !strings.HasPrefix(script, prefix) {
		return 0, "", false
	}
	rest := script[len(prefix):]
	rparen := strings.IndexByte(rest, ')')
	if rparen <= 0 {
		return 0, "", false
	}
	id, err := strconv.ParseInt(rest[:rparen], 10, 64)
	if err != nil {
		return 0, "", false
	}
	ifIdx := strings.Index(rest, "\\if :")
	if ifIdx < 0 {
		return 0, "", false
	}
	nl := strings.IndexByte(rest[ifIdx:], '\n')
	if nl < 0 {
		return 0, "", false
	}
	bodyStart := ifIdx + nl + 1
	unlockLine := fmt.Sprintf("SELECT pg_advisory_unlock(%d);", id)
	unlockIdx := strings.LastIndex(rest, unlockLine)
	if unlockIdx < bodyStart {
		return 0, "", false
	}
	return id, rest[bodyStart:unlockIdx], true
}

func hasPsqlMetaCommand(script string) bool {
	for line := range strings.SplitSeq(script, "\n") {
		if strings.HasPrefix(strings.TrimLeft(line, " \t"), `\`) {
			return true
		}
	}
	return false
}

// splitSQLStatements splits sql into top-level statements separated by
// semicolons, honoring single quotes, dollar-quoted blocks ($$...$$,
// $tag$...$tag$), -- line comments, and /* ... */ block comments.
func splitSQLStatements(sql string) []string {
	var stmts []string
	start := 0
	n := len(sql)
	var dollarTag string
	inSingle := false
	inLineComment := false
	blockCommentDepth := 0

	for i := 0; i < n; i++ {
		c := sql[i]
		if inLineComment {
			if c == '\n' {
				inLineComment = false
			}
			continue
		}
		if blockCommentDepth > 0 {
			if c == '/' && i+1 < n && sql[i+1] == '*' {
				blockCommentDepth++
				i++
			} else if c == '*' && i+1 < n && sql[i+1] == '/' {
				blockCommentDepth--
				i++
			}
			continue
		}
		if dollarTag != "" {
			if strings.HasPrefix(sql[i:], dollarTag) {
				i += len(dollarTag) - 1
				dollarTag = ""
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				if i+1 < n && sql[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '-':
			if i+1 < n && sql[i+1] == '-' {
				inLineComment = true
				i++
			}
		case '/':
			if i+1 < n && sql[i+1] == '*' {
				blockCommentDepth = 1
				i++
			}
		case '$':
			if tag, ok := dollarTagAt(sql[i:]); ok {
				dollarTag = tag
				i += len(tag) - 1
			}
		case ';':
			if s := strings.TrimSpace(sql[start:i]); s != "" {
				stmts = append(stmts, s)
			}
			start = i + 1
		}
	}
	if tail := strings.TrimSpace(sql[start:]); tail != "" {
		stmts = append(stmts, tail)
	}
	return stmts
}

func dollarTagAt(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	if s[1] == '$' {
		return "$$", true
	}
	for i := 1; i < len(s); i++ {
		ch := s[i]
		if ch == '$' {
			return s[:i+1], true
		}
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '_'
		if !isAlphaNum || (i == 1 && ch >= '0' && ch <= '9') {
			return "", false
		}
	}
	return "", false
}
