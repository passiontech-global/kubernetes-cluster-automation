// pgwire.go — pure-Go pgx/v5 PostgreSQL wire client for kinedb:
//
// WireAddr (`127.0.0.1:6432`) connects to PgBouncer in `pool_mode =
// transaction`, so pgwire over WireAddr is STRICTLY read/unlocked-only:
//   - Session-level `SET statement_timeout` / `SET lock_timeout` in
//     AfterConnect would poison pooled backends for other clients (like
//     kine) and is forbidden; instead, transaction-safe queries and
//     unlocked scripts wrap statements in `BEGIN; SET LOCAL ...; ...; COMMIT;`
//     while non-tx statements (`VACUUM`, `REINDEX`, `ROLLBACK PREPARED`)
//     run outside tx blocks under context timeouts.
//   - Session-level advisory locks (`WrapAdvisoryLockScript` /
//     `HoldAdvisoryLock`) are broken over PgBouncer transaction pooling
//     because PgBouncer resets/detaches server backends between
//     autocommit statements (`DISCARD ALL` / `pg_advisory_unlock_all`).
//     Locked scripts and `HoldAdvisoryLock` therefore skip WireAddr and
//     fall back directly to `exec psql` inside `kine-postgres` (direct
//     `127.0.0.1:5432`), unless an explicit `DirectWireAddr` (direct
//     PostgreSQL, never PgBouncer) is configured.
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
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	pgWireMaxConns    int32 = 4
	pgWireDialTimeout       = 5 * time.Second
)

type pgPoolKey struct {
	addr     string
	user     string
	pass     string
	appName  string
	isMaint  bool
	isDirect bool
}

func (d *Deps) wireEnabled() bool {
	return d != nil && !d.Cfg.useCLIOnly && d.Cfg.WireAddr != ""
}

func (d *Deps) directWireEnabled() bool {
	return d != nil && !d.Cfg.useCLIOnly && d.Cfg.DirectWireAddr != ""
}

// wireAttemptTimeout caps the pgwire attempt below budget when CLI fallback
// (d.Cfg.Run) is available, so a stalled/saturated PgBouncer leaves remaining
// budget for the `exec psql` fallback.
func (d *Deps) wireAttemptTimeout(budget time.Duration) time.Duration {
	if budget <= 0 || d.Cfg.Run == nil {
		return budget
	}
	if half := budget / 2; half > 0 {
		return half
	}
	return budget
}

// wireShouldFallback reports whether err should trigger `exec psql` fallback.
// Only server SQL errors (PgError) and parent ctx cancellation/expiration
// suppress fallback; local attempt timeouts (cctx) and transport errors fall back.
func wireShouldFallback(ctx context.Context, err error) bool {
	if isWireQueryServerErr(err) || ctx.Err() != nil {
		return false
	}
	return true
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

func (d *Deps) buildConnConfig(addr, user, pass, appName string) (*pgx.ConnConfig, error) {
	host, portStr, err := net.SplitHostPort(addr)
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

func (d *Deps) pgPool(addr, user, pass, appName string, isMaint, isDirect bool) (*pgxpool.Pool, error) {
	key := pgPoolKey{
		addr:     addr,
		user:     user,
		pass:     pass,
		appName:  appName,
		isMaint:  isMaint,
		isDirect: isDirect,
	}
	d.pgMu.Lock()
	if p, ok := d.pgPools[key]; ok {
		d.pgMu.Unlock()
		return p, nil
	}
	d.pgMu.Unlock()

	connCfg, err := d.buildConnConfig(addr, user, pass, appName)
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
	// Never run session-level SET in AfterConnect on PgBouncer transaction-mode
	// pools (isDirect=false): it poisons pooled backends for other clients.
	if isDirect {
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

func rollbackOrCloseTx(ctx, cctx context.Context, conn *pgxpool.Conn, tx pgx.Tx) {
	if cctx.Err() != nil {
		// Connection may have an in-flight/stalled query on the wire; close it
		// immediately instead of blocking on ROLLBACK so fallback runs without delay.
		_ = conn.Conn().Close(context.Background())
		return
	}
	rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), pgWireDialTimeout)
	defer rcancel()
	_ = tx.Rollback(rctx)
}

func (d *Deps) wireHandleErr(ctx context.Context, err error) (string, bool, error) {
	if wireShouldFallback(ctx, err) {
		d.warnWireFallback(err)
		return "", false, nil
	}
	if ctx.Err() != nil && !isWireQueryServerErr(err) {
		return "", true, ctx.Err()
	}
	return "", true, err
}

// wireQuery runs one SQL query (or semicolon-separated read batch) over
// the pgwire pool. Returns (out, true, err) when pgwire answered or
// returned a server SQL error; returns ("", false, nil) when WireAddr is
// unavailable or timed out locally and the caller should fall back to
// `runtime exec psql`.
func (d *Deps) wireQuery(ctx context.Context, user, pass, appName, sql string) (string, bool, error) {
	if !d.wireEnabled() {
		return "", false, nil
	}
	pool, err := d.pgPool(d.Cfg.WireAddr, user, pass, appName, false, false)
	if err != nil {
		d.warnWireFallback(err)
		return "", false, nil
	}
	cctx, cancel := context.WithTimeout(ctx, d.wireAttemptTimeout(d.Cfg.CmdTimeout))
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

	if hasNonTxSQL(sql) {
		results, qerr := conn.Conn().PgConn().Exec(cctx, sql).ReadAll()
		if qerr != nil {
			return d.wireHandleErr(ctx, qerr)
		}
		return formatPGResults(results), true, nil
	}

	tx, err := conn.Begin(cctx)
	if err != nil {
		return d.wireHandleErr(ctx, err)
	}
	setSQL := fmt.Sprintf("SET LOCAL statement_timeout = '%d'", d.queryTimeoutMS())
	if _, serr := tx.Conn().PgConn().Exec(cctx, setSQL).ReadAll(); serr != nil {
		rollbackOrCloseTx(ctx, cctx, conn, tx)
		return d.wireHandleErr(ctx, serr)
	}
	results, qerr := tx.Conn().PgConn().Exec(cctx, sql).ReadAll()
	if qerr != nil {
		rollbackOrCloseTx(ctx, cctx, conn, tx)
		return d.wireHandleErr(ctx, qerr)
	}
	if cerr := tx.Commit(cctx); cerr != nil {
		rollbackOrCloseTx(ctx, cctx, conn, tx)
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
		if !d.directWireEnabled() {
			return "", false, nil
		}
		if hasPsqlMetaCommand(body) {
			return "", false, nil
		}
		return d.wireDirectLockedScript(ctx, user, pass, appName, lockID, body)
	}

	if !d.wireEnabled() || hasPsqlMetaCommand(script) {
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
	// Never mix non-tx statements (VACUUM/REINDEX) with session SET over
	// PgBouncer transaction pooling — fall back to `exec psql`.
	if hasNonTx && hasSet {
		return "", false, nil
	}

	pool, err := d.pgPool(d.Cfg.WireAddr, user, pass, appName, true, false)
	if err != nil {
		d.warnWireFallback(err)
		return "", false, nil
	}
	cctx, cancel := context.WithTimeout(ctx, d.wireAttemptTimeout(d.Cfg.LongCmdTimeout))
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

	if hasNonTx {
		var out strings.Builder
		for i, stmt := range stmts {
			if err := cctx.Err(); err != nil {
				if i == 0 && ctx.Err() == nil {
					d.warnWireFallback(err)
					return "", false, nil
				}
				return out.String(), true, err
			}
			results, serr := conn.Conn().PgConn().Exec(cctx, stmt).ReadAll()
			if serr != nil {
				if i == 0 {
					return d.wireHandleErr(ctx, serr)
				}
				return out.String(), true, serr
			}
			out.WriteString(formatPGResults(results))
		}
		return out.String(), true, nil
	}

	tx, err := conn.Begin(cctx)
	if err != nil {
		return d.wireHandleErr(ctx, err)
	}
	stmtMS, lockMS := d.maintTimeoutsMS()
	setSQL := fmt.Sprintf("SET LOCAL statement_timeout = '%d'; SET LOCAL lock_timeout = '%d';", stmtMS, lockMS)
	if _, serr := tx.Conn().PgConn().Exec(cctx, setSQL).ReadAll(); serr != nil {
		rollbackOrCloseTx(ctx, cctx, conn, tx)
		return d.wireHandleErr(ctx, serr)
	}

	var out strings.Builder
	for _, stmt := range stmts {
		if err := cctx.Err(); err != nil {
			rollbackOrCloseTx(ctx, cctx, conn, tx)
			return d.wireHandleErr(ctx, err)
		}
		stmt = rewriteSetToLocal(stmt)
		results, serr := tx.Conn().PgConn().Exec(cctx, stmt).ReadAll()
		if serr != nil {
			rollbackOrCloseTx(ctx, cctx, conn, tx)
			return d.wireHandleErr(ctx, serr)
		}
		out.WriteString(formatPGResults(results))
	}
	if cerr := tx.Commit(cctx); cerr != nil {
		rollbackOrCloseTx(ctx, cctx, conn, tx)
		return d.wireHandleErr(ctx, cerr)
	}
	return out.String(), true, nil
}

func (d *Deps) wireDirectLockedScript(ctx context.Context, user, pass, appName string, lockID int64, body string) (string, bool, error) {
	pool, err := d.pgPool(d.Cfg.DirectWireAddr, user, pass, appName, true, true)
	if err != nil {
		d.warnWireFallback(err)
		return "", false, nil
	}
	cctx, cancel := context.WithTimeout(ctx, d.wireAttemptTimeout(d.Cfg.LongCmdTimeout))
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

	lres, lerr := conn.Conn().PgConn().Exec(cctx, fmt.Sprintf("SELECT pg_try_advisory_lock(%d)", lockID)).ReadAll()
	if lerr != nil {
		if wireShouldFallback(ctx, lerr) {
			d.warnWireFallback(lerr)
			return "", false, nil
		}
		if ctx.Err() != nil && !isWireQueryServerErr(lerr) {
			return "", true, ctx.Err()
		}
		return "", true, lerr
	}
	if !pgResultBoolTrue(lres) {
		return LockBusyMarker + "\n", true, nil
	}
	defer func() {
		uctx, ucancel := context.WithTimeout(context.WithoutCancel(ctx), d.Cfg.CmdTimeout)
		defer ucancel()
		_, _ = conn.Conn().PgConn().Exec(uctx, fmt.Sprintf("SELECT pg_advisory_unlock(%d)", lockID)).ReadAll()
	}()

	var out strings.Builder
	for i, stmt := range splitSQLStatements(body) {
		if err := cctx.Err(); err != nil {
			if i == 0 && ctx.Err() == nil {
				d.warnWireFallback(err)
				return "", false, nil
			}
			return out.String(), true, err
		}
		results, serr := conn.Conn().PgConn().Exec(cctx, stmt).ReadAll()
		if serr != nil {
			if i == 0 && wireShouldFallback(ctx, serr) {
				d.warnWireFallback(serr)
				return "", false, nil
			}
			return out.String(), true, serr
		}
		out.WriteString(formatPGResults(results))
	}
	return out.String(), true, nil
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

	res, err := conn.PgConn().Exec(dctx, fmt.Sprintf("SELECT pg_try_advisory_lock(%d)", d.Cfg.AdvisoryLockID)).ReadAll()
	if err != nil {
		_ = conn.Close(context.Background())
		if wireShouldFallback(ctx, err) {
			d.warnWireFallback(err)
			return nil, false, false, nil
		}
		if ctx.Err() != nil && !isWireQueryServerErr(err) {
			return nil, false, true, ctx.Err()
		}
		return nil, false, true, err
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

func hasNonTxSQL(sql string) bool {
	for _, stmt := range splitSQLStatements(sql) {
		if isNonTxStmt(stmt) {
			return true
		}
	}
	return false
}

// stripLeadingSQLComments strips leading whitespace, `-- ...` line comments,
// and `/* ... */` block comments from stmt.
func stripLeadingSQLComments(stmt string) string {
	s := stmt
	for {
		s = strings.TrimLeftFunc(s, unicode.IsSpace)
		switch {
		case strings.HasPrefix(s, "--"):
			if nl := strings.IndexByte(s, '\n'); nl >= 0 {
				s = s[nl+1:]
			} else {
				return ""
			}
		case strings.HasPrefix(s, "/*"):
			depth := 1
			i := 2
			for i < len(s) && depth > 0 {
				if i+1 < len(s) && s[i] == '/' && s[i+1] == '*' {
					depth++
					i += 2
				} else if i+1 < len(s) && s[i] == '*' && s[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			s = s[i:]
		default:
			return s
		}
	}
}

func sqlLeadingWords(stmt string, n int) []string {
	s := stripLeadingSQLComments(stmt)
	words := make([]string, 0, n)
	for len(words) < n && s != "" {
		s = strings.TrimLeftFunc(s, unicode.IsSpace)
		if s == "" {
			break
		}
		end := strings.IndexFunc(s, func(r rune) bool {
			return unicode.IsSpace(r) || r == ';' || r == '('
		})
		if end < 0 {
			words = append(words, strings.ToUpper(s))
			break
		}
		if end == 0 {
			break
		}
		words = append(words, strings.ToUpper(s[:end]))
		s = s[end:]
	}
	return words
}

func isNonTxStmt(stmt string) bool {
	w := sqlLeadingWords(stmt, 4)
	if len(w) == 0 {
		return false
	}
	switch w[0] {
	case "VACUUM", "REINDEX", "CLUSTER", "DISCARD",
		"BEGIN", "START", "COMMIT", "END", "ROLLBACK", "SAVEPOINT":
		return true
	case "CREATE", "DROP":
		if len(w) >= 2 && w[1] == "DATABASE" {
			return true
		}
		if len(w) >= 3 && w[1] == "INDEX" && w[2] == "CONCURRENTLY" {
			return true
		}
		if len(w) >= 4 && w[1] == "UNIQUE" && w[2] == "INDEX" && w[3] == "CONCURRENTLY" {
			return true
		}
	case "ALTER":
		if len(w) >= 2 && w[1] == "SYSTEM" {
			return true
		}
	}
	return false
}

func isSessionSetStmt(stmt string) bool {
	w := sqlLeadingWords(stmt, 2)
	if len(w) == 0 || w[0] != "SET" {
		return false
	}
	return len(w) < 2 || w[1] != "LOCAL"
}

func rewriteSetToLocal(stmt string) string {
	s := stripLeadingSQLComments(stmt)
	w := sqlLeadingWords(s, 2)
	if len(w) == 0 || w[0] != "SET" {
		return stmt
	}
	if len(w) >= 2 && (w[1] == "LOCAL" || w[1] == "TRANSACTION" || w[1] == "CONSTRAINTS" || w[1] == "ROLE") {
		return stmt
	}
	rest := strings.TrimLeftFunc(s[3:], unicode.IsSpace)
	if len(w) >= 2 && w[1] == "SESSION" {
		rest = strings.TrimLeftFunc(rest[len("SESSION"):], unicode.IsSpace)
	}
	return "SET LOCAL " + rest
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
