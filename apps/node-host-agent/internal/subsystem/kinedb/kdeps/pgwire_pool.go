// pgwire_pool.go — pgxpool lifecycle, connection configuration, timeout
// calculation, and password-rotation pool eviction for kinedb's pure-Go
// PostgreSQL wire client. Split out of pgwire.go.
package kdeps

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/puddle/v2"
)

const (
	pgWireMaxConns    int32 = 4
	pgWireDialTimeout       = 5 * time.Second
	pgWireDatabase          = "postgres"
)

type pgPoolKey struct {
	addr     string
	user     string
	db       string
	appName  string
	isMaint  bool
	isDirect bool
}

type pgPoolEntry struct {
	pass string
	pool *pgxpool.Pool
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

// wireShouldFallbackConn reports whether err should trigger `exec psql` fallback.
// Only dial/conn-acquire errors before a statement/commit has been transmitted
// on the wire may fall back; server SQL errors (except PgBouncer pooler errors
// on non-direct WireAddr) and parent ctx cancellation suppress fallback.
func wireShouldFallbackConn(ctx context.Context, isDirect bool, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	if isWireQueryServerErr(err) {
		return !isDirect && isPGBouncerPoolerErr(err)
	}
	return true
}

func isPGBouncerPoolerErr(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	msg := strings.ToLower(pgErr.Message)
	for _, needle := range []string{
		"pgbouncer",
		"query_wait_timeout",
		"server login failed",
		"server_login_retry",
		"cannot connect to server",
		"no more connections allowed",
		"client_login_timeout",
		"server_connect_timeout",
		"server conn crashed",
		"closing because:",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func (d *Deps) closePGPools() {
	if d == nil {
		return
	}
	d.pgMu.Lock()
	pools := d.pgPools
	d.pgPools = nil
	d.pgMu.Unlock()
	for _, entry := range pools {
		if entry.pool != nil {
			entry.pool.Close()
		}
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
	return d.buildConnConfigDB(addr, pgWireDatabase, user, pass, appName)
}

func (d *Deps) buildConnConfigDB(addr, db, user, pass, appName string) (*pgx.ConnConfig, error) {
	if db == "" {
		db = pgWireDatabase
	}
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
	cfg.Database = db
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
	return d.pgPoolDB(addr, pgWireDatabase, user, pass, appName, isMaint, isDirect)
}

func (d *Deps) pgPoolDB(addr, db, user, pass, appName string, isMaint, isDirect bool) (*pgxpool.Pool, error) {
	if db == "" {
		db = pgWireDatabase
	}
	key := pgPoolKey{
		addr:     addr,
		user:     user,
		db:       db,
		appName:  appName,
		isMaint:  isMaint,
		isDirect: isDirect,
	}
	var superseded *pgxpool.Pool
	d.pgMu.Lock()
	if entry, ok := d.pgPools[key]; ok {
		if entry.pass == pass {
			d.pgMu.Unlock()
			return entry.pool, nil
		}
		superseded = entry.pool
		delete(d.pgPools, key)
	}
	d.pgMu.Unlock()
	if superseded != nil {
		// Close asynchronously: Pool.Close blocks until all in-flight
		// connections are released, so closing synchronously would stall
		// password rotation behind any slow query on the old pool.
		go superseded.Close()
		superseded = nil
	}

	connCfg, err := d.buildConnConfigDB(addr, db, user, pass, appName)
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
		d.pgPools = make(map[pgPoolKey]pgPoolEntry)
	}
	if existing, ok := d.pgPools[key]; ok {
		if existing.pass == pass {
			d.pgMu.Unlock()
			go pool.Close()
			return existing.pool, nil
		}
		superseded = existing.pool
	}
	d.pgPools[key] = pgPoolEntry{pass: pass, pool: pool}
	d.pgMu.Unlock()
	if superseded != nil {
		go superseded.Close()
	}
	return pool, nil
}

func (d *Deps) pgAcquire(cctx context.Context, addr, user, pass, appName string, isMaint, isDirect bool) (*pgxpool.Conn, error) {
	return d.pgAcquireDB(cctx, addr, pgWireDatabase, user, pass, appName, isMaint, isDirect)
}

func (d *Deps) pgAcquireDB(cctx context.Context, addr, db, user, pass, appName string, isMaint, isDirect bool) (*pgxpool.Conn, error) {
	return pgAcquireWith(cctx, func() (*pgxpool.Pool, error) {
		return d.pgPoolDB(addr, db, user, pass, appName, isMaint, isDirect)
	})
}

func pgAcquireWith(cctx context.Context, getPool func() (*pgxpool.Pool, error)) (*pgxpool.Conn, error) {
	for attempt := range 2 {
		pool, err := getPool()
		if err != nil {
			return nil, err
		}
		conn, err := pool.Acquire(cctx)
		if err == nil {
			return conn, nil
		}
		// Retry once if a concurrent password rotation evicted and closed the
		// pool between getPool() and pool.Acquire() (either ErrClosedPool or
		// pool-close cancelling an in-flight dial while cctx is still alive).
		if attempt == 0 && cctx.Err() == nil &&
			(errors.Is(err, puddle.ErrClosedPool) || errors.Is(err, context.Canceled)) {
			continue
		}
		return nil, err
	}
	return nil, puddle.ErrClosedPool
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

func cancelAndCloseTimedOutConn(cctx context.Context, conn *pgxpool.Conn) {
	if cctx.Err() == nil {
		return
	}
	cancelCtx, cancel := context.WithTimeout(context.Background(), pgWireDialTimeout)
	defer cancel()
	_ = conn.Conn().PgConn().CancelRequest(cancelCtx)
	_ = conn.Conn().Close(context.Background())
}

func rollbackOrCloseTx(ctx, cctx context.Context, conn *pgxpool.Conn, tx pgx.Tx) {
	if cctx.Err() != nil {
		// Connection may have an in-flight/stalled query on the wire; cancel &
		// close immediately instead of blocking on ROLLBACK so fallback runs.
		cancelAndCloseTimedOutConn(cctx, conn)
		return
	}
	rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), pgWireDialTimeout)
	defer rcancel()
	_ = tx.Rollback(rctx)
}

func (d *Deps) wireHandleErr(ctx context.Context, err error) (string, bool, error) {
	if ctx.Err() != nil && !isWireQueryServerErr(err) {
		return "", true, ctx.Err()
	}
	return "", true, err
}
