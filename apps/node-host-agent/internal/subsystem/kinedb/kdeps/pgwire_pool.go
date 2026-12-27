// pgwire_pool.go — pgxpool lifecycle, connection configuration, timeout
// calculation, and password-rotation pool eviction for kinedb's pure-Go
// PostgreSQL wire client. Split out of pgwire.go.
package kdeps

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/puddle/v2"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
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
	pass        string
	sslMode     string
	sslRootCert string
	pool        *pgxpool.Pool
}

func normalizeSSLMode(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
		return strings.ToLower(strings.TrimSpace(v))
	default:
		return ""
	}
}

func (d *Deps) readEnvFileCached() (string, error) {
	if d == nil || d.Cfg.EnvFile == "" {
		return "", os.ErrNotExist
	}
	path := d.Cfg.EnvFile
	statKey, err := fsx.FileStatKey(path)
	if err != nil {
		d.envMu.Lock()
		if d.envPath == path {
			d.envPath = ""
			d.envStatKey = ""
			d.envData = ""
		}
		d.envMu.Unlock()
		return "", err
	}
	d.envMu.Lock()
	if d.envPath == path && d.envStatKey == statKey {
		cached := d.envData
		d.envMu.Unlock()
		return cached, nil
	}
	d.envMu.Unlock()

	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	content := string(data)
	// Confirm the file was not rotated between pre-stat and ReadFile; if it
	// shifted mid-read, return the bytes for this call without caching them
	// so the next caller re-reads and settles on the new generation cleanly.
	if sk2, kerr := fsx.FileStatKey(path); kerr == nil && sk2 == statKey {
		d.envMu.Lock()
		d.envPath = path
		d.envStatKey = statKey
		d.envData = content
		d.envMu.Unlock()
	}
	return content, nil
}

func (d *Deps) envFileValue(key string) string {
	data, err := d.readEnvFileCached()
	if err != nil {
		return ""
	}
	return EnvValue(data, key)
}

func (d *Deps) explicitPGSSLMode() string {
	if m := normalizeSSLMode(os.Getenv("PGSSLMODE")); m != "" {
		return m
	}
	return normalizeSSLMode(d.envFileValue("PGSSLMODE"))
}

// DirectSSLMode returns the effective libpq sslmode for direct Postgres
// connections (PGSSLMODE env > stack .env PGSSLMODE > "prefer").
func (d *Deps) DirectSSLMode() string {
	if m := d.explicitPGSSLMode(); m != "" {
		return m
	}
	return "prefer"
}

// ExplicitPoolerSSLMode returns the configured libpq sslmode for PgBouncer
// client connections when explicitly set via PGSSLMODE (process env or stack
// .env) or PGBOUNCER_CLIENT_TLS_SSLMODE (stack .env), or "" if unset.
func (d *Deps) ExplicitPoolerSSLMode() string {
	if m := d.explicitPGSSLMode(); m != "" {
		return m
	}
	return normalizeSSLMode(d.envFileValue("PGBOUNCER_CLIENT_TLS_SSLMODE"))
}

// PoolerSSLMode returns the effective libpq sslmode for PgBouncer client
// connections (ExplicitPoolerSSLMode, falling back to "prefer").
func (d *Deps) PoolerSSLMode() string {
	if m := d.ExplicitPoolerSSLMode(); m != "" {
		return m
	}
	return "prefer"
}

func (d *Deps) sslMode(isDirect bool) string {
	if isDirect {
		return d.DirectSSLMode()
	}
	return d.PoolerSSLMode()
}

func (d *Deps) explicitPGSSLRootCert() string {
	if v := strings.TrimSpace(os.Getenv("PGSSLROOTCERT")); v != "" {
		return v
	}
	return strings.TrimSpace(d.envFileValue("PGSSLROOTCERT"))
}

// ExplicitPGSSLRootCert returns the configured libpq sslrootcert path when
// explicitly set via PGSSLROOTCERT (process env or stack .env), or "" if unset.
func (d *Deps) ExplicitPGSSLRootCert() string {
	return d.explicitPGSSLRootCert()
}

func libpqQuote(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `'`, `\'`)
	return "'" + v + "'"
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
		"no such database",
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
	d.pgGen++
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
	return d.buildConnConfigDB(addr, pgWireDatabase, user, pass, appName, true)
}

func (d *Deps) buildConnConfigDB(addr, db, user, pass, appName string, isDirect bool) (*pgx.ConnConfig, error) {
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
	sslMode := d.sslMode(isDirect)
	rootCert := d.explicitPGSSLRootCert()
	connStr := fmt.Sprintf("host=%s port=%d dbname=%s user=%s sslmode=%s",
		libpqQuote(host), port, libpqQuote(db), libpqQuote(user), libpqQuote(sslMode))
	if rootCert != "" {
		connStr += " sslrootcert=" + libpqQuote(rootCert)
	}
	cfg, err := pgx.ParseConfig(connStr)
	if err != nil {
		return nil, err
	}
	// Self-signed/internal PgBouncer & Postgres certs use sslmode=require/prefer
	// without CA verification unless PGSSLROOTCERT is explicitly configured.
	if (sslMode == "prefer" || sslMode == "allow" || sslMode == "require") &&
		rootCert == "" {
		clearRootCAVerify := func(tc *tls.Config) {
			if tc == nil {
				return
			}
			if tc.MinVersion < tls.VersionTLS12 {
				tc.MinVersion = tls.VersionTLS12
			}
			tc.InsecureSkipVerify = true
			tc.VerifyPeerCertificate = nil
			tc.RootCAs = nil
		}
		clearRootCAVerify(cfg.TLSConfig)
		for _, fb := range cfg.Fallbacks {
			if fb != nil {
				clearRootCAVerify(fb.TLSConfig)
			}
		}
	}
	cfg.Password = pass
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
	sslMode := d.sslMode(isDirect)
	sslRootCert := d.explicitPGSSLRootCert()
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
	gen := d.pgGen
	if entry, ok := d.pgPools[key]; ok {
		if entry.pass == pass && entry.sslMode == sslMode && entry.sslRootCert == sslRootCert {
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

	connCfg, err := d.buildConnConfigDB(addr, db, user, pass, appName, isDirect)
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
	if db == "pgbouncer" {
		// PgBouncer's admin console rejects pgxpool's default "-- ping" health check.
		poolCfg.ShouldPing = func(context.Context, pgxpool.ShouldPingParams) bool { return false }
	}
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
	if d.pgGen != gen {
		// Close() ran while NewWithConfig was in flight — close this
		// pool immediately instead of installing and leaking it.
		d.pgMu.Unlock()
		pool.Close()
		return nil, puddle.ErrClosedPool
	}
	if d.pgPools == nil {
		d.pgPools = make(map[pgPoolKey]pgPoolEntry)
	}
	if existing, ok := d.pgPools[key]; ok {
		if existing.pass == pass && existing.sslMode == sslMode && existing.sslRootCert == sslRootCert {
			d.pgMu.Unlock()
			go pool.Close()
			return existing.pool, nil
		}
		superseded = existing.pool
	}
	d.pgPools[key] = pgPoolEntry{pass: pass, sslMode: sslMode, sslRootCert: sslRootCert, pool: pool}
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
	return formatPGResultsOpts(results, false)
}

func formatPGResultsWithHeaders(results []*pgconn.Result) string {
	return formatPGResultsOpts(results, true)
}

func formatPGResultsOpts(results []*pgconn.Result, includeHeaders bool) string {
	var sb strings.Builder
	for _, res := range results {
		if includeHeaders && len(res.FieldDescriptions) > 0 {
			for i, fd := range res.FieldDescriptions {
				if i > 0 {
					sb.WriteByte('|')
				}
				sb.WriteString(fd.Name)
			}
			sb.WriteByte('\n')
		}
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
	closeCtx, closeCancel := context.WithTimeout(context.Background(), pgWireDialTimeout)
	defer closeCancel()
	_ = conn.Conn().Close(closeCtx)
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
