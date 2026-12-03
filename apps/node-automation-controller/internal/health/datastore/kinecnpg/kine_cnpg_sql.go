// kine_cnpg_sql.go — direct CNPG primary (-rw:5432) pgx session builder and
// SQL query/maintenance execution interface (bypassing PgBouncer Pooler).
package kinecnpg

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	compactRevKey          = "compact_rev_key"
	kineAdvisoryLockID int = 20260921
)

var reSQLIdent = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)

type kineStats struct {
	head       int64
	compactRev int64
	rows       int64
	minID      int64
	heapBytes  int64
	indexBytes int64
	deadTuples int64
	liveTuples int64
	activeLock int64
}

type dbConnConfig struct {
	Host     string
	Port     string
	User     string
	Password string
	Database string
	SSLMode  string
	CACert   []byte
}

// dbSession models a single dedicated PostgreSQL primary session so session
// advisory locks and CONCURRENTLY DDL stay pinned to one backend process.
type dbSession interface {
	ReadKineStats(ctx context.Context, table string) (kineStats, error)
	TryAdvisoryLock(ctx context.Context, lockID int64) (bool, error)
	AdvisoryUnlock(ctx context.Context, lockID int64) error
	CompactChunk(ctx context.Context, table string, lo, hi int64, inclusiveLo, advanceMarker bool) (int64, error)
	VacuumAnalyze(ctx context.Context, table string) error
	ListInvalidIndexes(ctx context.Context, table string) ([]string, error)
	DropIndexConcurrently(ctx context.Context, indexName string) error
	ReindexConcurrently(ctx context.Context, table string) error
	Close(ctx context.Context) error
}

type sessionOpener func(ctx context.Context, cfg dbConnConfig) (dbSession, error)

type pgxSession struct {
	conn *pgx.Conn
}

func openPGXSession(ctx context.Context, cfg dbConnConfig) (dbSession, error) {
	if isPoolerHost(cfg.Host) {
		return nil, fmt.Errorf("refusing PgBouncer Pooler host %q: direct -rw primary service required", cfg.Host)
	}
	port := cfg.Port
	if port == "" {
		port = "5432"
	}
	sslMode := cfg.SSLMode
	if sslMode == "" {
		sslMode = "require"
	}
	dsn := fmt.Sprintf("postgres://%s:%s@%s/%s?sslmode=%s",
		url.QueryEscape(cfg.User),
		url.QueryEscape(cfg.Password),
		net.JoinHostPort(cfg.Host, port),
		url.PathEscape(cfg.Database),
		url.QueryEscape(sslMode),
	)
	pcfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse pgx config for %s: %w", cfg.Host, err)
	}
	if len(cfg.CACert) > 0 && pcfg.TLSConfig != nil {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(cfg.CACert) {
			tlsCopy := pcfg.TLSConfig.Clone()
			tlsCopy.RootCAs = pool
			pcfg.TLSConfig = tlsCopy
		}
	}
	if sslMode == "disable" {
		pcfg.TLSConfig = nil
	} else if pcfg.TLSConfig == nil && (sslMode == "verify-ca" || sslMode == "verify-full") {
		pcfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	pcfg.RuntimeParams["application_name"] = "node-automation-kine-cnpg-maint"
	conn, err := pgx.ConnectConfig(ctx, pcfg)
	if err != nil {
		return nil, err
	}
	return &pgxSession{conn: conn}, nil
}

func quoteIdent(ident string) (string, error) {
	if !reSQLIdent.MatchString(ident) {
		return "", fmt.Errorf("unsafe SQL identifier %q", ident)
	}
	return `"` + ident + `"`, nil
}

func (s *pgxSession) ReadKineStats(ctx context.Context, table string) (kineStats, error) {
	qTable, err := quoteIdent(table)
	if err != nil {
		return kineStats{}, err
	}
	var st kineStats
	revSQL := fmt.Sprintf(
		"SELECT COALESCE((SELECT MAX(id) FROM %s),0), "+
			"COALESCE((SELECT MAX(prev_revision) FROM %[1]s WHERE name = $1),0), "+
			"COUNT(*), COALESCE(MIN(id),0) FROM %[1]s",
		qTable,
	)
	if err := s.conn.QueryRow(ctx, revSQL, compactRevKey).Scan(&st.head, &st.compactRev, &st.rows, &st.minID); err != nil {
		return kineStats{}, fmt.Errorf("revision stats query: %w", err)
	}
	sizeSQL := "SELECT COALESCE(pg_relation_size($1),0), COALESCE(pg_indexes_size($1),0), " +
		"COALESCE((SELECT n_dead_tup FROM pg_stat_user_tables WHERE relname = $1),0), " +
		"COALESCE((SELECT n_live_tup FROM pg_stat_user_tables WHERE relname = $1),0), " +
		"COALESCE((SELECT COUNT(DISTINCT pid) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'),0)"
	if err := s.conn.QueryRow(ctx, sizeSQL, table).Scan(
		&st.heapBytes, &st.indexBytes, &st.deadTuples, &st.liveTuples, &st.activeLock,
	); err != nil {
		return kineStats{}, fmt.Errorf("size/bloat stats query: %w", err)
	}
	return st, nil
}

func (s *pgxSession) TryAdvisoryLock(ctx context.Context, lockID int64) (bool, error) {
	var acquired bool
	err := s.conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", lockID).Scan(&acquired)
	return acquired, err
}

func (s *pgxSession) AdvisoryUnlock(ctx context.Context, lockID int64) error {
	var unlocked bool
	return s.conn.QueryRow(ctx, "SELECT pg_advisory_unlock($1)", lockID).Scan(&unlocked)
}

func (s *pgxSession) CompactChunk(ctx context.Context, table string, lo, hi int64, inclusiveLo, advanceMarker bool) (int64, error) {
	qTable, err := quoteIdent(table)
	if err != nil {
		return 0, err
	}
	tx, err := s.conn.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if advanceMarker {
		updateSQL := fmt.Sprintf("UPDATE %s SET prev_revision = GREATEST(prev_revision, $1) WHERE name = $2", qTable)
		if _, err := tx.Exec(ctx, updateSQL, hi, compactRevKey); err != nil {
			return 0, fmt.Errorf("advance compact_rev_key: %w", err)
		}
	}
	loOp := ">"
	if inclusiveLo {
		loOp = ">="
	}
	delSQL := fmt.Sprintf(`DELETE FROM %[1]s AS kv USING (
		SELECT kp.prev_revision AS id FROM %[1]s AS kp
		WHERE kp.name != $1 AND kp.prev_revision != 0
			AND kp.id %s $2 AND kp.id <= $3
		UNION ALL
		SELECT kd.id AS id FROM %[1]s AS kd
		WHERE kd.deleted != 0 AND kd.id %s $2 AND kd.id <= $3
	) AS ks WHERE kv.id = ks.id`, qTable, loOp, loOp)
	tag, err := tx.Exec(ctx, delSQL, compactRevKey, lo, hi)
	if err != nil {
		return 0, fmt.Errorf("delete chunk (%d..%d): %w", lo, hi, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (s *pgxSession) VacuumAnalyze(ctx context.Context, table string) error {
	qTable, err := quoteIdent(table)
	if err != nil {
		return err
	}
	_, err = s.conn.Exec(ctx, "VACUUM (ANALYZE) "+qTable)
	return err
}

func (s *pgxSession) ListInvalidIndexes(ctx context.Context, table string) ([]string, error) {
	if _, err := quoteIdent(table); err != nil {
		return nil, err
	}
	rows, err := s.conn.Query(ctx,
		"SELECT indexrelid::regclass::text FROM pg_index WHERE NOT indisvalid AND indrelid = $1::regclass",
		table,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

func (s *pgxSession) DropIndexConcurrently(ctx context.Context, indexName string) error {
	qIdx, err := quoteIdent(indexName)
	if err != nil {
		return err
	}
	_, err = s.conn.Exec(ctx, "DROP INDEX CONCURRENTLY IF EXISTS "+qIdx)
	return err
}

func (s *pgxSession) ReindexConcurrently(ctx context.Context, table string) error {
	qTable, err := quoteIdent(table)
	if err != nil {
		return err
	}
	_, err = s.conn.Exec(ctx, "REINDEX TABLE CONCURRENTLY "+qTable)
	return err
}

func (s *pgxSession) Close(ctx context.Context) error {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return s.conn.Close(cctx)
}

func isPoolerHost(host string) bool {
	lower := strings.ToLower(strings.TrimSpace(host))
	return strings.Contains(lower, "pooler")
}

func (c *KineCNPGMaintCheck) buildConnConfig(ctx context.Context, tgt targetConfig) (dbConnConfig, error) {
	if c.CS == nil {
		return dbConnConfig{}, errors.New("nil clientset")
	}
	host := tgt.rwHost
	if host == "" {
		host = fmt.Sprintf("%s-rw.%s.svc", tgt.cluster, tgt.namespace)
	}
	if isPoolerHost(host) {
		return dbConnConfig{}, fmt.Errorf("target %s configured with pooler host %q — refusing indirect connection", tgt.clusterKey(), host)
	}
	sec, err := c.CS.CoreV1().Secrets(tgt.namespace).Get(ctx, tgt.secretName, metav1.GetOptions{})
	if err != nil {
		return dbConnConfig{}, fmt.Errorf("get credentials secret %s/%s: %w", tgt.namespace, tgt.secretName, err)
	}
	user, pass, db, ca := extractSecretCredentials(sec, tgt.database)
	if user == "" || pass == "" {
		return dbConnConfig{}, fmt.Errorf("secret %s/%s missing username/password", tgt.namespace, tgt.secretName)
	}
	port := tgt.port
	if port == "" {
		port = defaultCNPGPort
	}
	sslMode := tgt.sslMode
	if sslMode == "" {
		sslMode = c.defaultSSLMode
	}
	return dbConnConfig{
		Host:     host,
		Port:     port,
		User:     user,
		Password: pass,
		Database: db,
		SSLMode:  sslMode,
		CACert:   ca,
	}, nil
}

func extractSecretCredentials(sec *corev1.Secret, defaultDB string) (user, pass, db string, ca []byte) {
	if sec == nil {
		return "", "", defaultDB, nil
	}
	firstNonEmpty := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(string(sec.Data[k])); v != "" {
				return v
			}
		}
		return ""
	}
	user = firstNonEmpty("username", "user")
	pass = firstNonEmpty("password", "pass")
	db = firstNonEmpty("dbname", "database")
	if caBytes := sec.Data["ca.crt"]; len(caBytes) > 0 {
		ca = caBytes
	}
	if uriStr := firstNonEmpty("uri", "dsn"); uriStr != "" {
		if u, err := url.Parse(uriStr); err == nil {
			if user == "" && u.User != nil {
				user = u.User.Username()
			}
			if pass == "" && u.User != nil {
				pass, _ = u.User.Password()
			}
			if db == "" {
				trimmed := strings.TrimPrefix(u.Path, "/")
				if trimmed != "" {
					db = trimmed
				}
			}
		}
	}
	if db == "" {
		db = defaultDB
	}
	if db == "" {
		db = "kine"
	}
	return user, pass, db, ca
}
