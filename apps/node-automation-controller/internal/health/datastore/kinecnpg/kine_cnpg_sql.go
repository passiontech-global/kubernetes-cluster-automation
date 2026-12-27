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
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/jackc/pgx/v5"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

const (
	compactRevKey          = "compact_rev_key"
	kineAdvisoryLockID int = 20260921

	kineSizeStatsSQL = "WITH target AS (SELECT $1::regclass AS relid) " +
		"SELECT COALESCE(pg_relation_size(target.relid),0), COALESCE(pg_indexes_size(target.relid),0), " +
		"COALESCE((SELECT n_dead_tup FROM pg_stat_user_tables WHERE relid = target.relid),0), " +
		"COALESCE((SELECT n_live_tup FROM pg_stat_user_tables WHERE relid = target.relid),0), " +
		"COALESCE((SELECT COUNT(DISTINCT pid) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'),0) " +
		"FROM target"
)

var reSQLIdent = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)

type invalidIndex struct {
	schema string
	name   string
}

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
	ListInvalidIndexes(ctx context.Context, table string) ([]invalidIndex, error)
	DropIndexConcurrently(ctx context.Context, idx invalidIndex) error
	ReindexConcurrently(ctx context.Context, table string) error
	Close(ctx context.Context) error
}

type sessionOpener func(ctx context.Context, cfg dbConnConfig) (dbSession, error)

type pgxSession struct {
	conn *pgx.Conn
}

func openPGXSession(ctx context.Context, cfg dbConnConfig) (dbSession, error) {
	pcfg, err := buildPGXConfigWithLog(logf.FromContext(ctx), cfg)
	if err != nil {
		return nil, err
	}
	conn, err := pgx.ConnectConfig(ctx, pcfg)
	if err != nil {
		return nil, err
	}
	return &pgxSession{conn: conn}, nil
}

func buildPGXConfig(cfg dbConnConfig) (*pgx.ConnConfig, error) {
	return buildPGXConfigWithLog(logf.Log.WithName("kine-cnpg-maint"), cfg)
}

func buildPGXConfigWithLog(log logr.Logger, cfg dbConnConfig) (*pgx.ConnConfig, error) {
	if isPoolerHost(cfg.Host) {
		return nil, fmt.Errorf("refusing PgBouncer Pooler host %q: direct -rw primary service required", cfg.Host)
	}
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return nil, errors.New("empty postgres host")
	}
	portStr := strings.TrimSpace(cfg.Port)
	if portStr == "" {
		portStr = "5432"
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return nil, fmt.Errorf("invalid postgres port %q for %s", portStr, host)
	}
	sslMode := strings.TrimSpace(cfg.SSLMode)
	if sslMode == "" {
		sslMode = "require"
	}
	// Parse only the non-secret sslmode option so plaintext cfg.User and
	// cfg.Password are never embedded in a DSN URL string or echoed in parse
	// errors; populate ConnConfig fields directly below.
	q := url.Values{}
	q.Set("sslmode", sslMode)
	u := &url.URL{
		Scheme:   "postgres",
		Host:     net.JoinHostPort(host, portStr),
		RawQuery: q.Encode(),
	}
	pcfg, err := pgx.ParseConfig(u.String())
	if err != nil {
		return nil, fmt.Errorf("parse pgx config for %s: %s", host, heal.RedactSensitiveText(err.Error()))
	}
	pcfg.Host = host
	pcfg.Port = uint16(portNum)
	pcfg.Database = cfg.Database
	pcfg.User = cfg.User
	pcfg.Password = cfg.Password
	if sslMode == "disable" {
		pcfg.TLSConfig = nil
	} else if len(cfg.CACert) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.CACert) {
			return nil, fmt.Errorf("parse CA certificate for %s: invalid PEM data", host)
		}
		var tlsCopy *tls.Config
		if pcfg.TLSConfig != nil {
			tlsCopy = pcfg.TLSConfig.Clone()
		} else {
			tlsCopy = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		tlsCopy.RootCAs = pool
		if tlsCopy.MinVersion < tls.VersionTLS12 {
			tlsCopy.MinVersion = tls.VersionTLS12
		}
		switch sslMode {
		case "require", "verify-ca":
			// Both sslmode=require with an explicit CA and sslmode=verify-ca
			// verify the server cert chain against the Secret CA without
			// requiring a hostname/IP SAN match (libpq verify-ca semantics).
			// Use VerifyConnection (not VerifyPeerCertificate) and disable
			// session tickets so resumed TLS sessions cannot bypass CA verification.
			tlsCopy.InsecureSkipVerify = true
			tlsCopy.SessionTicketsDisabled = true
			tlsCopy.VerifyPeerCertificate = nil
			tlsCopy.VerifyConnection = verifyPeerCertChain(pool)
		case "verify-full":
			tlsCopy.InsecureSkipVerify = false
			tlsCopy.VerifyPeerCertificate = nil
			tlsCopy.VerifyConnection = nil
			if tlsCopy.ServerName == "" {
				tlsCopy.ServerName = host
			}
		}
		pcfg.TLSConfig = tlsCopy
	} else {
		if sslMode == "require" {
			log.Info("WARN: CNPG connection using sslmode=require without ca.crt — TLS server certificate verification is disabled (provide ca.crt or use verify-ca/verify-full)",
				"host", host)
		}
		if pcfg.TLSConfig == nil && (sslMode == "verify-ca" || sslMode == "verify-full") {
			pcfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
	}
	if pcfg.RuntimeParams == nil {
		pcfg.RuntimeParams = map[string]string{}
	}
	pcfg.RuntimeParams["application_name"] = "node-automation-kine-cnpg-maint"
	return pcfg, nil
}

func verifyPeerCertChain(roots *x509.CertPool) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("server presented no TLS certificates")
		}
		opts := x509.VerifyOptions{
			Roots:         roots,
			Intermediates: x509.NewCertPool(),
		}
		for _, cert := range cs.PeerCertificates[1:] {
			opts.Intermediates.AddCert(cert)
		}
		_, err := cs.PeerCertificates[0].Verify(opts)
		return err
	}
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
	if err := s.conn.QueryRow(ctx, kineSizeStatsSQL, qTable).Scan(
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

var errDryRunSQLBlocked = errors.New("SQL mutation blocked by dry-run mode")

func (s *pgxSession) CompactChunk(ctx context.Context, table string, lo, hi int64, inclusiveLo, advanceMarker bool) (int64, error) {
	if heal.ResolvePolicy(ctx, nil).IsDryRunContext(ctx) {
		return 0, errDryRunSQLBlocked
	}
	qTable, err := quoteIdent(table)
	if err != nil {
		return 0, err
	}
	tx, err := s.conn.Begin(ctx)
	if err != nil {
		return 0, err
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer rbCancel()
		_ = tx.Rollback(rbCtx)
	}()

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
	committed = true
	return tag.RowsAffected(), nil
}

func (s *pgxSession) VacuumAnalyze(ctx context.Context, table string) error {
	if heal.ResolvePolicy(ctx, nil).IsDryRunContext(ctx) {
		return errDryRunSQLBlocked
	}
	qTable, err := quoteIdent(table)
	if err != nil {
		return err
	}
	_, err = s.conn.Exec(ctx, "VACUUM (ANALYZE) "+qTable)
	return err
}

func (s *pgxSession) ListInvalidIndexes(ctx context.Context, table string) ([]invalidIndex, error) {
	qTable, err := quoteIdent(table)
	if err != nil {
		return nil, err
	}
	rows, err := s.conn.Query(ctx,
		"SELECT n.nspname, c.relname "+
			"FROM pg_index i "+
			"JOIN pg_class c ON c.oid = i.indexrelid "+
			"JOIN pg_namespace n ON n.oid = c.relnamespace "+
			"WHERE NOT i.indisvalid AND i.indrelid = $1::regclass",
		qTable,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []invalidIndex
	for rows.Next() {
		var idx invalidIndex
		if err := rows.Scan(&idx.schema, &idx.name); err != nil {
			return nil, err
		}
		out = append(out, idx)
	}
	return out, rows.Err()
}

func dropInvalidIndexSQL(idx invalidIndex) (string, error) {
	qIdx, err := quoteIdent(idx.name)
	if err != nil {
		return "", err
	}
	target := qIdx
	if idx.schema != "" {
		qSchema, err := quoteIdent(idx.schema)
		if err != nil {
			return "", err
		}
		target = qSchema + "." + qIdx
	}
	return "DROP INDEX CONCURRENTLY IF EXISTS " + target, nil
}

func (s *pgxSession) DropIndexConcurrently(ctx context.Context, idx invalidIndex) error {
	if heal.ResolvePolicy(ctx, nil).IsDryRunContext(ctx) {
		return errDryRunSQLBlocked
	}
	sqlStmt, err := dropInvalidIndexSQL(idx)
	if err != nil {
		return err
	}
	_, err = s.conn.Exec(ctx, sqlStmt)
	return err
}

func (s *pgxSession) ReindexConcurrently(ctx context.Context, table string) error {
	if heal.ResolvePolicy(ctx, nil).IsDryRunContext(ctx) {
		return errDryRunSQLBlocked
	}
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
	sec, err := c.GetSecret(ctx, tgt.namespace, tgt.secretName)
	if err != nil {
		return dbConnConfig{}, fmt.Errorf("get credentials secret %s/%s: %w", tgt.namespace, tgt.secretName, err)
	}
	user, pass, db, ca := extractSecretCredentials(sec, tgt.database)
	if tgt.databaseExplicit {
		db = tgt.database
	}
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
	// Auto-read CNPG's <cluster>-ca Secret ca.crt when the credentials Secret
	// did not carry ca.crt so TLS verifies against the cluster CA instead of
	// falling back to InsecureSkipVerify. Skip 403/404 cleanly.
	if len(ca) == 0 && sslMode != "disable" && tgt.cluster != "" {
		caSecretName := tgt.cluster + "-ca"
		caSec, caErr := c.GetSecret(ctx, tgt.namespace, caSecretName)
		if caErr == nil && caSec != nil && len(caSec.Data["ca.crt"]) > 0 {
			ca = caSec.Data["ca.crt"]
		} else if caErr != nil && !apierrors.IsNotFound(caErr) && !apierrors.IsForbidden(caErr) {
			logf.FromContext(ctx).V(1).Info("optional CNPG CA secret read failed",
				"cluster", tgt.clusterKey(), "secret", caSecretName, "error", caErr)
		}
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
