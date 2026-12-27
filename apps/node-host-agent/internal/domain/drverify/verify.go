// verify.go — dr-restore-verifier runner: verifies live kine pg_dump +
// scratch pg_restore, verifies & age-decrypts latest R2 backup + scratch
// pg_restore, compares databasus key SHA-256, upserts ConfigMap
// dr-restore-verifier-status directly via K8s API, and sends Telegram summary.
package drverify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/s3v4"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/telegram"
)

const (
	defaultNamespace       = "node-ops"
	defaultStatusConfigMap = "dr-restore-verifier-status"
	defaultDBHosts         = "db.passiontech.internal:6432 db.passiontech.internal:5432"
	defaultScratchDir      = "/scratch"
	defaultStatusDir       = "/status"
	defaultSecretsDir      = "/secrets"
	pgDumpTimeout          = 15 * time.Minute
	minEncryptedBytes      = 1024
)

var commonLabels = map[string]string{
	"app.kubernetes.io/name":      "dr-restore-verifier",
	"app.kubernetes.io/component": "backup-drill",
}

// Config carries all inputs for one dr-verify run.
type Config struct {
	ClusterName     string
	DBHosts         []string
	DBIP            string
	R2Endpoint      string
	R2Bucket        string
	R2Prefix        string
	R2MaxAgeHours   int
	Namespace       string
	StatusConfigMap string
	ScratchDir      string
	StatusDir       string
	SecretsDir      string

	TelegramAPIBase  string
	TelegramBotToken string
	TelegramChatID   string
	TelegramThreadID string

	// Test/runtime seams.
	Kube        kubernetes.Interface
	HTTPClient  *http.Client
	DumpFunc    func(ctx context.Context, host, port, password, dumpPath string) error
	RestoreFunc func(ctx context.Context, dumpPath, dbName string) (pods, secrets int64, err error)
	Now         func() time.Time
	Out         io.Writer
	ErrOut      io.Writer
}

// ConfigFromEnv populates Config from dr-restore-verifier ConfigMap/Secret env vars.
func ConfigFromEnv() Config {
	rawHosts := strings.TrimSpace(os.Getenv("KINE_DB_HOSTS"))
	if rawHosts == "" {
		rawHosts = defaultDBHosts
	}
	maxAgeH := 36
	if raw := strings.TrimSpace(os.Getenv("KINE_R2_MAX_AGE_HOURS")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			maxAgeH = v
		}
	}
	ns := strings.TrimSpace(os.Getenv("POD_NAMESPACE"))
	if ns == "" {
		ns = defaultNamespace
	}
	cm := strings.TrimSpace(os.Getenv("STATUS_CONFIGMAP"))
	if cm == "" {
		cm = defaultStatusConfigMap
	}
	scratch := strings.TrimSpace(os.Getenv("DR_SCRATCH_DIR"))
	if scratch == "" {
		scratch = defaultScratchDir
	}
	statusDir := strings.TrimSpace(os.Getenv("DR_STATUS_DIR"))
	if statusDir == "" {
		statusDir = defaultStatusDir
	}
	secretsDir := strings.TrimSpace(os.Getenv("DR_SECRETS_DIR"))
	if secretsDir == "" {
		secretsDir = defaultSecretsDir
	}
	return Config{
		ClusterName:      strings.TrimSpace(os.Getenv("CLUSTER_NAME")),
		DBHosts:          strings.Fields(rawHosts),
		DBIP:             strings.TrimSpace(os.Getenv("KINE_DB_IP")),
		R2Endpoint:       strings.TrimSpace(os.Getenv("KINE_R2_ENDPOINT")),
		R2Bucket:         strings.TrimSpace(os.Getenv("KINE_R2_BUCKET")),
		R2Prefix:         strings.TrimSpace(os.Getenv("KINE_R2_PREFIX")),
		R2MaxAgeHours:    maxAgeH,
		Namespace:        ns,
		StatusConfigMap:  cm,
		ScratchDir:       scratch,
		StatusDir:        statusDir,
		SecretsDir:       secretsDir,
		TelegramAPIBase:  strings.TrimSpace(os.Getenv("TELEGRAM_API_BASE")),
		TelegramBotToken: strings.TrimSpace(os.Getenv("TELEGRAM_BOT_TOKEN")),
		TelegramChatID:   strings.TrimSpace(os.Getenv("TELEGRAM_CHAT_ID")),
		TelegramThreadID: strings.TrimSpace(os.Getenv("TELEGRAM_THREAD_ID")),
	}
}

func (c *Config) applyDefaults() {
	if len(c.DBHosts) == 0 {
		c.DBHosts = strings.Fields(defaultDBHosts)
	}
	if c.R2MaxAgeHours <= 0 {
		c.R2MaxAgeHours = 36
	}
	if c.Namespace == "" {
		c.Namespace = defaultNamespace
	}
	if c.StatusConfigMap == "" {
		c.StatusConfigMap = defaultStatusConfigMap
	}
	if c.ScratchDir == "" {
		c.ScratchDir = defaultScratchDir
	}
	if c.StatusDir == "" {
		c.StatusDir = defaultStatusDir
	}
	if c.SecretsDir == "" {
		c.SecretsDir = defaultSecretsDir
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Out == nil {
		c.Out = os.Stdout
	}
	if c.ErrOut == nil {
		c.ErrOut = os.Stderr
	}
	if c.DumpFunc == nil {
		c.DumpFunc = defaultPGDump
	}
	if c.RestoreFunc == nil {
		c.RestoreFunc = func(ctx context.Context, dumpPath, dbName string) (int64, int64, error) {
			return defaultRestoreAndVerifyPGDump(ctx, c.ScratchDir, dumpPath, dbName)
		}
	}
}

func readTrimmedFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func defaultPGDump(ctx context.Context, host, port, password, dumpPath string) error {
	_ = os.Remove(dumpPath)
	dctx, cancel := context.WithTimeout(ctx, pgDumpTimeout)
	defer cancel()
	env := append(os.Environ(),
		"PGPASSWORD="+password,
		"PGCONNECT_TIMEOUT=15",
	)
	if out, err := hostexec.RunCombinedEnv(dctx, env,
		"pg_dump", "-h", host, "-p", port, "-U", "postgres", "-d", "postgres",
		"-Fc", "-f", dumpPath); err != nil {
		_ = os.Remove(dumpPath)
		return fmt.Errorf("pg_dump %s:%s: %w: %s", host, port, err, hostctx.TailRunes(out, 400))
	}
	info, err := os.Stat(dumpPath)
	if err != nil || info.Size() <= 0 {
		_ = os.Remove(dumpPath)
		return fmt.Errorf("pg_dump %s:%s produced empty dump", host, port)
	}
	_ = os.Chmod(dumpPath, 0o600)
	return nil
}

func runAsPostgres(ctx context.Context, bin string, args ...string) (string, error) {
	if os.Geteuid() == 0 {
		for _, wrapper := range []string{"su-exec", "gosu"} {
			if path, err := exec.LookPath(wrapper); err == nil {
				full := append([]string{path, "postgres", bin}, args...)
				return hostexec.RunCombined(ctx, full...)
			}
		}
	}
	return hostexec.RunCombined(ctx, append([]string{bin}, args...)...)
}

// startScratchPostgres starts the ephemeral postgres instance with `-l`
// redirecting postmaster stdout/stderr to a file inside pgDir. Without `-l`,
// daemonized postgres inherits the RunCombined pipe FDs and causes Wait() to
// fail with exec.ErrWaitDelay after pg_ctl exits.
func startScratchPostgres(ctx context.Context, pgDir string, pgPort int) error {
	pgOpts := scratchPGCtlOpts(pgPort)
	logPath := filepath.Join(pgDir, "postmaster.log")
	if out, err := runAsPostgres(ctx, "pg_ctl", "-D", pgDir, "-l", logPath, "-w", "-t", "60", "-o", pgOpts, "start"); err != nil {
		logTail := ""
		if lb, rerr := os.ReadFile(logPath); rerr == nil && len(bytes.TrimSpace(lb)) > 0 {
			logTail = " | postmaster.log: " + hostctx.TailRunes(string(lb), 400)
		}
		return fmt.Errorf("pg_ctl start failed: %w: %s%s", err, hostctx.TailRunes(out, 400), logTail)
	}
	return nil
}

func chownPGDir(root string) error {
	u, err := user.Lookup("postgres")
	if err != nil {
		return fmt.Errorf("lookup postgres user: %w", err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return fmt.Errorf("parse postgres uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return fmt.Errorf("parse postgres gid %q: %w", u.Gid, err)
	}
	return chownTree(root, uid, gid)
}

func chownTree(root string, uid, gid int) error {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return fs.WalkDir(dir.FS(), ".", func(rel string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		// Use root-scoped Lchown for every entry so symlink swaps cannot
		// escape the PGDATA root (equivalent to Chown on non-symlinks).
		return dir.Lchown(rel, uid, gid)
	})
}

func pickLoopbackPort(ctx context.Context) (int, error) {
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

// VerifyPGDMPHeader checks that dumpPath starts with "PGDMP".
func VerifyPGDMPHeader(dumpPath string) error {
	f, err := os.Open(dumpPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var hdr [5]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil || string(hdr[:]) != "PGDMP" {
		return errors.New("header dump khong phai PGDMP")
	}
	return nil
}

// FilterTOCList removes pg_repack extension lines (installed on Percona DB VM
// but absent from postgres:*-alpine) so pg_restore -L stays strict.
func FilterTOCList(toc string) string {
	var kept []string
	for line := range strings.SplitSeq(toc, "\n") {
		if strings.Contains(line, "EXTENSION - pg_repack") || strings.Contains(line, "COMMENT - EXTENSION pg_repack") {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

const (
	drVerifyTOCExecTimeout   = 2 * time.Minute
	drVerifyInitDBTimeout    = 2 * time.Minute
	drVerifyCreateDBTimeout  = 1 * time.Minute
	drVerifyPGRestoreTimeout = 15 * time.Minute
)

func defaultRestoreAndVerifyPGDump(ctx context.Context, scratchDir, dumpPath, dbName string) (int64, int64, error) {
	if err := VerifyPGDMPHeader(dumpPath); err != nil {
		return 0, 0, err
	}
	tocCtx, tocCancel := context.WithTimeout(ctx, drVerifyTOCExecTimeout)
	tocOut, err := hostexec.RunCombined(tocCtx, "pg_restore", "-l", dumpPath)
	tocCancel()
	if err != nil || len(tocOut) == 0 {
		return 0, 0, errors.New("pg_restore -l fail: header dump loi")
	}
	listPath := filepath.Join(scratchDir, dbName+".list")
	if err := os.WriteFile(listPath, []byte(FilterTOCList(tocOut)), 0o600); err != nil {
		return 0, 0, err
	}
	defer func() { _ = os.Remove(listPath) }()

	pgDir := filepath.Join(scratchDir, "pg")
	_ = os.RemoveAll(pgDir)
	if err := os.MkdirAll(pgDir, 0o700); err != nil {
		return 0, 0, err
	}
	if os.Geteuid() == 0 {
		if cerr := chownPGDir(pgDir); cerr != nil {
			_ = os.RemoveAll(pgDir)
			return 0, 0, fmt.Errorf("chown pgDir: %w", cerr)
		}
	}
	pgPort, err := pickLoopbackPort(ctx)
	if err != nil {
		_ = os.RemoveAll(pgDir)
		return 0, 0, fmt.Errorf("allocate scratch pg port: %w", err)
	}
	portStr := strconv.Itoa(pgPort)

	defer func() {
		stopCtx, stopCancel := hostctx.ReportCtx(context.Background(), 30*time.Second)
		defer stopCancel()
		if _, serr := runAsPostgres(stopCtx, "pg_ctl", "-D", pgDir, "-m", "fast", "stop"); serr != nil {
			immCtx, immCancel := hostctx.ReportCtx(context.Background(), 15*time.Second)
			defer immCancel()
			_, _ = runAsPostgres(immCtx, "pg_ctl", "-D", pgDir, "-m", "immediate", "stop")
		}
		_ = os.RemoveAll(pgDir)
	}()

	initCtx, initCancel := context.WithTimeout(ctx, drVerifyInitDBTimeout)
	initOut, err := runAsPostgres(initCtx, "initdb", "-D", pgDir, "-U", "postgres")
	initCancel()
	if err != nil {
		return 0, 0, fmt.Errorf("initdb failed: %w: %s", err, hostctx.TailRunes(initOut, 400))
	}
	if err := startScratchPostgres(ctx, pgDir, pgPort); err != nil {
		return 0, 0, err
	}
	createCtx, createCancel := context.WithTimeout(ctx, drVerifyCreateDBTimeout)
	createOut, err := hostexec.RunCombined(createCtx, "createdb", "-h", "127.0.0.1", "-p", portStr, "-U", "postgres", dbName)
	createCancel()
	if err != nil {
		return 0, 0, fmt.Errorf("createdb failed: %w: %s", err, hostctx.TailRunes(createOut, 400))
	}
	restoreCtx, restoreCancel := context.WithTimeout(ctx, drVerifyPGRestoreTimeout)
	restoreOut, err := hostexec.RunCombined(restoreCtx, "pg_restore",
		"-h", "127.0.0.1", "-p", portStr, "-U", "postgres",
		"-O", "-x", "-L", listPath, "-d", dbName, dumpPath)
	restoreCancel()
	if err != nil {
		return 0, 0, fmt.Errorf("pg_restore vao scratch DB fail — dump khong khoi phuc duoc: %w: %s", err, hostctx.TailRunes(restoreOut, 400))
	}

	dsn := fmt.Sprintf("postgres://postgres@127.0.0.1:%d/%s?sslmode=disable", pgPort, url.PathEscape(dbName))
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return 0, 0, fmt.Errorf("connect scratch pg %s: %w", dbName, err)
	}
	defer func() {
		closeCtx, closeCancel := hostctx.ReportCtx(context.Background(), 5*time.Second)
		defer closeCancel()
		_ = conn.Close(closeCtx)
	}()

	queryCount := func(like string) (int64, error) {
		var count int64
		if err := conn.QueryRow(ctx, "SELECT count(*) FROM kine WHERE name LIKE $1", like).Scan(&count); err != nil {
			return 0, err
		}
		return count, nil
	}

	pods, err := queryCount("/registry/pods/%")
	if err != nil {
		return 0, 0, errors.New("dem pods/secrets trong kine restore fail (table kine loi?)")
	}
	secrets, err := queryCount("/registry/secrets/%")
	if err != nil {
		return 0, 0, errors.New("dem pods/secrets trong kine restore fail (table kine loi?)")
	}
	return pods, secrets, nil
}

func scratchPGCtlOpts(pgPort int) string {
	return fmt.Sprintf("-c listen_addresses=127.0.0.1 -c port=%d -c unix_socket_directories='' -c fsync=off -c synchronous_commit=off -c full_page_writes=off", pgPort)
}

var (
	reLastOKProm = regexp.MustCompile(`^passiontech_dr_restore_last_ok_timestamp_seconds\{target="([^"]+)"\}\s+(\d+)`)
	reVerifiedOK = regexp.MustCompile(`^passiontech_dr_restore_verified_timestamp_seconds\{target="([^"]+)",state="ok"\}\s+(\d+)`)
)

func extractPriorLastOK(data map[string]string) map[string]int64 {
	best := map[string]int64{"kine": 0, "etcd": 0, "databasus": 0}
	if len(data) == 0 {
		return best
	}
	for _, tgt := range targets {
		if v := safeInt64(data["last_ok_"+tgt], 0); v > best[tgt] {
			best[tgt] = v
		}
	}
	for line := range strings.SplitSeq(data["metrics"], "\n") {
		line = strings.TrimSpace(line)
		if m := reLastOKProm.FindStringSubmatch(line); m != nil {
			if _, ok := best[m[1]]; ok {
				if v := safeInt64(m[2], 0); v > best[m[1]] {
					best[m[1]] = v
				}
			}
		} else if m := reVerifiedOK.FindStringSubmatch(line); m != nil {
			if _, ok := best[m[1]]; ok {
				if v := safeInt64(m[2], 0); v > best[m[1]] {
					best[m[1]] = v
				}
			}
		}
	}
	return best
}

// Run executes the weekly DR restore verification drill and upserts the status ConfigMap.
func Run(ctx context.Context, cfg Config) error {
	cfg.applyDefaults()
	ts := cfg.Now().UTC().Unix()

	cs := cfg.Kube
	if cs == nil {
		var err error
		cs, err = kubeutil.InClusterOrKubeconfigClient(15 * time.Second)
		if err != nil {
			_, _ = fmt.Fprintf(cfg.ErrOut, "[dr-verify] kube client init warning: %v\n", err)
		}
	}

	var priorData map[string]string
	if cs != nil {
		if cm, err := kubeutil.GetConfigMap(ctx, cs, cfg.Namespace, cfg.StatusConfigMap); err == nil && cm != nil {
			priorData = cm.Data
		}
	}
	lastOK := extractPriorLastOK(priorData)

	r2AgeDecrypted := 0
	kineState, kineTS := "skipped", int64(0)
	var kineNote string
	etcdState, etcdTS := "skipped", int64(0)
	var etcdNote string
	dbState, dbTS := "skipped", int64(0)
	var dbNote string

	logf := func(format string, args ...any) {
		_, _ = fmt.Fprintf(cfg.Out, "[%s] %s\n",
			cfg.Now().UTC().Format("15:04:05"), fmt.Sprintf(format, args...))
	}

	// ---------- 1) kine ----------
	pgPW := readTrimmedFile(filepath.Join(cfg.SecretsDir, "kine", "kine-pg-password"))
	if pgPW == "" {
		kineNote = "bo qua: khong co Secret kine-postgres (chi cluster chay kine/postgres — nonprod/production)"
		logf("kine: %s", kineNote)
	} else {
		if err := os.MkdirAll(cfg.ScratchDir, 0o755); err != nil {
			kineState = "failed"
			kineNote = err.Error()
		} else {
			dumpPath := filepath.Join(cfg.ScratchDir, "kine.dump")
			dumped := false
			for _, hp := range cfg.DBHosts {
				h, p := hostctx.SplitHostPortDefault(hp, "5432")
				logf("kine: pg_dump %s:%s ...", h, p)
				if err := cfg.DumpFunc(ctx, h, p, pgPW, dumpPath); err == nil {
					dumped = true
					break
				}
			}
			if !dumped && cfg.DBIP != "" {
				for _, port := range []string{"6432", "5432"} {
					logf("kine: pg_dump %s:%s ...", cfg.DBIP, port)
					if err := cfg.DumpFunc(ctx, cfg.DBIP, port, pgPW, dumpPath); err == nil {
						dumped = true
						break
					}
				}
			}
			if !dumped {
				kineState = "failed"
				kineNote = "pg_dump fail tren moi host — kine DB khong dump duoc (doc log job)"
			} else {
				pods, secrets, rerr := cfg.RestoreFunc(ctx, dumpPath, "dr_restore_test")
				_ = os.Remove(dumpPath)
				if rerr != nil {
					kineState = "failed"
					kineNote = rerr.Error()
				} else {
					kineState = "ok"
					kineTS = ts
					kineNote = fmt.Sprintf("restore OK: pods=%d secrets=%d rows trong table kine", pods, secrets)
				}
			}
		}
		logf("kine: state=%s %s", kineState, kineNote)
	}

	// ---------- 1b) kine R2 backup verification (ADR-01) ----------
	r2AK := readTrimmedFile(filepath.Join(cfg.SecretsDir, "kine-r2", "access-key"))
	r2SK := readTrimmedFile(filepath.Join(cfg.SecretsDir, "kine-r2", "secret-key"))
	if cfg.R2Bucket != "" && cfg.R2Endpoint != "" && r2AK != "" && r2SK != "" {
		_ = os.MkdirAll(cfg.ScratchDir, 0o755)
		s3 := &s3v4.Client{
			Endpoint:   cfg.R2Endpoint,
			Bucket:     cfg.R2Bucket,
			AccessKey:  r2AK,
			SecretKey:  r2SK,
			HTTPClient: cfg.HTTPClient,
			Now:        cfg.Now,
		}
		defer s3.CloseIdleConnections()
		objs, lerr := s3.ListObjectsV2(ctx, cfg.R2Prefix, 20)
		var latest *s3v4.ObjectMeta
		if lerr == nil {
			for i := range objs {
				o := &objs[i]
				if o.Key == "" || (strings.HasSuffix(o.Key, "/") && o.Size == 0) || o.LastModifiedRaw == "" {
					continue
				}
				if latest == nil || o.LastModifiedUnix > latest.LastModifiedUnix ||
					(o.LastModifiedUnix == latest.LastModifiedUnix && o.LastModifiedRaw > latest.LastModifiedRaw) {
					latest = o
				}
			}
		}

		switch {
		case lerr != nil:
			kineState, kineTS = "failed", 0
			kineNote += fmt.Sprintf("; kine-r2 %v", lerr)
			logf("kine-r2: FAIL %v", lerr)
		case latest == nil:
			kineState, kineTS = "failed", 0
			kineNote += fmt.Sprintf("; kine-r2 khong tim thay backup object (bucket=%s prefix=%s)", cfg.R2Bucket, cfg.R2Prefix)
			logf("kine-r2: FAIL no backup object found")
		case latest.Size <= 0:
			kineState, kineTS = "failed", 0
			kineNote += fmt.Sprintf("; kine-r2 backup object rong (%s size=%d)", latest.Key, latest.Size)
			logf("kine-r2: FAIL empty object %s", latest.Key)
		default:
			ageS := ts - latest.LastModifiedUnix
			maxS := int64(cfg.R2MaxAgeHours) * 3600
			ageH := ageS / 3600
			if ageS > maxS {
				kineState, kineTS = "failed", 0
				kineNote += fmt.Sprintf("; kine-r2 backup %s qua han (%dh > %dh)", latest.Key, ageH, cfg.R2MaxAgeHours)
				logf("kine-r2: FAIL stale object %s age=%dh", latest.Key, ageH)
			} else {
				binPath := filepath.Join(cfg.ScratchDir, "r2-latest.bin")
				dlSz, gerr := s3.GetFile(ctx, latest.Key, binPath)
				if gerr != nil {
					kineState, kineTS = "failed", 0
					kineNote += fmt.Sprintf("; kine-r2 GetObject fail (%v)", gerr)
					logf("kine-r2: FAIL GetObject %s %v", latest.Key, gerr)
				} else if dlSz <= 0 || dlSz != latest.Size {
					kineState, kineTS = "failed", 0
					kineNote += fmt.Sprintf("; kine-r2 size tai ve khong khop (%d != %d)", dlSz, latest.Size)
					logf("kine-r2: FAIL size mismatch dl=%d expected=%d", dlSz, latest.Size)
				} else {
					switch {
					case strings.HasSuffix(latest.Key, ".age"):
						ageKeyPath := filepath.Join(cfg.SecretsDir, "kine-r2-age", "age.agekey")
						ageKeyInfo, kstatErr := os.Stat(ageKeyPath)
						hasAgeKey := kstatErr == nil && ageKeyInfo.Size() > 0

						if herr := VerifyAgeHeader(binPath); herr != nil {
							kineState, kineTS = "failed", 0
							kineNote += fmt.Sprintf("; kine-r2 file .age khong co header age-encryption.org/v1 hop le (%s)", latest.Key)
							logf("kine-r2: FAIL invalid age header %s", latest.Key)
						} else if hasAgeKey {
							decPath := filepath.Join(cfg.ScratchDir, "r2-latest.dump")
							if derr := DecryptAgeFile(binPath, decPath, ageKeyPath); derr != nil {
								kineState, kineTS = "failed", 0
								kineNote += fmt.Sprintf("; kine-r2 age decrypt fail (%s): %v", latest.Key, derr)
								logf("kine-r2: FAIL age decrypt %s: %v", latest.Key, derr)
							} else if pods, secrets, rerr := cfg.RestoreFunc(ctx, decPath, "dr_restore_r2_test"); rerr != nil {
								kineState, kineTS = "failed", 0
								kineNote += fmt.Sprintf("; kine-r2 %v (%s)", rerr, latest.Key)
								logf("kine-r2: FAIL restore %s: %v", latest.Key, rerr)
							} else {
								r2AgeDecrypted = 1
								if kineState == "skipped" {
									kineState = "ok"
									kineTS = ts
								}
								kineNote += fmt.Sprintf("; r2=ok(decrypted-restored,key=%s,size=%d,age=%dh,pods=%d,secrets=%d)",
									latest.Key, dlSz, ageH, pods, secrets)
								logf("kine-r2: OK decrypted-restored object=%s size=%d age=%dh pods=%d secrets=%d",
									latest.Key, dlSz, ageH, pods, secrets)
							}
							_ = os.Remove(decPath)
						} else if dlSz < minEncryptedBytes {
							kineState, kineTS = "failed", 0
							kineNote += fmt.Sprintf("; kine-r2 file .age qua nho (%d < %d bytes, %s)", dlSz, minEncryptedBytes, latest.Key)
							logf("kine-r2: FAIL encrypted object too small %s size=%d", latest.Key, dlSz)
						} else {
							kineNote += fmt.Sprintf("; r2=ok(encrypted-header-verified,decrypt=header-only,key=%s,size=%d,age=%dh)",
								latest.Key, dlSz, ageH)
							logf("kine-r2: WARN .age decrypt skipped (khong co Secret kine-r2-age-private-key); chi verify age header+size object=%s size=%d age=%dh",
								latest.Key, dlSz, ageH)
						}
					case strings.HasSuffix(latest.Key, ".dump"):
						if pods, secrets, rerr := cfg.RestoreFunc(ctx, binPath, "dr_restore_r2_test"); rerr != nil {
							kineState, kineTS = "failed", 0
							kineNote += fmt.Sprintf("; kine-r2 %v (%s)", rerr, latest.Key)
							logf("kine-r2: FAIL restore %s: %v", latest.Key, rerr)
						} else {
							if kineState == "skipped" {
								kineState = "ok"
								kineTS = ts
							}
							kineNote += fmt.Sprintf("; r2=ok(dump-restored,key=%s,size=%d,age=%dh,pods=%d,secrets=%d)",
								latest.Key, dlSz, ageH, pods, secrets)
							logf("kine-r2: OK dump-restored object=%s size=%d age=%dh pods=%d secrets=%d",
								latest.Key, dlSz, ageH, pods, secrets)
						}
					default:
						kineState, kineTS = "failed", 0
						kineNote += fmt.Sprintf("; kine-r2 dinh dang object khong ho tro (%s)", latest.Key)
						logf("kine-r2: FAIL unsupported object extension %s", latest.Key)
					}
				}
				_ = os.Remove(binPath)
			}
		}
	} else {
		logf("kine-r2: bo qua (chua cau hinh KINE_R2_BUCKET/KINE_R2_ENDPOINT hoac Secret kine-r2-backup)")
	}

	// ---------- 2) etcd ----------
	etcdNote = "bo qua: etcd snapshot verify thuc hien boi host agent etcdguard tren control-plane VM"
	logf("etcd: state=%s %s", etcdState, etcdNote)

	// ---------- 3) databasus ----------
	liveKeyPath := filepath.Join(cfg.StatusDir, "databasus-key-live")
	onePassB64Path := filepath.Join(cfg.StatusDir, "databasus-key-1p-b64")
	liveBytes, liveErr := os.ReadFile(liveKeyPath)
	if liveErr != nil || len(liveBytes) == 0 {
		dbNote = "bo qua: khong doc duoc secret.key tren PVC databasus (chi cicd co databasus)"
		if alt := readTrimmedFile(filepath.Join(cfg.StatusDir, "databasus-note")); alt != "" {
			dbNote = alt
		}
		logf("databasus: %s", dbNote)
	} else {
		var onePassRaw []byte
		if b64Str := readTrimmedFile(onePassB64Path); b64Str != "" {
			decoded, derr := base64.StdEncoding.DecodeString(b64Str)
			if derr != nil {
				dbState = "failed"
				dbNote = fmt.Sprintf("LOI: databasus-key-1p-b64 khong hop le (%v) — kiem tra 1Password/ExternalSecret", derr)
				logf("databasus: FAIL invalid base64 in %s: %v", onePassB64Path, derr)
			} else {
				onePassRaw = decoded
			}
		} else if cs != nil {
			if sec, serr := kubeutil.GetSecret(ctx, cs, "databasus", "databasus-secret-key"); serr == nil && sec != nil {
				onePassRaw = sec.Data["secret-key"]
			}
		}
		if dbState != "failed" {
			if len(onePassRaw) == 0 {
				dbNote = "bo qua: chua co ES databasus-secret-key — can 1Password item (docs/databasus-backup-restore.md muc 1)"
				logf("databasus: %s", dbNote)
			} else {
				hLive := sha256.Sum256(liveBytes)
				h1P := sha256.Sum256(onePassRaw)
				if bytes.Equal(hLive[:], h1P[:]) {
					dbState = "ok"
					dbTS = ts
					dbNote = fmt.Sprintf("secret.key tren PVC KHOP ban copy 1Password (sha256:%s...)", hex.EncodeToString(hLive[:])[:12])
				} else {
					dbState = "failed"
					dbNote = fmt.Sprintf("KEY LECH: secret.key PVC (%s...) != 1Password (%s...) — encrypted backup se khong giai ma duoc, khoi phuc theo docs/databasus-backup-restore.md",
						hex.EncodeToString(hLive[:])[:12], hex.EncodeToString(h1P[:])[:12])
				}
				logf("databasus: state=%s", dbState)
			}
		}
	}

	// ---------- status CM ----------
	if kineState == "ok" {
		lastOK["kine"] = ts
	}
	if etcdState == "ok" {
		lastOK["etcd"] = ts
	}
	if dbState == "ok" {
		lastOK["databasus"] = ts
	}

	metricsBlock := buildCMMetricsBlock(
		kineState, kineTS, lastOK["kine"],
		etcdState, etcdTS, lastOK["etcd"],
		dbState, dbTS, lastOK["databasus"],
		r2AgeDecrypted,
	)
	hostname, _ := os.Hostname()
	detail := fmt.Sprintf("kine: %s — %s\netcd: %s — %s\ndatabasus: %s — %s\nrun: %d %s\n",
		kineState, kineNote, etcdState, etcdNote, dbState, dbNote, ts, hostname)

	var runErr error
	rctx, rcancel := hostctx.ReportCtx(ctx, 15*time.Second)
	defer rcancel()
	if cs != nil {
		cmData := map[string]string{
			"updated":           strconv.FormatInt(ts, 10),
			"last_ok_kine":      strconv.FormatInt(lastOK["kine"], 10),
			"last_ok_etcd":      strconv.FormatInt(lastOK["etcd"], 10),
			"last_ok_databasus": strconv.FormatInt(lastOK["databasus"], 10),
			"r2_age_decrypted":  strconv.Itoa(r2AgeDecrypted),
			"metrics":           metricsBlock,
			"detail":            detail,
		}
		if err := kubeutil.UpsertConfigMap(rctx, cs, cfg.Namespace, cfg.StatusConfigMap, commonLabels, nil, cmData); err != nil {
			runErr = fmt.Errorf("upsert status ConfigMap %s/%s: %w", cfg.Namespace, cfg.StatusConfigMap, err)
		}
	} else {
		runErr = errors.New("kubernetes client unavailable for status ConfigMap upsert")
	}

	anyFailed := kineState == "failed" || etcdState == "failed" || dbState == "failed"
	if cfg.TelegramBotToken != "" && cfg.TelegramChatID != "" {
		icon, overall := "✅", "OK"
		if anyFailed {
			icon, overall = "❌", "FAILED"
		}
		clusterLabel := ""
		if cfg.ClusterName != "" {
			clusterLabel = fmt.Sprintf(" [<b>%s</b>]", telegram.EscapeHTML(cfg.ClusterName))
		}
		msg := fmt.Sprintf(
			"%s <b>DR Restore Verifier%s: %s</b>\n\n"+
				"🖥 <b>Pod:</b> <code>%s</code>\n"+
				"%s <b>kine</b> (<code>%s</code>): %s\n"+
				"%s <b>etcd</b> (<code>%s</code>): %s\n"+
				"%s <b>databasus</b> (<code>%s</code>): %s",
			icon, clusterLabel, overall,
			telegram.EscapeHTML(hostname),
			stateIcon(kineState), kineState, telegram.EscapeHTML(kineNote),
			stateIcon(etcdState), etcdState, telegram.EscapeHTML(etcdNote),
			stateIcon(dbState), dbState, telegram.EscapeHTML(dbNote),
		)
		if terr := telegram.SendHTML(rctx, cfg.HTTPClient, cfg.TelegramAPIBase,
			cfg.TelegramBotToken, cfg.TelegramChatID, cfg.TelegramThreadID, msg); terr != nil {
			logf("telegram notify skip/fail (non-fatal): %v", terr)
		}
	}

	if anyFailed {
		targetErr := fmt.Errorf("dr-verify target failed (kine=%s etcd=%s databasus=%s)", kineState, etcdState, dbState)
		if runErr != nil {
			return errors.Join(targetErr, runErr)
		}
		return targetErr
	}
	return runErr
}

func stateIcon(state string) string {
	switch state {
	case "ok":
		return "✅"
	case "failed":
		return "❌"
	default:
		return "⏭"
	}
}

func buildCMMetricsBlock(
	kineState string, kineTS, kineLastOK int64,
	etcdState string, etcdTS, etcdLastOK int64,
	dbState string, dbTS, dbLastOK int64,
	r2AgeDecrypted int,
) string {
	lines := []string{
		"# HELP passiontech_dr_restore_verified_timestamp_seconds Unix timestamp lan verify restore thanh cong gan nhat theo target (0 = chua bao gio ok).",
		"# TYPE passiontech_dr_restore_verified_timestamp_seconds gauge",
		fmt.Sprintf(`passiontech_dr_restore_verified_timestamp_seconds{target="kine",state="%s"} %d`, kineState, kineTS),
		fmt.Sprintf(`passiontech_dr_restore_verified_timestamp_seconds{target="etcd",state="%s"} %d`, etcdState, etcdTS),
		fmt.Sprintf(`passiontech_dr_restore_verified_timestamp_seconds{target="databasus",state="%s"} %d`, dbState, dbTS),
		"# HELP passiontech_dr_restore_last_ok_timestamp_seconds Unix timestamp lan verify restore ok gan nhat theo target, giu qua cac lan failed/skipped (0 = chua bao gio ok).",
		"# TYPE passiontech_dr_restore_last_ok_timestamp_seconds gauge",
	}
	for _, entry := range []struct {
		target string
		state  string
		lastOK int64
	}{
		{"kine", kineState, kineLastOK},
		{"etcd", etcdState, etcdLastOK},
		{"databasus", dbState, dbLastOK},
	} {
		if entry.state == "skipped" && entry.lastOK == 0 {
			continue
		}
		lines = append(lines, fmt.Sprintf(`passiontech_dr_restore_last_ok_timestamp_seconds{target="%s"} %d`, entry.target, entry.lastOK))
	}
	lines = append(lines,
		"# HELP passiontech_dr_restore_r2_age_decrypted Whether the latest R2 .age backup was decrypted and restored into scratch Postgres (1=yes, 0=header-only/skipped/failed).",
		"# TYPE passiontech_dr_restore_r2_age_decrypted gauge",
		fmt.Sprintf(`passiontech_dr_restore_r2_age_decrypted{target="kine"} %d`, r2AgeDecrypted),
	)
	return strings.Join(lines, "\n") + "\n"
}
