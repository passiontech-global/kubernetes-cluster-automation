// backup.go — end-to-end Kine PostgreSQL -> age -> Cloudflare R2 backup
// runner with live-safety precheck, Phase-2 fallback freshness check,
// retention pruning, native K8s ConfigMap status upsert, and Telegram alerts.
package kinebackup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/s3v4"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/telegram"
)

const (
	defaultNamespace       = "node-ops"
	defaultStatusConfigMap = "kine-r2-backup-status"
	defaultDBHosts         = "db.passiontech.internal:5432"
	defaultScratchDir      = "/scratch"
	defaultSecretsDir      = "/secrets"
	pgDumpTimeout          = 15 * time.Minute
)

var commonLabels = map[string]string{
	"app.kubernetes.io/name":      "kine-r2-backup",
	"app.kubernetes.io/component": "backup",
	"app.kubernetes.io/part-of":   "node-ops",
}

// Config carries all inputs for one kine-backup run.
type Config struct {
	ClusterName         string
	DBHosts             []string
	DBIP                string
	R2Endpoint          string
	R2Bucket            string
	R2Prefix            string
	AgePublicKey        string
	RequireEncryption   bool
	Mode                string // "always" | "fallback"
	FallbackMaxAgeHours float64
	RetentionDays       int
	RetentionMinCount   int
	Namespace           string
	StatusConfigMap     string
	ScratchDir          string
	SecretsDir          string
	UseExistingDump     bool
	PrecheckOnly        bool

	TelegramAPIBase  string
	TelegramBotToken string
	TelegramChatID   string
	TelegramThreadID string

	// Test/runtime seams.
	Kube       kubernetes.Interface
	HTTPClient *http.Client
	DumpFunc   func(ctx context.Context, host, port, password, dumpPath string) error
	Now        func() time.Time
	Out        io.Writer
	ErrOut     io.Writer
}

// ConfigFromEnv populates Config from the standard kine-r2-backup ConfigMap/Secret env vars.
func ConfigFromEnv() Config {
	cluster := strings.TrimSpace(os.Getenv("CLUSTER_NAME"))
	if cluster == "" {
		cluster = "unknown"
	}
	rawHosts := strings.TrimSpace(os.Getenv("KINE_DB_HOSTS"))
	if rawHosts == "" {
		rawHosts = defaultDBHosts
	}
	mode := strings.TrimSpace(os.Getenv("KINE_BACKUP_MODE"))
	if mode == "" {
		mode = "always"
	}
	maxAgeH := 20.0
	if raw := strings.TrimSpace(os.Getenv("KINE_BACKUP_FALLBACK_MAX_AGE_HOURS")); raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil {
			maxAgeH = v
		}
	}
	retDays := 7
	if raw := strings.TrimSpace(os.Getenv("KINE_R2_RETENTION_DAYS")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil {
			retDays = v
		}
	}
	retMin := 3
	if raw := strings.TrimSpace(os.Getenv("KINE_R2_RETENTION_MIN_COUNT")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
			retMin = v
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
	scratch := strings.TrimSpace(os.Getenv("KINE_SCRATCH_DIR"))
	if scratch == "" {
		scratch = defaultScratchDir
	}
	secrets := strings.TrimSpace(os.Getenv("KINE_SECRETS_DIR"))
	if secrets == "" {
		secrets = defaultSecretsDir
	}
	reqEnc := !strings.EqualFold(strings.TrimSpace(os.Getenv("KINE_R2_REQUIRE_ENCRYPTION")), "false")

	return Config{
		ClusterName:         cluster,
		DBHosts:             strings.Fields(rawHosts),
		DBIP:                strings.TrimSpace(os.Getenv("KINE_DB_IP")),
		R2Endpoint:          strings.TrimSpace(os.Getenv("KINE_R2_ENDPOINT")),
		R2Bucket:            strings.TrimSpace(os.Getenv("KINE_R2_BUCKET")),
		R2Prefix:            strings.TrimSpace(os.Getenv("KINE_R2_PREFIX")),
		AgePublicKey:        strings.TrimSpace(os.Getenv("KINE_R2_AGE_PUBLIC_KEY")),
		RequireEncryption:   reqEnc,
		Mode:                mode,
		FallbackMaxAgeHours: maxAgeH,
		RetentionDays:       retDays,
		RetentionMinCount:   retMin,
		Namespace:           ns,
		StatusConfigMap:     cm,
		ScratchDir:          scratch,
		SecretsDir:          secrets,
		TelegramAPIBase:     strings.TrimSpace(os.Getenv("TELEGRAM_API_BASE")),
		TelegramBotToken:    strings.TrimSpace(os.Getenv("TELEGRAM_BOT_TOKEN")),
		TelegramChatID:      strings.TrimSpace(os.Getenv("TELEGRAM_CHAT_ID")),
		TelegramThreadID:    strings.TrimSpace(os.Getenv("TELEGRAM_THREAD_ID")),
	}
}

func (c *Config) applyDefaults() {
	if c.ClusterName == "" {
		c.ClusterName = "unknown"
	}
	if len(c.DBHosts) == 0 {
		c.DBHosts = strings.Fields(defaultDBHosts)
	}
	if c.Mode == "" {
		c.Mode = "always"
	}
	if c.FallbackMaxAgeHours <= 0 {
		c.FallbackMaxAgeHours = 20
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
}

func readTrimmedSecret(path string) string {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func sweepStaleScratchTemps(scratchDir string) {
	entries, err := os.ReadDir(scratchDir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasSuffix(name, ".pgdmp.tmp") ||
			strings.HasSuffix(name, ".dump.tmp") ||
			strings.HasSuffix(name, ".dump.age.tmp") {
			_ = os.Remove(filepath.Join(scratchDir, name))
		}
	}
}

func defaultPGDump(ctx context.Context, host, port, password, dumpPath string) error {
	tocPath := dumpPath + ".toc"
	_ = os.Remove(dumpPath)
	_ = os.Remove(tocPath)

	dctx, cancel := context.WithTimeout(ctx, pgDumpTimeout)
	defer cancel()

	env := append(os.Environ(),
		"PGPASSWORD="+password,
		"PGCONNECT_TIMEOUT=15",
		"PGOPTIONS=-c lock_timeout=30s -c statement_timeout=15min",
	)
	if out, err := hostexec.RunCombinedEnv(dctx, env,
		"pg_dump", "-h", host, "-p", port, "-U", "postgres", "-d", "postgres",
		"-Fc", "-Z", "6", "-f", dumpPath); err != nil {
		_ = os.Remove(dumpPath)
		return fmt.Errorf("pg_dump %s:%s: %w: %s", host, port, err, tailLines(out, 20))
	}
	info, err := os.Stat(dumpPath)
	if err != nil || info.Size() <= 0 {
		_ = os.Remove(dumpPath)
		return fmt.Errorf("pg_dump %s:%s produced empty file", host, port)
	}
	_ = os.Chmod(dumpPath, 0o600)

	tocOut, err := hostexec.RunCombined(dctx, "pg_restore", "-l", dumpPath)
	if err != nil || len(tocOut) == 0 {
		_ = os.Remove(dumpPath)
		return fmt.Errorf("pg_restore -l %s:%s failed: %w: %s", host, port, err, tailLines(tocOut, 20))
	}
	return nil
}

func tailLines(s string, maxLines int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.Join(lines, " ")
}

// Run executes one kine-backup cycle and upserts the status ConfigMap.
func Run(ctx context.Context, cfg Config) error {
	cfg.applyDefaults()
	startTS := cfg.Now().UTC().Unix()

	cs := cfg.Kube
	if cs == nil {
		var err error
		cs, err = kubeutil.InClusterOrKubeconfigClient(15 * time.Second)
		if err != nil {
			// Continue without aborting precheck? No, status ConfigMap upsert needs K8s API
			// unless running pure unit precheck without K8s. Log warning and proceed; upsert will return error.
			_, _ = fmt.Fprintf(cfg.ErrOut, "[backup] kube client init warning: %v\n", err)
		}
	}

	var priorLastSuccess, priorRetained int64
	if cs != nil {
		if cm, err := kubeutil.GetConfigMap(ctx, cs, cfg.Namespace, cfg.StatusConfigMap); err == nil && cm != nil {
			priorLastSuccess = max(0, kubeutil.SafeInt64(cm.Data["last_success_ts"], 0))
			priorRetained = max(0, kubeutil.SafeInt64(cm.Data["retained_count"], 0))
		}
	}

	pgPW := readTrimmedSecret(filepath.Join(cfg.SecretsDir, "kine", "kine-pg-password"))
	wAK := readTrimmedSecret(filepath.Join(cfg.SecretsDir, "kine-r2-writer", "access-key"))
	wSK := readTrimmedSecret(filepath.Join(cfg.SecretsDir, "kine-r2-writer", "secret-key"))
	rAK := readTrimmedSecret(filepath.Join(cfg.SecretsDir, "kine-r2-reader", "access-key"))
	rSK := readTrimmedSecret(filepath.Join(cfg.SecretsDir, "kine-r2-reader", "secret-key"))

	newS3 := func(ak, sk string) *s3v4.Client {
		return &s3v4.Client{
			Endpoint:   cfg.R2Endpoint,
			Bucket:     cfg.R2Bucket,
			AccessKey:  ak,
			SecretKey:  sk,
			HTTPClient: cfg.HTTPClient,
			Now:        cfg.Now,
		}
	}

	enabled := 1
	state := "failed"
	lastSuccessTS := priorLastSuccess
	lastRunOK := 0
	var sizeBytes int64
	fallbackTriggered := 0
	pruneOK := 1
	retainedCount := int(priorRetained)
	prunedCount := 0
	objectKey := ""
	note := ""
	var runErr error

	// 1) Live-safety precheck
	var missing []string
	if cfg.R2Bucket == "" {
		missing = append(missing, "KINE_R2_BUCKET")
	}
	if cfg.R2Endpoint == "" {
		missing = append(missing, "KINE_R2_ENDPOINT")
	}
	if pgPW == "" && !cfg.UseExistingDump {
		missing = append(missing, filepath.Join(cfg.SecretsDir, "kine/kine-pg-password"))
	}
	if wAK == "" || wSK == "" {
		missing = append(missing, filepath.Join(cfg.SecretsDir, "kine-r2-writer/{access-key,secret-key}"))
	}

	switch {
	case len(missing) > 0:
		enabled = 0
		state = "skipped"
		lastRunOK = 1
		note = "skipped (live-safety): missing " + strings.Join(missing, ", ")
		_, _ = fmt.Fprintf(cfg.Out, "[precheck] %s\n", note)

	case cfg.Mode != "always" && cfg.Mode != "fallback":
		note = fmt.Sprintf("invalid KINE_BACKUP_MODE=%q (expected 'always' or 'fallback')", cfg.Mode)
		runErr = errors.New(note)

	default:
		writer := newS3(wAK, wSK)
		defer writer.CloseIdleConnections()
		var reader *s3v4.Client
		if rAK != "" && rSK != "" {
			reader = newS3(rAK, rSK)
			defer reader.CloseIdleConnections()
		} else {
			reader = writer
		}

		skipFresh := false
		if cfg.Mode == "fallback" {
			objs, err := reader.ListObjectsV2(ctx, cfg.R2Prefix, 50)
			if err != nil {
				fallbackTriggered = 1
				_, _ = fmt.Fprintf(cfg.Out, "[precheck] fallback triggered: R2 ListObjectsV2 failed (%v)\n", err)
			} else {
				var latest *s3v4.ObjectMeta
				for i := range objs {
					o := &objs[i]
					if o.Key == "" || strings.HasSuffix(o.Key, "/") || o.Size <= 0 || o.LastModifiedUnix <= 0 {
						continue
					}
					if latest == nil || o.LastModifiedUnix > latest.LastModifiedUnix {
						latest = o
					}
				}
				if latest != nil {
					ageS := max(0, startTS-latest.LastModifiedUnix)
					if float64(ageS) < cfg.FallbackMaxAgeHours*3600 {
						ageH := float64(ageS) / 3600.0
						note = fmt.Sprintf("fallback fresh: %s size=%d age=%.2fh (< %.1fh)",
							latest.Key, latest.Size, ageH, cfg.FallbackMaxAgeHours)
						_, _ = fmt.Fprintf(cfg.Out, "[precheck] %s\n", note)
						state = "skipped_fresh"
						lastRunOK = 1
						sizeBytes = latest.Size
						objectKey = latest.Key
						skipFresh = true

						if !cfg.PrecheckOnly {
							pres := PruneR2Backups(ctx, writer, reader, PruneConfig{
								Prefix:            cfg.R2Prefix,
								Cluster:           cfg.ClusterName,
								RetentionDays:     cfg.RetentionDays,
								RetentionMinCount: cfg.RetentionMinCount,
								Now:               cfg.Now(),
							})
							pruneOK = pres.PruneOK
							prunedCount = pres.PrunedCount
							if pres.PruneOK == 1 && pres.RetainedCount != nil {
								retainedCount = *pres.RetainedCount
								note = fmt.Sprintf("%s; retention: kept=%d pruned=%d", note, retainedCount, prunedCount)
							} else if pres.PruneOK == 0 {
								note = fmt.Sprintf("%s; prune_error=%s", note, pres.Error)
							}
						}
					} else {
						fallbackTriggered = 1
						_, _ = fmt.Fprintf(cfg.Out, "[precheck] fallback triggered: latest R2 object stale: %s age=%.2fh (>= %.1fh)\n",
							latest.Key, float64(ageS)/3600.0, cfg.FallbackMaxAgeHours)
					}
				} else {
					fallbackTriggered = 1
					_, _ = fmt.Fprintf(cfg.Out, "[precheck] fallback triggered: no non-empty R2 backup object found in %s/%s\n",
						cfg.R2Bucket, cfg.R2Prefix)
				}
			}
		}

		if !skipFresh && !cfg.PrecheckOnly {
			if err := os.MkdirAll(cfg.ScratchDir, 0o700); err != nil {
				runErr = err
				note = err.Error()
			} else {
				sweepStaleScratchTemps(cfg.ScratchDir)
				dumpPath := filepath.Join(cfg.ScratchDir, "kine.dump")
				dumpOK := false
				if cfg.UseExistingDump {
					if info, err := os.Stat(dumpPath); err == nil && info.Size() > 0 {
						dumpOK = true
					} else {
						runErr = errors.New("missing or empty /scratch/kine.dump")
						note = runErr.Error()
					}
				} else {
					var lastErr error
					for _, hp := range cfg.DBHosts {
						h, p := hostctx.SplitHostPortDefault(hp, "5432")
						_, _ = fmt.Fprintf(cfg.Out, "[pg-dump] dumping %s:%s ...\n", h, p)
						if err := cfg.DumpFunc(ctx, h, p, pgPW, dumpPath); err == nil {
							dumpOK = true
							break
						} else {
							lastErr = err
						}
					}
					if !dumpOK && cfg.DBIP != "" {
						_, _ = fmt.Fprintf(cfg.Out, "[pg-dump] dumping fallback %s:5432 ...\n", cfg.DBIP)
						if err := cfg.DumpFunc(ctx, cfg.DBIP, "5432", pgPW, dumpPath); err == nil {
							dumpOK = true
						} else {
							lastErr = err
						}
					}
					if !dumpOK {
						if lastErr == nil {
							lastErr = errors.New("pg_dump failed on all hosts")
						}
						runErr = lastErr
						note = lastErr.Error()
					}
				}

				if dumpOK {
					if !cfg.UseExistingDump {
						defer func() { _ = os.Remove(dumpPath) }()
					}
					uploadPath := dumpPath
					ext := ".dump"
					if cfg.RequireEncryption {
						if cfg.AgePublicKey == "" {
							runErr = errors.New("KINE_R2_REQUIRE_ENCRYPTION=true but KINE_R2_AGE_PUBLIC_KEY is empty")
							note = runErr.Error()
						} else {
							encPath := filepath.Join(cfg.ScratchDir, "kine.dump.age")
							if err := EncryptFile(dumpPath, encPath, cfg.AgePublicKey); err != nil {
								_ = os.Remove(encPath)
								runErr = err
								note = err.Error()
							} else {
								if !cfg.UseExistingDump {
									_ = os.Remove(dumpPath)
								}
								uploadPath = encPath
								ext = ".dump.age"
							}
						}
					}

					if runErr == nil {
						tsSlug := cfg.Now().UTC().Format("20060102T150405Z")
						objectKey = fmt.Sprintf("%skine-%s-%s%s", cfg.R2Prefix, cfg.ClusterName, tsSlug, ext)
						uploadedSz, err := writer.PutFile(ctx, objectKey, uploadPath, "application/octet-stream")
						if uploadPath != dumpPath || !cfg.UseExistingDump {
							_ = os.Remove(uploadPath)
						}
						if err != nil {
							runErr = err
							note = err.Error()
						} else {
							sizeBytes = uploadedSz
							state = "ok"
							lastSuccessTS = cfg.Now().UTC().Unix()
							lastRunOK = 1
							note = fmt.Sprintf("uploaded %s (%d bytes, encrypted=%t)", objectKey, sizeBytes, cfg.RequireEncryption)

							pres := PruneR2Backups(ctx, writer, reader, PruneConfig{
								Prefix:            cfg.R2Prefix,
								Cluster:           cfg.ClusterName,
								RetentionDays:     cfg.RetentionDays,
								RetentionMinCount: cfg.RetentionMinCount,
								UploadedKey:       objectKey,
								UploadedSize:      sizeBytes,
								Now:               time.Unix(lastSuccessTS, 0).UTC(),
							})
							pruneOK = pres.PruneOK
							prunedCount = pres.PrunedCount
							if pres.PruneOK == 1 && pres.RetainedCount != nil {
								retainedCount = *pres.RetainedCount
								note = fmt.Sprintf("%s; retention: kept=%d pruned=%d", note, retainedCount, prunedCount)
							} else if pres.PruneOK == 0 {
								note = fmt.Sprintf("%s; prune_error=%s", note, pres.Error)
							}
						}
					}
				}
			}
		} else if cfg.PrecheckOnly {
			return runErr
		}
	}

	if cfg.PrecheckOnly {
		return runErr
	}

	endTS := cfg.Now().UTC().Unix()
	durationSeconds := max(0, endTS-startTS)
	_, _ = fmt.Fprintf(cfg.Out,
		"[backup] cluster=%s mode=%s enabled=%d state=%s ok=%d size=%d duration=%ds fallback=%d prune_ok=%d retained=%d pruned=%d note=%s\n",
		cfg.ClusterName, cfg.Mode, enabled, state, lastRunOK, sizeBytes, durationSeconds,
		fallbackTriggered, pruneOK, retainedCount, prunedCount, note)

	if cs != nil || state == "failed" || fallbackTriggered == 1 || pruneOK == 0 {
		rctx, rcancel := hostctx.ReportCtx(ctx, 15*time.Second)
		defer rcancel()
		if cs != nil {
			cmData := map[string]string{
				"cluster":            cfg.ClusterName,
				"mode":               cfg.Mode,
				"state":              state,
				"enabled":            strconv.Itoa(enabled),
				"last_success_ts":    strconv.FormatInt(lastSuccessTS, 10),
				"last_run_ts":        strconv.FormatInt(endTS, 10),
				"last_run_ok":        strconv.Itoa(lastRunOK),
				"size_bytes":         strconv.FormatInt(sizeBytes, 10),
				"duration_seconds":   strconv.FormatInt(durationSeconds, 10),
				"fallback_triggered": strconv.Itoa(fallbackTriggered),
				"prune_ok":           strconv.Itoa(pruneOK),
				"retained_count":     strconv.Itoa(retainedCount),
				"pruned_count":       strconv.Itoa(prunedCount),
				"object_key":         objectKey,
				"note":               note,
				"updated":            strconv.FormatInt(endTS, 10),
			}
			if err := kubeutil.UpsertConfigMap(rctx, cs, cfg.Namespace, cfg.StatusConfigMap, commonLabels, nil, cmData); err != nil {
				if runErr == nil {
					runErr = fmt.Errorf("upsert status ConfigMap %s/%s: %w", cfg.Namespace, cfg.StatusConfigMap, err)
				} else {
					_, _ = fmt.Fprintf(cfg.ErrOut, "[backup] status ConfigMap upsert failed: %v\n", err)
				}
			}
		} else if runErr == nil {
			runErr = errors.New("kubernetes client unavailable for status ConfigMap upsert")
		}

		if state == "failed" || fallbackTriggered == 1 || pruneOK == 0 {
			msg := formatTelegramMessage(cfg.ClusterName, cfg.Mode, state, fallbackTriggered, note, objectKey, pruneOK)
			if terr := telegram.SendHTML(rctx, cfg.HTTPClient, cfg.TelegramAPIBase,
				cfg.TelegramBotToken, cfg.TelegramChatID, cfg.TelegramThreadID, msg); terr != nil {
				_, _ = fmt.Fprintf(cfg.ErrOut, "[backup] telegram notify skipped/failed: %v\n", terr)
			}
		}
	} else if runErr == nil {
		runErr = errors.New("kubernetes client unavailable for status ConfigMap upsert")
	}

	return runErr
}

func formatTelegramMessage(cluster, mode, state string, fallbackTriggered int, note, objKey string, pruneOK int) string {
	icon := "⚠️"
	title := "RETENTION PRUNE FAILED"
	switch {
	case state == "failed":
		icon = "❌"
		title = "FAILED"
	case fallbackTriggered == 1 && pruneOK == 0:
		title = "FALLBACK TRIGGERED + PRUNE FAILED"
	case fallbackTriggered == 1:
		title = "FALLBACK TRIGGERED"
	}
	esc := telegram.EscapeHTML
	lines := []string{
		fmt.Sprintf("%s <b>Kine R2 Backup [%s]: %s</b>", icon, esc(cluster), title),
		fmt.Sprintf("• <b>Mode:</b> <code>%s</code> | <b>State:</b> <code>%s</code> | <b>Fallback:</b> <code>%d</code> | <b>Prune OK:</b> <code>%d</code>",
			esc(mode), esc(state), fallbackTriggered, pruneOK),
	}
	if objKey != "" {
		lines = append(lines, fmt.Sprintf("• <b>Object:</b> <code>%s</code>", esc(objKey)))
	}
	detail := hostctx.TruncateRunes(note, 500)
	lines = append(lines, "• <b>Detail:</b> "+esc(detail))
	return strings.Join(lines, "\n")
}
