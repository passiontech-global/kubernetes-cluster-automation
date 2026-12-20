// config.go — environment-driven configuration for holmesgpt-bridge.
package bridge

import (
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	defaultTelegramChatID   = "-1002344134363"
	defaultTelegramThreadID = "109"
	envUnsetSentinel        = "\x00UNSET\x00"
)

// Config holds all bridge runtime configuration.
type Config struct {
	Host                         string
	Port                         int
	MetricsHost                  string
	MetricsPort                  string
	WebhookAuthToken             string
	SelfHealWebhookAuthToken     string
	AllowUnauthenticatedWebhooks bool
	ClusterName                  string
	TelegramChatID               string
	TelegramThreadID             string
	TelegramChatIDUsingDefault   bool
	TelegramThreadIDUsingDefault bool
	TelegramBotToken             string
	TelegramAPIBase              string
	HolmesURL                    string
	HolmesTimeout                time.Duration
	RunbookPath                  string
	ClusterStateURL              string
	DedupTTL                     time.Duration
	QueueMaxSize                 int
	MinInvestigationInterval     time.Duration
	RateLimitCooldown            time.Duration
	TelegramMinInterval          time.Duration
	TelegramMaxRetryAfter        time.Duration
	IgnoredAlertnames            map[string]bool
	MinSeverity                  string
	StormWindow                  time.Duration
	StormThreshold               int
	StormMaxBuffer               int
	StormFlushWindow             time.Duration
}

// ConfigFromEnv populates Config from standard holmes-alert-bridge env vars.
func ConfigFromEnv() Config {
	host := envx.String("HOST", "0.0.0.0")
	port := envx.Int("PORT", 8080)
	metricsHost := strings.TrimSpace(envx.String("METRICS_HOST", ""))
	metricsPort := strings.TrimSpace(envx.String("METRICS_PORT", ""))
	webhookAuthToken := strings.TrimSpace(envx.String("WEBHOOK_AUTH_TOKEN", ""))
	selfHealWebhookAuthToken := strings.TrimSpace(envx.String("SELFHEAL_WEBHOOK_AUTH_TOKEN", ""))
	allowUnauthWebhooks := envx.Bool("ALLOW_UNAUTHENTICATED_WEBHOOKS", false)
	cluster := strings.TrimSpace(envx.String("CLUSTER_NAME", "nonprod"))
	if cluster == "" {
		cluster = "nonprod"
	}
	chatIDRaw := strings.TrimSpace(envx.String("TELEGRAM_CHAT_ID", ""))
	chatIDUsingDefault := chatIDRaw == ""
	chatID := chatIDRaw
	if chatIDUsingDefault {
		chatID = defaultTelegramChatID
	}
	// Distinguish an unset TELEGRAM_THREAD_ID (deprecated built-in default)
	// from an explicitly set empty string (non-forum chat without topic).
	threadIDRaw := envx.LookupString("TELEGRAM_THREAD_ID", envUnsetSentinel)
	threadIDUsingDefault := threadIDRaw == envUnsetSentinel
	threadID := ""
	if threadIDUsingDefault {
		threadID = defaultTelegramThreadID
	} else {
		threadID = strings.TrimSpace(threadIDRaw)
	}
	botToken := strings.TrimSpace(envx.String("TELEGRAM_BOT_TOKEN", ""))
	tgBase := strings.TrimRight(envx.String("TELEGRAM_API_BASE", "https://api.telegram.org"), "/")
	holmesURL := strings.TrimSpace(envx.String("HOLMES_URL", "http://holmesgpt-holmes.holmesgpt.svc.cluster.local/api/chat"))
	runbookPath := strings.TrimSpace(envx.String("HOLMES_RUNBOOK_PATH", "/etc/holmes/runbook/runbook.md"))
	clusterStateURL := strings.TrimSpace(envx.String("CLUSTER_STATE_URL", ""))

	holmesTimeoutSec := max(5, envx.Int("HOLMES_TIMEOUT_SEC", 90))
	dedupTTLSec := max(0, envx.Int("DEDUP_TTL_SEC", 1800))
	queueSize := max(1, envx.Int("QUEUE_MAXSIZE", 100))
	stormThreshold := max(1, envx.Int("STORM_THRESHOLD", 8))
	stormMaxBuffer := max(1, envx.Int("STORM_MAX_BUFFER", 50))

	parseFloatSec := func(raw string, def time.Duration, floor time.Duration) time.Duration {
		d := def
		if strings.TrimSpace(raw) != "" {
			if parsed, err := envx.ParseFloatSeconds(raw); err == nil {
				d = parsed
			}
		}
		if d < floor {
			d = floor
		}
		return d
	}

	ignored := map[string]bool{
		"Watchdog":      true,
		"InfoInhibitor": true,
	}
	for _, extra := range envx.List("IGNORED_ALERTNAMES") {
		ignored[extra] = true
	}

	return Config{
		Host:                         host,
		Port:                         port,
		MetricsHost:                  metricsHost,
		MetricsPort:                  metricsPort,
		WebhookAuthToken:             webhookAuthToken,
		SelfHealWebhookAuthToken:     selfHealWebhookAuthToken,
		AllowUnauthenticatedWebhooks: allowUnauthWebhooks,
		ClusterName:                  cluster,
		TelegramChatID:               chatID,
		TelegramThreadID:             threadID,
		TelegramChatIDUsingDefault:   chatIDUsingDefault,
		TelegramThreadIDUsingDefault: threadIDUsingDefault,
		TelegramBotToken:             botToken,
		TelegramAPIBase:              tgBase,
		HolmesURL:                    holmesURL,
		HolmesTimeout:                time.Duration(holmesTimeoutSec) * time.Second,
		RunbookPath:                  runbookPath,
		ClusterStateURL:              clusterStateURL,
		DedupTTL:                     time.Duration(dedupTTLSec) * time.Second,
		QueueMaxSize:                 queueSize,
		MinInvestigationInterval:     parseFloatSec(envx.String("MIN_INVESTIGATION_INTERVAL_SEC", ""), 0, 0),
		RateLimitCooldown:            parseFloatSec(envx.String("RATE_LIMIT_COOLDOWN_SEC", ""), 120*time.Second, 0),
		TelegramMinInterval:          parseFloatSec(envx.String("TELEGRAM_MIN_INTERVAL_SEC", ""), 0, 0),
		TelegramMaxRetryAfter:        parseFloatSec(envx.String("TELEGRAM_MAX_RETRY_AFTER_SEC", ""), 30*time.Second, time.Second),
		IgnoredAlertnames:            ignored,
		MinSeverity:                  strings.ToLower(strings.TrimSpace(envx.String("MIN_SEVERITY", ""))),
		StormWindow:                  parseFloatSec(envx.String("STORM_WINDOW_SEC", ""), 120*time.Second, time.Second),
		StormThreshold:               stormThreshold,
		StormMaxBuffer:               stormMaxBuffer,
		StormFlushWindow:             parseFloatSec(envx.String("STORM_FLUSH_WINDOW_SEC", ""), 180*time.Second, time.Second),
	}
}
