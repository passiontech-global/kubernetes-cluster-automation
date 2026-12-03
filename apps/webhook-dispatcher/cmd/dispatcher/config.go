// config.go — environment loading and boot-time validation for
// webhook-dispatcher (required vars, Concourse credentials/URL,
// listener addresses, and trusted-proxy/pre-auth knobs).
package main

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/webhook-dispatcher/internal/handler"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/concourseauth"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	envGitHubWebhookSecret = "GITHUB_WEBHOOK_SECRET"
	envCIWebhookToken      = "CI_WEBHOOK_TOKEN"
	envLocalUsers          = "LOCAL_USERS"
	envConcourseURL        = "CONCOURSE_URL"
	envConcourseTeam       = "CONCOURSE_TEAM"
	envListenAddr          = "LISTEN_ADDR"
	envMetricsAddr         = "METRICS_ADDR"
	envPprofAddr           = "PPROF_ADDR"
	envTrustedProxyCIDRs   = "TRUSTED_PROXY_CIDRS"
	envWebhookMaxPreAuthIP = "WEBHOOK_MAX_PREAUTH_PER_IP"
	envWebhookDedupTTL     = "WEBHOOK_DEDUP_TTL"
)

type dispatcherConfig struct {
	WebhookSecret     string
	WebhookToken      string
	ConcourseURL      string
	ConcourseTeam     string
	ConcourseUser     string
	ConcoursePassword string
	ListenAddr        string
	MetricsAddr       string
	PprofAddr         string
	TrustedProxyCIDRs []netip.Prefix
	MaxPreAuthPerIP   int
	DedupTTL          time.Duration
}

// loadConfig reads and validates the dispatcher's boot environment.
// When getenv is nil it reads the process environment via os.Getenv
// and libs/hostkit/envx so envdoc AST coverage remains intact; tests
// may supply a non-nil getenv function for hermetic config checks.
func loadConfig(getenv func(string) string) (dispatcherConfig, error) {
	// Required env — fail fast instead of booting into guaranteed
	// 401s (missing webhook secret/token) or 502s (missing ATC creds).
	var missing []string
	for _, key := range []string{
		envGitHubWebhookSecret, envCIWebhookToken, envLocalUsers,
	} {
		var val string
		if getenv == nil {
			val = os.Getenv(key)
		} else {
			val = getenv(key)
		}
		if val == "" {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		logger().Error("missing required environment variables", "vars", missing)
		return dispatcherConfig{}, fmt.Errorf("missing required environment variables: %s", strings.Join(missing, ", "))
	}

	var (
		webhookSecret     string
		webhookToken      string
		localUsersRaw     string
		concourseURLRaw   string
		concourseTeam     string
		listenAddr        string
		metricsAddr       string
		pprofAddr         string
		trustedProxiesRaw string
		maxPreAuthPerIP   int
		dedupTTL          time.Duration
	)
	if getenv == nil {
		webhookSecret = os.Getenv(envGitHubWebhookSecret)
		webhookToken = os.Getenv(envCIWebhookToken)
		localUsersRaw = os.Getenv(envLocalUsers)
		concourseURLRaw = envx.String(envConcourseURL, "http://concourse-web:8080")
		concourseTeam = envx.String(envConcourseTeam, "main")
		listenAddr = envx.String(envListenAddr, ":8080")
		metricsAddr = envx.String(envMetricsAddr, ":9115")
		pprofAddr = envx.String(envPprofAddr, "127.0.0.1:9116")
		trustedProxiesRaw = envx.String(envTrustedProxyCIDRs, "")
		maxPreAuthPerIP = envx.GetenvIntMin(envWebhookMaxPreAuthIP, handler.DefaultMaxPreAuthPerIP, 1)
		dedupTTL = envx.Duration(envWebhookDedupTTL, 0)
	} else {
		strOr := func(key, def string) string {
			if v := getenv(key); v != "" {
				return v
			}
			return def
		}
		webhookSecret = getenv(envGitHubWebhookSecret)
		webhookToken = getenv(envCIWebhookToken)
		localUsersRaw = getenv(envLocalUsers)
		concourseURLRaw = strOr(envConcourseURL, "http://concourse-web:8080")
		concourseTeam = strOr(envConcourseTeam, "main")
		listenAddr = strOr(envListenAddr, ":8080")
		metricsAddr = strOr(envMetricsAddr, ":9115")
		pprofAddr = strOr(envPprofAddr, "127.0.0.1:9116")
		trustedProxiesRaw = strOr(envTrustedProxyCIDRs, "")
		maxPreAuthPerIP = handler.DefaultMaxPreAuthPerIP
		if v := getenv(envWebhookMaxPreAuthIP); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= 1 {
				maxPreAuthPerIP = n
			} else {
				logger().Warn("invalid integer env value, using default",
					"key", envWebhookMaxPreAuthIP, "value", v,
					"default", handler.DefaultMaxPreAuthPerIP, "min", 1)
			}
		}
		dedupTTL = parseDedupTTL(getenv(envWebhookDedupTTL))
	}

	// LOCAL_USERS carries Concourse basic auth as "user:password" —
	// the Concourse web node also accepts a comma-separated user list;
	// the first valid entry wins (via concourseauth.ParseLocalUsers).
	user, password, multi, err := concourseauth.ParseLocalUsers(localUsersRaw)
	if err != nil {
		logger().Error("LOCAL_USERS must be in 'user:password' form")
		return dispatcherConfig{}, errors.New("LOCAL_USERS must be in 'user:password' form")
	}
	if multi {
		logger().Warn("LOCAL_USERS lists multiple users — only the first valid entry is used")
	}

	concourseURL, err := validateConcourseURL(concourseURLRaw)
	if err != nil {
		logger().Error("invalid CONCOURSE_URL", "error", err)
		return dispatcherConfig{}, err
	}

	trustedProxies, err := parseTrustedProxyCIDRs(trustedProxiesRaw)
	if err != nil {
		logger().Error("invalid TRUSTED_PROXY_CIDRS", "error", err)
		return dispatcherConfig{}, err
	}

	if pprofAddr != "" {
		if err := httpx.ValidateLoopbackAddr(pprofAddr); err != nil {
			logger().Error("invalid PPROF_ADDR", "addr", pprofAddr, "error", err)
			return dispatcherConfig{}, fmt.Errorf("invalid PPROF_ADDR %q: %w", pprofAddr, err)
		}
	}

	return dispatcherConfig{
		WebhookSecret:     webhookSecret,
		WebhookToken:      webhookToken,
		ConcourseURL:      concourseURL,
		ConcourseTeam:     concourseTeam,
		ConcourseUser:     user,
		ConcoursePassword: password,
		ListenAddr:        listenAddr,
		MetricsAddr:       metricsAddr,
		PprofAddr:         pprofAddr,
		TrustedProxyCIDRs: trustedProxies,
		MaxPreAuthPerIP:   maxPreAuthPerIP,
		DedupTTL:          dedupTTL,
	}, nil
}

func parseDedupTTL(raw string) time.Duration {
	v := strings.TrimSpace(raw)
	if v == "" {
		return 0
	}
	var d time.Duration
	if parsed, err := time.ParseDuration(v); err == nil {
		d = parsed
	} else if n, err := strconv.Atoi(v); err == nil {
		const maxSecs = math.MaxInt64 / int64(time.Second)
		if int64(n) > maxSecs || int64(n) < -maxSecs {
			logger().Warn("env duration overflows int64 — using default",
				"env", envWebhookDedupTTL, "value", v, "default", time.Duration(0))
			return 0
		}
		d = time.Duration(n) * time.Second
	} else {
		logger().Warn("unparseable env duration ignored — using default",
			"env", envWebhookDedupTTL, "value", v, "default", time.Duration(0))
		return 0
	}
	if d <= 0 {
		logger().Warn("non-positive env duration ignored — using default",
			"env", envWebhookDedupTTL, "value", v, "default", time.Duration(0))
		return 0
	}
	return d
}

func parseTrustedProxyCIDRs(raw string) ([]netip.Prefix, error) {
	items := envx.SplitCommaList(raw)
	if len(items) == 0 {
		return nil, nil
	}
	prefixes := make([]netip.Prefix, 0, len(items))
	for _, item := range items {
		pfx, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("invalid TRUSTED_PROXY_CIDRS entry %q: %w", item, err)
		}
		prefixes = append(prefixes, pfx)
	}
	return prefixes, nil
}

// validateConcourseURL verifies CONCOURSE_URL at boot: must be an
// http/https URL with a non-empty hostname, valid port (if specified),
// and no query or fragment (endpoints append paths directly to BaseURL).
// Trailing slashes are trimmed. Embedded userinfo is tolerated for
// legacy/redaction configs (SafeBaseURL strips it from logs and from
// CheckWebhook requests).
func validateConcourseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("CONCOURSE_URL invalid: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("CONCOURSE_URL must use http or https scheme, got %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return "", errors.New("CONCOURSE_URL must include a host")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return "", fmt.Errorf("CONCOURSE_URL has invalid port %q", p)
		}
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return "", errors.New("CONCOURSE_URL must not include query parameters or a fragment")
	}
	return strings.TrimRight(trimmed, "/"), nil
}
