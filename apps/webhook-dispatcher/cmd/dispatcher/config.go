// config.go — environment loading and boot-time validation for
// webhook-dispatcher (required vars, Concourse credentials/URL,
// listener addresses, and trusted-proxy/pre-auth knobs).
package main

import (
	"errors"
	"fmt"
	"net/netip"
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
	envConcourseTeams      = "CONCOURSE_TEAMS"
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
	ConcourseTeams    []string
	ConcourseUser     string
	ConcoursePassword string
	ListenAddr        string
	MetricsAddr       string
	PprofAddr         string
	TrustedProxyCIDRs []netip.Prefix
	MaxPreAuthPerIP   int
	DedupTTL          time.Duration
}

// loadConfig reads and validates the dispatcher's boot environment via
// os.Getenv and libs/hostkit/envx so envdoc AST coverage stays intact.
func loadConfig() (dispatcherConfig, error) {
	// Required env — fail fast instead of booting into guaranteed
	// 401s (missing webhook secret/token) or 502s (missing ATC creds).
	var missing []string
	for _, key := range []string{
		envGitHubWebhookSecret, envCIWebhookToken, envLocalUsers,
	} {
		if os.Getenv(key) == "" {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		logger().Error("missing required environment variables", "vars", missing)
		return dispatcherConfig{}, fmt.Errorf("missing required environment variables: %s", strings.Join(missing, ", "))
	}

	webhookSecret := os.Getenv(envGitHubWebhookSecret)
	webhookToken := os.Getenv(envCIWebhookToken)
	localUsersRaw := os.Getenv(envLocalUsers)
	concourseURLRaw := envx.String(envConcourseURL, "http://concourse-web:8080")
	concourseTeamsRaw := envx.String(envConcourseTeams, "")
	concourseTeamRaw := envx.String(envConcourseTeam, "main")
	concourseTeams := parseConcourseTeams(concourseTeamsRaw, concourseTeamRaw)
	listenAddr := envx.String(envListenAddr, ":8080")
	metricsAddr := envx.String(envMetricsAddr, ":9115")
	// LookupString preserves explicit PPROF_ADDR="" so operators can
	// disable the diagnostic listener (unset still defaults to loopback).
	pprofAddr := envx.LookupString(envPprofAddr, "127.0.0.1:9116")
	trustedProxiesRaw := envx.String(envTrustedProxyCIDRs, "")
	maxPreAuthPerIP := envx.GetenvIntMin(envWebhookMaxPreAuthIP, handler.DefaultMaxPreAuthPerIP, 1)
	// Handle explicit 0/0s before envx.Duration because envx's lenient
	// duration parser enforces >0 and would emit a spurious warning.
	dedupTTL := parseDedupTTL(envWebhookDedupTTL, os.Getenv(envWebhookDedupTTL), func() time.Duration {
		return envx.Duration(envWebhookDedupTTL, 0)
	})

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
		ConcourseTeams:    concourseTeams,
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

// parseConcourseTeams resolves the ordered, deduplicated list of Concourse
// teams to index. CONCOURSE_TEAMS takes precedence when it yields at least
// one non-empty team; otherwise CONCOURSE_TEAM is used (accepting either a
// single team or a comma-separated list), defaulting to ["main"] if both
// are empty or whitespace/comma-only.
func parseConcourseTeams(teamsRaw, teamRaw string) []string {
	if teams := dedupTeams(envx.SplitCommaList(teamsRaw)); len(teams) > 0 {
		return teams
	}
	if teams := dedupTeams(envx.SplitCommaList(teamRaw)); len(teams) > 0 {
		return teams
	}
	return []string{"main"}
}

func dedupTeams(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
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

// parseDedupTTL parses WEBHOOK_DEDUP_TTL without warning on explicit
// zero values ("0", "0s", etc.), clamping negative Go durations or
// negative bare-integer seconds to 0 with a warning keyed by "key"
// (matching envx.GetenvIntMin). Unparseable or overflowing inputs fall
// through to fallback (envx.Duration).
func parseDedupTTL(envKey, raw string, fallback func() time.Duration) time.Duration {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	if d, err := time.ParseDuration(trimmed); err == nil {
		if d == 0 {
			return 0
		}
		if d < 0 {
			logger().Warn("negative WEBHOOK_DEDUP_TTL disables deduplication; clamping to 0", "key", envKey, "value", d.String())
			return 0
		}
		return d
	}
	if secs, err := strconv.Atoi(trimmed); err == nil {
		if secs == 0 {
			return 0
		}
		if secs < 0 {
			logger().Warn("negative WEBHOOK_DEDUP_TTL disables deduplication; clamping to 0", "key", envKey, "value", trimmed)
			return 0
		}
	}
	return fallback()
}

// validateConcourseURL verifies CONCOURSE_URL at boot: must be an
// http/https URL with a non-empty hostname, valid port (if specified),
// and no query or fragment (endpoints append paths directly to BaseURL).
// Trailing slashes are trimmed. Embedded userinfo is tolerated for
// legacy/redaction configs (SafeBaseURL strips it from logs and from
// CheckWebhook requests).
func validateConcourseURL(raw string) (string, error) {
	u, err := httpx.ParseHTTPBaseURL(raw, httpx.AllowUserinfo())
	if err != nil {
		return "", fmt.Errorf("CONCOURSE_URL invalid: %w", err)
	}
	return u.String(), nil
}
