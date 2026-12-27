package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestNegativeDedupTTLWarnsAndClampsToZero(t *testing.T) {
	for _, raw := range []string{"-5m", "-5"} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv(envGitHubWebhookSecret, "sec")
			t.Setenv(envCIWebhookToken, "tok")
			t.Setenv(envLocalUsers, "u:p")
			t.Setenv(envWebhookDedupTTL, raw)

			old := slog.Default()
			var buf bytes.Buffer
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
			defer slog.SetDefault(old)

			cfg, err := loadConfig()
			if err != nil {
				t.Fatalf("loadConfig(%q): %v", raw, err)
			}
			if cfg.DedupTTL != 0 {
				t.Fatalf("DedupTTL = %v, want 0", cfg.DedupTTL)
			}
			if !strings.Contains(buf.String(), "key=WEBHOOK_DEDUP_TTL") {
				t.Fatalf("expected warning with key=WEBHOOK_DEDUP_TTL, got logs: %s", buf.String())
			}
		})
	}
}

func TestDedupTTLZeroAndValidAreSilent(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want time.Duration
	}{
		{raw: "", want: 0},
		{raw: "   ", want: 0},
		{raw: "0", want: 0},
		{raw: "0s", want: 0},
		{raw: "0m", want: 0},
		{raw: "+0s", want: 0},
		{raw: "30", want: 30 * time.Second},
		{raw: "5m", want: 5 * time.Minute},
	} {
		t.Run("raw="+tc.raw, func(t *testing.T) {
			t.Setenv(envGitHubWebhookSecret, "sec")
			t.Setenv(envCIWebhookToken, "tok")
			t.Setenv(envLocalUsers, "u:p")
			t.Setenv(envWebhookDedupTTL, tc.raw)

			old := slog.Default()
			var buf bytes.Buffer
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
			defer slog.SetDefault(old)

			cfg, err := loadConfig()
			if err != nil {
				t.Fatalf("loadConfig(%q): %v", tc.raw, err)
			}
			if cfg.DedupTTL != tc.want {
				t.Fatalf("DedupTTL = %v, want %v", cfg.DedupTTL, tc.want)
			}
			if buf.Len() != 0 {
				t.Fatalf("expected no warning for WEBHOOK_DEDUP_TTL=%q, got logs: %s", tc.raw, buf.String())
			}
		})
	}
}

func TestDedupTTLUnparseableWarnsAndFallsBackToZero(t *testing.T) {
	t.Setenv(envGitHubWebhookSecret, "sec")
	t.Setenv(envCIWebhookToken, "tok")
	t.Setenv(envLocalUsers, "u:p")
	t.Setenv(envWebhookDedupTTL, "not-a-duration")

	old := slog.Default()
	var buf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.DedupTTL != 0 {
		t.Fatalf("DedupTTL = %v, want 0", cfg.DedupTTL)
	}
	if !strings.Contains(buf.String(), "WEBHOOK_DEDUP_TTL") {
		t.Fatalf("expected warning mentioning WEBHOOK_DEDUP_TTL, got logs: %s", buf.String())
	}
}
