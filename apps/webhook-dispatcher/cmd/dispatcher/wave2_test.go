package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestNegativeDedupTTLWarnsAndClampsToZero(t *testing.T) {
	t.Setenv(envGitHubWebhookSecret, "sec")
	t.Setenv(envCIWebhookToken, "tok")
	t.Setenv(envLocalUsers, "u:p")
	t.Setenv(envWebhookDedupTTL, "-5m")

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
