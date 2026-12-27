package kafka

import (
	"testing"
	"unicode/utf8"
)

func TestKafkaConnTruncateUTF8Safe(t *testing.T) {
	// Multi-byte UTF-8 runes must never be split mid-rune.
	s := "err: 日本語テスト"
	got := kafkaConnTruncate(s, 7)
	if !utf8.ValidString(got) {
		t.Fatalf("kafkaConnTruncate returned invalid UTF-8: %q", got)
	}
	if len(got) > 7 {
		t.Fatalf("kafkaConnTruncate exceeded maxLen: %d > 7", len(got))
	}
}
