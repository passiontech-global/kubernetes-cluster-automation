package k8sname

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDNSLabelWithHashAndTruncateLabel(t *testing.T) {
	t.Parallel()

	// Short inputs pass cleanly without hash.
	if got := DNSLabelWithHash("Worker_Node.01", MaxLabelLen); got != "worker-node-01" {
		t.Fatalf("DNSLabelWithHash short = %q, want worker-node-01", got)
	}
	if got := DNSLabelWithHash("---", 0); got != "item" {
		t.Fatalf("DNSLabelWithHash empty = %q, want item", got)
	}

	// Distinct overlong labels must remain valid <=63 and not collide.
	longA := strings.Repeat("a", 80)
	longB := strings.Repeat("a", 79) + "b"
	gotA := DNSLabelWithHash(longA, 63)
	gotB := DNSLabelWithHash(longB, 63)
	if !IsValidDNS1123Label(gotA) || !IsValidDNS1123Label(gotB) {
		t.Fatalf("invalid truncated labels: %q, %q", gotA, gotB)
	}
	if gotA == gotB {
		t.Fatalf("overlong labels collided: %q", gotA)
	}
	if gotA != DNSLabelWithHash(longA, 63) {
		t.Fatalf("DNSLabelWithHash not deterministic")
	}

	// Hyphen collapse near cut boundary must not leave "--" or trailing "-".
	hyph := strings.Repeat("x", 53) + "---" + strings.Repeat("y", 20)
	gotH := DNSLabelWithHash(hyph, 63)
	if !IsValidDNS1123Label(gotH) || strings.Contains(gotH, "--") {
		t.Fatalf("unexpected hyphen cut: %q", gotH)
	}

	// Non-ASCII UTF-8 bytes are replaced cleanly without invalid byte splits.
	utf := strings.Repeat("é", 40) + "node" + strings.Repeat("é", 40)
	if gotU := DNSLabelWithHash(utf, 63); !IsValidDNS1123Label(gotU) {
		t.Fatalf("invalid UTF-8 sanitized label: %q", gotU)
	}

	// TruncateLabel with prefix + name.
	if got := TruncateLabel("spot-coord-", "Worker_1", 63); got != "spot-coord-worker-1" {
		t.Fatalf("TruncateLabel short = %q", got)
	}
	prefA := TruncateLabel("sched-preempt", longA, 63)
	prefB := TruncateLabel("sched-preempt", longB, 63)
	if !IsValidDNS1123Label(prefA) || !IsValidDNS1123Label(prefB) || prefA == prefB {
		t.Fatalf("TruncateLabel collision or invalid: %q vs %q", prefA, prefB)
	}
	if !strings.HasPrefix(prefA, "sched-preempt-") {
		t.Fatalf("TruncateLabel dropped prefix: %q", prefA)
	}

	// Tiny maxLen bounds still produce valid labels.
	for _, m := range []int{1, 5, 8, 9, 10, 15} {
		got := TruncateLabel("prefix", longA, m)
		if !IsValidDNS1123Label(got) || len(got) > m {
			t.Fatalf("maxLen=%d invalid label %q (len=%d)", m, got, len(got))
		}
	}

	// TruncateLabelWithSuffix preserves trailing suffix.
	retry := TruncateLabelWithSuffix(strings.Repeat("daily-schedule-", 6), "retry-1700000000", 63)
	if !IsValidDNS1123Label(retry) || !strings.HasSuffix(retry, "-retry-1700000000") {
		t.Fatalf("TruncateLabelWithSuffix = %q", retry)
	}
}

func TestTruncateSubdomainAndEventName(t *testing.T) {
	t.Parallel()

	// Normal subdomain.
	if got := TruncateSubdomain("Ns.Svc_One.Cluster", 253); got != "ns.svc-one.cluster" {
		t.Fatalf("TruncateSubdomain short = %q", got)
	}

	// Subdomain <253 overall but containing an overlong 80-char label.
	overlongSegA := "prefix." + strings.Repeat("a", 80) + ".suffix"
	overlongSegB := "prefix." + strings.Repeat("a", 79) + "b.suffix"
	gotSubA := TruncateSubdomain(overlongSegA, 253)
	gotSubB := TruncateSubdomain(overlongSegB, 253)
	if !IsValidDNS1123Subdomain(gotSubA) || !IsValidDNS1123Subdomain(gotSubB) {
		t.Fatalf("invalid subdomain: %q, %q", gotSubA, gotSubB)
	}
	if gotSubA == gotSubB {
		t.Fatalf("overlong middle segments collided: %q", gotSubA)
	}

	// Subdomain >253 bytes across multiple labels.
	lbl60 := strings.Repeat("a", 60)
	longSub1 := strings.Join([]string{lbl60, lbl60, lbl60, lbl60, "tail-1"}, ".")
	longSub2 := strings.Join([]string{lbl60, lbl60, lbl60, lbl60, "tail-2"}, ".")
	ts1 := TruncateSubdomain(longSub1, 253)
	ts2 := TruncateSubdomain(longSub2, 253)
	if !IsValidDNS1123Subdomain(ts1) || !IsValidDNS1123Subdomain(ts2) || ts1 == ts2 {
		t.Fatalf("TruncateSubdomain >253 invalid or collided: %q vs %q", ts1, ts2)
	}

	// EventName preserves uniqueness for distinct keys and stays RFC-1123 valid even on zero time.
	now := time.Date(2026, 12, 1, 12, 0, 0, 123456789, time.UTC)
	ev1 := EventName("es-short-refresh."+strings.Repeat("x", 300), "apps/es-one", now)
	ev2 := EventName("es-short-refresh."+strings.Repeat("x", 300), "apps/es-two", now)
	if !IsValidDNS1123Subdomain(ev1) || !IsValidDNS1123Subdomain(ev2) {
		t.Fatalf("invalid EventName: %q / %q", ev1, ev2)
	}
	if ev1 == ev2 {
		t.Fatalf("EventName collided for distinct keys: %q", ev1)
	}
	wantUnixHex := fmt.Sprintf(".%x", uint64(now.UnixNano()))
	if !strings.HasSuffix(ev1, wantUnixHex) {
		t.Fatalf("EventName %q missing nano suffix %q", ev1, wantUnixHex)
	}

	evZero := EventName("!!!", "", time.Time{})
	if !IsValidDNS1123Subdomain(evZero) {
		t.Fatalf("EventName on zero time produced invalid subdomain: %q", evZero)
	}

	if IsValidDNS1123Label("") || IsValidDNS1123Label("-abc") || IsValidDNS1123Label("abc-") || IsValidDNS1123Label("Abc") {
		t.Fatal("IsValidDNS1123Label accepted invalid input")
	}
	if IsValidDNS1123Subdomain("a..b") || IsValidDNS1123Subdomain("a.-b") || IsValidDNS1123Subdomain(strings.Repeat("a", 64)) {
		t.Fatal("IsValidDNS1123Subdomain accepted invalid input")
	}

	// HK-6: SanitizeSubdomain fallback preserves dots and caps each label at 63 bytes.
	if got := SanitizeSubdomain("", "My.Fallback_Sub"); got != "my.fallback-sub" {
		t.Fatalf("SanitizeSubdomain fallback dots = %q, want my.fallback-sub", got)
	}
	if got := SanitizeSubdomain("!!!", strings.Repeat("a", 70)); !IsValidDNS1123Subdomain(got) {
		t.Fatalf("SanitizeSubdomain overlong fallback invalid: %q (len=%d)", got, len(got))
	}
	if got := SanitizeSubdomain("", strings.Repeat("a", 80)); !IsValidDNS1123Subdomain(got) || len(got) > MaxLabelLen {
		t.Fatalf("SanitizeSubdomain 80-byte fallback invalid: %q (len=%d)", got, len(got))
	}
	if got := SanitizeSubdomain("...", "prefix."+strings.Repeat("b", 80)); !IsValidDNS1123Subdomain(got) {
		t.Fatalf("SanitizeSubdomain multi-label overlong fallback invalid: %q", got)
	}
	if got := SanitizeSubdomain("...", "..."); got != "item" {
		t.Fatalf("SanitizeSubdomain empty+empty = %q, want item", got)
	}
}

func TestExportedLabelHelpers(t *testing.T) {
	t.Parallel()

	if h := ShortHash8("worker-01"); len(h) != 8 || h != ShortHash8("worker-01") || h == ShortHash8("worker-02") {
		t.Fatalf("ShortHash8 unexpected: %q", h)
	}
	if got := SanitizeLabelRaw("Worker_01!!"); got != "worker-01" {
		t.Fatalf("SanitizeLabelRaw = %q, want worker-01", got)
	}
	if got := SanitizeLabelRaw("___"); got != "" {
		t.Fatalf("SanitizeLabelRaw empty = %q, want empty", got)
	}
	longClean := strings.Repeat("a", 70)
	if got := TruncateLabelWithHash(longClean, "orig-a", MaxLabelLen); !IsValidDNS1123Label(got) || !strings.HasSuffix(got, "-"+ShortHash8("orig-a")) {
		t.Fatalf("TruncateLabelWithHash = %q", got)
	}
}
