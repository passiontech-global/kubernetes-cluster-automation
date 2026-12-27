package nodecond

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/k8sname"
)

func TestHealthReportLeaseNameValidationAndCollisionResistance(t *testing.T) {
	cases := []string{
		"",
		"...",
		"___",
		"n1",
		"worker-01.prod.us-east.example.com",
		"Worker_01",
		"Worker-01",
		"worker-01",
		strings.Repeat("a", 51),
		strings.Repeat("a", 52), // "node-health-" (12) + 52 = 64 > 63 label limit
		strings.Repeat("a", 100),
		strings.Repeat("seg.", 70) + "tail",
		"node.with..dots-and_UPPER$chars!",
	}

	seen := make(map[string]string, len(cases))
	for _, in := range cases {
		got := HealthReportLeaseName(in)
		if !strings.HasPrefix(got, HealthReportLeasePrefix) {
			t.Fatalf("HealthReportLeaseName(%q) = %q, missing prefix %q", in, got, HealthReportLeasePrefix)
		}
		if !k8sname.IsValidDNS1123Subdomain(got) {
			t.Fatalf("HealthReportLeaseName(%q) = %q is not a valid DNS-1123 subdomain (len=%d)", in, got, len(got))
		}
		if prev, dup := seen[got]; dup {
			t.Fatalf("collision: %q and %q both mapped to %q", prev, in, got)
		}
		seen[got] = in
		if got2 := HealthReportLeaseName(in); got2 != got {
			t.Fatalf("HealthReportLeaseName(%q) not deterministic: %q vs %q", in, got, got2)
		}
	}

	if got := HealthReportLeaseName("worker-01"); got != "node-health-worker-01" {
		t.Fatalf("clean node name changed unexpectedly: %q", got)
	}
}

func TestHealthReportNodeLabelValue(t *testing.T) {
	if got := HealthReportNodeLabelValue("worker-01.zone-a"); got != "worker-01.zone-a" {
		t.Fatalf("clean label value = %q", got)
	}
	longA := strings.Repeat("x", 70) + "-1"
	longB := strings.Repeat("x", 70) + "-2"
	la := HealthReportNodeLabelValue(longA)
	lb := HealthReportNodeLabelValue(longB)
	if len(la) > 63 || len(lb) > 63 || la == lb {
		t.Fatalf("long label values invalid or collided: %q vs %q", la, lb)
	}
}

func TestEncodeDecodeHealthReportRoundTripSortingAndTruncation(t *testing.T) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	longUTF8 := strings.Repeat("é", 200) // 400 bytes, multi-byte UTF-8

	diags := make(map[string]string, 70)
	for i := range 70 {
		diags[fmt.Sprintf("k%02d", i)] = "v"
	}

	rep := NodeHealthReport{
		Node:          "worker-01",
		UpdatedAt:     now,
		ConditionMode: "sparse",
		ActiveCount:   1,
		Conditions: []ProjectedCondition{
			{
				Type:               "ZetaCond",
				Status:             "False",
				Reason:             "Healthy",
				Message:            "ok",
				LastTransitionTime: now.Add(-time.Hour),
				LastHeartbeatTime:  now,
			},
			{
				Type:               "AlphaCond",
				Status:             "True",
				Reason:             "Broken",
				Message:            longUTF8,
				LastTransitionTime: now.Add(-5 * time.Minute),
				LastHeartbeatTime:  now,
			},
		},
		Diagnostics: diags,
	}

	raw, err := EncodeHealthReport(rep)
	if err != nil {
		t.Fatalf("EncodeHealthReport: %v", err)
	}
	for range 20 {
		raw2, err := EncodeHealthReport(rep)
		if err != nil {
			t.Fatalf("EncodeHealthReport repeat: %v", err)
		}
		if raw2 != raw {
			t.Fatalf("EncodeHealthReport not deterministic:\n%s\nvs\n%s", raw, raw2)
		}
	}
	if len(raw) > HealthReportMaxPayloadBytes {
		t.Fatalf("encoded length %d > max %d", len(raw), HealthReportMaxPayloadBytes)
	}

	dec, err := DecodeHealthReport(raw)
	if err != nil {
		t.Fatalf("DecodeHealthReport: %v", err)
	}
	if padded, err := DecodeHealthReport(`{"schemaVersion":1,"node":" worker-01 ","updatedAt":"2026-12-13T18:00:00Z"}`); err != nil || padded.Node != "worker-01" {
		t.Fatalf("DecodeHealthReport whitespace trim = (%+v, %v)", padded, err)
	}
	if dec.SchemaVersion != HealthReportSchemaVersion || dec.Node != "worker-01" || dec.ActiveCount != 1 {
		t.Fatalf("decoded metadata mismatch: %+v", dec)
	}
	if !dec.UpdatedAt.Equal(now) {
		t.Fatalf("UpdatedAt = %v, want %v", dec.UpdatedAt, now)
	}
	if len(dec.Diagnostics) != HealthReportMaxDiagnostics {
		t.Fatalf("Diagnostics len = %d, want %d", len(dec.Diagnostics), HealthReportMaxDiagnostics)
	}
	if len(dec.Conditions) != 2 || dec.Conditions[0].Type != "AlphaCond" || dec.Conditions[1].Type != "ZetaCond" {
		t.Fatalf("conditions not deterministically sorted: %+v", dec.Conditions)
	}
	msg := dec.Conditions[0].Message
	if len(msg) > HealthReportMaxMessageBytes || !utf8.ValidString(msg) || !strings.HasSuffix(msg, "...") {
		t.Fatalf("truncated message invalid: len=%d validUTF8=%v msg=%q", len(msg), utf8.ValidString(msg), msg)
	}
	if !ProjectedConditionTrue(dec, "AlphaCond") || ProjectedConditionTrue(dec, "ZetaCond") || ProjectedConditionTrue(dec, "Missing") {
		t.Fatalf("ProjectedConditionTrue mismatch on %+v", dec.Conditions)
	}
	if pc, ok := FindProjectedCondition(dec, "ZetaCond"); !ok || pc.Status != "False" {
		t.Fatalf("FindProjectedCondition(ZetaCond) = (%+v, %v)", pc, ok)
	}
}

func TestEncodeHealthReportSizeCapTrimAndError(t *testing.T) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)

	// Build a report with 1 True condition, big Diagnostics, and many False tombstones
	// that exceeds 32 KiB initially, verifying trimming brings it under cap while
	// preserving the True condition.
	var conds []ProjectedCondition
	conds = append(conds, ProjectedCondition{
		Type:               "CriticalTrueCond",
		Status:             "True",
		Reason:             "Failed",
		Message:            strings.Repeat("m", 240),
		LastTransitionTime: now.Add(-2 * time.Minute),
		LastHeartbeatTime:  now,
	})
	for i := range 150 {
		conds = append(conds, ProjectedCondition{
			Type:               fmt.Sprintf("FalseTombstone%03d", i),
			Status:             "False",
			Reason:             "Recovered",
			Message:            strings.Repeat("x", 240),
			LastTransitionTime: now.Add(-time.Duration(150-i) * time.Minute),
			LastHeartbeatTime:  now,
		})
	}
	diags := map[string]string{
		"note": strings.Repeat("d", 1024),
	}

	raw, err := EncodeHealthReport(NodeHealthReport{
		Node:        "w1",
		UpdatedAt:   now,
		ActiveCount: 1,
		Conditions:  conds,
		Diagnostics: diags,
	})
	if err != nil {
		t.Fatalf("EncodeHealthReport expected trim to succeed, got err: %v", err)
	}
	if len(raw) > HealthReportMaxPayloadBytes {
		t.Fatalf("trimmed payload %d > %d", len(raw), HealthReportMaxPayloadBytes)
	}
	dec, err := DecodeHealthReport(raw)
	if err != nil {
		t.Fatalf("DecodeHealthReport after trim: %v", err)
	}
	if !ProjectedConditionTrue(dec, "CriticalTrueCond") {
		t.Fatalf("True condition was dropped during trim: %+v", dec.Conditions)
	}

	// Now build > 32 KiB of True conditions -> cannot trim below cap -> must return error.
	tooManyTrue := make([]ProjectedCondition, 0, 160)
	for i := range 160 {
		tooManyTrue = append(tooManyTrue, ProjectedCondition{
			Type:               fmt.Sprintf("ActiveCond%03d", i),
			Status:             "True",
			Reason:             "ActiveReasonLongEnough",
			Message:            strings.Repeat("t", 240),
			LastTransitionTime: now,
			LastHeartbeatTime:  now,
		})
	}
	if _, err := EncodeHealthReport(NodeHealthReport{
		Node:        "w1",
		UpdatedAt:   now,
		ActiveCount: 160,
		Conditions:  tooManyTrue,
	}); err == nil {
		t.Fatal("expected error when True conditions alone exceed 32 KiB cap")
	}
}

func TestDecodeHealthReportValidationAndFreshness(t *testing.T) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)

	badPayloads := []string{
		"",
		"{",
		strings.Repeat(" ", HealthReportMaxPayloadBytes+1),
		`{"schemaVersion":2,"node":"n1","updatedAt":"2026-12-13T18:00:00Z"}`,
		`{"schemaVersion":1,"node":"","updatedAt":"2026-12-13T18:00:00Z"}`,
		`{"schemaVersion":1,"node":"n1"}`,
	}
	for _, p := range badPayloads {
		if _, err := DecodeHealthReport(p); err == nil {
			t.Fatalf("expected DecodeHealthReport(%q) to fail", p)
		}
	}

	rep := NodeHealthReport{
		SchemaVersion: HealthReportSchemaVersion,
		Node:          "n1",
		UpdatedAt:     now.Add(-9*time.Minute - 59*time.Second),
	}
	if !HealthReportFresh(rep, now, 10*time.Minute) {
		t.Fatal("expected 9m59s old report to be fresh under 10m maxAge")
	}
	rep.UpdatedAt = now.Add(-10 * time.Minute)
	if HealthReportFresh(rep, now, 10*time.Minute) {
		t.Fatal("expected exact maxAge boundary (10m) to be stale")
	}
	rep.UpdatedAt = now.Add(-11 * time.Minute)
	if HealthReportFresh(rep, now, 10*time.Minute) {
		t.Fatal("expected 11m old report to be stale")
	}
	rep.UpdatedAt = now.Add(30 * time.Second)
	if !HealthReportFresh(rep, now, 10*time.Minute) {
		t.Fatal("expected report 30s in future (within skew tolerance) to be fresh")
	}
	rep.UpdatedAt = now.Add(healthReportFutureSkew + time.Second)
	if HealthReportFresh(rep, now, 10*time.Minute) {
		t.Fatal("expected future-skewed report beyond tolerance to be stale")
	}
	rep.UpdatedAt = now.Add(24 * time.Hour)
	if HealthReportFresh(rep, now, 10*time.Minute) {
		t.Fatal("expected far-future report to be stale")
	}
	if HealthReportFresh(NodeHealthReport{SchemaVersion: 2, Node: "n1", UpdatedAt: now}, now, 10*time.Minute) {
		t.Fatal("expected schema mismatch to be stale")
	}
}

func TestDecodeHealthReportRejectsNegativeActiveCount(t *testing.T) {
	raw := `{"schemaVersion":1,"node":"n1","updatedAt":"2026-12-13T18:00:00Z","activeCount":-1,"conditions":[]}`
	if _, err := DecodeHealthReport(raw); err == nil || !strings.Contains(err.Error(), "activeCount") {
		t.Fatalf("expected activeCount validation error, got %v", err)
	}
}

func TestEncodeHealthReportBinarySearchTrim(t *testing.T) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	diag := make(map[string]string, HealthReportMaxDiagnostics)
	for i := range HealthReportMaxDiagnostics {
		diag[strings.Repeat("k", 2)+string(rune('a'+(i/26)))+string(rune('a'+(i%26)))] = strings.Repeat("v", 700)
	}
	rep := NodeHealthReport{
		Node:        "worker-01",
		UpdatedAt:   now,
		Diagnostics: diag,
		Conditions:  []ProjectedCondition{{Type: "DiskPressure", Status: "True", Message: "low disk", LastTransitionTime: now}},
	}
	raw, err := EncodeHealthReport(rep)
	if err != nil {
		t.Fatalf("EncodeHealthReport diagnostics overflow: %v", err)
	}
	if len(raw) > HealthReportMaxPayloadBytes {
		t.Fatalf("encoded length %d exceeds cap %d", len(raw), HealthReportMaxPayloadBytes)
	}
	dec, err := DecodeHealthReport(raw)
	if err != nil {
		t.Fatalf("DecodeHealthReport: %v", err)
	}
	if len(dec.Diagnostics) == 0 || len(dec.Diagnostics) >= HealthReportMaxDiagnostics {
		t.Fatalf("expected partial diagnostic retention, got %d", len(dec.Diagnostics))
	}

	// False conditions trim keeps newest conditions while fitting cap.
	var conds []ProjectedCondition
	for i := range 150 {
		conds = append(conds, ProjectedCondition{
			Type:               "Cond" + string(rune('A'+(i%26))) + strings.Repeat("x", 10) + string(rune('0'+(i/26))),
			Status:             "False",
			Message:            strings.Repeat("m", HealthReportMaxMessageBytes),
			LastTransitionTime: now.Add(time.Duration(i) * time.Minute),
		})
	}
	rep2 := NodeHealthReport{Node: "worker-02", UpdatedAt: now, Conditions: conds}
	raw2, err := EncodeHealthReport(rep2)
	if err != nil {
		t.Fatalf("EncodeHealthReport false conds overflow: %v", err)
	}
	if len(raw2) > HealthReportMaxPayloadBytes {
		t.Fatalf("encoded length %d exceeds cap %d", len(raw2), HealthReportMaxPayloadBytes)
	}
	dec2, err := DecodeHealthReport(raw2)
	if err != nil {
		t.Fatalf("DecodeHealthReport false conds: %v", err)
	}
	if len(dec2.Conditions) == 0 || len(dec2.Conditions) >= len(conds) {
		t.Fatalf("expected partial false condition retention, got %d", len(dec2.Conditions))
	}
}

func TestEncodeHealthReportCapsIndividualDiagnosticValues(t *testing.T) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	hugeASCII := strings.Repeat("a", HealthReportMaxPayloadBytes+1024)
	hugeUTF8 := strings.Repeat("é", HealthReportMaxDiagnosticValueBytes) // 8 KiB multi-byte UTF-8

	diags := map[string]string{
		"alpha_small": "ok",
		"beta_huge":   hugeASCII,
		"gamma_utf8":  hugeUTF8,
		"zeta_small":  "preserved",
	}
	raw, err := EncodeHealthReport(NodeHealthReport{
		Node:        "worker-01",
		UpdatedAt:   now,
		Diagnostics: diags,
	})
	if err != nil {
		t.Fatalf("EncodeHealthReport: %v", err)
	}
	if len(raw) > HealthReportMaxPayloadBytes {
		t.Fatalf("encoded length %d > max %d", len(raw), HealthReportMaxPayloadBytes)
	}
	// Input map must not be mutated.
	if len(diags["beta_huge"]) != len(hugeASCII) {
		t.Fatalf("input diagnostics map was mutated")
	}

	dec, err := DecodeHealthReport(raw)
	if err != nil {
		t.Fatalf("DecodeHealthReport: %v", err)
	}
	if len(dec.Diagnostics) != 4 {
		t.Fatalf("expected all 4 diagnostic keys preserved, got %d: %v", len(dec.Diagnostics), dec.Diagnostics)
	}
	if dec.Diagnostics["alpha_small"] != "ok" || dec.Diagnostics["zeta_small"] != "preserved" {
		t.Fatalf("small diagnostic keys altered: %q, %q", dec.Diagnostics["alpha_small"], dec.Diagnostics["zeta_small"])
	}
	for _, k := range []string{"beta_huge", "gamma_utf8"} {
		v := dec.Diagnostics[k]
		if len(v) > HealthReportMaxDiagnosticValueBytes || !utf8.ValidString(v) || !strings.HasSuffix(v, "...") {
			t.Fatalf("diagnostic %q improperly truncated: len=%d validUTF8=%v suffix=%q", k, len(v), utf8.ValidString(v), v[max(0, len(v)-6):])
		}
	}
}

func FuzzHealthReportLeaseNameAndDecode(f *testing.F) {
	f.Add("worker-01")
	f.Add("Worker_01.Example.COM")
	f.Add(strings.Repeat("a", 300))
	f.Add(`{"schemaVersion":1,"node":"n1","updatedAt":"2026-12-13T18:00:00Z","conditions":[]}`)

	f.Fuzz(func(t *testing.T, s string) {
		leaseName := HealthReportLeaseName(s)
		if !strings.HasPrefix(leaseName, HealthReportLeasePrefix) || !k8sname.IsValidDNS1123Subdomain(leaseName) {
			t.Fatalf("invalid lease name %q for input %q", leaseName, s)
		}
		lbl := HealthReportNodeLabelValue(s)
		if len(lbl) > k8sname.MaxLabelLen {
			t.Fatalf("label too long: %q", lbl)
		}
		// Decode must never panic on arbitrary bytes.
		_, _ = DecodeHealthReport(s)
	})
}
