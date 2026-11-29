// annotools_test.go — tests for annotools.go: ParseAnnoTime's
// RFC3339-then-unix fallback, AnnoTime's absent-reads-as-no-stamp
// contract, and MergePatchAnnos' null-value delete encoding.
package kube

import (
	json "encoding/json/v2"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestParseAnnoTime(t *testing.T) {
	rfc := time.Date(2026, 11, 5, 10, 30, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		in   string
		want time.Time
		ok   bool
	}{
		{"rfc3339", "2026-11-05T10:30:00Z", rfc, true},
		{"rfc3339 offset", "2026-11-05T12:30:00+02:00", rfc, true},
		{"unix seconds", "1762871400", time.Unix(1762871400, 0), true},
		{"empty", "", time.Time{}, false},
		{"garbage", "not-a-time", time.Time{}, false},
		// A partial timestamp is neither RFC3339 nor a bare integer —
		// it must read as absent, not as something approximate.
		{"date only", "2026-11-05", time.Time{}, false},
		{"unix garbage", "12345x", time.Time{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ParseAnnoTime(tc.in)
			if ok != tc.ok || !got.Equal(tc.want) {
				t.Fatalf("ParseAnnoTime(%q) = (%v,%v), want (%v,%v)",
					tc.in, got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestAnnoTime(t *testing.T) {
	stamp := time.Date(2026, 11, 5, 10, 30, 0, 0, time.UTC)
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Annotations: map[string]string{
			"passiontech.dev/last-heal": stamp.Format(time.RFC3339),
			"passiontech.dev/legacy":    "1762871400",
		},
	}}
	if got, ok := AnnoTime(pod, "passiontech.dev/last-heal"); !ok || !got.Equal(stamp) {
		t.Fatalf("AnnoTime rfc3339 = (%v,%v)", got, ok)
	}
	if got, ok := AnnoTime(pod, "passiontech.dev/legacy"); !ok ||
		!got.Equal(time.Unix(1762871400, 0)) {
		t.Fatalf("AnnoTime unix = (%v,%v)", got, ok)
	}
	// Absent key, nil annotations map, and a nil object all read as
	// "no stamp" — never a panic, never a zero-but-ok.
	if _, ok := AnnoTime(pod, "passiontech.dev/absent"); ok {
		t.Fatal("absent annotation read as a stamp")
	}
	if _, ok := AnnoTime(&corev1.Pod{}, "passiontech.dev/last-heal"); ok {
		t.Fatal("nil annotations map read as a stamp")
	}
	if _, ok := AnnoTime(nil, "passiontech.dev/last-heal"); ok {
		t.Fatal("nil object read as a stamp")
	}
}

func TestMergePatchAnnos(t *testing.T) {
	patch, err := MergePatchAnnos(map[string]any{
		"passiontech.dev/last-es-nudge": "2026-11-06T00:00:00Z",
		"passiontech.dev/stale-marker":  nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{}
	if err := json.Unmarshal(patch, &doc); err != nil {
		t.Fatal(err)
	}
	annos := doc["metadata"].(map[string]any)["annotations"].(map[string]any)
	if annos["passiontech.dev/last-es-nudge"] != "2026-11-06T00:00:00Z" {
		t.Fatalf("stamp missing: %v", annos)
	}
	if v, present := annos["passiontech.dev/stale-marker"]; !present || v != nil {
		t.Fatalf("nil value must serialize as JSON null for merge-patch delete: %v", annos)
	}
}

func TestAnnoTimeCtx(t *testing.T) {
	if _, ok := AnnoTimeCtx(t.Context(), nil, "k"); ok {
		t.Fatal("nil object must return false")
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		UID:         "u1",
		Annotations: map[string]string{"ts": "2026-11-06T00:00:00Z"},
	}}
	ctx := WithSweepOverlay(t.Context())
	RecordAnnoPatch(ctx, pod, []byte(`{"metadata":{"annotations":{"ts":"2026-11-07T00:00:00Z"}}}`))
	got, ok := AnnoTimeCtx(ctx, pod, "ts")
	if !ok || got.Day() != 7 {
		t.Fatalf("expected overlaid timestamp day 7, got %v (ok=%v)", got, ok)
	}
}

func TestMergePatchAnnosWithFields(t *testing.T) {
	fields := map[string]any{
		"spec":     map[string]any{"startingDeadlineSeconds": 3600},
		"metadata": "ignored",
	}
	patch, err := MergePatchAnnosWithFields(map[string]any{
		"passiontech.dev/stamped": "true",
		"passiontech.dev/cleared": nil,
	}, fields)
	if err != nil {
		t.Fatal(err)
	}
	if fields["metadata"] != "ignored" {
		t.Fatal("input fields map mutated")
	}
	doc := map[string]any{}
	if err := json.Unmarshal(patch, &doc); err != nil {
		t.Fatal(err)
	}
	annos := doc["metadata"].(map[string]any)["annotations"].(map[string]any)
	if annos["passiontech.dev/stamped"] != "true" {
		t.Fatalf("annotation missing: %v", annos)
	}
	if v, ok := annos["passiontech.dev/cleared"]; !ok || v != nil {
		t.Fatalf("cleared annotation must be JSON null: %v", annos)
	}
	spec := doc["spec"].(map[string]any)
	if spec["startingDeadlineSeconds"] != float64(3600) {
		t.Fatalf("spec field missing: %v", spec)
	}
}

func TestMergePatchFinalizers(t *testing.T) {
	t.Run("empty remaining serializes null", func(t *testing.T) {
		patch, err := MergePatchFinalizers("42", nil)
		if err != nil {
			t.Fatal(err)
		}
		doc := map[string]any{}
		if err := json.Unmarshal(patch, &doc); err != nil {
			t.Fatal(err)
		}
		md := doc["metadata"].(map[string]any)
		if md["resourceVersion"] != "42" {
			t.Fatalf("resourceVersion = %v, want 42", md["resourceVersion"])
		}
		if v, ok := md["finalizers"]; !ok || v != nil {
			t.Fatalf("empty remaining must serialize as JSON null, got %v", md["finalizers"])
		}
	})

	t.Run("non-empty remaining preserved", func(t *testing.T) {
		patch, err := MergePatchFinalizers("99", []string{"keep/one"})
		if err != nil {
			t.Fatal(err)
		}
		doc := map[string]any{}
		if err := json.Unmarshal(patch, &doc); err != nil {
			t.Fatal(err)
		}
		md := doc["metadata"].(map[string]any)
		fins := md["finalizers"].([]any)
		if len(fins) != 1 || fins[0] != "keep/one" {
			t.Fatalf("finalizers = %v, want [keep/one]", fins)
		}
	})
}

func TestHasDBQuorumLabel(t *testing.T) {
	if HasDBQuorumLabel(nil) || HasDBQuorumLabel(map[string]string{"app": "web"}) {
		t.Fatal("non-DB labels matched HasDBQuorumLabel")
	}
	for _, k := range DBQuorumLabels {
		if !HasDBQuorumLabel(map[string]string{k: "cluster-1"}) {
			t.Fatalf("HasDBQuorumLabel missed canonical label %q", k)
		}
	}
}
