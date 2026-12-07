package hostctx

import (
	"context"
	"testing"
	"time"
	"unicode/utf8"
)

func TestReportCtxSurvivesCanceledParent(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	cancel()
	rctx, rcancel := ReportCtx(parent, 0)
	defer rcancel()
	if rctx.Err() != nil {
		t.Fatalf("ReportCtx inherited parent cancellation: %v", rctx.Err())
	}
	dl, ok := rctx.Deadline()
	if !ok || time.Until(dl) <= 0 || time.Until(dl) > 16*time.Second {
		t.Fatalf("unexpected ReportCtx deadline: ok=%v rem=%v", ok, time.Until(dl))
	}
}

func TestSplitHostPortDefaultIPv6AndDefaultPort(t *testing.T) {
	for _, tc := range []struct {
		in, def   string
		wantH, wp string
	}{
		{"db.internal:6432", "5432", "db.internal", "6432"},
		{"db.internal", "5432", "db.internal", "5432"},
		{"::1", "5432", "::1", "5432"},
		{"[::1]:6432", "5432", "::1", "6432"},
		{"2001:db8::10", "5432", "2001:db8::10", "5432"},
	} {
		h, p := SplitHostPortDefault(tc.in, tc.def)
		if h != tc.wantH || p != tc.wp {
			t.Errorf("SplitHostPortDefault(%q,%q) = (%q,%q), want (%q,%q)",
				tc.in, tc.def, h, p, tc.wantH, tc.wp)
		}
	}
}

func TestTruncateAndTailRunesPreserveUTF8(t *testing.T) {
	s := "lỗi kết nối cơ sở dữ liệu"
	for maxB := 1; maxB <= len(s)+2; maxB++ {
		if p := TruncateRunes(s, maxB); len(p) > maxB || !utf8.ValidString(p) {
			t.Fatalf("TruncateRunes(%d) invalid UTF-8 or oversize: %q", maxB, p)
		}
		if tail := TailRunes(s, maxB); len(tail) > maxB || !utf8.ValidString(tail) {
			t.Fatalf("TailRunes(%d) invalid UTF-8 or oversize: %q", maxB, tail)
		}
	}
}
