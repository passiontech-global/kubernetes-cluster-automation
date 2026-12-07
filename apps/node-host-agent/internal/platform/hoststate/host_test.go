package hoststate

import (
	"testing"
	"time"
)

func TestDashedHost(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"10.0.0.1:6443", "10-0-0-1"},
		{"10.0.0.1", "10-0-0-1"},
		{"hub1:6443", "hub1"},
		{"hub1", "hub1"},
		{"::1", "::1"},
		{"2001:db8::1", "2001:db8::1"},
		{"[::1]:6443", "::1"},
		{"10.0.0.1:6443:9090", "10-0-0-1:6443"},
	} {
		if got := DashedHost(tc.in); got != tc.want {
			t.Errorf("DashedHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNilSharedBudgetMethodsDoNotPanic(t *testing.T) {
	dir := t.TempDir()
	for _, st := range []*Store{nil, {Dir: dir}} {
		_ = st.Epoch(dir + "/missing")
		_ = st.RateOK("budget", time.Minute)
		_ = st.RateOKIn(dir, "budget", time.Minute)
		st.RateSpend("budget")
		st.RateSpendIn(dir, "budget")
		if got := st.RateTrySpend("budget", time.Minute); got {
			t.Fatalf("RateTrySpend on %+v = true, want false", st)
		}
		if fs, conf := st.ConfirmMarker("seen-a", time.Minute); fs || conf {
			t.Fatalf("ConfirmMarker on %+v = (%v,%v), want (false,false)", st, fs, conf)
		}
		st.ClearBudget("budget")
	}
}
