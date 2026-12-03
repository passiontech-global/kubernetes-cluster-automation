package hoststate

import "testing"

func TestDashedHost(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"10.0.0.1:6443", "10-0-0-1"},
		{"10.0.0.1", "10-0-0-1"},
		{"hub1:6443", "hub1"},
		{"hub1", "hub1"},
		{"[::1]:6443", "::1"},
		{"10.0.0.1:6443:9090", "10-0-0-1:6443"},
	} {
		if got := DashedHost(tc.in); got != tc.want {
			t.Errorf("DashedHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
