// group_logind_test.go — Wave 3 (#4) unit tests for opt-in systemd-logind
// InhibitDelayMaxSec drop-in convergence.
package hostconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConvergeLogindInhibit(t *testing.T) {
	t.Run("opt-in disabled by default", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-w", HostRoot: t.TempDir(), VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := loadCyc(t, r, vars, "node-w")
		c.convergeLogindInhibit()
		if hostExists(r, logindInhibitDropInPath) {
			t.Fatal("drop-in written while LogindInhibitEnabled=false")
		}
	})

	t.Run("writes drop-in respecting kubelet shutdownGracePeriod + 30s without restarting logind", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(nil, nil)
		r, err := New(Config{
			NodeName:             "node-w",
			HostRoot:             t.TempDir(),
			VarsDir:              vars,
			Runner:               sr,
			LogindInhibitEnabled: true,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		kubeCfg := r.hp("/var/lib/k0s/kubelet-config.yaml")
		if err := os.MkdirAll(filepath.Dir(kubeCfg), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kubeCfg, []byte("apiVersion: kubelet.config.k8s.io/v1beta1\nshutdownGracePeriod: 180s\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		c := loadCyc(t, r, vars, "node-w")
		c.convergeLogindInhibit()

		got := hostRead(t, r, logindInhibitDropInPath)
		if !strings.Contains(got, "\n[Login]\nInhibitDelayMaxSec=210\n") {
			t.Fatalf("unexpected drop-in content:\n%s", got)
		}
		if calls := sr.CallsMatching("systemd-logind"); len(calls) != 0 {
			t.Fatalf("must NEVER auto-restart systemd-logind: %v", calls)
		}
	})

	t.Run("parses shutdownGracePeriod with inline YAML comments and fractional durations", func(t *testing.T) {
		cases := []struct {
			yaml string
			want int
		}{
			{"shutdownGracePeriod: 180s # graceful drain\n", 180},
			{"shutdownGracePeriod: \"2m30s\"   # quoted with comment\n", 150},
			{"shutdownGracePeriod: '3m'#tight comment\n", 180},
			{"shutdownGracePeriod: 1.5m\n", 90},
			{"shutdownGracePeriod: \"2.5m\" # fractional\n", 150},
		}
		for _, tc := range cases {
			if got := parseShutdownGracePeriodSeconds(tc.yaml); got != tc.want {
				t.Fatalf("parseShutdownGracePeriodSeconds(%q) = %d, want %d", tc.yaml, got, tc.want)
			}
		}
	})

	t.Run("discovers /run/k0s/kubelet-config.yaml with fractional duration", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(nil, nil)
		r, err := New(Config{
			NodeName:             "node-w",
			HostRoot:             t.TempDir(),
			VarsDir:              vars,
			Runner:               sr,
			LogindInhibitEnabled: true,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		kubeCfg := r.hp("/run/k0s/kubelet-config.yaml")
		if err := os.MkdirAll(filepath.Dir(kubeCfg), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kubeCfg, []byte("apiVersion: kubelet.config.k8s.io/v1beta1\nshutdownGracePeriod: 2.5m\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		c := loadCyc(t, r, vars, "node-w")
		c.convergeLogindInhibit()

		got := hostRead(t, r, logindInhibitDropInPath)
		if !strings.Contains(got, "\n[Login]\nInhibitDelayMaxSec=180\n") {
			t.Fatalf("unexpected drop-in content for /run/k0s/kubelet-config.yaml:\n%s", got)
		}
	})
}
