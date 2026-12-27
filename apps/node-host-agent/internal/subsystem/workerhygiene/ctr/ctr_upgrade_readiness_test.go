package ctr_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestCtrUpgradeReadinessConfigCLIAndMirrorFallback(t *testing.T) {
	e := fixture(t)
	cfgPath := filepath.Join(t.TempDir(), "containerd.toml")
	testutil.WriteFile(t, cfgPath, strings.Join([]string{
		"version = 2",
		`[plugins."io.containerd.grpc.v1.cri".registry.mirrors."docker.io"]`,
		`  endpoint = ["https://mirror.internal:5000"]`,
	}, "\n"))
	e.H.Cfg.Ctr.ConfigPath = cfgPath

	cliCalls := 0
	e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, argv ...string) (string, error) {
		if strings.Contains(strings.Join(argv, " "), "deprecations list") {
			cliCalls++
			return "ID\tLAST OCCURRENCE\tMESSAGE\nio.containerd.deprecation/pull-schema-1-image\t2026-12-27T00:00:00Z\tschema1\n", nil
		}
		return "", nil
	}

	chk := e.H.Check(wdeps.CheckCtrUpgradeReadiness)
	journalLine := `level=warning msg="trying next host" host="https://mirror.internal:5000/v2/"`
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		JournalOnce:  func() string { return journalLine },
		JournalOK:    func() bool { return true },
	}

	// Cycle 1: 3 config deprecations + 1 CLI deprecation = 4; 1 mirror fallback event.
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.ContainerdDeprecationCount); got != 4 {
		t.Fatalf("ContainerdDeprecationCount=%v want 4", got)
	}
	if cliCalls != 1 {
		t.Fatalf("cliCalls=%d want 1", cliCalls)
	}
	if got := promtest.ToFloat64(e.H.Deps.RegistryMirrorFallbackTotal.WithLabelValues("mirror.internal:5000")); got != 1 {
		t.Fatalf("RegistryMirrorFallbackTotal=%v want 1", got)
	}
	evs, err := e.CS.EventsV1().Events(e.H.Cfg.Host.EventNamespace).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "ContainerdMirrorSilentFallback" {
		t.Fatalf("events=%+v want ContainerdMirrorSilentFallback", evs.Items)
	}

	// Cycle 2 within 30m: HeavyCadence skips CLI call; identical journal line is deduplicated.
	e.Now = e.Now.Add(5 * time.Minute)
	chk.Run(context.Background(), ce)
	if cliCalls != 1 {
		t.Fatalf("cliCalls=%d want 1 (HeavyCadence)", cliCalls)
	}
	if got := promtest.ToFloat64(e.H.Deps.RegistryMirrorFallbackTotal.WithLabelValues("mirror.internal:5000")); got != 1 {
		t.Fatalf("duplicate journal line incremented mirror fallback counter to %v", got)
	}

	// Cycle 3: bare host=mirror:5000 (without http/https scheme) extracts "mirror:5000" instead of "unknown".
	e.Now = e.Now.Add(5 * time.Minute)
	ceBare := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		JournalOnce:  func() string { return `level=warning msg="trying next host" host=mirror:5000 error="dial tcp timeout"` },
		JournalOK:    func() bool { return true },
	}
	chk.Run(context.Background(), ceBare)
	if got := promtest.ToFloat64(e.H.Deps.RegistryMirrorFallbackTotal.WithLabelValues("mirror:5000")); got != 1 {
		t.Fatalf("bare host=mirror:5000 RegistryMirrorFallbackTotal=%v want 1", got)
	}
}

func TestCtrUpgradeReadinessCommentsImportsExplicitPathAndRegexPrecision(t *testing.T) {
	t.Run("ignores_toml_comments_and_follows_imports_under_hostroot", func(t *testing.T) {
		e := fixture(t)
		hostRoot := t.TempDir()
		e.H.Cfg.HostRoot = hostRoot
		mainCfg := filepath.Join(hostRoot, "run", "k0s", "containerd.toml")
		testutil.WriteFile(t, mainCfg, strings.Join([]string{
			"version = 3",
			`# [plugins."io.containerd.grpc.v1.cri"]`,
			`imports = ["/etc/k0s/containerd.d/*.toml"]`,
		}, "\n"))
		dropIn := filepath.Join(hostRoot, "etc", "k0s", "containerd.d", "legacy.toml")
		testutil.WriteFile(t, dropIn, "[plugins.\"io.containerd.grpc.v1.cri\".registry.mirrors.\"docker.io\"]\n")
		e.H.Cfg.Ctr.ConfigPath = mainCfg
		e.H.Cfg.Seams.Ctr.ExecOut = func(context.Context, ...string) (string, error) { return "", nil }

		e.H.Check(wdeps.CheckCtrUpgradeReadiness).Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			JournalOnce: func() string {
				return "kubelet: falling back to cgroupfs driver\nsystemd: falling back to default target\n"
			},
			JournalOK: func() bool { return true },
		})
		// Drop-in has io.containerd.grpc.v1.cri + inline_registry.mirrors (=2); main version=3 & comment ignored.
		if got := promtest.ToFloat64(e.H.Deps.ContainerdDeprecationCount); got != 2 {
			t.Fatalf("ContainerdDeprecationCount=%v want 2 from imported drop-in", got)
		}
		if got := promtest.ToFloat64(e.H.Deps.RegistryMirrorFallbackTotal.WithLabelValues("unknown")); got != 0 {
			t.Fatalf("unrelated falling back journal lines incremented mirror fallback: %v", got)
		}
	})

	t.Run("explicit_missing_config_path_does_not_fallback_to_host_and_passes_custom_address", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Ctr.ConfigPath = filepath.Join(t.TempDir(), "does-not-exist.toml")
		e.H.Cfg.Seams.Ctr.Client = wdeps.NewCtrClient("/opt/custom/run/k0s/containerd.sock")
		var gotArgv []string
		e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, argv ...string) (string, error) {
			gotArgv = append([]string(nil), argv...)
			return "", nil
		}

		e.H.Check(wdeps.CheckCtrUpgradeReadiness).Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
		})
		if got := promtest.ToFloat64(e.H.Deps.ContainerdDeprecationCount); got != 0 {
			t.Fatalf("missing explicit ConfigPath fell back to host config: count=%v", got)
		}
		joined := strings.Join(gotArgv, " ")
		if !strings.Contains(joined, "--address /opt/custom/run/k0s/containerd.sock") {
			t.Fatalf("deprecations list missing --address for custom socket: %v", gotArgv)
		}
	})

	t.Run("default_empty_config_path_autodiscovers_k0s_containerd_toml_and_falls_back_to_etc_containerd", func(t *testing.T) {
		// Default ConfigPath must be "" so k0s paths are auto-discovered.
		cfg := wdeps.ConfigFromEnv(wdeps.EnvDeps{})
		if cfg.Ctr.ConfigPath != "" {
			t.Fatalf("default Ctr.ConfigPath = %q, want empty for k0s auto-discovery", cfg.Ctr.ConfigPath)
		}

		e := fixture(t)
		hostRoot := t.TempDir()
		e.H.Cfg.HostRoot = hostRoot
		e.H.Cfg.Ctr.ConfigPath = "" // default
		e.H.Cfg.Seams.Ctr.ExecOut = func(context.Context, ...string) (string, error) { return "", nil }
		testutil.WriteFile(t, filepath.Join(hostRoot, "run", "k0s", "containerd.toml"),
			"version = 2\n")

		e.H.Check(wdeps.CheckCtrUpgradeReadiness).Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
		})
		if got := promtest.ToFloat64(e.H.Deps.ContainerdDeprecationCount); got != 1 {
			t.Fatalf("auto-discovered k0s containerd.toml deprecation count = %v, want 1", got)
		}
	})
}
