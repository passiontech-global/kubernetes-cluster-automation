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
}
