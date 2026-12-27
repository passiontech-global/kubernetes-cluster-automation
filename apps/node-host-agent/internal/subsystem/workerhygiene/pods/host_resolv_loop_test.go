package pods_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestHostResolvLoopCorrelation(t *testing.T) {
	e := fixture(t)
	wdepstest.WriteFile(t, e.ResolvConf, "nameserver 127.0.0.53\n")
	cfgPath := filepath.Join(t.TempDir(), "kubelet-config.yaml")
	wdepstest.WriteFile(t, cfgPath, "apiVersion: kubelet.config.k8s.io/v1beta1\n")
	e.H.Cfg.Kubelet.KubeletConfigPath = cfgPath

	chk := e.H.Check(wdeps.CheckHostResolvLoop)
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}

	// Host has 127.0.0.53 and kubelet resolvConf is unset -> risk=1 + Warning Event.
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.HostResolvLoopRisk); got != 1 {
		t.Fatalf("HostResolvLoopRisk=%v want 1", got)
	}
	evs, err := e.CS.EventsV1().Events(e.H.Cfg.Host.EventNamespace).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "CoreDNSLoopRiskHostResolvStub" {
		t.Fatalf("events=%+v want CoreDNSLoopRiskHostResolvStub", evs.Items)
	}

	// Setting resolvConf in kubelet config YAML clears risk to 0.
	wdepstest.WriteFile(t, cfgPath, "apiVersion: kubelet.config.k8s.io/v1beta1\nresolvConf: /run/systemd/resolve/resolv.conf\n")
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.HostResolvLoopRisk); got != 0 {
		t.Fatalf("HostResolvLoopRisk=%v want 0 with kubelet config resolvConf", got)
	}

	// Removing kubelet config YAML but passing --resolv-conf via kubelet cmdline also clears risk to 0.
	if err := os.Remove(cfgPath); err != nil {
		t.Fatal(err)
	}
	e.MkProc(t, 777, "S", "", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "777", "stat"),
		"777 (kubelet) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "777", "cmdline"),
		"/usr/bin/kubelet\x00--resolv-conf=/run/systemd/resolve/resolv.conf\x00")
	ce.PidsOnce = wdepstest.PidsOf(777)
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.HostResolvLoopRisk); got != 0 {
		t.Fatalf("HostResolvLoopRisk=%v want 0 with kubelet --resolv-conf cmdline", got)
	}

	// Non-stub host resolv.conf without kubelet resolvConf -> risk=0.
	wdepstest.WriteFile(t, e.ResolvConf, "nameserver 1.1.1.1\n")
	ce.PidsOnce = wdepstest.PidsOf()
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.HostResolvLoopRisk); got != 0 {
		t.Fatalf("HostResolvLoopRisk=%v want 0 without 127.0.0.53", got)
	}
}

func TestHostResolvLoopCLIOverridesYAMLAndAutoDiscoversRunK0s(t *testing.T) {
	// Default KubeletConfigPath must be "" to allow auto-discovery.
	if cfg := wdeps.ConfigFromEnv(wdeps.EnvDeps{}); cfg.Kubelet.KubeletConfigPath != "" {
		t.Fatalf("default KubeletConfigPath = %q, want empty", cfg.Kubelet.KubeletConfigPath)
	}

	e := fixture(t)
	hostRoot := t.TempDir()
	e.H.Cfg.HostRoot = hostRoot
	e.H.Cfg.Kubelet.KubeletConfigPath = "" // auto-discover
	wdepstest.WriteFile(t, e.ResolvConf, "nameserver 127.0.0.53\n")
	// /run/k0s/kubelet-config.yaml sets resolvConf=/etc/resolv.conf (bad),
	// but kubelet CLI passes --resolv-conf=/run/systemd/resolve/resolv.conf (good, overrides YAML!).
	wdepstest.WriteFile(t, filepath.Join(hostRoot, "run", "k0s", "kubelet-config.yaml"),
		"apiVersion: kubelet.config.k8s.io/v1beta1\nresolvConf: /etc/resolv.conf\n")
	e.MkProc(t, 888, "S", "", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "888", "stat"),
		"888 (kubelet) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "888", "cmdline"),
		"/usr/bin/kubelet\x00--resolv-conf=/run/systemd/resolve/resolv.conf\x00")

	chk := e.H.Check(wdeps.CheckHostResolvLoop)
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, PidsOnce: wdepstest.PidsOf(888)}
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.HostResolvLoopRisk); got != 0 {
		t.Fatalf("CLI --resolv-conf did not override YAML resolvConf: risk=%v want 0", got)
	}

	// Without CLI --resolv-conf, auto-discovery finds /run/k0s/kubelet-config.yaml.
	wdepstest.WriteFile(t, filepath.Join(hostRoot, "run", "k0s", "kubelet-config.yaml"),
		"apiVersion: kubelet.config.k8s.io/v1beta1\nresolvConf: /run/systemd/resolve/resolv.conf\n")
	ce.PidsOnce = wdepstest.PidsOf()
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.HostResolvLoopRisk); got != 0 {
		t.Fatalf("auto-discovered /run/k0s/kubelet-config.yaml failed: risk=%v want 0", got)
	}
}
