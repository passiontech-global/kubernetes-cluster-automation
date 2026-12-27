package kubelet_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestKubeletShutdownInhibitMismatchDropInAndJournal(t *testing.T) {
	e := fixture(t)
	cfgDir := t.TempDir()
	kubeletCfg := filepath.Join(cfgDir, "kubelet-config.yaml")
	logindDir := filepath.Join(cfgDir, "systemd")
	wdepstest.WriteFile(t, kubeletCfg, "apiVersion: kubelet.config.k8s.io/v1beta1\nshutdownGracePeriod: 60s\n")
	wdepstest.WriteFile(t, filepath.Join(logindDir, "logind.conf"), "[Login]\n# default 5s\n")

	e.H.Cfg.Kubelet.KubeletConfigPath = kubeletCfg
	e.H.Cfg.Kubelet.LogindConfDir = logindDir
	inhibitOut := "kubelet 1234 root shutdown Graceful node shutdown delay\n"
	e.H.Cfg.Seams.Host.HostExecFn = func(_ context.Context, _ time.Duration, _ string, _ ...string) (string, error) {
		return inhibitOut, nil
	}

	chk := e.H.Check(wdeps.CheckKubeletShutdownInhibit)
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}

	// Default 5s < 60s -> mismatch=1 + Warning Event.
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.KubeletShutdownInhibitMismatch); got != 1 {
		t.Fatalf("KubeletShutdownInhibitMismatch=%v want 1", got)
	}
	evs, err := e.CS.EventsV1().Events(e.H.Cfg.Host.EventNamespace).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "KubeletShutdownInhibitMismatch" {
		t.Fatalf("events=%+v want KubeletShutdownInhibitMismatch", evs.Items)
	}

	// Drop-in raises InhibitDelayMaxSec to 90s -> mismatch clears to 0.
	wdepstest.WriteFile(t, filepath.Join(logindDir, "logind.conf.d", "99-k8s.conf"), "[Login]\nInhibitDelayMaxSec=1min 30s\n")
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.KubeletShutdownInhibitMismatch); got != 0 {
		t.Fatalf("KubeletShutdownInhibitMismatch=%v want 0 after drop-in override", got)
	}

	// After 15m HeavyCadence, missing kubelet in systemd-inhibit --list -> mismatch=1.
	inhibitOut = "unattended-upgr 999 root shutdown Upgrade in progress\n"
	e.Now = e.Now.Add(16 * time.Minute)
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.KubeletShutdownInhibitMismatch); got != 1 {
		t.Fatalf("KubeletShutdownInhibitMismatch=%v want 1 when kubelet inhibitor missing", got)
	}

	// Even with no kubelet config file, journald error flags mismatch=1.
	if err := os.Remove(kubeletCfg); err != nil {
		t.Fatal(err)
	}
	ce.JournalOnce = func() string { return "E1227 kubelet: Failed to start node shutdown manager: permission denied" }
	ce.JournalOK = func() bool { return true }
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.KubeletShutdownInhibitMismatch); got != 1 {
		t.Fatalf("KubeletShutdownInhibitMismatch=%v want 1 on journal shutdown manager error", got)
	}
}

func TestKubeletShutdownInhibitAutoDiscoversRunK0sAndCmdlineConfig(t *testing.T) {
	e := fixture(t)
	hostRoot := t.TempDir()
	e.H.Cfg.HostRoot = hostRoot
	e.H.Cfg.Kubelet.KubeletConfigPath = "" // auto-discover
	logindDir := filepath.Join(hostRoot, "etc", "systemd")
	wdepstest.WriteFile(t, filepath.Join(logindDir, "logind.conf"), "[Login]\nInhibitDelayMaxSec=5s\n")
	e.H.Cfg.Kubelet.LogindConfDir = logindDir
	e.H.Cfg.Seams.Host.HostExecFn = func(_ context.Context, _ time.Duration, _ string, _ ...string) (string, error) {
		return "kubelet 1234 root shutdown Graceful node shutdown delay\n", nil
	}

	// Config lives at /run/k0s/kubelet-config.yaml (not /var/lib/k0s/kubelet-config.yaml).
	wdepstest.WriteFile(t, filepath.Join(hostRoot, "run", "k0s", "kubelet-config.yaml"),
		"apiVersion: kubelet.config.k8s.io/v1beta1\nshutdownGracePeriod: 45s\n")

	chk := e.H.Check(wdeps.CheckKubeletShutdownInhibit)
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	if got := promtest.ToFloat64(e.H.Deps.KubeletShutdownInhibitMismatch); got != 1 {
		t.Fatalf("auto-discovery missed /run/k0s/kubelet-config.yaml: mismatch=%v want 1", got)
	}

	// Kubelet --config=/etc/kubernetes/custom-kubelet.yaml takes precedence over /run/k0s/kubelet-config.yaml.
	wdepstest.WriteFile(t, filepath.Join(hostRoot, "etc", "kubernetes", "custom-kubelet.yaml"),
		"apiVersion: kubelet.config.k8s.io/v1beta1\nshutdownGracePeriod: 3s\n")
	e.MkProc(t, 909, "S", "", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "909", "stat"),
		"909 (kubelet) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "909", "cmdline"),
		"/usr/bin/kubelet\x00--config=/etc/kubernetes/custom-kubelet.yaml\x00")
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true, PidsOnce: wdepstest.PidsOf(909)})
	if got := promtest.ToFloat64(e.H.Deps.KubeletShutdownInhibitMismatch); got != 0 {
		t.Fatalf("cmdline --config= did not take precedence: mismatch=%v want 0", got)
	}
}
