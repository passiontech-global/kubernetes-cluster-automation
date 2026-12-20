package nethealth

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/systemd"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
)

// TestConfigFromEnvDefaults covers the no-env path: deps pass through
// and every knob falls back to its compiled/hostPath default.
func TestConfigFromEnvDefaults(t *testing.T) {
	wd := &watchdogconf.Config{}
	wdSrc := watchdogconf.NewReloader("/nonexistent/node-watchdog.conf", wd)
	sd := systemd.New(systemd.Config{HostRoot: "/host"})

	cfg := ConfigFromEnv(EnvDeps{
		WatchdogStateDir: "/wd/state",
		WatchdogLogFile:  "/wd/watchdog.log",
		HostRoot:         "/host",
		Watchdog:         wd,
		WatchdogSrc:      wdSrc,
		Systemd:          sd,
		HostPath: func(p string) string {
			if p == "/" {
				return p
			}
			return "/host" + p
		},
	})

	if cfg.WatchdogStateDir != "/wd/state" || cfg.WatchdogLogFile != "/wd/watchdog.log" ||
		cfg.HostRoot != "/host" || cfg.Watchdog != wd || cfg.WatchdogSrc != wdSrc ||
		cfg.Systemd != sd {
		t.Fatalf("deps not passed through: %+v", cfg)
	}
	// hostPath-joined defaults (NOT the "/host"-hardcoded package
	// defaults — those assume DaemonSet mode).
	if cfg.HostResolvConf != "/host/etc/resolv.conf" {
		t.Fatalf("HostResolvConf = %q", cfg.HostResolvConf)
	}
	if cfg.HostsFile != "/host/etc/hosts" {
		t.Fatalf("HostsFile = %q", cfg.HostsFile)
	}
	// Compiled defaults.
	if cfg.Interval != 2*time.Minute {
		t.Fatalf("Interval = %v", cfg.Interval)
	}
	if cfg.ConsecNeeded != 2 {
		t.Fatalf("ConsecNeeded = %d", cfg.ConsecNeeded)
	}
	if cfg.MinRestart != 30*time.Minute {
		t.Fatalf("MinRestart = %v", cfg.MinRestart)
	}
	if cfg.ProcNetUDP != "/proc/1/net/udp" || cfg.ProcNetUDP6 != "/proc/1/net/udp6" ||
		cfg.UptimeFile != "/proc/uptime" {
		t.Fatalf("proc defaults wrong: %+v", cfg)
	}
	// envIntList unset → nil → applyDefaults supplies the package set.
	if cfg.NebulaDirectTCPPorts != nil {
		t.Fatalf("NebulaDirectTCPPorts = %v, want nil", cfg.NebulaDirectTCPPorts)
	}
	if cfg.ciliumSocket != "/host/run/cilium/cilium.sock" {
		t.Fatalf("ciliumSocket = %q", cfg.ciliumSocket)
	}
	if cfg.sysClassNet != "/host/sys/class/net" {
		t.Fatalf("sysClassNet = %q", cfg.sysClassNet)
	}
	if cfg.orphanKubeProxyCleanupEnabled {
		t.Fatal("orphanKubeProxyCleanupEnabled defaulted true, want false (Q10)")
	}
	if cfg.orphanKubeProxyBackupDir != "/host/var/lib/node-watchdog/backups" {
		t.Fatalf("orphanKubeProxyBackupDir = %q", cfg.orphanKubeProxyBackupDir)
	}
	if cfg.ciliumRuntimeConfig != "/host/run/cilium/state/agent-runtime-config.json" {
		t.Fatalf("ciliumRuntimeConfig = %q", cfg.ciliumRuntimeConfig)
	}
	if cfg.NetlinkRouteGuard {
		t.Fatal("NetlinkRouteGuard defaulted true, want false (canary opt-in)")
	}
	if cfg.NetlinkConntrack {
		t.Fatal("NetlinkConntrack defaulted true, want false (canary opt-in)")
	}
}

// TestConfigFromEnvOverrides sets every knob and verifies env wins,
// including the comma-list parser's skip-non-numeric behaviour.
func TestConfigFromEnvOverrides(t *testing.T) {
	t.Setenv(envnames.EnvNethealthInterval, "90s")
	t.Setenv(envnames.EnvHostResolvConf, "/etc/resolv.conf")
	t.Setenv(envnames.EnvHostsFile, "/etc/hosts")
	t.Setenv(envnames.EnvProcNetUDP, "/p/udp")
	t.Setenv(envnames.EnvProcNetUDP6, "/p/udp6")
	t.Setenv(envnames.EnvUptimeFile, "/p/uptime")
	t.Setenv(envnames.EnvNethealthConsecNeeded, "5")
	t.Setenv(envnames.EnvNethealthMinRestart, "10m")
	t.Setenv(envnames.EnvNebulaDirectTCPPorts, "22, 6443 ,bogus,9443")
	t.Setenv(envnames.EnvCiliumSocket, "/custom/cilium.sock")
	t.Setenv(envnames.EnvSysClassNet, "/custom/sys/class/net")

	cfg := ConfigFromEnv(EnvDeps{HostRoot: "/"})

	if cfg.Interval != 90*time.Second {
		t.Fatalf("Interval = %v", cfg.Interval)
	}
	if cfg.HostResolvConf != "/etc/resolv.conf" || cfg.HostsFile != "/etc/hosts" {
		t.Fatalf("host file knobs = %q %q", cfg.HostResolvConf, cfg.HostsFile)
	}
	if cfg.ProcNetUDP != "/p/udp" || cfg.ProcNetUDP6 != "/p/udp6" ||
		cfg.UptimeFile != "/p/uptime" {
		t.Fatalf("proc knobs = %q %q %q",
			cfg.ProcNetUDP, cfg.ProcNetUDP6, cfg.UptimeFile)
	}
	if cfg.ConsecNeeded != 5 {
		t.Fatalf("ConsecNeeded = %d", cfg.ConsecNeeded)
	}
	if cfg.MinRestart != 10*time.Minute {
		t.Fatalf("MinRestart = %v", cfg.MinRestart)
	}
	if want := []int{22, 6443, 9443}; !slices.Equal(cfg.NebulaDirectTCPPorts, want) {
		t.Fatalf("NebulaDirectTCPPorts = %v, want %v",
			cfg.NebulaDirectTCPPorts, want)
	}
	if cfg.ciliumSocket != "/custom/cilium.sock" {
		t.Fatalf("ciliumSocket = %q", cfg.ciliumSocket)
	}
	if cfg.sysClassNet != "/custom/sys/class/net" {
		t.Fatalf("sysClassNet = %q", cfg.sysClassNet)
	}
}

// TestConfigFromEnvStandalonePaths exercises the identity hostPath
// (standalone host, hostRoot "/"): resolv.conf/hosts defaults must be
// the bare host paths, not the "/host"-prefixed package defaults.
func TestConfigFromEnvStandalonePaths(t *testing.T) {
	cfg := ConfigFromEnv(EnvDeps{HostRoot: "/"})
	if cfg.HostResolvConf != "/etc/resolv.conf" {
		t.Fatalf("HostResolvConf = %q", cfg.HostResolvConf)
	}
	if cfg.HostsFile != "/etc/hosts" {
		t.Fatalf("HostsFile = %q", cfg.HostsFile)
	}
	t.Setenv(envnames.EnvOrphanKubeProxyCleanup, "true")
	t.Setenv(envnames.EnvOrphanKubeProxyBackupDir, "/tmp/backups")
	t.Setenv(envnames.EnvCiliumRuntimeConfig, "/tmp/cilium.json")
	t.Setenv(envnames.EnvNetlinkRouteGuard, "true")
	t.Setenv(envnames.EnvNetlinkConntrack, "true")
	cfg2 := ConfigFromEnv(EnvDeps{HostRoot: "/"})
	if !cfg2.orphanKubeProxyCleanupEnabled || cfg2.orphanKubeProxyBackupDir != "/tmp/backups" || cfg2.ciliumRuntimeConfig != "/tmp/cilium.json" || !cfg2.NetlinkRouteGuard || !cfg2.NetlinkConntrack {
		t.Fatalf("env overrides failed: %+v", cfg2)
	}
}

func TestNetHealthResolveKubeLazyRecovery(t *testing.T) {
	cs := fake.NewSimpleClientset()
	var censusBuilt bool
	attempt := 0
	cfg := ConfigFromEnv(EnvDeps{
		KubeClientFn: func() (kubernetes.Interface, error) {
			attempt++
			if attempt == 1 {
				return nil, errors.New("boot timeout")
			}
			return cs, nil
		},
		CensusFn: func(got kubernetes.Interface) *kubeutil.ClusterCensus {
			censusBuilt = true
			return kubeutil.NewClusterCensus(got, nil)
		},
	})
	n := &NetHealth{cfg: cfg}
	n.resolveKube()
	if n.cfg.Client != nil || n.cfg.Census != nil || censusBuilt {
		t.Fatalf("expected nil Client/Census after boot error")
	}
	n.resolveKube()
	if n.cfg.Client != cs || n.cfg.Census == nil || !censusBuilt {
		t.Fatalf("expected lazy recovery of Client and Census on second attempt")
	}
}

func TestNetHealthDialersRouteThroughHostNetNSWhenContainerized(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Containerized (HostRoot="/host"): all 4 dial probes must enter PID 1 netns.
	var pids []int
	cfg := Config{}
	cfg.HostRoot = "/host"
	cfg.inNetNSFn = func(pid int, fn func() error) error {
		pids = append(pids, pid)
		return fn()
	}
	cfg.applyDefaults()

	ctx := context.Background()
	if err := cfg.tcpProbe(ctx, host, port, time.Second); err != nil {
		t.Fatalf("tcpProbe: %v", err)
	}
	if len(pids) != 1 || pids[0] != 1 {
		t.Fatalf("tcpProbe inNetNS pids = %v, want [1]", pids)
	}

	pids = nil
	_, _ = cfg.tcpProbeMarked(ctx, host, port, time.Second)
	if len(pids) != 1 || pids[0] != 1 {
		t.Fatalf("tcpProbeMarked inNetNS pids = %v, want [1]", pids)
	}

	pids = nil
	if err := cfg.probeHTTP(ctx, srv.URL, time.Second); err != nil {
		t.Fatalf("probeHTTP: %v", err)
	}
	if len(pids) != 1 || pids[0] != 1 {
		t.Fatalf("probeHTTP inNetNS pids = %v, want [1]", pids)
	}

	pids = nil
	dctx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	_, _ = cfg.dnsProbe(dctx, "127.0.0.1", "example.invalid")
	if len(pids) == 0 || pids[0] != 1 {
		t.Fatalf("dnsProbe inNetNS pids = %v, want at least [1]", pids)
	}

	// Standalone (HostRoot="/"): must dial directly without calling inNetNSFn.
	pids = nil
	standalone := Config{}
	standalone.HostRoot = "/"
	standalone.inNetNSFn = func(pid int, fn func() error) error {
		pids = append(pids, pid)
		return fn()
	}
	standalone.applyDefaults()
	if err := standalone.tcpProbe(ctx, host, port, time.Second); err != nil {
		t.Fatalf("standalone tcpProbe: %v", err)
	}
	if err := standalone.probeHTTP(ctx, srv.URL, time.Second); err != nil {
		t.Fatalf("standalone probeHTTP: %v", err)
	}
	if len(pids) != 0 {
		t.Fatalf("standalone mode unexpectedly called inNetNS: %v", pids)
	}
}
