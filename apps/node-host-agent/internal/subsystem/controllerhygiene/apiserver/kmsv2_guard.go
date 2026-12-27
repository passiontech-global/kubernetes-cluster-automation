// kmsv2_guard.go — K10 KMSv2 encryption plugin unhealthy/hung socket guard.
//
// Discovers KMSv2 unix sockets (<K0sRunDir>/kms.sock plus any sockets declared
// in kube-apiserver's --encryption-provider-config or <HostRoot>/etc/k0s/k0s.yaml),
// probes each socket with a bounded non-blocking HTTP/2 preface check, and
// probes /healthz/kms-provider-* over the local apiserver mTLS client with
// bounded response reads. Auto-skips cleanly when KMSv2 is not configured.
// Enters StateKMSv2Unhealthy and gates k0scontroller restarts through
// RestartWithGates (honoring Sig13.Mode, quorum, maintenance hold, cooldown,
// and SPOF streak doubling).
package apiserver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	maxKMSConfigBytes            = 1 << 20
	kmsHealthzMaxRead            = 64 << 10
	kmsHealthzTimeout            = 2 * time.Second
	kmsMaxProvidersProbe         = 16
	kmsLatchStreakNeeded         = 2
	kmsRestartBaseStreak         = 2
	kmsUnconfiguredProbeInterval = 30 * time.Minute
)

// KMSv2Check is the KMSv2 encryption plugin health & socket guard.
type KMSv2Check struct {
	d                     *cdeps.Deps
	badCycles             int
	unconfiguredCheckedAt time.Time
}

// Name returns the check label / log context.
func (c *KMSv2Check) Name() string { return cdeps.CheckKMSv2 }

// Run executes one KMSv2 guard cycle.
func (c *KMSv2Check) Run(ctx context.Context) {
	sockets, providerCount, kmsConfigured, cfgErr := c.discoverKMSv2()
	var reasons []string
	if cfgErr != "" {
		reasons = append(reasons, cfgErr)
	}

	probeCount := providerCount
	if probeCount <= 0 {
		probeCount = 1
	}
	if probeCount > kmsMaxProvidersProbe {
		probeCount = kmsMaxProvidersProbe
	}

	var (
		healthzConfigured bool
		hzReasons         []string
	)
	now := c.d.Cfg.Clock.Now()
	if kmsConfigured || c.unconfiguredCheckedAt.IsZero() || now.Sub(c.unconfiguredCheckedAt) >= kmsUnconfiguredProbeInterval {
		var probed bool
		healthzConfigured, hzReasons, probed = c.probeHealthzProviders(ctx, probeCount, kmsConfigured)
		if !kmsConfigured && probed && !healthzConfigured && len(hzReasons) == 0 {
			c.unconfiguredCheckedAt = now
		} else if kmsConfigured || healthzConfigured || len(hzReasons) > 0 {
			c.unconfiguredCheckedAt = time.Time{}
		}
	}
	reasons = append(reasons, hzReasons...)

	if !kmsConfigured && !healthzConfigured && len(reasons) == 0 {
		c.badCycles = 0
		c.d.StateExit(cdeps.StateKMSv2Unhealthy)
		c.d.Cycles.WithLabelValues(cdeps.CheckKMSv2, "ok").Inc()
		return
	}

	socketFailed := false
	if c.d.Cfg.KMSProbeFn != nil {
		for _, sock := range sockets {
			if err := c.d.Cfg.KMSProbeFn(ctx, sock); err != nil {
				socketFailed = true
				reasons = append(reasons, fmt.Sprintf("socket %s: %v", sock, err))
			}
		}
	}

	if len(reasons) == 0 {
		c.badCycles = 0
		c.d.StateExit(cdeps.StateKMSv2Unhealthy)
		c.d.Cycles.WithLabelValues(cdeps.CheckKMSv2, "ok").Inc()
		return
	}

	c.badCycles++
	reason := strings.Join(reasons, "; ")
	if c.badCycles < kmsLatchStreakNeeded {
		c.d.Cycles.WithLabelValues(cdeps.CheckKMSv2, "suspect").Inc()
		return
	}

	c.d.State.Enter(cdeps.StateKMSv2Unhealthy, reason)
	c.d.State.SuspectLog(cdeps.StateKMSv2Unhealthy,
		"suspect: kmsv2-unhealthy "+reason, c.d.Cfg.SuspectLogCadence)

	// When the external KMS Unix socket itself is dead on a single-controller
	// (SPOF) node, restarting kube-apiserver cannot fix the external KMS daemon
	// and would take down the sole apiserver — stay observe-only (latched).
	if socketFailed && c.d.SingleController() {
		c.d.State.SuspectLog(cdeps.StateKMSv2Unhealthy+"-spof-sock",
			"suspect: kmsv2 external socket dead on SPOF controller — refusing k0scontroller restart (cannot heal external KMS plugin)",
			c.d.Cfg.SuspectLogCadence)
		c.d.Cycles.WithLabelValues(cdeps.CheckKMSv2, "spof_external_kms_dead").Inc()
		return
	}

	if c.badCycles < c.d.StreakCycles(kmsRestartBaseStreak) {
		c.d.Cycles.WithLabelValues(cdeps.CheckKMSv2, "suspect").Inc()
		return
	}

	outcome, _ := c.d.RestartWithGates(ctx, cdeps.RestartGateSpec{
		Check:         cdeps.CheckKMSv2,
		State:         cdeps.StateKMSv2Unhealthy,
		Budget:        cdeps.FileRateRestart,
		Cooldown:      c.d.Cfg.Sig13.MinRestart,
		NeedQuorum:    true,
		HoldPrefix:    "kmsv2-unhealthy " + reason,
		Unit:          c.d.Cfg.RestartUnit,
		Mode:          c.d.Cfg.Sig13.Mode,
		ActionLine:    "ACTION: restarting k0scontroller - kmsv2-unhealthy " + reason,
		DryRunLine:    "DRY-RUN: would restart k0scontroller - kmsv2-unhealthy " + reason,
		ActionLabel:   "restart_controller",
		DryRunLabel:   "dryrun_restart",
		BeforeRestart: func() { c.badCycles = 0 },
	})
	c.d.Cycles.WithLabelValues(cdeps.CheckKMSv2, outcome).Inc()
}

func (c *KMSv2Check) hostPath(p string) (string, error) {
	return procfs.JoinResolveConfinedHostPath(c.d.Cfg.HostRoot, p)
}

func readHostConfigBounded(path string, maxBytes int64) ([]byte, error) {
	return procfs.ReadRegularBounded(path, maxBytes)
}

func (c *KMSv2Check) discoverKMSv2() (sockets []string, providerCount int, configured bool, cfgErr string) {
	seenSock := map[string]bool{}
	addSock := func(p string) {
		p = filepath.Clean(p)
		if p == "" || p == "." || seenSock[p] {
			return
		}
		seenSock[p] = true
		sockets = append(sockets, p)
	}

	if c.d.Cfg.K0sRunDir != "" {
		defSock := filepath.Join(c.d.Cfg.K0sRunDir, "kms.sock")
		if _, err := os.Stat(defSock); err == nil {
			addSock(defSock)
			configured = true
		}
	}

	encCfgPath := c.findEncryptionConfigFromProc()
	if encCfgPath == "" {
		var k0sErr error
		encCfgPath, k0sErr = c.findEncryptionConfigFromK0sYAML()
		if k0sErr != nil {
			return sockets, providerCount, true, k0sErr.Error()
		}
	}
	if encCfgPath == "" {
		return sockets, providerCount, configured, ""
	}

	resolved, err := c.hostPath(encCfgPath)
	if err != nil {
		return sockets, providerCount, true, fmt.Sprintf("invalid encryption config path %q: %v", encCfgPath, err)
	}
	raw, err := readHostConfigBounded(resolved, maxKMSConfigBytes)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return sockets, providerCount, true, fmt.Sprintf("read encryption config %s: %v", resolved, err)
		}
		return sockets, providerCount, configured, ""
	}

	var encCfg struct {
		Resources []struct {
			Providers []struct {
				KMS *struct {
					Name     string `json:"name"`
					Endpoint string `json:"endpoint"`
				} `json:"kms"`
			} `json:"providers"`
		} `json:"resources"`
	}
	if err := yaml.Unmarshal(raw, &encCfg); err != nil {
		return sockets, providerCount, true, fmt.Sprintf("parse encryption config %s: %v", resolved, err)
	}
	var endpointErrs []string
	for _, res := range encCfg.Resources {
		for _, prov := range res.Providers {
			if prov.KMS == nil {
				continue
			}
			configured = true
			providerCount++
			if sock, ok := strings.CutPrefix(prov.KMS.Endpoint, "unix://"); ok && sock != "" {
				resolvedSock, err := c.hostPath(sock)
				if err != nil {
					endpointErrs = append(endpointErrs, fmt.Sprintf("invalid kms endpoint %q: %v", prov.KMS.Endpoint, err))
					continue
				}
				addSock(resolvedSock)
			}
		}
	}
	if len(endpointErrs) > 0 {
		return sockets, providerCount, configured, strings.Join(endpointErrs, "; ")
	}
	return sockets, providerCount, configured, ""
}

func findAPIServerCmdline(d *cdeps.Deps) ([]string, bool) {
	return d.FindAPIServerCmdline()
}

func (c *KMSv2Check) findEncryptionConfigFromProc() string {
	argv, ok := findAPIServerCmdline(c.d)
	if !ok {
		return ""
	}
	for i, a := range argv {
		if v, ok := strings.CutPrefix(a, "--encryption-provider-config="); ok && v != "" {
			return v
		}
		if a == "--encryption-provider-config" && i+1 < len(argv) && argv[i+1] != "" {
			return argv[i+1]
		}
	}
	return ""
}

func (c *KMSv2Check) findEncryptionConfigFromK0sYAML() (string, error) {
	var (
		k0sPath string
		err     error
	)
	hr := filepath.Clean(c.d.Cfg.HostRoot)
	// Respect an explicit K0sConfigFile override even when HostRoot != "",
	// while treating the applyDefaults() "/host/etc/k0s/k0s.yaml" fallback
	// as the default /etc/k0s/k0s.yaml when HostRoot points elsewhere.
	cfgFile := c.d.Cfg.K0sConfigFile
	if cfgFile != "" && !(cfgFile == "/host/etc/k0s/k0s.yaml" && c.d.Cfg.HostRoot != "" && hr != "/host") {
		k0sPath, err = c.hostPath(cfgFile)
	} else {
		k0sPath, err = c.hostPath("/etc/k0s/k0s.yaml")
	}
	if err != nil {
		return "", fmt.Errorf("resolve k0s config path: %w", err)
	}
	raw, err := readHostConfigBounded(k0sPath, maxKMSConfigBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read k0s config %s: %w", k0sPath, err)
	}
	var cfg struct {
		Spec struct {
			API struct {
				ExtraArgs map[string]string `json:"extraArgs"`
			} `json:"api"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return "", fmt.Errorf("parse k0s config %s: %w", k0sPath, err)
	}
	return cfg.Spec.API.ExtraArgs["encryption-provider-config"], nil
}

func (c *KMSv2Check) probeHealthzProviders(ctx context.Context, count int, kmsConfigured bool) (configured bool, reasons []string, probed bool) {
	client := c.d.EnsureClient()
	if client == nil {
		return false, nil, false
	}
	ep := c.d.Cfg.Hub.SelfAPI
	if ep == "" {
		ep = c.d.Cfg.Hub.SelfEndpoint
	}
	ep = strings.TrimPrefix(ep, "https://")
	ep = strings.TrimPrefix(ep, "http://")
	ep = strings.TrimSuffix(ep, "/")
	if ep == "" {
		return false, nil, false
	}

	timeout := kmsHealthzTimeout
	if c.d.Cfg.QueryTimeout > 0 && c.d.Cfg.QueryTimeout < timeout {
		timeout = c.d.Cfg.QueryTimeout
	}

	for i := range count {
		u := fmt.Sprintf("https://%s/healthz/kms-provider-%d", ep, i)
		qctx, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(qctx, http.MethodGet, u, nil)
		if err != nil {
			cancel()
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			if kmsConfigured {
				reasons = append(reasons, fmt.Sprintf("/healthz/kms-provider-%d: %v", i, err))
			}
			continue
		}
		probed = true
		var body []byte
		if !kmsConfigured && resp.StatusCode == http.StatusInternalServerError {
			body, _ = io.ReadAll(io.LimitReader(resp.Body, kmsHealthzMaxRead))
		}
		httpx.DrainAndClose(resp.Body, kmsHealthzMaxRead)
		_ = resp.Body.Close()
		cancel()

		if resp.StatusCode == http.StatusNotFound {
			continue
		}
		if resp.StatusCode/100 == 2 {
			configured = true
			continue
		}
		if kmsConfigured {
			configured = true
			reasons = append(reasons, fmt.Sprintf("/healthz/kms-provider-%d HTTP %d", i, resp.StatusCode))
			continue
		}
		// When !kmsConfigured, only treat HTTP 500 whose bounded body
		// explicitly names kms-provider- as evidence KMSv2 is configured;
		// ignore 401/403/429/503/504 or generic 500s.
		if resp.StatusCode == http.StatusInternalServerError &&
			bytes.Contains(body, []byte("kms-provider-")) {
			configured = true
			reasons = append(reasons, fmt.Sprintf("/healthz/kms-provider-%d HTTP %d", i, resp.StatusCode))
		}
	}
	return configured, reasons, probed
}
