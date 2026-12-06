package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/apiprober"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/apiserver"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
)

type sharedMockHAProxy struct {
	sockPath string
	ln       net.Listener
	mu       sync.Mutex
	cmds     []string
	servers  []struct {
		backend string
		name    string
		addr    string
	}
	disabled map[string]bool
}

func newSharedMockHAProxy(t *testing.T, ctl1Addr, ctl2Addr string) *sharedMockHAProxy {
	t.Helper()
	sockBase := t.TempDir()
	if st, err := os.Stat("/tmp"); err == nil && st.IsDir() {
		d, err := os.MkdirTemp("/tmp", "s1-int-")
		if err == nil {
			sockBase = d
			t.Cleanup(func() { _ = os.RemoveAll(d) })
		}
	}
	m := &sharedMockHAProxy{
		sockPath: filepath.Join(sockBase, "haproxy.sock"),
		disabled: map[string]bool{},
		servers: []struct {
			backend string
			name    string
			addr    string
		}{
			{"api_local_back", "ctl-01", ctl1Addr},
			{"api_local_back", "ctl-02", ctl2Addr},
			{"konnectivity_local_back", "ctl-01", ""},
			{"konnectivity_local_back", "ctl-02", ""},
			{"k0sjoin_local_back", "ctl-01", ""},
			{"k0sjoin_local_back", "ctl-02", ""},
		},
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", m.sockPath)
	if err != nil {
		t.Fatal(err)
	}
	m.ln = ln
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go m.serve(c)
		}
	}()
	return m
}

func (m *sharedMockHAProxy) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return
	}
	cmd := strings.TrimSpace(string(buf[:n]))
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cmds = append(m.cmds, cmd)
	if strings.HasPrefix(cmd, "show stat") {
		var b strings.Builder
		b.WriteString("# pxname,svname,status,addr\n")
		for _, s := range m.servers {
			st := "UP"
			if m.disabled[s.backend+"/"+s.name] {
				st = "MAINT"
			}
			fmt.Fprintf(&b, "%s,%s,%s,%s\n", s.backend, s.name, st, s.addr)
		}
		_, _ = io.WriteString(c, b.String())
		return
	}
	parts := strings.Fields(cmd)
	if len(parts) == 3 && parts[1] == "server" {
		key := parts[2]
		has := false
		for _, s := range m.servers {
			if s.backend+"/"+s.name == key {
				has = true
				break
			}
		}
		if !has {
			_, _ = io.WriteString(c, "No such server\n")
			return
		}
		switch parts[0] {
		case "disable":
			m.disabled[key] = true
		case "enable":
			delete(m.disabled, key)
		}
	} else if len(parts) == 5 && parts[0] == "set" && parts[1] == "server" && parts[3] == "state" {
		switch parts[4] {
		case "ready":
			delete(m.disabled, parts[2])
		case "maint":
			m.disabled[parts[2]] = true
		}
	}
}

func (m *sharedMockHAProxy) isDisabled(be, srv string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.disabled[be+"/"+srv]
}

func (m *sharedMockHAProxy) commands() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.cmds...)
}

func drainedGaugeOwners(t *testing.T, reg *prometheus.Registry, backend, server string) []string {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather registry: %v", err)
	}
	var owners []string
	for _, mf := range mfs {
		if mf.GetName() != "node_host_agent_haproxy_backend_drained" {
			continue
		}
		for _, metric := range mf.GetMetric() {
			var be, srv, owner string
			for _, lp := range metric.GetLabel() {
				switch lp.GetName() {
				case "backend":
					be = lp.GetValue()
				case "server":
					srv = lp.GetValue()
				case "owner":
					owner = lp.GetValue()
				}
			}
			if be == backend && srv == server && metric.GetGauge().GetValue() == 1 {
				owners = append(owners, owner)
			}
		}
	}
	slices.Sort(owners)
	return owners
}

func TestSharedSocketCCMLeaseLossAndAPIProberArbitration(t *testing.T) {
	dir := t.TempDir()
	ledger := hoststate.SharedHAProxyDrainLedger(dir)
	reg := prometheus.NewRegistry()

	var live1, cache1, live2, cache2 atomic.Int64
	live1.Store(100)
	cache1.Store(100)
	live2.Store(100)
	cache2.Store(100)
	mkStub := func(live, cache *atomic.Int64) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			val := live.Load()
			if r.URL.Query().Get("resourceVersion") == "0" {
				val = cache.Load()
			}
			_, _ = fmt.Fprintf(w, `{"metadata":{"resourceVersion":"%d"}}`, val)
		}))
	}
	s1 := mkStub(&live1, &cache1)
	defer s1.Close()
	s2 := mkStub(&live2, &cache2)
	defer s2.Close()

	ha := newSharedMockHAProxy(t, strings.TrimPrefix(s1.URL, "https://"), strings.TrimPrefix(s2.URL, "https://"))

	// Build controllerhygiene with CCMLeaseLossCheck configured on the shared socket and ledger.
	chFix := cdepstest.New(t)
	chFix.Cfg.WatchdogStateDir = dir
	chFix.Cfg.Hub.PeerAPI = "https://10.0.0.2:6443"
	chFix.Cfg.CCMLeaseLoss = cdeps.CCMLeaseLossConfig{
		Enabled:           true,
		Window:            30 * time.Minute,
		MaxFailures:       2,
		Mode:              "enforce",
		RecoverCycles:     2,
		SocketPath:        ha.sockPath,
		BackendName:       "api_local_back",
		CompanionBackends: []string{"konnectivity_local_back", "k0sjoin_local_back"},
		ServerName:        "ctl-01",
		DrainLedger:       ledger,
		Servers: []watchdogconf.APIBackend{
			{Name: "ctl-01", Addr: strings.TrimPrefix(s1.URL, "https://")},
			{Name: "ctl-02", Addr: strings.TrimPrefix(s2.URL, "https://")},
		},
	}
	ch, err := controllerhygiene.New(chFix.Cfg, reg)
	if err != nil {
		t.Fatalf("controllerhygiene.New: %v", err)
	}
	chFix.Bind(ch.Deps)
	ccm := cdepstest.Check[*apiserver.CCMLeaseLossCheck](ch, cdeps.CheckCCMLeaseLoss)

	// Build apiprober sharing the exact same socket, ledger, and Prometheus registry.
	ap, err := apiprober.New(apiprober.Config{
		SocketPath:        ha.sockPath,
		BackendName:       "api_local_back",
		CompanionBackends: []string{"konnectivity_local_back", "k0sjoin_local_back"},
		WatchdogStateDir:  dir,
		DrainLedger:       ledger,
		Mode:              apiprober.ModeEnforce,
		FailCycles:        2,
		FrozenCycles:      2,
		RecoverCycles:     2,
		GapMin:            10,
		HTTPClient:        s1.Client(),
		InsecureTLS:       true,
		TokenFile:         "",
		GuardSrc:          apiprober.NewGuardReloader(t.TempDir()+"/absent.conf", apiprober.GuardDefaults{}),
	}, reg)
	if err != nil {
		t.Fatalf("apiprober.New: %v", err)
	}

	// (a) ccm_lease_loss detects lease failures and drains ctl-01 -> sets MAINT & ledger owner.
	chFix.Journal = strings.Join([]string{
		"cloud-controller-manager Failed to renew lease kube-system/k0s-ctrl: timed out",
		"cloud-controller-manager Failed to renew lease kube-system/k0s-ctrl: timed out",
	}, "\n")
	ccm.Run(context.Background())

	if !ha.isDisabled("api_local_back", "ctl-01") {
		t.Fatal("expected ccm_lease_loss to drain ctl-01 into MAINT")
	}
	if got := drainedGaugeOwners(t, reg, "api_local_back", "ctl-01"); !slices.Equal(got, []string{hoststate.HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("gauge owners after ccm drain=%v want [ccm_lease_loss]", got)
	}
	if got := drainedGaugeOwners(t, reg, "konnectivity_local_back", "ctl-01"); !slices.Equal(got, []string{hoststate.HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("companion gauge owners=%v want [ccm_lease_loss]", got)
	}

	// apiprober runs multiple healthy cycles on ctl-01 -> sees ctl-01 healthy & MAINT,
	// MUST NOT re-enable ctl-01 while ccm_lease_loss holds ownership.
	for range 4 {
		live1.Add(1)
		cache1.Store(live1.Load())
		live2.Add(1)
		cache2.Store(live2.Load())
		ap.Cycle(context.Background())
	}
	if !ha.isDisabled("api_local_back", "ctl-01") {
		t.Fatal("apiprober prematurely re-enabled ctl-01 while ccm_lease_loss still owned drain")
	}
	for _, cmd := range ha.commands() {
		if strings.HasPrefix(cmd, "enable server ") {
			t.Fatalf("unexpected enable command while ccm_lease_loss holds lock: %q", cmd)
		}
	}

	// (b) ccm_lease_loss exits ownership (simulate ccm releasing ownership without direct socket enable,
	// e.g. cross-restart/external owner release -> owners == 0) -> apiprober cleanly re-enables it!
	if _, _, err := ledger.ExitFrom("api_local_back", "ctl-01", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ledger.ExitFrom("konnectivity_local_back", "ctl-01", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ledger.ExitFrom("k0sjoin_local_back", "ctl-01", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
		t.Fatal(err)
	}
	ch.State.ClearFile(cdeps.FileCCMLeaseDrained)
	if got := drainedGaugeOwners(t, reg, "api_local_back", "ctl-01"); len(got) != 0 {
		t.Fatalf("expected 0 gauge owners after release, got %v", got)
	}

	live1.Add(1)
	cache1.Store(live1.Load())
	live2.Add(1)
	cache2.Store(live2.Load())
	ap.Cycle(context.Background())

	if ha.isDisabled("api_local_back", "ctl-01") {
		t.Fatalf("expected apiprober to re-enable ctl-01 once owners == 0, cmds=%v", ha.commands())
	}
	if ha.isDisabled("konnectivity_local_back", "ctl-01") {
		t.Fatalf("expected apiprober to re-enable companion ctl-01 once owners == 0, cmds=%v", ha.commands())
	}

	// (c) Symmetric dual-owner drain: both ccm_lease_loss AND apiprober wedge ctl-01
	// simultaneously; ccm_lease_loss recovering alone does NOT re-enable ctl-01 until
	// apiprober ALSO clears its ownership, and the gauge accurately reflects every owner.
	live1.Store(300)
	cache1.Store(100) // rv gap = 200 > GapMin(10)
	for range 3 {
		live2.Add(1)
		cache2.Store(live2.Load())
		ap.Cycle(context.Background())
	}
	if !ha.isDisabled("api_local_back", "ctl-01") {
		t.Fatal("expected apiprober to drain stale ctl-01")
	}
	chFix.Now = chFix.Now.Add(time.Minute)
	chFix.Journal = "cloud-controller-manager Failed to renew lease kube-system/k0s-ctrl: timed out\n" +
		"cloud-controller-manager Failed to renew lease kube-system/k0s-ctrl: timed out\n"
	ccm.Run(context.Background())

	if got := drainedGaugeOwners(t, reg, "api_local_back", "ctl-01"); !slices.Equal(got, []string{hoststate.HAProxyOwnerAPIProber, hoststate.HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("dual owners=%v want [apiprober ccm_lease_loss]", got)
	}

	// ccm_lease_loss recovers first over RecoverCycles: removes ccm_lease_loss ONLY, leaves MAINT!
	chFix.Journal = "2026-12-06T00:02:00Z ctl-01 k0s: normal operation\n"
	for range 2 {
		chFix.Now = chFix.Now.Add(35 * time.Minute)
		ccm.Run(context.Background())
	}
	if !ha.isDisabled("api_local_back", "ctl-01") {
		t.Fatal("ctl-01 was re-enabled despite apiprober still holding drain ownership")
	}
	if got := drainedGaugeOwners(t, reg, "api_local_back", "ctl-01"); !slices.Equal(got, []string{hoststate.HAProxyOwnerAPIProber}) {
		t.Fatalf("owners after ccm recovery=%v want [apiprober]", got)
	}

	// Now apiprober recovers -> owners == 0 -> re-enables ctl-01 & clears gauge.
	live1.Add(1)
	cache1.Store(live1.Load())
	live2.Add(1)
	cache2.Store(live2.Load())
	ap.Cycle(context.Background())
	ap.Cycle(context.Background())
	if ha.isDisabled("api_local_back", "ctl-01") {
		t.Fatalf("expected ctl-01 enabled after both owners released, cmds=%v", ha.commands())
	}
	if got := drainedGaugeOwners(t, reg, "api_local_back", "ctl-01"); len(got) != 0 {
		t.Fatalf("expected 0 gauge owners after full recovery, got %v", got)
	}
}

func TestHostCtxSharesDrainLedgerAcrossFirstBootNonExistentStateDir(t *testing.T) {
	missingStateDir := filepath.Join(t.TempDir(), "first-boot-state")
	t.Setenv(envnames.EnvWatchdogStateDir, missingStateDir)
	t.Setenv(envnames.EnvWatchdogConf, filepath.Join(t.TempDir(), "absent.conf"))

	hc := hostctx.DepsFromEnv(hostctx.EnvParams{HostRoot: "/"})
	defer hc.Close()
	if hc.DrainLedger == nil {
		t.Fatal("expected hostctx.Deps.DrainLedger to be initialized")
	}

	reg := prometheus.NewRegistry()
	apCfg := apiprober.ConfigFromEnv(apiprober.EnvDeps{Deps: hc})
	ap, err := apiprober.New(apCfg, reg)
	if err != nil {
		t.Fatalf("apiprober.New: %v", err)
	}
	_ = ap
	chCfg := controllerhygiene.ConfigFromEnv(controllerhygiene.EnvDeps{Deps: hc})
	ch, err := controllerhygiene.New(chCfg, reg)
	if err != nil {
		t.Fatalf("controllerhygiene.New: %v", err)
	}
	if ch.DrainLedger != hc.DrainLedger {
		t.Fatalf("controllerhygiene did not inherit hostctx shared DrainLedger (got %p want %p)", ch.DrainLedger, hc.DrainLedger)
	}
	if _, err := reg.Gather(); err != nil {
		t.Fatalf("reg.Gather: %v", err)
	}
	if _, err := os.Stat(missingStateDir); !os.IsNotExist(err) {
		t.Fatalf("Gather/Snapshot on non-existent WatchdogStateDir should not pre-create dir, err=%v", err)
	}
	if err := hc.DrainLedger.EnterFrom("api_local_back", "ctl-01", hoststate.HAProxyOwnerAPIProber); err != nil {
		t.Fatalf("EnterFrom via shared ledger: %v", err)
	}
	if got := ch.DrainLedger.Owners("api_local_back", "ctl-01"); !slices.Equal(got, []string{hoststate.HAProxyOwnerAPIProber}) {
		t.Fatalf("controllerhygiene ledger view=%v want [apiprober]", got)
	}
}

func TestSharedSocketConcurrentDualOwnerExitRace(t *testing.T) {
	for iter := range 5 {
		t.Run(fmt.Sprintf("iter_%d", iter), func(t *testing.T) {
			dir := t.TempDir()
			ledger := hoststate.SharedHAProxyDrainLedger(dir)
			reg := prometheus.NewRegistry()

			var live1, cache1, live2, cache2 atomic.Int64
			live1.Store(300)
			cache1.Store(100) // stale cache -> apiprober drains ctl-01
			live2.Store(100)
			cache2.Store(100)
			mkStub := func(live, cache *atomic.Int64) *httptest.Server {
				return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					val := live.Load()
					if r.URL.Query().Get("resourceVersion") == "0" {
						val = cache.Load()
					}
					_, _ = fmt.Fprintf(w, `{"metadata":{"resourceVersion":"%d"}}`, val)
				}))
			}
			s1 := mkStub(&live1, &cache1)
			defer s1.Close()
			s2 := mkStub(&live2, &cache2)
			defer s2.Close()

			ha := newSharedMockHAProxy(t, strings.TrimPrefix(s1.URL, "https://"), strings.TrimPrefix(s2.URL, "https://"))

			chFix := cdepstest.New(t)
			chFix.Cfg.WatchdogStateDir = dir
			chFix.Cfg.Hub.PeerAPI = "https://10.0.0.2:6443"
			chFix.Cfg.CCMLeaseLoss = cdeps.CCMLeaseLossConfig{
				Enabled:       true,
				Window:        30 * time.Minute,
				MaxFailures:   2,
				Mode:          "enforce",
				RecoverCycles: 1,
				SocketPath:    ha.sockPath,
				BackendName:   "api_local_back",
				ServerName:    "ctl-01",
				DrainLedger:   ledger,
				Servers: []watchdogconf.APIBackend{
					{Name: "ctl-01", Addr: strings.TrimPrefix(s1.URL, "https://")},
					{Name: "ctl-02", Addr: strings.TrimPrefix(s2.URL, "https://")},
				},
			}
			ch, err := controllerhygiene.New(chFix.Cfg, reg)
			if err != nil {
				t.Fatal(err)
			}
			chFix.Bind(ch.Deps)
			ccm := cdepstest.Check[*apiserver.CCMLeaseLossCheck](ch, cdeps.CheckCCMLeaseLoss)

			ap, err := apiprober.New(apiprober.Config{
				SocketPath:       ha.sockPath,
				BackendName:      "api_local_back",
				WatchdogStateDir: dir,
				DrainLedger:      ledger,
				Mode:             apiprober.ModeEnforce,
				FailCycles:       1,
				FrozenCycles:     1,
				RecoverCycles:    1,
				GapMin:           10,
				HTTPClient:       s1.Client(),
				InsecureTLS:      true,
				TokenFile:        "",
				GuardSrc:         apiprober.NewGuardReloader(t.TempDir()+"/absent.conf", apiprober.GuardDefaults{}),
			}, reg)
			if err != nil {
				t.Fatal(err)
			}

			// Both owners claim ctl-01.
			ap.Cycle(context.Background())
			chFix.Journal = "cloud-controller-manager Failed to renew lease kube-system/k0s-ctrl: timed out\n" +
				"cloud-controller-manager Failed to renew lease kube-system/k0s-ctrl: timed out\n"
			ccm.Run(context.Background())

			if got := ledger.Owners("api_local_back", "ctl-01"); len(got) != 2 {
				t.Fatalf("expected 2 concurrent owners, got %v", got)
			}

			// Prepare both owners for immediate simultaneous recovery.
			live1.Add(1)
			cache1.Store(live1.Load())
			live2.Add(1)
			cache2.Store(live2.Load())
			chFix.Now = chFix.Now.Add(35 * time.Minute)
			chFix.Journal = "2026-12-06T00:35:00Z ctl-01 k0s: clean\n"

			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				ap.Cycle(context.Background())
			}()
			go func() {
				defer wg.Done()
				<-start
				ccm.Run(context.Background())
			}()
			close(start)
			wg.Wait()

			if got := ledger.Owners("api_local_back", "ctl-01"); len(got) != 0 {
				t.Fatalf("expected 0 remaining owners after simultaneous exit, got %v", got)
			}
			if ha.isDisabled("api_local_back", "ctl-01") {
				t.Fatalf("dual concurrent recovery left HAProxy server MAINT! cmds=%v", ha.commands())
			}
			if got := drainedGaugeOwners(t, reg, "api_local_back", "ctl-01"); len(got) != 0 {
				t.Fatalf("expected empty drain gauge, got %v", got)
			}
		})
	}
}

func TestSharedSocketConcurrentAPIProberEnableVsCCMDrainNoTOCTOU(t *testing.T) {
	for iter := range 10 {
		t.Run(fmt.Sprintf("iter_%d", iter), func(t *testing.T) {
			dir := t.TempDir()
			ledger := hoststate.SharedHAProxyDrainLedger(dir)
			reg := prometheus.NewRegistry()

			var live1, cache1, live2, cache2 atomic.Int64
			live1.Store(300)
			cache1.Store(100) // stale cache -> apiprober drains ctl-01
			live2.Store(100)
			cache2.Store(100)
			mkStub := func(live, cache *atomic.Int64) *httptest.Server {
				return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					val := live.Load()
					if r.URL.Query().Get("resourceVersion") == "0" {
						val = cache.Load()
					}
					_, _ = fmt.Fprintf(w, `{"metadata":{"resourceVersion":"%d"}}`, val)
				}))
			}
			s1 := mkStub(&live1, &cache1)
			defer s1.Close()
			s2 := mkStub(&live2, &cache2)
			defer s2.Close()

			ha := newSharedMockHAProxy(t, strings.TrimPrefix(s1.URL, "https://"), strings.TrimPrefix(s2.URL, "https://"))

			chFix := cdepstest.New(t)
			chFix.Cfg.WatchdogStateDir = dir
			chFix.Cfg.Hub.PeerAPI = "https://10.0.0.2:6443"
			chFix.Cfg.CCMLeaseLoss = cdeps.CCMLeaseLossConfig{
				Enabled:       true,
				Window:        30 * time.Minute,
				MaxFailures:   2,
				Mode:          "enforce",
				RecoverCycles: 1,
				SocketPath:    ha.sockPath,
				BackendName:   "api_local_back",
				ServerName:    "ctl-01",
				DrainLedger:   ledger,
				Servers: []watchdogconf.APIBackend{
					{Name: "ctl-01", Addr: strings.TrimPrefix(s1.URL, "https://")},
					{Name: "ctl-02", Addr: strings.TrimPrefix(s2.URL, "https://")},
				},
			}
			ch, err := controllerhygiene.New(chFix.Cfg, reg)
			if err != nil {
				t.Fatal(err)
			}
			chFix.Bind(ch.Deps)
			ccm := cdepstest.Check[*apiserver.CCMLeaseLossCheck](ch, cdeps.CheckCCMLeaseLoss)

			ap, err := apiprober.New(apiprober.Config{
				SocketPath:       ha.sockPath,
				BackendName:      "api_local_back",
				WatchdogStateDir: dir,
				DrainLedger:      ledger,
				Mode:             apiprober.ModeEnforce,
				FailCycles:       1,
				FrozenCycles:     1,
				RecoverCycles:    1,
				GapMin:           10,
				HTTPClient:       s1.Client(),
				InsecureTLS:      true,
				TokenFile:        "",
				GuardSrc:         apiprober.NewGuardReloader(t.TempDir()+"/absent.conf", apiprober.GuardDefaults{}),
			}, reg)
			if err != nil {
				t.Fatal(err)
			}

			// apiprober drains ctl-01 first; ccm_lease_loss has not drained yet.
			ap.Cycle(context.Background())
			if !ha.isDisabled("api_local_back", "ctl-01") {
				t.Fatal("expected ctl-01 MAINT after apiprober drain")
			}

			// Now prepare apiprober to recover ctl-01 WHILE ccm_lease_loss simultaneously drains ctl-01!
			live1.Add(1)
			cache1.Store(live1.Load())
			live2.Add(1)
			cache2.Store(live2.Load())
			chFix.Journal = "cloud-controller-manager Failed to renew lease kube-system/k0s-ctrl: timed out\n" +
				"cloud-controller-manager Failed to renew lease kube-system/k0s-ctrl: timed out\n"

			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				ap.Cycle(context.Background())
			}()
			go func() {
				defer wg.Done()
				<-start
				ccm.Run(context.Background())
			}()
			close(start)
			wg.Wait()

			// Regardless of goroutine scheduling, ccm_lease_loss holds ownership and HAProxy MUST be MAINT!
			owners := ledger.Owners("api_local_back", "ctl-01")
			if !slices.Equal(owners, []string{hoststate.HAProxyOwnerCCMLeaseLoss}) {
				t.Fatalf("owners=%v want [ccm_lease_loss]", owners)
			}
			if !ha.isDisabled("api_local_back", "ctl-01") {
				t.Fatalf("TOCTOU race: ccm_lease_loss holds ledger claim %v yet HAProxy ctl-01 is UP! cmds=%v",
					owners, ha.commands())
			}
		})
	}
}
