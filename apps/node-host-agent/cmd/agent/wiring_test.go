// wiring_test.go — wiring-descriptor coverage: shared clientset, standalone flips, kinedb/hubsync gating.

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/agent"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/hostmetrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/nethealth"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/nodereporter"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// stubKubeClient swaps the package-level client factory for a counter
// stub — csOnce's shared-build behaviour is only observable through it.
func stubKubeClient(t *testing.T,
	fn func() (kubernetes.Interface, error)) *int {
	t.Helper()
	calls := new(int)
	orig := kubeClient
	kubeClient = func() (kubernetes.Interface, error) {
		(*calls)++
		return fn()
	}
	t.Cleanup(func() { kubeClient = orig })
	return calls
}

// enableBothKubeConsumers is the env set where sweeper AND
// workerhygiene each reach their csOnce call.
func enableBothKubeConsumers(t *testing.T) {
	t.Helper()
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	t.Setenv("KUBECONFIG", "")
	disableAllSubsystems(t)
	t.Setenv(envnames.EnvEnableSweeper, "true")
	t.Setenv(envnames.EnvEnableHygiene, "true")
	t.Setenv(envnames.EnvEnableHubsync, "true")
}

// TestCsOnceSharesOneClientset: sweeper and workerhygiene both consume
// csOnce — the clientset is built exactly once for the process.
func TestCsOnceSharesOneClientset(t *testing.T) {
	calls := stubKubeClient(t, func() (kubernetes.Interface, error) {
		return testutil.FakeKube(), nil
	})
	enableBothKubeConsumers(t)

	cfg, _ := testBuildAgentConfig("node-a", "p", false)

	if *calls != 1 {
		t.Fatalf("kubeClient calls=%d want 1 (shared clientset)", *calls)
	}
	names := []string{}
	for _, s := range cfg.Subsystems {
		names = append(names, s.Name())
	}
	if len(names) != 3 || names[0] != "sweeper" || names[1] != "workerhygiene" ||
		names[2] != "hubsync" {
		t.Fatalf("subsystems=%v want [sweeper workerhygiene hubsync]", names)
	}
}

// TestCsOnceErrorRetried: boot-time csOnce failure wraps Needs.Kube
// consumers in retryable deferred wrappers (preserving descriptor order) and
// transitions them to live subsystems once kubernetes client recovery succeeds.
func TestCsOnceErrorRetried(t *testing.T) {
	origInit, origMax := deferredKubeRetryInitial, deferredKubeRetryMax
	deferredKubeRetryInitial = 5 * time.Millisecond
	deferredKubeRetryMax = 10 * time.Millisecond
	t.Cleanup(func() {
		deferredKubeRetryInitial = origInit
		deferredKubeRetryMax = origMax
	})

	var healthy atomic.Bool
	unhealthyRetry := make(chan struct{}, 1)
	recovered := make(chan struct{}, 1)
	calls := stubKubeClient(t, func() (kubernetes.Interface, error) {
		if !healthy.Load() {
			select {
			case unhealthyRetry <- struct{}{}:
			default:
			}
			return nil, errors.New("no config")
		}
		select {
		case recovered <- struct{}{}:
		default:
		}
		return testutil.FakeKube(), nil
	})
	enableBothKubeConsumers(t)

	cfg, _ := testBuildAgentConfig("node-a", "p", false)

	// sweeper + workerhygiene + hubsync each probed once at boot and deferred in order.
	if *calls != 3 {
		t.Fatalf("kubeClient calls=%d want 3 (error retried per consumer)", *calls)
	}
	wantNames := []string{"sweeper", "workerhygiene", "hubsync"}
	gotNames := subsystemNames(cfg)
	if !reflect.DeepEqual(gotNames, wantNames) {
		t.Fatalf("subsystems=%v want %v (deferred wrappers in descriptor order)", gotNames, wantNames)
	}

	// Simulate transient outage ending after boot: run deferred wrappers
	// asynchronously via ds.Run(ctx) and verify backoff retry + caching.
	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	if cfg.OnStart != nil {
		cfg.OnStart(runCtx)
	}
	// Drain boot-time signal so we wait for a real retry from ds.Run.
	select {
	case <-unhealthyRetry:
	default:
	}
	errCh := make(chan struct{})
	go func() {
		defer close(errCh)
		cfg.Subsystems[0].Run(runCtx)
	}()
	select {
	case <-unhealthyRetry:
	case <-time.After(2 * time.Second):
		t.Fatal("deferred wrapper never retried while kubeClient unhealthy")
	}
	healthy.Store(true)
	select {
	case <-recovered:
	case <-time.After(2 * time.Second):
		t.Fatal("deferred wrapper never succeeded after kubeClient recovered")
	}
	runCancel()
	<-errCh

	for _, sub := range cfg.Subsystems {
		ds, ok := sub.(*deferredKubeSubsystem)
		if !ok {
			t.Fatalf("expected *deferredKubeSubsystem for %s, got %T", sub.Name(), sub)
		}
		built1 := ds.ensureBuilt(context.Background())
		if len(built1) == 0 {
			t.Fatalf("%s failed to recover after csOnce recovered", ds.Name())
		}
		built2 := ds.ensureBuilt(context.Background())
		if len(built2) != len(built1) || built2[0] != built1[0] {
			t.Fatalf("%s rebuilt subsystem instead of caching across restarts", ds.Name())
		}
	}
}

// --- standalone mode ---

// TestStandaloneDefaultFlips verifies the standalone enable-set
// inversion: with a working kube client stub and a node name, pod
// mode builds the kube-dependent subsystems by default while
// standalone does not — and an explicit env override still wins.
func TestStandaloneDefaultFlips(t *testing.T) {
	stubKubeClient(t, func() (kubernetes.Interface, error) {
		return testutil.FakeKube(), nil
	})
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	t.Setenv("KUBECONFIG", "")
	t.Setenv(envnames.EnvNodeName, "node-a")
	t.Setenv(envnames.EnvWatchdogConf,
		filepath.Join(t.TempDir(), "absent.conf"))
	t.Setenv(envnames.EnvAPIGuardConf,
		filepath.Join(t.TempDir(), "absent-guard.conf"))
	t.Setenv(envnames.EnvHostconfigVarsDir, t.TempDir())
	t.Setenv(envnames.EnvConvergeSSHKey,
		filepath.Join(t.TempDir(), "absent-key"))
	t.Setenv(envnames.EnvEnableKinedb, "false")
	t.Setenv(envnames.EnvEnableControllerhygiene, "false")
	t.Setenv(envnames.EnvEnableHostconfig, "false")

	t.Run("standalone flips kube-dependent defaults off", func(t *testing.T) {
		cfg, _ := testBuildAgentConfig("node-a", "p", true)
		names := subsystemNames(cfg)
		want := map[string]bool{
			"apiprober": true, "hostmetrics": true,
			"hostmetrics-textfile": true,
			"nethealth":            true, "janitor": true,
		}
		for _, n := range names {
			if !want[n] {
				t.Fatalf("standalone subsystem %q not in want-set %v", n, names)
			}
			delete(want, n)
		}
		if len(want) != 0 {
			t.Fatalf("standalone missing subsystems %v (got %v)", want, names)
		}
	})

	t.Run("pod mode keeps kube-dependent defaults on", func(t *testing.T) {
		cfg, _ := testBuildAgentConfig("node-a", "p", false)
		got := map[string]bool{}
		for _, n := range subsystemNames(cfg) {
			got[n] = true
		}
		for _, n := range []string{
			"sweeper", "concourse-cache", "workerhygiene", "nodereporter",
		} {
			if !got[n] {
				t.Fatalf("pod mode missing %q (got %v)", n, subsystemNames(cfg))
			}
		}
		if got["hostmetrics-textfile"] {
			t.Fatal("hostmetrics-textfile must not run in pod mode")
		}
	})

	t.Run("env override still wins in standalone", func(t *testing.T) {
		t.Setenv(envnames.EnvEnableHygiene, "true")
		cfg, _ := testBuildAgentConfig("node-a", "p", true)
		got := map[string]bool{}
		for _, n := range subsystemNames(cfg) {
			got[n] = true
		}
		if !got["workerhygiene"] {
			t.Fatalf("ENABLE_HYGIENE=true ignored in standalone (got %v)",
				subsystemNames(cfg))
		}
	})

	t.Run("NODE_HOST_AGENT_STANDALONE env selects standalone", func(t *testing.T) {
		t.Setenv(envnames.EnvStandalone, "1")
		cfg, _ := testBuildAgentConfig("node-a", "p", false)
		got := map[string]bool{}
		for _, n := range subsystemNames(cfg) {
			got[n] = true
		}
		if got["sweeper"] || got["workerhygiene"] || got["nodereporter"] {
			t.Fatalf("STANDALONE=1 did not flip defaults (got %v)",
				subsystemNames(cfg))
		}
		if !got["hostmetrics-textfile"] {
			t.Fatal("STANDALONE=1 did not enable the textfile writer")
		}
	})
}

// --- kinedb / hubsync gating ---

func writeEd25519Key(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestKineDBGating(t *testing.T) {
	disableAllSubsystems(t)
	sandboxed := t.TempDir()
	t.Setenv(envnames.EnvWatchdogConf, filepath.Join(sandboxed, "no.conf"))
	t.Setenv(envnames.EnvAPIGuardConf, filepath.Join(sandboxed, "no.conf"))
	t.Setenv(envnames.EnvHostconfigVarsDir, sandboxed)
	t.Setenv(envnames.EnvConvergeSSHKey, filepath.Join(sandboxed, "no-key"))
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	t.Setenv("KUBECONFIG", "")

	t.Run("auto + no detect → off", func(t *testing.T) {
		cfg, _ := testBuildAgentConfig("n", "p", false)
		for _, n := range subsystemNames(cfg) {
			if n == "kinedb" {
				t.Fatal("kinedb enabled without Detect match")
			}
		}
	})
	t.Run("true forces on in standalone mode and stays off in pod mode", func(t *testing.T) {
		t.Setenv(envnames.EnvEnableKinedb, "true")
		podCfg, _ := testBuildAgentConfig("n", "p", false)
		if got := subsystemNames(podCfg); len(got) != 0 {
			t.Fatalf("pod mode subsystems=%v want [] (StandaloneOnly)", got)
		}
		standaloneCfg, _ := testBuildAgentConfig("n", "p", true)
		got := subsystemNames(standaloneCfg)
		if len(got) != 1 || got[0] != "kinedb" {
			t.Fatalf("standalone subsystems=%v want [kinedb]", got)
		}
	})
}

func TestHubsyncGating(t *testing.T) {
	disableAllSubsystems(t)
	// Reset hubsync flag so subtests verify the default ModeOn behaviour
	// unless overridden explicitly.
	t.Setenv(envnames.EnvEnableHubsync, "")
	sandboxed := t.TempDir()
	t.Setenv(envnames.EnvWatchdogConf, filepath.Join(sandboxed, "no.conf"))
	t.Setenv(envnames.EnvAPIGuardConf, filepath.Join(sandboxed, "no.conf"))
	t.Setenv(envnames.EnvHostconfigVarsDir, sandboxed)
	t.Setenv(envnames.EnvEnableKinedb, "false")
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	t.Setenv("KUBECONFIG", "")

	t.Run("disabled via NODE_HOST_AGENT_ENABLE_HUBSYNC=false", func(t *testing.T) {
		calls := stubKubeClient(t, func() (kubernetes.Interface, error) {
			return testutil.FakeKube(), nil
		})
		t.Setenv(envnames.EnvConvergeSSHKey, writeEd25519Key(t))
		t.Setenv(envnames.EnvEnableHubsync, "false")
		cfg, report := testBuildAgentConfig("n", "pod-a", false)
		for _, n := range subsystemNames(cfg) {
			if n == "hubsync" {
				t.Fatal("hubsync must be excluded when NODE_HOST_AGENT_ENABLE_HUBSYNC=false")
			}
		}
		if *calls != 0 {
			t.Fatalf("kubeClient calls=%d want 0 when hubsync disabled", *calls)
		}
		foundOff := false
		for _, n := range report.Off {
			if n == "hubsync" {
				foundOff = true
				break
			}
		}
		if !foundOff {
			t.Fatalf("report.Off=%v missing hubsync", report.Off)
		}
	})

	t.Run("disabled via NODE_HOST_AGENT_ENABLE_HUBSYNC=off", func(t *testing.T) {
		calls := stubKubeClient(t, func() (kubernetes.Interface, error) {
			return testutil.FakeKube(), nil
		})
		t.Setenv(envnames.EnvConvergeSSHKey, writeEd25519Key(t))
		t.Setenv(envnames.EnvEnableHubsync, "off")
		cfg, _ := testBuildAgentConfig("n", "pod-a", false)
		for _, n := range subsystemNames(cfg) {
			if n == "hubsync" {
				t.Fatal("hubsync must be excluded when NODE_HOST_AGENT_ENABLE_HUBSYNC=off")
			}
		}
		if *calls != 0 {
			t.Fatalf("kubeClient calls=%d want 0 when hubsync off", *calls)
		}
	})

	t.Run("enabled explicitly via NODE_HOST_AGENT_ENABLE_HUBSYNC=true", func(t *testing.T) {
		stubKubeClient(t, func() (kubernetes.Interface, error) {
			return testutil.FakeKube(), nil
		})
		t.Setenv(envnames.EnvConvergeSSHKey, writeEd25519Key(t))
		t.Setenv(envnames.EnvEnableHubsync, "true")
		cfg, _ := testBuildAgentConfig("n", "pod-a", false)
		got := subsystemNames(cfg)
		if len(got) != 1 || got[0] != "hubsync" {
			t.Fatalf("subsystems=%v want [hubsync]", got)
		}
	})

	t.Run("no key → registered, polls for key", func(t *testing.T) {
		stubKubeClient(t, func() (kubernetes.Interface, error) {
			return testutil.FakeKube(), nil
		})
		t.Setenv(envnames.EnvConvergeSSHKey,
			filepath.Join(sandboxed, "absent"))
		cfg, _ := testBuildAgentConfig("n", "pod-a", false)
		// The absent key is NOT a permanent gate — the secret mounts
		// optional:true and may land after pod start; the Syncer
		// re-checks on every trigger (skip-cycle-and-poll).
		got := subsystemNames(cfg)
		if len(got) != 1 || got[0] != "hubsync" {
			t.Fatalf("subsystems=%v want [hubsync] (key-waiting mode)", got)
		}
	})

	t.Run("key + kube client → on", func(t *testing.T) {
		stubKubeClient(t, func() (kubernetes.Interface, error) {
			return testutil.FakeKube(), nil
		})
		t.Setenv(envnames.EnvConvergeSSHKey, writeEd25519Key(t))
		cfg, _ := testBuildAgentConfig("n", "pod-a", false)
		got := subsystemNames(cfg)
		if len(got) != 1 || got[0] != "hubsync" {
			t.Fatalf("subsystems=%v want [hubsync]", got)
		}
	})

	t.Run("key + client error → deferred retryable (not omitted)", func(t *testing.T) {
		stubKubeClient(t, func() (kubernetes.Interface, error) {
			return nil, errors.New("no config")
		})
		t.Setenv(envnames.EnvConvergeSSHKey, writeEd25519Key(t))
		cfg, _ := testBuildAgentConfig("n", "pod-a", false)
		got := subsystemNames(cfg)
		if len(got) != 1 || got[0] != "hubsync" {
			t.Fatalf("subsystems=%v want [hubsync] (deferred)", got)
		}
	})

	t.Run("standalone never runs hubsync", func(t *testing.T) {
		stubKubeClient(t, func() (kubernetes.Interface, error) {
			return testutil.FakeKube(), nil
		})
		t.Setenv(envnames.EnvConvergeSSHKey, writeEd25519Key(t))
		cfg, _ := testBuildAgentConfig("n", "pod-a", true)
		for _, n := range subsystemNames(cfg) {
			if n == "hubsync" {
				t.Fatal("hubsync ran in standalone mode")
			}
		}
	})
}

func nethealthSubsystem(t *testing.T, subs []agent.Subsystem) *nethealth.NetHealth {
	t.Helper()
	for _, s := range subs {
		if s.Name() == "nethealth" {
			nh, ok := s.(*nethealth.NetHealth)
			if !ok {
				t.Fatalf("nethealth subsystem has unexpected type %T", s)
			}
			return nh
		}
	}
	t.Fatalf("nethealth subsystem not wired (got %v)", subs)
	return nil
}

func nethealthCoordPtr(t *testing.T, nh *nethealth.NetHealth) (isNil bool, ptr uintptr) {
	t.Helper()
	v := reflect.ValueOf(nh).Elem().FieldByName("cfg").FieldByName("Coord")
	if !v.IsValid() || v.Kind() != reflect.Pointer {
		t.Fatalf("nethealth.cfg.Coord missing or not a pointer: %v", v)
	}
	return v.IsNil(), v.Pointer()
}

func TestNethealthCoordWiring(t *testing.T) {
	sandbox := func(t *testing.T) {
		t.Helper()
		disableAllSubsystems(t)
		dir := t.TempDir()
		t.Setenv(envnames.EnvWatchdogConf, filepath.Join(dir, "no.conf"))
		t.Setenv(envnames.EnvAPIGuardConf, filepath.Join(dir, "no-guard.conf"))
		t.Setenv(envnames.EnvHostconfigVarsDir, dir)
		t.Setenv(envnames.EnvConvergeSSHKey, filepath.Join(dir, "no-key"))
		t.Setenv("KUBERNETES_SERVICE_HOST", "")
		t.Setenv("KUBERNETES_SERVICE_PORT", "")
		t.Setenv("KUBECONFIG", "")
		t.Setenv(envnames.EnvEnableNethealth, "true")
	}

	t.Run("node name and kube client -> non-nil Coord", func(t *testing.T) {
		sandbox(t)
		calls := stubKubeClient(t, func() (kubernetes.Interface, error) {
			return testutil.FakeKube(), nil
		})
		t.Setenv(envnames.EnvEnableSweeper, "true")

		cfg, _ := testBuildAgentConfig("node-a", "pod-a", false)
		nh := nethealthSubsystem(t, cfg.Subsystems)
		isNil, ptr := nethealthCoordPtr(t, nh)
		if isNil || ptr == 0 {
			t.Fatal("expected nethealth Coord to be non-nil when NodeName != \"\" and csOnce succeeds")
		}
		if *calls != 1 {
			t.Fatalf("kubeClient calls=%d want 1 (shared across sweeper and nethealth)", *calls)
		}
	})

	t.Run("empty node name -> nil Coord without kube client call", func(t *testing.T) {
		sandbox(t)
		t.Setenv(envnames.EnvNodeName, "")
		t.Setenv("NODE_NAME", "")
		calls := stubKubeClient(t, func() (kubernetes.Interface, error) {
			return testutil.FakeKube(), nil
		})

		cfg, _ := testBuildAgentConfig("", "", true)
		nh := nethealthSubsystem(t, cfg.Subsystems)
		isNil, _ := nethealthCoordPtr(t, nh)
		if !isNil {
			t.Fatal("expected nethealth Coord to be nil when NodeName == \"\"")
		}
		if *calls != 0 {
			t.Fatalf("kubeClient calls=%d want 0 when NodeName == \"\"", *calls)
		}
	})

	t.Run("standalone with no clientset -> built cleanly with nil Coord", func(t *testing.T) {
		sandbox(t)
		calls := stubKubeClient(t, func() (kubernetes.Interface, error) {
			return nil, errors.New("no kubeconfig")
		})

		cfg, _ := testBuildAgentConfig("hub-a", "", true)
		nh := nethealthSubsystem(t, cfg.Subsystems)
		isNil, _ := nethealthCoordPtr(t, nh)
		if !isNil {
			t.Fatal("expected nethealth Coord to be nil when csOnce fails")
		}
		if *calls != 1 {
			t.Fatalf("kubeClient calls=%d want 1", *calls)
		}
	})

	t.Run("pod mode with transient boot error -> lazy non-nil Coord upgrades on recovery", func(t *testing.T) {
		sandbox(t)
		var healthy atomic.Bool
		fc := testutil.FakeKube(&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "node-a",
				Annotations: map[string]string{nodecond.AnnoClusterMaintenanceUntil: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)},
			},
		})
		stubKubeClient(t, func() (kubernetes.Interface, error) {
			if !healthy.Load() {
				return nil, errors.New("apiserver not ready at boot")
			}
			return fc, nil
		})

		cfg, _ := testBuildAgentConfig("node-a", "pod-a", false)
		nh := nethealthSubsystem(t, cfg.Subsystems)
		isNil, ptr := nethealthCoordPtr(t, nh)
		if isNil || ptr == 0 {
			t.Fatal("expected pod-mode nethealth Coord to be non-nil lazy adapter when csOnce fails at boot")
		}
		// Directly verify the lazy-retry coord adapter transitions from error to live verdict on recovery.
		w := &wiring{
			csOnce: func() (kubernetes.Interface, error) {
				if !healthy.Load() {
					return nil, errors.New("apiserver not ready at boot")
				}
				return fc, nil
			},
			Deps: hostctx.Deps{NodeName: "node-a"},
		}
		_, coord := w.optionalKubeCoord()
		if coord == nil {
			t.Fatal("expected non-nil lazy coord in pod mode")
		}
		if v, err := coord.Maintenance(context.Background()); err == nil || v.Active {
			t.Fatalf("expected error before recovery, got (%+v, %v)", v, err)
		}
		healthy.Store(true)
		v, err := coord.Maintenance(context.Background())
		if err != nil || !v.Active {
			t.Fatalf("expected live active verdict after recovery, got (%+v, %v)", v, err)
		}
	})
}

func TestBuildAgentConfigTHPVarsDirWiring(t *testing.T) {
	disableAllSubsystems(t)
	dir := t.TempDir()
	varsDir := filepath.Join(dir, "vars")
	if err := os.MkdirAll(varsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(varsDir, "defaults.yaml"),
		[]byte("host_thp_enabled: never\nhost_thp_defrag: never\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv(envnames.EnvWatchdogConf, filepath.Join(dir, "no.conf"))
	t.Setenv(envnames.EnvAPIGuardConf, filepath.Join(dir, "no-guard.conf"))
	t.Setenv(envnames.EnvHostconfigVarsDir, varsDir)
	t.Setenv(envnames.EnvEnableHostmetrics, "true")
	t.Setenv(envnames.EnvEnableHostconfig, "auto")
	t.Setenv(envnames.EnvTHPEnabled, "")
	t.Setenv(envnames.EnvTHPDefrag, "")

	cfg, _ := testBuildAgentConfig("node-a", "pod-a", true)
	var hm *hostmetrics.Latches
	hasHostconfig := false
	for _, s := range cfg.Subsystems {
		switch v := s.(type) {
		case *hostmetrics.Latches:
			hm = v
		default:
			if s.Name() == "hostconfig" {
				hasHostconfig = true
			}
		}
	}
	if hm == nil || !hasHostconfig {
		t.Fatalf("expected both hostmetrics and hostconfig wired, got %v", subsystemNames(cfg))
	}
	if en, df := hm.Collector().THPTargets(); en != "never" || df != "never" {
		t.Fatalf("wired hostmetrics THPTargets() = (%q, %q), want (never, never)", en, df)
	}

	t.Setenv(envnames.EnvTHPEnabled, "always")
	cfgEnv, _ := testBuildAgentConfig("node-a", "pod-a", true)
	for _, s := range cfgEnv.Subsystems {
		if l, ok := s.(*hostmetrics.Latches); ok {
			if en, df := l.Collector().THPTargets(); en != "always" || df != "never" {
				t.Fatalf("env-overridden hostmetrics THPTargets() = (%q, %q), want (always, never)", en, df)
			}
		}
	}
}

func TestBuildAgentConfigReconcilesBootBeforeSubsystems(t *testing.T) {
	disableAllSubsystems(t)
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	procDir := filepath.Join(root, "proc")
	varsDir := filepath.Join(root, "vars")
	for _, d := range []string{stateDir, filepath.Join(procDir, "sys", "kernel", "random"), varsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	testutil.WriteFile(t, filepath.Join(stateDir, "boot-id"), "boot-1\n")
	testutil.WriteFile(t, filepath.Join(stateDir, "state-"+latchdefs.LatchKernelSoftLockup), "1700000001\n")
	testutil.WriteFile(t, filepath.Join(stateDir, "state-"+latchdefs.LatchKernelRCUStall), "1700000001\n")
	testutil.WriteFile(t, filepath.Join(stateDir, "state-"+latchdefs.LatchDStateStorm), "1700000001\n")
	testutil.WriteFile(t, filepath.Join(stateDir, "state-"+latchdefs.LatchDiskPreFail), "1700000001\n")
	testutil.WriteFile(t, filepath.Join(procDir, "sys", "kernel", "random", "boot_id"), "boot-2\n")

	now := metav1.Now()
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
			{Type: "KernelDeadlock", Status: corev1.ConditionTrue,
				Reason: "KernelDeadlock", Message: "pre-reboot soft lockup",
				LastHeartbeatTime: now, LastTransitionTime: now},
			{Type: "KernelHungTasks", Status: corev1.ConditionTrue,
				Reason: "KernelHungTasksDetected", Message: "watchdog state kernel-softlockup active since 1",
				LastHeartbeatTime: now, LastTransitionTime: now},
		}},
	}
	cs := testutil.FakeKube(node)
	stubKubeClient(t, func() (kubernetes.Interface, error) { return cs, nil })

	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	t.Setenv("KUBECONFIG", "")
	t.Setenv(envnames.EnvWatchdogConf, filepath.Join(root, "no.conf"))
	t.Setenv(envnames.EnvAPIGuardConf, filepath.Join(root, "no-guard.conf"))
	t.Setenv(envnames.EnvHostconfigVarsDir, varsDir)
	t.Setenv(envnames.EnvWatchdogStateDir, stateDir)
	t.Setenv(envnames.EnvWatchdogLog, filepath.Join(root, "watchdog.log"))
	t.Setenv(envnames.EnvProcRoot, procDir)
	t.Setenv(envnames.EnvEnableReporter, "true")

	cfg, _ := testBuildAgentConfig("node-a", "pod-a", false)

	// Boot-scoped latches MUST already be cleared synchronously before any
	// subsystem starts or runs a Cycle.
	for _, name := range []string{
		latchdefs.LatchKernelSoftLockup,
		latchdefs.LatchKernelRCUStall,
		latchdefs.LatchDStateStorm,
	} {
		if _, err := os.Stat(filepath.Join(stateDir, "state-"+name)); !os.IsNotExist(err) {
			t.Fatalf("boot-scoped latch state-%s not cleared during buildAgentConfig", name)
		}
	}
	if _, err := os.Stat(filepath.Join(stateDir, "state-"+latchdefs.LatchDiskPreFail)); err != nil {
		t.Fatalf("persistent latch state-disk-pre-fail removed: %v", err)
	}
	if got := strings.TrimSpace(testutil.ReadFile(t, filepath.Join(stateDir, "boot-id"))); got != "boot-2" {
		t.Fatalf("boot-id=%q want boot-2", got)
	}
	if got := strings.TrimSpace(testutil.ReadFile(t, filepath.Join(stateDir, "npd-reboot-pending"))); got != "boot-2" {
		t.Fatalf("npd-reboot-pending=%q want boot-2", got)
	}

	var rep *nodereporter.Reporter
	for _, s := range cfg.Subsystems {
		if r, ok := s.(*nodereporter.Reporter); ok {
			rep = r
		}
	}
	if rep == nil {
		t.Fatalf("nodereporter not wired: %v", subsystemNames(cfg))
	}

	rep.Cycle(context.Background())

	gotNode, err := cs.CoreV1().Nodes().Get(context.Background(), "node-a", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	conds := map[corev1.NodeConditionType]corev1.ConditionStatus{}
	for _, c := range gotNode.Status.Conditions {
		conds[c.Type] = c.Status
	}
	if conds["KernelDeadlock"] != corev1.ConditionFalse {
		t.Fatalf("KernelDeadlock = %s, want False", conds["KernelDeadlock"])
	}
	if conds["KernelHungTasks"] != corev1.ConditionFalse {
		t.Fatalf("KernelHungTasks = %s, want False", conds["KernelHungTasks"])
	}
	if conds["DiskPreFail"] != corev1.ConditionTrue {
		t.Fatalf("DiskPreFail = %s, want True", conds["DiskPreFail"])
	}
}

func TestCensusWiredToOnStart(t *testing.T) {
	stubKubeClient(t, func() (kubernetes.Interface, error) {
		return testutil.FakeKube(), nil
	})
	disableAllSubsystems(t)
	t.Setenv(envnames.EnvEnableHygiene, "true")
	t.Setenv(envnames.EnvEnableNethealth, "true")

	cfg, _ := testBuildAgentConfig("node-a", "p", false)
	if cfg.OnStart == nil {
		t.Fatal("cfg.OnStart = nil, want ClusterCensus starter wired across workerhygiene + nethealth")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cfg.OnStart(ctx)
}

func TestNethealthLazyKubeAndCensusRecovery(t *testing.T) {
	var ok atomic.Bool
	fk := testutil.FakeKube(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-a"}})
	calls := stubKubeClient(t, func() (kubernetes.Interface, error) {
		if !ok.Load() {
			return nil, errors.New("apiserver transiently down")
		}
		return fk, nil
	})
	disableAllSubsystems(t)
	t.Setenv(envnames.EnvEnableNethealth, "true")

	cfg, _ := testBuildAgentConfig("node-a", "p", false)
	if *calls == 0 {
		t.Fatal("expected initial kube client attempt during startup wiring")
	}
	var nh *nethealth.NetHealth
	for _, s := range cfg.Subsystems {
		if n, isNH := s.(*nethealth.NetHealth); isNH {
			nh = n
		}
	}
	if nh == nil {
		t.Fatalf("nethealth subsystem missing: %v", subsystemNames(cfg))
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cfg.OnStart(ctx)
	ok.Store(true)

	before := *calls
	nh.Cycle(ctx)
	if *calls <= before {
		t.Fatalf("expected nethealth.Cycle to lazily re-probe KubeClientFn (calls stayed %d)", *calls)
	}
}

func TestRebootExecAndSelfFenceGating(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	t.Setenv("KUBECONFIG", "")

	t.Run("both opt-in subsystems default off", func(t *testing.T) {
		disableAllSubsystems(t)
		t.Setenv(envnames.EnvRebootExecEnabled, "")
		t.Setenv(envnames.EnvSelfFenceEnabled, "")
		cfg, report := testBuildAgentConfig("worker-a", "pod-a", false)
		if len(cfg.Subsystems) != 0 {
			t.Fatalf("subsystems=%v want [] when opt-in gates unset", subsystemNames(cfg))
		}
		for _, wantOff := range []string{"rebootexec", "selffence"} {
			found := false
			for _, n := range report.Off {
				if n == wantOff {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("report.Off=%v missing %q", report.Off, wantOff)
			}
		}
	})

	t.Run("rebootexec wires when opted in", func(t *testing.T) {
		disableAllSubsystems(t)
		stubKubeClient(t, func() (kubernetes.Interface, error) {
			return testutil.FakeKube(), nil
		})
		t.Setenv(envnames.EnvRebootExecEnabled, "true")
		cfg, _ := testBuildAgentConfig("worker-a", "pod-a", false)
		got := subsystemNames(cfg)
		if len(got) != 1 || got[0] != "rebootexec" {
			t.Fatalf("subsystems=%v want [rebootexec]", got)
		}
	})

	t.Run("selffence wires on worker when opted in and refuses control-plane host", func(t *testing.T) {
		disableAllSubsystems(t)
		stubKubeClient(t, func() (kubernetes.Interface, error) {
			return testutil.FakeKube(), nil
		})
		hostRoot := t.TempDir()
		t.Setenv(envnames.EnvHostRoot, hostRoot)
		t.Setenv(envnames.EnvSelfFenceEnabled, "true")

		cfg, _ := testBuildAgentConfig("worker-a", "pod-a", false)
		got := subsystemNames(cfg)
		if len(got) != 1 || got[0] != "selffence" {
			t.Fatalf("subsystems=%v want [selffence]", got)
		}

		// Creating k0scontroller.service under HostRoot must refuse selffence wiring.
		unitDir := filepath.Join(hostRoot, "etc", "systemd", "system")
		if err := os.MkdirAll(unitDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(unitDir, "k0scontroller.service"), []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		cfgCP, reportCP := testBuildAgentConfig("cp-a", "pod-cp", false)
		if len(cfgCP.Subsystems) != 0 {
			t.Fatalf("selffence wired on CP host: %v", subsystemNames(cfgCP))
		}
		foundSkipped := false
		for _, n := range reportCP.Skipped {
			if n == "selffence" {
				foundSkipped = true
				break
			}
		}
		if !foundSkipped {
			t.Fatalf("expected selffence in reportCP.Skipped, got %+v", reportCP)
		}
	})
}
