package ctr_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/ctr"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestCtrRuntimeClassHandlerAudit(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "node-a",
			Labels: map[string]string{"runtime": "kata"},
		},
	}
	rcKata := &nodev1.RuntimeClass{
		ObjectMeta: metav1.ObjectMeta{Name: "kata"},
		Handler:    "kata",
		Scheduling: &nodev1.Scheduling{NodeSelector: map[string]string{"runtime": "kata"}},
	}
	rcOther := &nodev1.RuntimeClass{
		ObjectMeta: metav1.ObjectMeta{Name: "gvisor"},
		Handler:    "runsc",
		Scheduling: &nodev1.Scheduling{NodeSelector: map[string]string{"runtime": "gvisor"}},
	}
	rcDefault := &nodev1.RuntimeClass{
		ObjectMeta: metav1.ObjectMeta{Name: "standard"},
		Handler:    "runc",
	}

	e := fixture(t, node, rcKata, rcOther, rcDefault)
	cfgPath := filepath.Join(t.TempDir(), "containerd.toml")
	testutil.WriteFile(t, cfgPath, "version = 3\n[plugins.\"io.containerd.cri.v1.runtime\".containerd.runtimes.runc]\n")
	e.H.Cfg.Ctr.ConfigPath = cfgPath

	chk := e.H.Check(wdeps.CheckCtrRuntimeClass)
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}

	// Missing matching "kata" handler -> gauge=1 + Warning Event; non-matching "runsc" and default "runc" ignored.
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.RuntimeClassMissingHandlers); got != 1 {
		t.Fatalf("RuntimeClassMissingHandlers=%v want 1", got)
	}
	evs, err := e.CS.EventsV1().Events(e.H.Cfg.Host.EventNamespace).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "RuntimeClassHandlerMissing" {
		t.Fatalf("events=%+v want RuntimeClassHandlerMissing", evs.Items)
	}

	// Configure kata handler and advance past 10m HeavyCadence -> gauge clears to 0.
	testutil.WriteFile(t, cfgPath, "version = 3\n[plugins.\"io.containerd.cri.v1.runtime\".containerd.runtimes.kata]\n")
	e.Now = e.Now.Add(11 * time.Minute)
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.RuntimeClassMissingHandlers); got != 0 {
		t.Fatalf("RuntimeClassMissingHandlers=%v want 0 after handler added", got)
	}
}

func TestCtrRuntimeClassFollowsImportsUnderHostRootAndIgnoresComments(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "node-a",
			Labels: map[string]string{"gpu": "nvidia"},
		},
	}
	rcNvidia := &nodev1.RuntimeClass{
		ObjectMeta: metav1.ObjectMeta{Name: "nvidia"},
		Handler:    "nvidia",
		Scheduling: &nodev1.Scheduling{NodeSelector: map[string]string{"gpu": "nvidia"}},
	}

	e := fixture(t, node, rcNvidia)
	hostRoot := t.TempDir()
	e.H.Cfg.HostRoot = hostRoot
	mainCfg := filepath.Join(hostRoot, "run", "k0s", "containerd.toml")
	testutil.WriteFile(t, mainCfg, "version = 3\nimports = [\"/etc/k0s/containerd.d/*.toml\"]\n# [plugins.\"io.containerd.cri.v1.runtime\".containerd.runtimes.nvidia]\n")
	e.H.Cfg.Ctr.ConfigPath = mainCfg

	chk := e.H.Check(wdeps.CheckCtrRuntimeClass)
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}

	// Commented-out handler in mainCfg must NOT satisfy nvidia -> missing=1.
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.RuntimeClassMissingHandlers); got != 1 {
		t.Fatalf("commented-out nvidia handler falsely counted: missing=%v want 1", got)
	}

	// Adding drop-in under <HostRoot>/etc/k0s/containerd.d/nvidia.toml clears missing to 0.
	testutil.WriteFile(t, filepath.Join(hostRoot, "etc", "k0s", "containerd.d", "nvidia.toml"),
		"[plugins.\"io.containerd.cri.v1.runtime\".containerd.runtimes.nvidia]\n")
	e.Now = e.Now.Add(11 * time.Minute)
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.RuntimeClassMissingHandlers); got != 0 {
		t.Fatalf("imported drop-in nvidia handler not discovered: missing=%v want 0", got)
	}
}

func TestParseContainerdRuntimeHandlersSubtablesAndQuotes(t *testing.T) {
	toml := `
version = 3
[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.nvidia.options]
  BinaryName = "/usr/bin/nvidia-container-runtime"
[plugins."io.containerd.cri.v1.runtime".containerd.runtimes."kata-qemu".options]
  ConfigPath = "/etc/kata-containers/configuration.toml"
[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.'gvisor.v2'.options]
  TypeUrl = "io.containerd.runsc.v1.options"
[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.firecracker]
# [plugins."io.containerd.cri.v1.runtime".containerd.runtimes.commented.options]
`
	got := ctr.ParseContainerdRuntimeHandlers(toml)
	for _, want := range []string{"runc", "nvidia", "kata-qemu", "gvisor.v2", "firecracker"} {
		if !got[want] {
			t.Fatalf("missing expected runtime handler %q in %v", want, got)
		}
	}
	for _, unwanted := range []string{"nvidia.options", "kata-qemu.options", "gvisor.v2.options", "commented"} {
		if got[unwanted] {
			t.Fatalf("unexpected runtime handler %q captured in %v", unwanted, got)
		}
	}
}

func TestCtrRuntimeClassEmptyValueMarkerLabelDoesNotMatchUnlabeledNode(t *testing.T) {
	rcMarker := &nodev1.RuntimeClass{
		ObjectMeta: metav1.ObjectMeta{Name: "kata-marker"},
		Handler:    "kata",
		Scheduling: &nodev1.Scheduling{NodeSelector: map[string]string{"node-role.kubernetes.io/kata": ""}},
	}
	cfgPath := filepath.Join(t.TempDir(), "containerd.toml")
	testutil.WriteFile(t, cfgPath, "version = 3\n[plugins.\"io.containerd.cri.v1.runtime\".containerd.runtimes.runc]\n")

	// Unlabeled node MUST NOT match empty-value marker selector.
	unlabeled := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-a", Labels: map[string]string{"os": "linux"}}}
	e := fixture(t, unlabeled, rcMarker)
	e.H.Cfg.Ctr.ConfigPath = cfgPath
	e.H.Check(wdeps.CheckCtrRuntimeClass).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	if got := promtest.ToFloat64(e.H.Deps.RuntimeClassMissingHandlers); got != 0 {
		t.Fatalf("unlabeled node falsely matched empty-value marker selector: missing=%v want 0", got)
	}
	if evs, _ := e.CS.EventsV1().Events(e.H.Cfg.Host.EventNamespace).List(context.Background(), metav1.ListOptions{}); len(evs.Items) != 0 {
		t.Fatalf("unlabeled node emitted false RuntimeClassHandlerMissing event: %+v", evs.Items)
	}

	// Node carrying the marker label with empty string value MUST match.
	labeled := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-a", Labels: map[string]string{"node-role.kubernetes.io/kata": ""}}}
	e2 := fixture(t, labeled, rcMarker)
	e2.H.Cfg.Ctr.ConfigPath = cfgPath
	e2.H.Check(wdeps.CheckCtrRuntimeClass).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	if got := promtest.ToFloat64(e2.H.Deps.RuntimeClassMissingHandlers); got != 1 {
		t.Fatalf("labeled marker node missing=%v want 1", got)
	}
}
