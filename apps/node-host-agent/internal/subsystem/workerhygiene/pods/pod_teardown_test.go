// pod_teardown_test.go — check 1 pod-teardown (force-delete + wedge latch),
// check 2 konnectivity identity, check 3 DNS resolv-drift pause kill.
package pods_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/pods"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// --- check 1: pod-teardown ---

func TestForceDeleteDeadPod(t *testing.T) {
	e := fixture(t)
	p := e.TerminatingPod("stuck-pod", "default", wdepstest.UIDA, 20*time.Minute)
	if _, err := e.CS.CoreV1().Pods("default").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	// A task dir exists for the UID but its init pid is DEAD (no
	// /proc entry, not in live set) → zero live tasks → verified
	// object cleanup.
	e.MkTask(t, wdepstest.UIDA, "app", 7777)
	// A pod on another node must be ignored.
	other := e.TerminatingPod("other-node", "default", wdepstest.UIDB, 20*time.Minute)
	other.Spec.NodeName = "node-b"
	if _, err := e.CS.CoreV1().Pods("default").Create(context.Background(), other, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	e.H.Cycle(context.Background())

	dels := wdepstest.DeleteActions(e.CS)
	if len(dels) != 1 {
		t.Fatalf("deletes=%d want 1", len(dels))
	}
	if dels[0].GetName() != "stuck-pod" {
		t.Fatalf("deleted pod=%s want stuck-pod", dels[0].GetName())
	}
	opts := dels[0].GetDeleteOptions()
	if opts.GracePeriodSeconds == nil || *opts.GracePeriodSeconds != 0 {
		t.Fatalf("GracePeriodSeconds=%v want 0", opts.GracePeriodSeconds)
	}
	if !strings.Contains(e.LogLines(t), "force-delete pod default/stuck-pod") {
		t.Fatalf("watchdog log missing NPD contract line:\n%s", e.LogLines(t))
	}
}

func TestForceDeleteSkipsProtectedPods(t *testing.T) {
	e := fixture(t)
	mk := func(name, uid string, ago time.Duration) *corev1.Pod {
		p := e.TerminatingPod(name, "default", uid, ago)
		if _, err := e.CS.CoreV1().Pods("default").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// finalizer: another controller owns cleanup.
	fin := mk("with-finalizer", wdepstest.UIDA, 20*time.Minute)
	fin.Finalizers = []string{"example.com/gate"}
	if _, err := e.CS.CoreV1().Pods("default").Update(context.Background(), fin, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	// PVC: dual-mount risk on a wrong death verdict.
	withPVC := mk("with-pvc", wdepstest.UIDB, 20*time.Minute)
	withPVC.Spec.Volumes = []corev1.Volume{{
		Name: "data",
		VolumeSource: corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
				ClaimName: "claim",
			},
		},
	}}
	if _, err := e.CS.CoreV1().Pods("default").Update(context.Background(), withPVC, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	// mirror pod: deleting the mirror object changes nothing.
	mirror := mk("mirror", wdepstest.UIDC, 20*time.Minute)
	mirror.Annotations = map[string]string{"kubernetes.io/config.mirror": "x"}
	if _, err := e.CS.CoreV1().Pods("default").Update(context.Background(), mirror, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	// live task: kubelet may still be tearing down.
	mk("live-task", wdepstest.UIDD, 20*time.Minute)
	e.MkProc(t, 6101, "S", "", "")
	e.MkTask(t, wdepstest.UIDD, "app", 6101)
	// too young to be a candidate.
	mk("too-young", wdepstest.UIDE, 5*time.Minute)
	// the eligible one — proves the check ran.
	mk("eligible", wdepstest.UIDF, 20*time.Minute)
	e.MkTask(t, wdepstest.UIDF, "app", 9999) // dead init pid

	e.H.Cycle(context.Background())

	dels := wdepstest.DeleteActions(e.CS)
	if len(dels) != 1 || dels[0].GetName() != "eligible" {
		names := []string{}
		for _, d := range dels {
			names = append(names, d.GetName())
		}
		t.Fatalf("deletes=%v want [eligible]", names)
	}
}

func TestForceDeleteCap(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Teardown.MaxForceDelete = 2
	for i, uid := range []string{wdepstest.UIDA, wdepstest.UIDB, wdepstest.UIDC} {
		p := e.TerminatingPod(fmt.Sprintf("stuck-%d", i), "default", uid, 20*time.Minute)
		if _, err := e.CS.CoreV1().Pods("default").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	e.H.Cycle(context.Background())
	if n := len(wdepstest.DeleteActions(e.CS)); n != 2 {
		t.Fatalf("deletes=%d want 2 (MaxForceDelete cap)", n)
	}
}

// TestTeardownAbortOnUnreadableTaskRoot is the fail-closed guard:
// with the ctr task root unlistable the map cannot prove "zero live
// tasks", so a Terminating pod must NOT be force-deleted — the cycle
// is inconclusive (wdeps.CheckCtrTasks unreadable-root parity).
func TestTeardownAbortOnUnreadableTaskRoot(t *testing.T) {
	e := fixture(t)
	p := e.TerminatingPod("stuck-pod", "default", wdepstest.UIDA, 20*time.Minute)
	if _, err := e.CS.CoreV1().Pods("default").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	// Root gone entirely — on a live worker it should exist.
	if err := os.RemoveAll(e.CtrDir); err != nil {
		t.Fatal(err)
	}
	e.H.Cycle(context.Background())
	if n := len(wdepstest.DeleteActions(e.CS)); n != 0 {
		t.Fatalf("deletes=%d want 0 on unreadable task root", n)
	}
	if !strings.Contains(e.LogLines(t), "task map incomplete") {
		t.Fatalf("missing incomplete-map log:\n%s", e.LogLines(t))
	}
}

func TestWedgeLatchLiveTask(t *testing.T) {
	e := fixture(t)
	p := e.TerminatingPod("wedged", "default", wdepstest.UIDA, 40*time.Minute)
	if _, err := e.CS.CoreV1().Pods("default").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	e.MkProc(t, 6201, "S", "", "")
	e.MkTask(t, wdepstest.UIDA, "app", 6201) // live task at >30m → wedge evidence
	latch := filepath.Join(e.StateDir, "state-pod-teardown-wedged")

	// Consecutive counter: first suspect cycle does not latch yet.
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); !os.IsNotExist(err) {
		t.Fatal("latch created before ConsecNeeded cycles")
	}
	// A live task also blocks the force-delete itself.
	if n := len(wdepstest.DeleteActions(e.CS)); n != 0 {
		t.Fatalf("deletes=%d want 0 while a task is live", n)
	}
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); err != nil {
		t.Fatalf("latch not created after %d cycles: %v", 2, err)
	}
	if !strings.Contains(e.LogLines(t), "STATE-ENTER: pod-teardown-wedged") {
		t.Fatalf("missing STATE-ENTER log:\n%s", e.LogLines(t))
	}

	// Pod gone → next cycle clears the latch (STATE-EXIT).
	if err := e.CS.CoreV1().Pods("default").Delete(context.Background(), "wedged", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); !os.IsNotExist(err) {
		t.Fatal("latch not cleared after wedged pod disappeared")
	}
	if !strings.Contains(e.LogLines(t), "STATE-EXIT: pod-teardown-wedged") {
		t.Fatalf("missing STATE-EXIT log:\n%s", e.LogLines(t))
	}
}

func TestWedgeLatchSuppressedWhenOverloaded(t *testing.T) {
	e := fixture(t)
	p := e.TerminatingPod("wedged", "default", wdepstest.UIDA, 40*time.Minute)
	if _, err := e.CS.CoreV1().Pods("default").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	e.MkProc(t, 6202, "S", "", "")
	e.MkTask(t, wdepstest.UIDA, "app", 6202)
	// The shell runner's overload latch suppresses the wedge latch —
	// reboot under load is an amplifier.
	wdepstest.WriteFile(t, filepath.Join(e.StateDir, "state-node-overloaded"), "1\n")
	latch := filepath.Join(e.StateDir, "state-pod-teardown-wedged")

	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); !os.IsNotExist(err) {
		t.Fatal("wedge latch created despite node-overloaded")
	}
	if !strings.Contains(e.LogLines(t), "suppressed-overloaded") {
		t.Fatalf("missing suppression log:\n%s", e.LogLines(t))
	}
}

func TestListFailureKeepsLatch(t *testing.T) {
	e := fixture(t)
	// Pre-existing latch must NOT be cleared when the API flakes —
	// the shell's "inconclusive keeps state" hysteresis.
	latch := filepath.Join(e.StateDir, "state-pod-teardown-wedged")
	wdepstest.WriteFile(t, latch, "1\n")
	e.CS.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver flake")
	})
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); err != nil {
		t.Fatal("latch cleared on an inconclusive (API-failed) cycle")
	}
}

// --- check 2: konnectivity ---

const proxyCmdline = "/proxy-agent\x00--agent-identifiers=host=%s\x00--proxy-server-host=1.2.3.4\x00"

func TestKonnectivityHealthy(t *testing.T) {
	e := fixture(t)
	e.MkProc(t, 7001, "S",
		fmt.Sprintf(proxyCmdline, "10.1.2.3"), "NODE_IP=10.1.2.3\x00FOO=bar\x00")
	e.H.Cycle(context.Background())
	if _, err := os.Stat(filepath.Join(e.StateDir, "state-konnectivity-ip-mismatch")); !os.IsNotExist(err) {
		t.Fatal("mismatch latch on healthy agent")
	}
	if len(e.Kills) != 0 || len(wdepstest.DeleteActions(e.CS)) != 0 {
		t.Fatal("action taken on healthy agent")
	}
}

func TestKonnectivityOrphanDoesNotPoison(t *testing.T) {
	e := fixture(t)
	// A live agent baked with the CURRENT node-ip plus an orphaned
	// agent (dead shim, process alive) holding the OLD ip — any-match
	// wins, first-match would report stale forever.
	e.MkProc(t, 7001, "S",
		fmt.Sprintf(proxyCmdline, "10.1.2.3"), "NODE_IP=10.1.2.3\x00")
	e.MkProc(t, 7000, "S",
		fmt.Sprintf(proxyCmdline, "10.9.9.9"), "NODE_IP=10.9.9.9\x00")
	e.H.Cycle(context.Background())
	if _, err := os.Stat(filepath.Join(e.StateDir, "state-konnectivity-ip-mismatch")); !os.IsNotExist(err) {
		t.Fatal("orphan process poisoned the detection")
	}
	if len(e.Kills) != 0 || len(wdepstest.DeleteActions(e.CS)) != 0 {
		t.Fatal("action taken with a healthy agent present")
	}
}

func TestKonnectivityMismatchRestartAndRateLimit(t *testing.T) {
	e := fixture(t)
	konn := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "konnectivity-agent-abc12", Namespace: "kube-system",
			UID: types.UID(wdepstest.UIDB),
		},
		Spec: corev1.PodSpec{NodeName: "node-a"},
	}
	if _, err := e.CS.CoreV1().Pods("kube-system").Create(context.Background(), konn, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	e.MkProc(t, 7001, "S",
		fmt.Sprintf(proxyCmdline, "10.9.9.9"), "NODE_IP=10.9.9.9\x00")
	latch := filepath.Join(e.StateDir, "state-konnectivity-ip-mismatch")

	// Cycle 1: suspect only (ConsecNeeded=2) + latch entered.
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); err != nil {
		t.Fatalf("mismatch latch not created: %v", err)
	}
	if len(wdepstest.DeleteActions(e.CS)) != 0 {
		t.Fatal("pod deleted before ConsecNeeded")
	}
	if !strings.Contains(e.LogLines(t), "konnectivity stale identifier host=10.9.9.9") {
		t.Fatalf("missing suspect log:\n%s", e.LogLines(t))
	}

	// Cycle 2: counter reached + rate budget available → recreate.
	e.H.Cycle(context.Background())
	if n := len(wdepstest.DeleteActions(e.CS)); n != 1 {
		t.Fatalf("deletes=%d want 1 (konnectivity-agent pod)", n)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "last-konn-restart")); err != nil {
		t.Fatal("rate budget file not spent")
	}
	if !strings.Contains(e.LogLines(t), "recreating konnectivity-agent sandbox") {
		t.Fatalf("missing restart log:\n%s", e.LogLines(t))
	}
	if wdepstest.Check[*pods.KonnCheck](e.H, wdeps.CheckKonn).Fails != 0 {
		t.Fatalf("counter=%d want 0 after action", wdepstest.Check[*pods.KonnCheck](e.H, wdeps.CheckKonn).Fails)
	}

	// Cycle 3+4: mismatch persists (process still stale) — the
	// counter rebuilds but the rate budget blocks a second action.
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if n := len(wdepstest.DeleteActions(e.CS)); n != 1 {
		t.Fatalf("deletes=%d want 1 (rate limited)", n)
	}
	if len(e.Kills) != 0 {
		t.Fatal("fallback kill fired while pod-delete path worked")
	}
}

func TestKonnectivityFallbackKillWithoutPod(t *testing.T) {
	e := fixture(t)
	// No konnectivity-agent pod on the node → fallback SIGKILL on the
	// stale proxy-agent pid itself.
	e.MkProc(t, 7001, "S",
		fmt.Sprintf(proxyCmdline, "10.9.9.9"), "NODE_IP=10.9.9.9\x00")
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if len(e.Kills) != 1 || e.Kills[0].PID != 7001 || e.Kills[0].Sig != syscall.SIGKILL {
		t.Fatalf("kills=%v want [{7001 SIGKILL}]", e.Kills)
	}
}

func TestKonnectivityCmdlineFallback(t *testing.T) {
	e := fixture(t)
	// environ unreadable (absent) → --agent-identifiers=host= on the
	// cmdline is the fallback identity source.
	e.MkProc(t, 7001, "S", fmt.Sprintf(proxyCmdline, "10.9.9.9"), "")
	e.H.Cycle(context.Background())
	if _, err := os.Stat(filepath.Join(e.StateDir, "state-konnectivity-ip-mismatch")); err != nil {
		t.Fatalf("cmdline fallback not used: %v", err)
	}
}

// TestKonnectivityNonIPv4NodeIP: --node-ip accepts IPv6 literals and
// hostnames — the old [0-9.]+ class read them as "no node-ip" and the
// check stayed inconclusive forever.
func TestKonnectivityNonIPv4NodeIP(t *testing.T) {
	for _, nodeIP := range []string{"fd00:abcd::1", "worker-a.dc1.example.com"} {
		t.Run(nodeIP, func(t *testing.T) {
			e := fixture(t)
			wdepstest.WriteFile(t, e.UnitFile,
				"[Service]\nExecStart=/usr/bin/k0s worker --node-ip="+nodeIP+"\n")
			e.MkProc(t, 7001, "S",
				fmt.Sprintf(proxyCmdline, nodeIP), "NODE_IP="+nodeIP+"\x00")
			e.H.Cycle(context.Background())
			if _, err := os.Stat(filepath.Join(e.StateDir, "state-konnectivity-ip-mismatch")); !os.IsNotExist(err) {
				t.Fatal("mismatch latch on agent baked with the node-ip")
			}
			if len(e.Kills) != 0 || len(wdepstest.DeleteActions(e.CS)) != 0 {
				t.Fatal("action taken on healthy agent")
			}
		})
	}
}

// TestKonnectivitySystemdEscapedKubeletExtraArgs: k0sworker.service
// packs --node-ip inside quoted --kubelet-extra-args with systemd \x20
// escaped spaces; nodeIPRe must stop at backslash and quotes so healthy
// konnectivity-agent pods are not recreate-looped.
func TestKonnectivitySystemdEscapedKubeletExtraArgs(t *testing.T) {
	cases := []struct {
		name     string
		execLine string
		nodeIP   string
	}{
		{
			name:     "double_quoted_x20_escaped",
			execLine: `ExecStart=/usr/bin/k0s worker --kubelet-extra-args="--node-ip=172.29.0.14\x20--address=0.0.0.0\x20--node-labels=topology.kubernetes.io/zone=datahub\x20--serialize-image-pulls=false"`,
			nodeIP:   "172.29.0.14",
		},
		{
			name:     "single_quoted_x20_escaped",
			execLine: `ExecStart=/usr/bin/k0s worker --kubelet-extra-args='--node-ip=172.29.0.14\x20--registry-qps=2'`,
			nodeIP:   "172.29.0.14",
		},
		{
			name:     "double_quoted_single_arg",
			execLine: `ExecStart=/usr/bin/k0s worker --kubelet-extra-args="--node-ip=172.29.0.14"`,
			nodeIP:   "172.29.0.14",
		},
		{
			name:     "ipv6_quoted_x20_escaped",
			execLine: `ExecStart=/usr/bin/k0s worker --kubelet-extra-args="--node-ip=fd00:abcd::1\x20--address=0.0.0.0"`,
			nodeIP:   "fd00:abcd::1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name+"/healthy", func(t *testing.T) {
			e := fixture(t)
			wdepstest.WriteFile(t, e.UnitFile, "[Service]\n"+tc.execLine+"\n")
			e.MkProc(t, 7001, "S",
				fmt.Sprintf(proxyCmdline, tc.nodeIP), "NODE_IP="+tc.nodeIP+"\x00")
			e.H.Cycle(context.Background())
			if _, err := os.Stat(filepath.Join(e.StateDir, "state-konnectivity-ip-mismatch")); !os.IsNotExist(err) {
				t.Fatalf("false-positive mismatch latch for %s:\n%s", tc.execLine, e.LogLines(t))
			}
			if len(e.Kills) != 0 || len(wdepstest.DeleteActions(e.CS)) != 0 {
				t.Fatal("action taken on healthy agent with systemd-escaped unit")
			}
		})
		t.Run(tc.name+"/stale", func(t *testing.T) {
			e := fixture(t)
			wdepstest.WriteFile(t, e.UnitFile, "[Service]\n"+tc.execLine+"\n")
			e.MkProc(t, 7001, "S",
				fmt.Sprintf(proxyCmdline, "10.9.9.9"), "NODE_IP=10.9.9.9\x00")
			e.H.Cycle(context.Background())
			if _, err := os.Stat(filepath.Join(e.StateDir, "state-konnectivity-ip-mismatch")); err != nil {
				t.Fatalf("stale agent not detected for %s: %v", tc.execLine, err)
			}
			want := "host=10.9.9.9 != node-ip=" + tc.nodeIP + " ("
			if !strings.Contains(e.LogLines(t), want) {
				t.Fatalf("parsed node-ip polluted in log, want %q:\n%s", want, e.LogLines(t))
			}
		})
	}
}

// TestKonnectivityFallbackKillHeldOnAPIFailure: a failed pod LIST
// leaves e.Pods empty — indistinguishable from "no agent pod". The
// fallback SIGKILL must NOT fire while the API is unwell.
func TestKonnectivityFallbackKillHeldOnAPIFailure(t *testing.T) {
	e := fixture(t)
	e.MkProc(t, 7001, "S",
		fmt.Sprintf(proxyCmdline, "10.9.9.9"), "NODE_IP=10.9.9.9\x00")
	e.CS.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver flake")
	})
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if len(e.Kills) != 0 {
		t.Fatalf("kills=%v want none — fallback must hold on API failure", e.Kills)
	}
	if !strings.Contains(e.LogLines(t), "apiserver unhealthy, proxy-agent kept") {
		t.Fatalf("missing hold log:\n%s", e.LogLines(t))
	}
	// M17: !e.APIOK must NOT spend last-konn-restart, reset Fails, or log KONNECTIVITY-IP-RESTART.
	if _, err := os.Stat(filepath.Join(e.StateDir, "last-konn-restart")); !os.IsNotExist(err) {
		t.Fatal("last-konn-restart budget spent while !e.APIOK")
	}
	if strings.Contains(e.LogLines(t), "KONNECTIVITY-IP-RESTART") {
		t.Fatalf("premature KONNECTIVITY-IP-RESTART logged while !e.APIOK:\n%s", e.LogLines(t))
	}
	if fails := wdepstest.Check[*pods.KonnCheck](e.H, wdeps.CheckKonn).Fails; fails < 2 {
		t.Fatalf("Fails=%d reset despite !e.APIOK", fails)
	}
}

func TestDNSResolvDriftKillPause(t *testing.T) {
	e := fixture(t)
	wdepstest.WriteFile(t, e.ResolvConf, "nameserver 10.96.0.10\nnameserver 8.8.8.8\n")
	p := e.DNSPod("node-local-dns-abc12", wdepstest.UIDA)
	if _, err := e.CS.CoreV1().Pods("kube-system").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	// Live pause task + the pod's resolv.conf holds a STALE upstream.
	e.MkProc(t, 8001, "S", "", "")
	e.MkTask(t, wdepstest.UIDA, "pause", 8001)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8001", "root/etc/resolv.conf"), "nameserver 8.8.8.8\n")
	latch := filepath.Join(e.StateDir, "state-dns-resolv-stale")

	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); err != nil {
		t.Fatalf("stale latch not created: %v", err)
	}
	if len(e.Kills) != 0 {
		t.Fatal("pause killed before ConsecNeeded")
	}
	e.H.Cycle(context.Background())
	if len(e.Kills) != 1 || e.Kills[0].PID != 8001 || e.Kills[0].Sig != syscall.SIGKILL {
		t.Fatalf("kills=%v want [{8001 SIGKILL}]", e.Kills)
	}
	if !strings.Contains(e.LogLines(t), "DNS-RESOLV-RESTART: killing pause 8001") {
		t.Fatalf("missing restart log:\n%s", e.LogLines(t))
	}
	// The pod object is untouched — the goal is sandbox recreate, not
	// pod delete.
	if n := len(wdepstest.DeleteActions(e.CS)); n != 0 {
		t.Fatalf("pod deletes=%d want 0 (pause kill only)", n)
	}
}

func TestDNSResolvMatchNoAction(t *testing.T) {
	e := fixture(t)
	wdepstest.WriteFile(t, e.ResolvConf, "nameserver 10.96.0.10\n")
	p := e.DNSPod("coredns-abc12-def34", wdepstest.UIDA)
	if _, err := e.CS.CoreV1().Pods("kube-system").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	e.MkProc(t, 8002, "S", "", "")
	e.MkTask(t, wdepstest.UIDA, "pause", 8002)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8002", "root/etc/resolv.conf"), "nameserver 10.96.0.10\n")

	e.H.Cycle(context.Background())
	if _, err := os.Stat(filepath.Join(e.StateDir, "state-dns-resolv-stale")); !os.IsNotExist(err) {
		t.Fatal("stale latch on matching resolv.conf")
	}
	if len(e.Kills) != 0 {
		t.Fatal("action on matching resolv.conf")
	}
}

func TestDNSResolvSkipsClusterFirst(t *testing.T) {
	e := fixture(t)
	wdepstest.WriteFile(t, e.ResolvConf, "nameserver 10.96.0.10\n")
	// A coredns-named pod whose resolv.conf carries svc.cluster.local
	// is ClusterFirst — never a host snapshot, never a kill target
	// (incident 2026-09-26: a matching-named JOB pod was SIGKILLed).
	p := e.DNSPod("coredns-abc12-def34", wdepstest.UIDA)
	if _, err := e.CS.CoreV1().Pods("kube-system").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	e.MkProc(t, 8003, "S", "", "")
	e.MkTask(t, wdepstest.UIDA, "pause", 8003)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8003", "root/etc/resolv.conf"),
		"search default.svc.cluster.local svc.cluster.local\nnameserver 169.254.20.10\n")

	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if len(e.Kills) != 0 {
		t.Fatal("ClusterFirst pod pause killed — svc.cluster.local guard failed")
	}
}

func TestDNSResolvNonRunningAndJobNameSkipped(t *testing.T) {
	e := fixture(t)
	wdepstest.WriteFile(t, e.ResolvConf, "nameserver 10.96.0.10\n")
	// Name matches a coredns JOB (coredns-stale-watchdog-*) — the
	// anchored regex must reject it.
	p := e.DNSPod("coredns-stale-watchdog-x1y2", wdepstest.UIDA)
	if _, err := e.CS.CoreV1().Pods("kube-system").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	// A Pending nld pod — not Running, skipped.
	q := e.DNSPod("node-local-dns-zz999", wdepstest.UIDB)
	q.Status.Phase = corev1.PodPending
	if _, err := e.CS.CoreV1().Pods("kube-system").Create(context.Background(), q, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	e.MkProc(t, 8004, "S", "", "")
	e.MkTask(t, wdepstest.UIDA, "pause", 8004)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8004", "root/etc/resolv.conf"), "nameserver 1.1.1.1\n")

	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if len(e.Kills) != 0 {
		t.Fatal("job-named or non-running pod pause killed")
	}
}

// TestDNSResolvSkipsForeignNamespace is the kube-system pin: a user
// pod named coredns-*/node-local-dns-* outside kube-system matches
// the name regex but is never a pause-kill target.
func TestDNSResolvSkipsForeignNamespace(t *testing.T) {
	e := fixture(t)
	wdepstest.WriteFile(t, e.ResolvConf, "nameserver 10.96.0.10\n")
	p := e.DNSPod("coredns-abc12-def34", wdepstest.UIDA)
	p.Namespace = "default"
	if _, err := e.CS.CoreV1().Pods("default").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	e.MkProc(t, 8005, "S", "", "")
	e.MkTask(t, wdepstest.UIDA, "pause", 8005)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8005", "root/etc/resolv.conf"), "nameserver 8.8.8.8\n")

	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if len(e.Kills) != 0 {
		t.Fatal("foreign-namespace coredns-named pod pause killed")
	}
}

func TestR11KonnectivityProcUnreadablePreservesLatchAndFails(t *testing.T) {
	t.Run("environ_0000_without_cmdline_agent_id_aborts_and_recovers", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		// proxy-agent cmdline WITHOUT --agent-identifiers=host=, relies on environ NODE_IP.
		e.MkProc(t, 6001, "S", "/proxy-agent\x00--proxy-server-host=1.2.3.4\x00", "NODE_IP=10.9.9.9\x00")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "6001", "stat"),
			"6001 (proxy-agent) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")

		e.H.Cycle(context.Background())
		if !e.H.State.Exists(latchdefs.LatchKonnectivityIPMismatch) {
			t.Fatal("setup: LatchKonnectivityIPMismatch not armed")
		}
		chk := wdepstest.Check[*pods.KonnCheck](e.H, wdeps.CheckKonn)
		if chk.Fails != 1 {
			t.Fatalf("setup Fails=%d want 1", chk.Fails)
		}

		envPath := filepath.Join(e.ProcDir, "6001", "environ")
		if err := os.Chmod(envPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(envPath, 0o644) })

		e.H.Cycle(context.Background())
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKonn, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if !e.H.State.Exists(latchdefs.LatchKonnectivityIPMismatch) {
			t.Fatal("LatchKonnectivityIPMismatch falsely exited when /proc/6001/environ returned 0o000")
		}
		if chk.Fails != 1 {
			t.Fatalf("Fails=%d want preserved 1", chk.Fails)
		}

		// Restore environ with matching nodeIP -> exits latch cleanly.
		if err := os.Chmod(envPath, 0o644); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, envPath, "NODE_IP=10.1.2.3\x00")
		e.H.Cycle(context.Background())
		if e.H.State.Exists(latchdefs.LatchKonnectivityIPMismatch) {
			t.Fatal("LatchKonnectivityIPMismatch did not exit after environ recovery")
		}
	})

	t.Run("cmdline_0000_on_proxy_agent_comm_aborts_and_enoent_clears", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		e.MkProc(t, 6002, "S", "/proxy-agent\x00--proxy-server-host=1.2.3.4\x00", "NODE_IP=10.9.9.9\x00")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "6002", "stat"),
			"6002 (proxy-agent) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")

		e.H.Cycle(context.Background())
		if !e.H.State.Exists(latchdefs.LatchKonnectivityIPMismatch) {
			t.Fatal("setup: LatchKonnectivityIPMismatch not armed")
		}
		chk := wdepstest.Check[*pods.KonnCheck](e.H, wdeps.CheckKonn)

		cmdPath := filepath.Join(e.ProcDir, "6002", "cmdline")
		if err := os.Chmod(cmdPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cmdPath, 0o644) })

		e.H.Cycle(context.Background())
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKonn, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if !e.H.State.Exists(latchdefs.LatchKonnectivityIPMismatch) {
			t.Fatal("LatchKonnectivityIPMismatch falsely exited when /proc/6002/cmdline returned 0o000")
		}
		if chk.Fails != 1 {
			t.Fatalf("Fails=%d want preserved 1", chk.Fails)
		}

		// Exited PID (ENOENT) exits latch cleanly.
		_ = os.Chmod(cmdPath, 0o644)
		_ = os.RemoveAll(filepath.Join(e.ProcDir, "6002"))
		e.H.Cycle(context.Background())
		if e.H.State.Exists(latchdefs.LatchKonnectivityIPMismatch) {
			t.Fatal("LatchKonnectivityIPMismatch did not exit after PID exited (ENOENT)")
		}
	})
}

func runWithFIFOsGuard(t *testing.T, fifoPaths []string, fn func()) {
	t.Helper()
	t.Cleanup(func() {
		for _, p := range fifoPaths {
			if f, err := os.OpenFile(p, os.O_RDWR, 0); err == nil {
				_ = f.Close()
			}
		}
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("blocked opening FIFO in %v (violates D/Z/X mmBlocked safety)", fifoPaths)
	}
}

func TestR14KonnectivityDZXStateSkipsCmdlineAndEnviron(t *testing.T) {
	mkFIFOProc := func(t *testing.T, e *env, pid int, state string) []string {
		t.Helper()
		pdir := filepath.Join(e.ProcDir, fmt.Sprint(pid))
		wdepstest.WriteFile(t, filepath.Join(pdir, "stat"),
			fmt.Sprintf("%d (proxy-agent) %s 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n", pid, state))
		cmdFIFO := filepath.Join(pdir, "cmdline")
		envFIFO := filepath.Join(pdir, "environ")
		if err := unix.Mkfifo(cmdFIFO, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mkfifo(envFIFO, 0o644); err != nil {
			t.Fatal(err)
		}
		return []string{cmdFIFO, envFIFO}
	}

	t.Run("dstate_proxy_agent_fifo_aborts_without_blocking", func(t *testing.T) {
		e := fixture(t)
		fifos := mkFIFOProc(t, e, 6100, "D")
		chk := e.H.Check(wdeps.CheckKonn)
		runWithFIFOsGuard(t, fifos, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{6100} },
				PidsOK:       func() bool { return true },
			})
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKonn, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1 for D-state proxy-agent candidate", got)
		}
	})

	t.Run("zx_state_proxy_agent_fifo_skips_without_blocking", func(t *testing.T) {
		e := fixture(t)
		var fifos []string
		fifos = append(fifos, mkFIFOProc(t, e, 6101, "Z")...)
		fifos = append(fifos, mkFIFOProc(t, e, 6102, "X")...)
		chk := e.H.Check(wdeps.CheckKonn)
		runWithFIFOsGuard(t, fifos, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{6101, 6102} },
				PidsOK:       func() bool { return true },
			})
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKonn, "ok")); got != 1 {
			t.Fatalf("ok=%v want 1", got)
		}
	})
}

func TestR15KonnectivityStatsOnceOmissionAndEnvironFIFO(t *testing.T) {
	mkFIFOProc := func(t *testing.T, e *env, pid int, comm, state string) (string, []string) {
		t.Helper()
		pdir := filepath.Join(e.ProcDir, fmt.Sprint(pid))
		statPath := filepath.Join(pdir, "stat")
		wdepstest.WriteFile(t, statPath,
			fmt.Sprintf("%d (%s) %s 1 1 1 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n", pid, comm, state))
		cmdFIFO := filepath.Join(pdir, "cmdline")
		envFIFO := filepath.Join(pdir, "environ")
		if err := unix.Mkfifo(cmdFIFO, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mkfifo(envFIFO, 0o644); err != nil {
			t.Fatal(err)
		}
		return statPath, []string{cmdFIFO, envFIFO}
	}

	t.Run("statsonce_omits_xstate_pid_fifo_cmdline_never_opened", func(t *testing.T) {
		e := fixture(t)
		_, fifos := mkFIFOProc(t, e, 6200, "proxy-agent", "X")
		chk := e.H.Check(wdeps.CheckKonn)
		runWithFIFOsGuard(t, fifos, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{6200} },
				PidsOK:       func() bool { return true },
				StatsOnce:    func() map[int]procfs.Stat { return map[int]procfs.Stat{} },
			})
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKonn, "ok")); got != 1 {
			t.Fatalf("ok=%v want 1", got)
		}
	})

	t.Run("statsonce_omits_dstate_proxy_agent_preserves_latch_and_fails", func(t *testing.T) {
		e := fixture(t)
		e.MkProc(t, 6201, "S", "/proxy-agent\x00--proxy-server-host=1.2.3.4\x00", "NODE_IP=10.9.9.9\x00")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "6201", "stat"),
			"6201 (proxy-agent) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
		e.H.Cycle(context.Background())
		if !e.H.State.Exists(latchdefs.LatchKonnectivityIPMismatch) {
			t.Fatal("setup: LatchKonnectivityIPMismatch not armed")
		}
		chk := wdepstest.Check[*pods.KonnCheck](e.H, wdeps.CheckKonn)
		if chk.Fails != 1 {
			t.Fatalf("setup Fails=%d want 1", chk.Fails)
		}

		// PID 6201 replaced by D-state proxy-agent with FIFO cmdline/environ omitted from StatsOnce.
		_ = os.RemoveAll(filepath.Join(e.ProcDir, "6201"))
		_, fifos := mkFIFOProc(t, e, 6201, "proxy-agent", "D")
		runWithFIFOsGuard(t, fifos, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{6201} },
				PidsOK:       func() bool { return true },
				StatsOnce:    func() map[int]procfs.Stat { return map[int]procfs.Stat{} },
			})
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKonn, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if !e.H.State.Exists(latchdefs.LatchKonnectivityIPMismatch) {
			t.Fatal("LatchKonnectivityIPMismatch falsely exited when D-state proxy-agent omitted from StatsOnce")
		}
		if chk.Fails != 1 {
			t.Fatalf("Fails=%d want preserved 1", chk.Fails)
		}
	})

	t.Run("stale_statsonce_s_with_stat_0000_fifo_cmdline_and_environ_aborts", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		statPath, fifos := mkFIFOProc(t, e, 6202, "proxy-agent", "D")
		if err := os.Chmod(statPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(statPath, 0o644) })

		staleSnap := map[int]procfs.Stat{
			6202: {Comm: "proxy-agent", HasComm: true, Fields: []string{"S", "1"}},
		}
		chk := e.H.Check(wdeps.CheckKonn)
		runWithFIFOsGuard(t, fifos, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{6202} },
				PidsOK:       func() bool { return true },
				StatsOnce:    func() map[int]procfs.Stat { return staleSnap },
			})
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKonn, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
	})
}

func TestKonnUnitFileUnreadableAbortsPreservesLatch(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)
	e.MkProc(t, 7101, "S", fmt.Sprintf(proxyCmdline, "10.9.9.9"), "NODE_IP=10.9.9.9\x00")
	e.H.Cycle(context.Background())
	if !e.H.State.Exists(latchdefs.LatchKonnectivityIPMismatch) {
		t.Fatal("setup: LatchKonnectivityIPMismatch not armed")
	}
	chk := wdepstest.Check[*pods.KonnCheck](e.H, wdeps.CheckKonn)
	if chk.Fails != 1 {
		t.Fatalf("setup Fails=%d want 1", chk.Fails)
	}

	unitFile := e.H.Cfg.K0sWorkerUnitFile
	if err := os.Chmod(unitFile, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unitFile, 0o644) })

	e.H.Cycle(context.Background())
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKonn, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if !e.H.State.Exists(latchdefs.LatchKonnectivityIPMismatch) {
		t.Fatal("LatchKonnectivityIPMismatch falsely exited when K0sWorkerUnitFile returned EACCES")
	}
	if chk.Fails != 1 {
		t.Fatalf("Fails=%d want preserved 1", chk.Fails)
	}

	// Restore unit file with matching IP -> exits latch cleanly.
	if err := os.Chmod(unitFile, 0o644); err != nil {
		t.Fatal(err)
	}
	e.MkProc(t, 7101, "S", fmt.Sprintf(proxyCmdline, "10.1.2.3"), "NODE_IP=10.1.2.3\x00")
	e.H.Cycle(context.Background())
	if e.H.State.Exists(latchdefs.LatchKonnectivityIPMismatch) {
		t.Fatal("LatchKonnectivityIPMismatch did not exit after recovery")
	}
}

func TestW13PodTeardownHoldContinuesAndPreservesWedgeLatch(t *testing.T) {
	e := fixture(t)
	var holdCalls atomic.Int64
	e.H.Cfg.Coord = &nodecoord.Coord{
		Now: func() time.Time { return e.Now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			holdCalls.Add(1)
			return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
		},
	}

	deadPod1 := e.TerminatingPod("dead-first", "default", wdepstest.UIDA, 20*time.Minute)
	e.MkTask(t, wdepstest.UIDA, "app", 7701) // dead pid -> force-delete eligible
	deadPod2 := e.TerminatingPod("dead-second", "default", wdepstest.UIDC, 20*time.Minute)
	e.MkTask(t, wdepstest.UIDC, "app", 7703) // second delete-eligible pod
	wedgedPod := e.TerminatingPod("wedged-third", "default", wdepstest.UIDB, 40*time.Minute)
	e.MkProc(t, 7702, "S", "", "")
	e.MkTask(t, wdepstest.UIDB, "app", 7702) // live task past StuckWedgeAge -> wedged

	for _, pod := range []*corev1.Pod{deadPod1, deadPod2, wedgedPod} {
		if _, err := e.CS.CoreV1().Pods("default").Create(context.Background(), pod, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}

	chk := wdepstest.Check[*pods.PodTeardownCheck](e.H, wdeps.CheckTeardown)
	// Idle cycle (zero Terminating pods) and live-task-only cycle must make 0 HoldLocalAction calls.
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	chk.Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         []corev1.Pod{*wedgedPod},
	})
	if got := holdCalls.Load(); got != 0 {
		t.Fatalf("expected 0 HoldLocalAction calls without force-delete candidates, got %d", got)
	}

	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         []corev1.Pod{*deadPod1, *deadPod2, *wedgedPod},
	}
	chk.Run(context.Background(), ce)
	e.Now = e.Now.Add(5 * time.Minute) // past nodecoord GetAnnos cache TTL
	chk.Run(context.Background(), ce)

	if dels := wdepstest.DeleteActions(e.CS); len(dels) != 0 {
		t.Fatalf("force-delete fired while held: %+v", dels)
	}
	if !e.H.State.Exists(latchdefs.LatchPodTeardownWedged) {
		t.Fatal("LatchPodTeardownWedged lost when earlier pod skipped under HoldLocalAction")
	}
	if holdCalls.Load() != 2 {
		t.Fatalf("HoldLocalAction GetAnnos calls=%d want 2 (1 per cycle with force-delete candidates)", holdCalls.Load())
	}
}
