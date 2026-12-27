// kube_proxy_nft_test.go — Wave 3 (#11) tests for kube-proxy nftables table
// wipe detection and opt-in single-node bounce.
package nethealth

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/systemd"
)

func newFakeUnitSystemd(active map[string]bool) *systemd.Client {
	return systemd.New(systemd.Config{
		HostRoot: "/",
		RunCmd: func(_ context.Context, argv []string) (string, error) {
			if len(argv) >= 3 && argv[1] == "is-active" {
				if active[argv[2]] {
					return "active\n", nil
				}
				return "inactive\n", nil
			}
			return "", nil
		},
	})
}

func TestDetectKubeProxyNFTablesMode(t *testing.T) {
	proc := t.TempDir()
	pidDir := filepath.Join(proc, "4242")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "cmdline"),
		[]byte("/usr/local/bin/kube-proxy\x00--proxy-mode=nftables\x00--v=2\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !detectKubeProxyNFTablesMode(proc) {
		t.Fatal("expected nftables kube-proxy detection to return true")
	}
	if !hasKubeProxyNFTTable("table inet firewalld\ntable ip kube-proxy\n") {
		t.Fatal("expected table ip kube-proxy to be detected")
	}
	if hasKubeProxyNFTTable("table inet firewalld\ntable ip nat\n") {
		t.Fatal("unexpected table ip kube-proxy match")
	}

	t.Run("detects mode nftables via --config YAML", func(t *testing.T) {
		procCfg := t.TempDir()
		pidDir := filepath.Join(procCfg, "5151")
		cfgDir := filepath.Join(pidDir, "root", "var", "lib", "kube-proxy")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "config.conf"),
			[]byte("apiVersion: kubeproxy.config.k8s.io/v1alpha1\nkind: KubeProxyConfiguration\nmode: \"nftables\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pidDir, "cmdline"),
			[]byte("/usr/local/bin/kube-proxy\x00--config=/var/lib/kube-proxy/config.conf\x00"), 0o644); err != nil {
			t.Fatal(err)
		}
		if !detectKubeProxyNFTablesMode(procCfg) {
			t.Fatal("expected nftables kube-proxy detection via --config YAML to return true")
		}
	})

	t.Run("ignores --config YAML when mode is iptables", func(t *testing.T) {
		procCfg := t.TempDir()
		pidDir := filepath.Join(procCfg, "5152")
		cfgDir := filepath.Join(pidDir, "root", "var", "lib", "kube-proxy")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "config.conf"),
			[]byte("apiVersion: kubeproxy.config.k8s.io/v1alpha1\nkind: KubeProxyConfiguration\nmode: iptables\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pidDir, "cmdline"),
			[]byte("/usr/local/bin/kube-proxy\x00--config\x00/var/lib/kube-proxy/config.conf\x00"), 0o644); err != nil {
			t.Fatal(err)
		}
		if detectKubeProxyNFTablesMode(procCfg) {
			t.Fatal("expected iptables mode in --config YAML to return false")
		}
	})

	t.Run("opens containerized /proc/<pid>/root symlink via OpenRoot without collapsing to host /", func(t *testing.T) {
		procCfg := t.TempDir()
		containerRoot := t.TempDir()
		// Simulate Kubernetes ConfigMap symlink chain inside the container rootfs.
		dataDir := filepath.Join(containerRoot, "var", "lib", "kube-proxy", "..2026_12_27")
		if err := os.MkdirAll(dataDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataDir, "config.conf"),
			[]byte("apiVersion: kubeproxy.config.k8s.io/v1alpha1\nkind: KubeProxyConfiguration\nmode: nftables\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		kpDir := filepath.Join(containerRoot, "var", "lib", "kube-proxy")
		if err := os.Symlink("..2026_12_27", filepath.Join(kpDir, "..data")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("..data/config.conf", filepath.Join(kpDir, "config.conf")); err != nil {
			t.Fatal(err)
		}
		pidDir := filepath.Join(procCfg, "6161")
		if err := os.MkdirAll(pidDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(containerRoot, filepath.Join(pidDir, "root")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pidDir, "cmdline"),
			[]byte("/usr/local/bin/kube-proxy\x00--config=/var/lib/kube-proxy/config.conf\x00"), 0o644); err != nil {
			t.Fatal(err)
		}
		if !detectKubeProxyNFTablesModeWithHostRoot(procCfg, filepath.Join(t.TempDir(), "empty-host")) {
			t.Fatal("expected nftables detection through /proc/<pid>/root symlinked container rootfs")
		}
		// Traversal / NUL / relative paths must be rejected.
		for _, bad := range []string{"", "relative/config.conf", "/var/lib/../../etc/passwd", "/var/lib/kube-proxy/bad\x00.conf"} {
			if _, err := readKubeProxyConfigFromProcRoot(procCfg, "6161", bad, 1<<20); err == nil {
				t.Fatalf("expected invalid path %q to be rejected", bad)
			}
		}
	})
}

func TestCheckKubeProxyNFTObserveAndOptInBounce(t *testing.T) {
	mkPod := func(name, node, uid string, ready bool) *corev1.Pod {
		condStatus := corev1.ConditionFalse
		if ready {
			condStatus = corev1.ConditionTrue
		}
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: "kube-system",
				UID:       types.UID(uid),
				Labels:    map[string]string{"k8s-app": "kube-proxy"},
			},
			Spec: corev1.PodSpec{NodeName: node},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				Conditions: []corev1.PodCondition{
					{Type: corev1.PodReady, Status: condStatus},
				},
			},
		}
	}

	t.Run("observe-only by default sets gauge after 2 cycles without deleting pod", func(t *testing.T) {
		cs := k8sfake.NewClientset(mkPod("kube-proxy-a", "worker-1", "uid-1", true))
		nh, err := New(Config{
			Base: subframe.Base{
				WatchdogStateDir: t.TempDir(),
				Systemd:          newFakeUnitSystemd(map[string]bool{"firewalld.service": true}),
			},
			Client:               cs,
			NodeName:             "worker-1",
			kubeProxyNFTActiveFn: func() bool { return true },
			runHostCmd: func(_ context.Context, argv []string) (string, error) {
				t.Fatalf("unexpected runHostCmd (NSNet) call %v; nft must use runMountCmd (NSMountNet)", argv)
				return "", nil
			},
			runMountCmd: func(_ context.Context, _ []string) (string, error) {
				return "table inet firewalld\n", nil
			},
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}

		// Cycle 1: below 2-cycle threshold.
		nh.checkKubeProxyNFT(context.Background())
		if v := testutil.ToFloat64(nh.kubeProxyNFTTableMissing); v != 0 {
			t.Fatalf("cycle 1 gauge = %v, want 0", v)
		}
		// Cycle 2: gauge flips to 1, pod NOT deleted (observe-only default).
		nh.checkKubeProxyNFT(context.Background())
		if v := testutil.ToFloat64(nh.kubeProxyNFTTableMissing); v != 1 {
			t.Fatalf("cycle 2 gauge = %v, want 1", v)
		}
		pods, _ := cs.CoreV1().Pods("kube-system").List(context.Background(), metav1.ListOptions{})
		if len(pods.Items) != 1 {
			t.Fatalf("observe-only deleted pod: remaining=%d", len(pods.Items))
		}
	})

	t.Run("opt-in bounce deletes local kube-proxy pod on healthy fleet", func(t *testing.T) {
		cs := k8sfake.NewClientset(
			mkPod("kube-proxy-a", "worker-1", "uid-1", true),
			mkPod("kube-proxy-b", "worker-2", "uid-2", true),
		)
		nh, err := New(Config{
			Base: subframe.Base{
				WatchdogStateDir: t.TempDir(),
				Systemd:          newFakeUnitSystemd(map[string]bool{"ufw.service": true}),
			},
			Client:                    cs,
			NodeName:                  "worker-1",
			kubeProxyNFTBounceEnabled: true,
			kubeProxyNFTActiveFn:      func() bool { return true },
			runHostCmd: func(_ context.Context, argv []string) (string, error) {
				t.Fatalf("unexpected runHostCmd (NSNet) call %v; nft must use runMountCmd (NSMountNet)", argv)
				return "", nil
			},
			runMountCmd: func(_ context.Context, _ []string) (string, error) {
				return "table inet filter\n", nil
			},
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}

		nh.checkKubeProxyNFT(context.Background())
		nh.checkKubeProxyNFT(context.Background())
		if _, err := cs.CoreV1().Pods("kube-system").Get(context.Background(), "kube-proxy-a", metav1.GetOptions{}); err == nil {
			t.Fatal("expected local kube-proxy-a pod to be bounced")
		}
		if _, err := cs.CoreV1().Pods("kube-system").Get(context.Background(), "kube-proxy-b", metav1.GetOptions{}); err != nil {
			t.Fatalf("peer kube-proxy-b should not be deleted: %v", err)
		}
	})

	t.Run("aborts bounce when >=2 kube-proxy pods unready", func(t *testing.T) {
		cs := k8sfake.NewClientset(
			mkPod("kube-proxy-a", "worker-1", "uid-1", false),
			mkPod("kube-proxy-b", "worker-2", "uid-2", false),
		)
		nh, err := New(Config{
			Base: subframe.Base{
				WatchdogStateDir: t.TempDir(),
				Systemd:          newFakeUnitSystemd(map[string]bool{"firewalld.service": true}),
			},
			Client:                    cs,
			NodeName:                  "worker-1",
			kubeProxyNFTBounceEnabled: true,
			kubeProxyNFTActiveFn:      func() bool { return true },
			runHostCmd: func(_ context.Context, argv []string) (string, error) {
				t.Fatalf("unexpected runHostCmd (NSNet) call %v; nft must use runMountCmd (NSMountNet)", argv)
				return "", nil
			},
			runMountCmd: func(_ context.Context, _ []string) (string, error) {
				return "table inet firewalld\n", nil
			},
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}

		nh.checkKubeProxyNFT(context.Background())
		nh.checkKubeProxyNFT(context.Background())
		if _, err := cs.CoreV1().Pods("kube-system").Get(context.Background(), "kube-proxy-a", metav1.GetOptions{}); err != nil {
			t.Fatalf("multi-node blast-radius guard should abort bounce: %v", err)
		}
	})
}
