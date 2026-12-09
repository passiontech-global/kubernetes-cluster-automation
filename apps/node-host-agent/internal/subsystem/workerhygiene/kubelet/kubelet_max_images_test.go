// kubelet_max_images_test.go — observe-only --node-status-max-images audit
// unit tests covering cmdline -1 / >50 / <=50, config YAML fallback,
// textfile metrics, deduped Warning Event, Gated() respect, and zero restarts.
package kubelet_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

func writeFakeKubeletProc(t *testing.T, procRoot string, pid string, args []string) {
	t.Helper()
	pdir := filepath.Join(procRoot, pid)
	if err := os.MkdirAll(pdir, 0o755); err != nil {
		t.Fatal(err)
	}
	statLine := pid + " (kubelet) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n"
	if err := os.WriteFile(filepath.Join(pdir, "stat"), []byte(statLine), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pdir, "status"), []byte("Uid:\t0\t0\t0\t0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pdir, "cgroup"), []byte("0::/system.slice/k0sworker.service\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmdline := strings.Join(args, "\x00") + "\x00"
	if err := os.WriteFile(filepath.Join(pdir, "cmdline"), []byte(cmdline), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestKubeletMaxImagesCmdlineUnlimitedAndOver50(t *testing.T) {
	for _, tc := range []struct {
		name         string
		args         []string
		wantVal      string
		wantExceeded string
		wantEvents   int
	}{
		{
			name:         "unlimited -1",
			args:         []string{"/usr/local/bin/kubelet", "--node-status-max-images=-1"},
			wantVal:      "node_agent_kubelet_node_status_max_images -1",
			wantExceeded: "node_agent_kubelet_node_status_max_images_exceeded 1",
			wantEvents:   1,
		},
		{
			name:         "over 50",
			args:         []string{"/usr/local/bin/kubelet", "--node-status-max-images", "120"},
			wantVal:      "node_agent_kubelet_node_status_max_images 120",
			wantExceeded: "node_agent_kubelet_node_status_max_images_exceeded 1",
			wantEvents:   1,
		},
		{
			name:         "bounded 50",
			args:         []string{"/usr/local/bin/kubelet", "--node-status-max-images=50"},
			wantVal:      "node_agent_kubelet_node_status_max_images 50",
			wantExceeded: "node_agent_kubelet_node_status_max_images_exceeded 0",
			wantEvents:   0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			writeFakeKubeletProc(t, e.ProcDir, "4242", tc.args)

			e.H.Cycle(context.Background())

			if e.SDRan("restart k0sworker.service") {
				t.Fatal("observe-only max-images audit must NEVER restart k0sworker")
			}
			promBytes, err := os.ReadFile(filepath.Join(e.H.PromTextfileDir(), "node-agent-kubelet-max-images.prom"))
			if err != nil {
				t.Fatalf("read textfile: %v", err)
			}
			prom := string(promBytes)
			if !strings.Contains(prom, tc.wantVal) || !strings.Contains(prom, tc.wantExceeded) {
				t.Fatalf("unexpected prom textfile:\n%s", prom)
			}
			evs, err := e.CS.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if len(evs.Items) != tc.wantEvents {
				t.Fatalf("events=%d want %d (%+v)", len(evs.Items), tc.wantEvents, evs.Items)
			}
			if tc.wantEvents > 0 {
				if !strings.Contains(e.LogLines(t), "node-status-max-images") {
					t.Fatalf("expected warning in watchdog log, got:\n%s", e.LogLines(t))
				}
				// Second cycle inside cooldown must NOT emit duplicate event.
				e.H.Cycle(context.Background())
				evs2, _ := e.CS.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
				if len(evs2.Items) != 1 {
					t.Fatalf("expected deduped event count 1, got %d", len(evs2.Items))
				}
			}
		})
	}
}

func TestKubeletMaxImagesConfigYAMLAndGated(t *testing.T) {
	e := fixture(t)
	hostRoot := t.TempDir()
	e.H.Cfg.HostRoot = hostRoot
	cfgDir := filepath.Join(hostRoot, "var", "lib", "k0s")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "kubelet-config.yaml"),
		[]byte("apiVersion: kubelet.config.k8s.io/v1beta1\nnodeStatusMaxImages: 75\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeFakeKubeletProc(t, e.ProcDir, "4242", []string{"/usr/local/bin/kubelet", "--config=/var/lib/k0s/kubelet-config.yaml"})

	// When workerhygiene gates off (k0sworker inactive), audit must respect Gated().
	e.SDReply.Set("systemctl is-active k0sworker.service", "inactive\n")
	e.H.Cycle(context.Background())
	if _, err := os.Stat(filepath.Join(e.H.PromTextfileDir(), "node-agent-kubelet-max-images.prom")); !os.IsNotExist(err) {
		t.Fatalf("expected gated check to skip max-images audit, got err=%v", err)
	}

	// Active k0sworker -> config YAML value 75 is flagged observe-only.
	e.SDReply.Set("systemctl is-active k0sworker.service", "active\n")
	e.H.Cycle(context.Background())
	if e.SDRan("restart k0sworker.service") {
		t.Fatal("observe-only max-images audit must NEVER restart k0sworker")
	}
	promBytes, err := os.ReadFile(filepath.Join(e.H.PromTextfileDir(), "node-agent-kubelet-max-images.prom"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(promBytes), "node_agent_kubelet_node_status_max_images 75") ||
		!strings.Contains(string(promBytes), "node_agent_kubelet_node_status_max_images_exceeded 1") {
		t.Fatalf("unexpected prom textfile:\n%s", string(promBytes))
	}
	evs, _ := e.CS.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if len(evs.Items) != 1 || evs.Items[0].Reason != "KubeletNodeStatusMaxImagesExcessive" {
		t.Fatalf("unexpected events: %+v", evs.Items)
	}
	_ = wdeps.CheckKubeletCert
}
