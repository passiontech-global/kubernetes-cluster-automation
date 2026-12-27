// seams_wave1_test.go — Wave 1 unit tests for keepEtcdMetricsLine (P1 #9),
// NotifyFn process-owned socket skipping (P1 #15), kubeclient HostRoot +
// CurrentContext isolation (P1 #13 & P2), and RefreshWatchdogConf SocketPath (P1 #20).
package cdeps

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/sdnotify"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
)

func TestKeepEtcdMetricsLine(t *testing.T) {
	cases := []struct {
		line string
		want bool
	}{
		{`etcd_disk_wal_fsync_duration_seconds_bucket{le="0.016"} 12`, true},
		{`etcd_server_leader_changes_seen_total 2`, true},
		{`etcd_mvcc_db_compaction_pause_duration_seconds_bucket{le="0.5"} 8`, true},
		{`etcd_debugging_mvcc_db_compaction_pause_duration_milliseconds_bucket{le="500"} 8`, true},
		{`  etcd_debugging_mvcc_db_compaction_keys_total 4200`, true},
		{`etcd_mvcc_db_compaction_keys_total 4200`, true},
		{`# HELP etcd_mvcc_db_compaction_pause_duration_seconds ...`, false},
		{`go_goroutines 120`, false},
		{`process_resident_memory_bytes 1000`, false},
	}
	for _, tc := range cases {
		if got := keepEtcdMetricsLine([]byte(tc.line)); got != tc.want {
			t.Errorf("keepEtcdMetricsLine(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
}

func TestSeamsNotifyFnSkipsProcessOwnedSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "notify.sock")
	addr := &net.UnixAddr{Name: sock, Net: "unixgram"}
	srv, err := net.ListenUnixgram("unixgram", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	c := Config{Feeder: FeederConfig{NotifySocket: sock}}
	c.ApplyDefaults()

	release := sdnotify.ClaimProcessSocket(sock)
	if err := c.NotifyFn("WATCHDOG=1"); err != nil {
		release()
		t.Fatalf("NotifyFn on process-owned socket returned err=%v, want nil", err)
	}
	_ = srv.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	buf := make([]byte, 64)
	if n, _, rerr := srv.ReadFromUnix(buf); rerr == nil {
		release()
		t.Fatalf("received colliding datagram %q while socket was process-owned", buf[:n])
	}

	release()
	if err := c.NotifyFn("WATCHDOG=1"); err != nil {
		t.Fatalf("NotifyFn after release err=%v", err)
	}
	_ = srv.SetReadDeadline(time.Now().Add(time.Second))
	n, _, rerr := srv.ReadFromUnix(buf)
	if rerr != nil || string(buf[:n]) != "WATCHDOG=1" {
		t.Fatalf("after release datagram=%q err=%v, want WATCHDOG=1", buf[:n], rerr)
	}
}

func TestResolveRelHostAndLoadCredsCurrentContext(t *testing.T) {
	t.Run("ResolveRelHost_prefixes_absolute_path_with_HostRoot", func(t *testing.T) {
		got := ResolveRelHost("/host", "/host/var/lib/k0s/kubelet.conf", "/var/lib/k0s/pki/kubelet-client-current.pem")
		want := "/host/var/lib/k0s/pki/kubelet-client-current.pem"
		if got != want {
			t.Fatalf("ResolveRelHost = %q, want %q", got, want)
		}
	})

	t.Run("ResolveRelHost_rejects_traversal_and_symlink_escape", func(t *testing.T) {
		hr := t.TempDir()
		outside := filepath.Join(t.TempDir(), "secret.pem")
		writeFileT(t, outside, []byte("secret"))
		pkiDir := filepath.Join(hr, "var", "lib", "k0s", "pki")
		if err := os.MkdirAll(pkiDir, 0o755); err != nil {
			t.Fatal(err)
		}
		escapeLink := filepath.Join(pkiDir, "escape.pem")
		if err := os.Symlink(outside, escapeLink); err != nil {
			t.Fatal(err)
		}
		kc := filepath.Join(hr, "var", "lib", "k0s", "kubelet.conf")
		if got := ResolveRelHost(hr, kc, "/var/lib/k0s/../../etc/shadow"); got != "" {
			t.Fatalf("expected empty for abs traversal, got %q", got)
		}
		if got := ResolveRelHost(hr, kc, "../../../../../etc/shadow"); got != "" {
			t.Fatalf("expected empty for rel traversal escaping hostRoot, got %q", got)
		}
		if got := ResolveRelHost(hr, kc, "/var/lib/k0s/pki/escape.pem"); got != "" {
			t.Fatalf("expected empty for abs symlink escape, got %q", got)
		}
		if got := ResolveRelHost(hr, kc, "pki/escape.pem"); got != "" {
			t.Fatalf("expected empty for rel symlink escape, got %q", got)
		}
	})

	t.Run("ResolveRelHost_resolves_rotating_host_absolute_symlink_under_HostRoot", func(t *testing.T) {
		hr := t.TempDir()
		pkiDir := filepath.Join(hr, "var", "lib", "k0s", "pki")
		if err := os.MkdirAll(pkiDir, 0o755); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(pkiDir, "kubelet-client-2026-12-27.pem")
		writeFileT(t, target, []byte("ROTATING-CERT"))
		link := filepath.Join(pkiDir, "kubelet-client-current.pem")
		if err := os.Symlink("/var/lib/k0s/pki/kubelet-client-2026-12-27.pem", link); err != nil {
			t.Fatal(err)
		}
		kc := filepath.Join(hr, "var", "lib", "k0s", "kubelet.conf")
		got := ResolveRelHost(hr, kc, "/var/lib/k0s/pki/kubelet-client-current.pem")
		if got != target {
			t.Fatalf("ResolveRelHost(abs symlink) = %q, want %q", got, target)
		}
		b, err := os.ReadFile(got)
		if err != nil || string(b) != "ROTATING-CERT" {
			t.Fatalf("ReadFile(%q) = (%q, %v), want ROTATING-CERT", got, b, err)
		}
	})

	t.Run("loadCreds_respects_CurrentContext_and_never_mixes_authinfos", func(t *testing.T) {
		hostRoot := t.TempDir()
		d := newKubeDeps(t)
		d.Cfg.HostRoot = hostRoot

		certA, keyA, caA := genTestCert(t, "user-a")
		certB, keyB, caB := genTestCert(t, "user-b")
		_ = keyA

		pkiHostDir := filepath.Join(hostRoot, "var", "lib", "k0s", "pki")
		if err := os.MkdirAll(pkiHostDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeFileT(t, filepath.Join(pkiHostDir, "a.crt"), certA)
		writeFileT(t, filepath.Join(pkiHostDir, "b.crt"), certB)
		writeFileT(t, filepath.Join(pkiHostDir, "b.key"), keyB)
		writeFileT(t, filepath.Join(pkiHostDir, "a-ca.crt"), caA)
		writeFileT(t, filepath.Join(pkiHostDir, "b-ca.crt"), caB)

		kcYAML := `apiVersion: v1
kind: Config
current-context: ctx-b
clusters:
- name: cl-a
  cluster:
    server: https://10.0.0.1:6443
    certificate-authority: /var/lib/k0s/pki/a-ca.crt
- name: cl-b
  cluster:
    server: https://10.0.0.2:6443
    certificate-authority: /var/lib/k0s/pki/b-ca.crt
contexts:
- name: ctx-a
  context:
    cluster: cl-a
    user: user-a
- name: ctx-b
  context:
    cluster: cl-b
    user: user-b
users:
- name: user-a
  user:
    client-certificate: /var/lib/k0s/pki/a.crt
- name: user-b
  user:
    client-certificate: /var/lib/k0s/pki/b.crt
    client-key: /var/lib/k0s/pki/b.key
`
		if err := os.MkdirAll(filepath.Dir(d.Cfg.AdminKubeconfig), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFileT(t, d.Cfg.AdminKubeconfig, []byte(kcYAML))
		cert, key, ca, err := d.loadCreds()
		if err != nil {
			t.Fatalf("loadCreds err=%v", err)
		}
		if !bytes.Equal(cert, certB) || !bytes.Equal(key, keyB) || !bytes.Equal(ca, caB) {
			t.Fatal("loadCreds did not honor CurrentContext=ctx-b with HostRoot-resolved absolute paths")
		}
	})
}

func TestRefreshWatchdogConfReloadsCCMSocketPath(t *testing.T) {
	rel := newReloader(t, "API_LB_SOCKET=/run/api-local-lb-admin.sock\n")
	d := &Deps{
		Cfg: Config{
			Base: subframe.Base{
				HostRoot:    "/host",
				WatchdogSrc: rel,
			},
		},
		WdApplied: rel.Get(),
	}
	d.Cfg.ApplyDefaults()
	d.Cfg.CCMLeaseLoss.SocketPath = "/host/run/api-local-lb-admin.sock"

	if err := os.WriteFile(rel.Path, []byte("API_LB_SOCKET=/run/custom-haproxy.sock\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d.RefreshWatchdogConf()
	if got := d.Cfg.CCMLeaseLoss.SocketPath; got != "/host/run/custom-haproxy.sock" {
		t.Fatalf("CCMLeaseLoss.SocketPath=%q, want /host/run/custom-haproxy.sock", got)
	}
}
