// pki_wave1_test.go — Wave 1 unit tests for kubeconfig_cert_expiry HostRoot (P1 #13),
// pki_cert_drift embedded-kine skip & kine.service NeedQuorum (P2), and
// konnectivity_san expiry check when externalAddress is empty (P2).
package pki_test

import (
	"context"
	"crypto/x509"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/pki"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestKubeconfigCertExpiryHostRootAbsoluteRef(t *testing.T) {
	e := fixture(t)
	hostRoot := filepath.Join(t.TempDir(), "host")
	k0sDir := filepath.Join(hostRoot, "var", "lib", "k0s")
	pkiDir := filepath.Join(k0sDir, "pki")
	if err := os.MkdirAll(pkiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	e.H.Cfg.HostRoot = hostRoot
	e.H.Cfg.K0sDir = k0sDir
	e.H.Cfg.TextfileDir = filepath.Join(t.TempDir(), "textfile")

	// Rotating k0s kubelet.conf points to an absolute host path that only exists
	// beneath HostRoot inside a DaemonSet pod.
	testutil.WriteFile(t, filepath.Join(pkiDir, "kubelet-client-current.pem"),
		string(testClientCertPEM(t, e.Now.Add(6*24*time.Hour))))
	testutil.WriteFile(t, filepath.Join(k0sDir, "kubelet.conf"),
		kubeconfigWithFileRef("/var/lib/k0s/pki/kubelet-client-current.pem"))

	cdepstest.Check[*pki.KubeCertCheck](e.H, cdeps.CheckKubeCert).Run(context.Background())

	if !e.HasState(cdeps.StateKubeCertExpiring) {
		t.Fatal("HostRoot-prefixed absolute kubeconfig client-certificate was not monitored")
	}
	v, ok := textfileSample(t, e.H.Cfg.TextfileDir, "node-agent-kubeconfig-cert.prom", pki.CertDaysMetric)
	if !ok || v <= 5.9 || v > 6.1 {
		t.Fatalf("min-days=%v ok=%v want ~6", v, ok)
	}
}

func TestPKIDriftSkipsKineServiceCertOnEmbeddedKineAndEnforcesQuorumOnStandaloneKine(t *testing.T) {
	t.Run("embedded_kine_skips_standalone_kine_service_2379_pair", func(t *testing.T) {
		e := fixture(t)
		e.MkProc(t, 4100, "kine", []string{"kine"}, 1000) // inside k0scontroller.service
		certPath := filepath.Join(t.TempDir(), "kine-server.crt")
		testutil.WriteFile(t, certPath, string(testClientCertPEM(t, e.Now.Add(90*24*time.Hour))))
		e.H.Cfg.PKIDrift.Pairs = []cdeps.PKIDriftPair{
			{CertFile: certPath, Addr: "127.0.0.1:2379", Unit: cdeps.KineServiceCgroupSubstr},
		}
		probed2379 := false
		e.H.Cfg.TLSCertFn = func(_ context.Context, addr string) (*x509.Certificate, error) {
			if strings.HasSuffix(addr, ":2379") {
				probed2379 = true
			}
			return &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: e.Now.Add(10 * 24 * time.Hour)}, nil
		}
		cdepstest.Check[*pki.DriftCheck](e.H, cdeps.CheckPKIDrift).Run(context.Background())
		if probed2379 {
			t.Fatal("embedded-kine host probed standalone kine.service :2379 cert pair")
		}
	})

	t.Run("standalone_kine_service_restart_enforces_peer_quorum", func(t *testing.T) {
		e := fixture(t)
		e.MkProc(t, 4200, "kine", []string{"kine"}, 1000)
		testutil.WriteFile(t, filepath.Join(e.Proc, "4200", "cgroup"), "0::/system.slice/kine.service\n")
		certPath := filepath.Join(t.TempDir(), "kine-server.crt")
		testutil.WriteFile(t, certPath, string(testClientCertPEM(t, e.Now.Add(90*24*time.Hour))))
		e.H.Cfg.PKIDrift.Pairs = []cdeps.PKIDriftPair{
			{CertFile: certPath, Addr: "127.0.0.1:2379", Unit: cdeps.KineServiceCgroupSubstr},
		}
		e.H.Cfg.PKIDrift.Cycles = 1
		e.H.Cfg.Sig13.Mode = cdeps.ModeEnforce
		e.H.Cfg.Hub.PeerAPI = "10.0.0.2:6443"
		e.EPReady = map[string]int{"10.0.0.2:6443": 1} // <2 ready apiserver endpoints -> quorum blocked!
		e.H.Cfg.TLSCertFn = func(_ context.Context, addr string) (*x509.Certificate, error) {
			if strings.HasSuffix(addr, ":2379") {
				return &x509.Certificate{SerialNumber: big.NewInt(999), NotAfter: e.Now.Add(5 * 24 * time.Hour)}, nil
			}
			return nil, os.ErrNotExist
		}

		cdepstest.Check[*pki.DriftCheck](e.H, cdeps.CheckPKIDrift).Run(context.Background())
		if e.RstN() != 0 {
			t.Fatalf("standalone kine.service restarted without peer quorum: %v", e.Rst)
		}
	})
}

func TestKonnectivityLiveTLSExpiryCheckedWhenExternalAddressEmpty(t *testing.T) {
	e := fixture(t)
	cs := fake.NewClientset()
	e.H.Cfg.KubeClient = cs
	e.H.Cfg.NodeName = "ctl-01"
	e.H.Cfg.K0sConfigFile = filepath.Join(t.TempDir(), "absent-k0s.yaml") // extAddr == ""
	e.H.Cfg.PKIDrift.Pairs = nil
	e.H.Cfg.TLSCertFn = func(_ context.Context, addr string) (*x509.Certificate, error) {
		if addr != "127.0.0.1:8132" {
			return nil, os.ErrNotExist
		}
		return &x509.Certificate{
			SerialNumber: big.NewInt(77),
			NotBefore:    e.Now.Add(-300 * 24 * time.Hour),
			NotAfter:     e.Now.Add(4 * 24 * time.Hour),
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}, nil
	}

	cdepstest.Check[*pki.DriftCheck](e.H, cdeps.CheckPKIDrift).Run(context.Background())

	if got := promtest.ToFloat64(e.H.Deps.KonnTLSCertDaysRemaining); got < 3.9 || got > 4.1 {
		t.Fatalf("KonnTLSCertDaysRemaining=%v want ~4 even when externalAddress is empty", got)
	}
	evs, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "KonnectivityTLSCertExpiring" {
		t.Fatalf("expected KonnectivityTLSCertExpiring warning event, got %+v", evs.Items)
	}
}
