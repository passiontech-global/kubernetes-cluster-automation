package pki_test

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/pki"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestKonnectivityLiveTLSSANValidation(t *testing.T) {
	t.Run("matching_ip_and_dns_san_reports_zero_mismatch_and_no_events", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			extAddr string
			cert    func(now time.Time) *x509.Certificate
		}{
			{
				name:    "ip_san",
				extAddr: "203.0.113.10",
				cert: func(now time.Time) *x509.Certificate {
					return &x509.Certificate{
						SerialNumber: big.NewInt(1),
						NotBefore:    now.Add(-24 * time.Hour),
						NotAfter:     now.Add(90 * 24 * time.Hour),
						IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("203.0.113.10")},
					}
				},
			},
			{
				name:    "dns_san",
				extAddr: "k8s-cp.example.internal",
				cert: func(now time.Time) *x509.Certificate {
					return &x509.Certificate{
						SerialNumber: big.NewInt(2),
						NotBefore:    now.Add(-24 * time.Hour),
						NotAfter:     now.Add(90 * 24 * time.Hour),
						DNSNames:     []string{"kubernetes", "k8s-cp.example.internal"},
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := fixture(t)
				cs := fake.NewClientset()
				e.H.Cfg.KubeClient = cs
				e.H.Cfg.NodeName = "ctl-01"
				k0sCfg := filepath.Join(t.TempDir(), "k0s.yaml")
				testutil.WriteFile(t, k0sCfg, "spec:\n  api:\n    externalAddress: "+tc.extAddr+"\n")
				e.H.Cfg.K0sConfigFile = k0sCfg
				e.H.Cfg.PKIDrift.Pairs = nil
				e.H.Cfg.TLSCertFn = func(_ context.Context, addr string) (*x509.Certificate, error) {
					if addr != "127.0.0.1:8132" {
						t.Fatalf("unexpected TLSCertFn addr %q", addr)
					}
					return tc.cert(e.Now), nil
				}

				cdepstest.Check[*pki.DriftCheck](e.H, cdeps.CheckPKIDrift).Run(context.Background())

				if got := promtest.ToFloat64(e.H.Deps.KonnTLSSANMismatch); got != 0 {
					t.Fatalf("KonnTLSSANMismatch=%v want 0", got)
				}
				if got := promtest.ToFloat64(e.H.Deps.KonnTLSCertDaysRemaining); got < 89 || got > 91 {
					t.Fatalf("KonnTLSCertDaysRemaining=%v want ~90", got)
				}
				evs, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if len(evs.Items) != 0 {
					t.Fatalf("unexpected events on valid SAN: %+v", evs.Items)
				}
				if e.RstN() != 0 {
					t.Fatalf("unexpected restarts: count=%d", e.RstN())
				}
			})
		}
	})

	t.Run("mismatch_and_expiry_emit_metrics_and_warning_events_without_restarting", func(t *testing.T) {
		e := fixture(t)
		cs := fake.NewClientset()
		e.H.Cfg.KubeClient = cs
		e.H.Cfg.NodeName = "ctl-01"
		e.H.Cfg.Sig13.Mode = cdeps.ModeEnforce
		k0sCfg := filepath.Join(t.TempDir(), "k0s.yaml")
		testutil.WriteFile(t, k0sCfg, "spec:\n  api:\n    externalAddress: 198.51.100.42\n")
		e.H.Cfg.K0sConfigFile = k0sCfg

		// Seed matching on-disk and socket konnectivity-server cert (no PKI reload drift),
		// but missing 198.51.100.42 from SANs (only in CN) and expiring in 5 days!
		dialCount := 0
		e.H.Cfg.PKIDrift.Pairs = []cdeps.PKIDriftPair{
			{CertFile: filepath.Join(t.TempDir(), "missing.crt"), Addr: "127.0.0.1:8132", Unit: "k0scontroller.service"},
		}
		e.H.Cfg.TLSCertFn = func(_ context.Context, addr string) (*x509.Certificate, error) {
			dialCount++
			return &x509.Certificate{
				SerialNumber: big.NewInt(10),
				Subject:      pkix.Name{CommonName: "198.51.100.42"}, // CN alone must NOT satisfy SAN check
				NotBefore:    e.Now.Add(-300 * 24 * time.Hour),
				NotAfter:     e.Now.Add(5 * 24 * time.Hour),
				IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
				DNSNames:     []string{"konnectivity-server"},
			}, nil
		}

		chk := cdepstest.Check[*pki.DriftCheck](e.H, cdeps.CheckPKIDrift)
		chk.Run(context.Background())
		chk.Run(context.Background()) // second cycle inside 1h cooldown must not duplicate Warning Events

		if dialCount != 2 {
			t.Fatalf("dialCount=%d want 2 (once per cycle)", dialCount)
		}
		if got := promtest.ToFloat64(e.H.Deps.KonnTLSSANMismatch); got != 1 {
			t.Fatalf("KonnTLSSANMismatch=%v want 1", got)
		}
		if got := promtest.ToFloat64(e.H.Deps.KonnTLSCertDaysRemaining); got < 4.9 || got > 5.1 {
			t.Fatalf("KonnTLSCertDaysRemaining=%v want ~5", got)
		}
		if e.RstN() != 0 {
			t.Fatalf("observe-only SAN/expiry check must NEVER restart k0scontroller, got count=%d", e.RstN())
		}

		evs, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		reasons := map[string]bool{}
		for _, ev := range evs.Items {
			if ev.Type != corev1.EventTypeWarning {
				t.Fatalf("expected Warning event, got %+v", ev)
			}
			reasons[ev.Reason] = true
		}
		if !reasons["KonnectivityTLSSANMismatch"] || !reasons["KonnectivityTLSCertExpiring"] {
			t.Fatalf("missing expected Warning Event reasons, got %+v", evs.Items)
		}
		if len(evs.Items) != 2 {
			t.Fatalf("expected cooldown to dedupe to 2 events, got %d (%+v)", len(evs.Items), evs.Items)
		}
		logStr := e.LogLines()
		if !strings.Contains(logStr, "198.51.100.42") {
			t.Fatalf("expected externalAddress in suspect log:\n%s", logStr)
		}
	})
}
