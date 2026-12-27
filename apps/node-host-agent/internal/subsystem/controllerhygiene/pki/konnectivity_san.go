// konnectivity_san.go — W17-P2-4 live :8132 konnectivity-server TLS SAN
// and expiry validation (k0s#5940). Strictly observe-only: emits Prometheus
// metrics and rate-limited Warning Events on SAN mismatch or expiry, and
// NEVER restarts k0scontroller.
package pki

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/k0sconfig"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

const (
	defaultKonnectivityTLSAddr = "127.0.0.1:8132"
	// KonnTLSCertWarnDays matches KubeconfigCertMinDays (14d) for early
	// expiry warnings on the live :8132 konnectivity-server certificate.
	KonnTLSCertWarnDays = 14.0

	konnTLSSANEventBudget    = "last-konn-tls-san-event"
	konnTLSExpiryEventBudget = "last-konn-tls-expiry-event"
	konnTLSEventCooldown     = time.Hour
)

func konnectivityLiveAddr(pairs []cdeps.PKIDriftPair) string {
	for _, p := range pairs {
		if strings.HasSuffix(p.Addr, ":8132") {
			return p.Addr
		}
	}
	return defaultKonnectivityTLSAddr
}

// certContainsSAN reports whether cert's IPAddresses or DNSNames SANs
// cover configured externalAddress (IP literal or DNS hostname).
func certContainsSAN(cert *x509.Certificate, extAddr string) bool {
	if cert == nil || extAddr == "" {
		return false
	}
	if ip := net.ParseIP(extAddr); ip != nil {
		for _, certIP := range cert.IPAddresses {
			if certIP.Equal(ip) {
				return true
			}
		}
		return false
	}
	if cert.VerifyHostname(extAddr) == nil {
		return true
	}
	for _, dns := range cert.DNSNames {
		if strings.EqualFold(dns, extAddr) {
			return true
		}
	}
	return false
}

func (c *DriftCheck) readExternalAddressCached() string {
	cfgPath := c.d.Cfg.K0sConfigFile
	if cfgPath == "" {
		return ""
	}
	resolved, err := procfs.ResolveConfinedHostPath(c.d.Cfg.HostRoot, cfgPath)
	if err != nil {
		return ""
	}
	ext, err := c.k0sExtCache.Get(resolved, nil, func(data []byte) (string, bool, error) {
		if int64(len(data)) > k0sconfig.MaxConfigBytes {
			return "", false, fmt.Errorf("k0s config %s exceeds %d bytes", resolved, k0sconfig.MaxConfigBytes)
		}
		var parsed map[string]any
		if uerr := yaml.Unmarshal(data, &parsed); uerr != nil {
			return "", false, uerr
		}
		return k0sconfig.ExtractExternalAddress(parsed), true, nil
	})
	if err != nil {
		return ""
	}
	return ext
}

// verifyKonnectivityLiveTLS validates the live :8132 konnectivity-server leaf
// certificate against configured spec.api.externalAddress and expiry bounds.
// Strictly observe-only: never triggers restarts.
func (c *DriftCheck) verifyKonnectivityLiveTLS(ctx context.Context, addr string, liveCert *x509.Certificate) {
	extAddr := c.readExternalAddressCached()
	if liveCert == nil {
		if c.d.Cfg.TLSCertFn == nil {
			return
		}
		cert, err := c.d.Cfg.TLSCertFn(ctx, addr)
		if err != nil || cert == nil {
			return
		}
		liveCert = cert
	}

	now := c.d.Cfg.Clock.Now()
	daysLeft := liveCert.NotAfter.Sub(now).Hours() / 24
	if c.d.KonnTLSCertDaysRemaining != nil {
		c.d.KonnTLSCertDaysRemaining.Set(daysLeft)
	}

	expiredOrSoon := !now.Before(liveCert.NotAfter) || now.Before(liveCert.NotBefore) || daysLeft < KonnTLSCertWarnDays
	if expiredOrSoon {
		note := fmt.Sprintf(
			"konnectivity-server live TLS cert at %s expires in %.1f days (notBefore=%s notAfter=%s)",
			addr, daysLeft,
			liveCert.NotBefore.UTC().Format(time.RFC3339),
			liveCert.NotAfter.UTC().Format(time.RFC3339))
		c.d.State.SuspectLog("konnectivity-tls-cert-expiry",
			"suspect: "+note, c.d.Cfg.SuspectLogCadence)
		if c.d.State.RateTrySpend(konnTLSExpiryEventBudget, konnTLSEventCooldown) {
			c.d.EmitNodeWarningEvent(ctx, "KonnectivityTLSCertExpiring", "Observe", note)
		}
	}

	if extAddr == "" {
		return
	}
	if certContainsSAN(liveCert, extAddr) {
		if c.d.KonnTLSSANMismatch != nil {
			c.d.KonnTLSSANMismatch.Set(0)
		}
		return
	}

	if c.d.KonnTLSSANMismatch != nil {
		c.d.KonnTLSSANMismatch.Set(1)
	}
	note := fmt.Sprintf(
		"konnectivity-server live TLS cert at %s SANs (dns=%v ip=%v) do not contain configured k0s spec.api.externalAddress=%q (k0s#5940)",
		addr, liveCert.DNSNames, liveCert.IPAddresses, extAddr)
	c.d.State.SuspectLog("konnectivity-tls-san-mismatch",
		"suspect: "+note, c.d.Cfg.SuspectLogCadence)
	if c.d.State.RateTrySpend(konnTLSSANEventBudget, konnTLSEventCooldown) {
		c.d.EmitNodeWarningEvent(ctx, "KonnectivityTLSSANMismatch", "Observe", note)
	}
}
