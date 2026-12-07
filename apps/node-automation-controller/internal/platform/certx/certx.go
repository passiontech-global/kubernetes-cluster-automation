// certx.go — pure X.509 PEM bundle parsing helpers shared across
// internal/probefw, health checks, and internal/integration/certdriftauditor.
// Lives in internal/platform so both probefw/health and domain modules can
// import it without crossing domain or framework boundaries.
package certx

import (
	"crypto/x509"
	"encoding/pem"
	"time"
)

// PEMChainInfo summarizes all CERTIFICATE PEM blocks decoded from a PEM
// bundle (leaf, intermediates, and roots).
type PEMChainInfo struct {
	// Certs holds every successfully parsed CERTIFICATE block in bundle order.
	Certs []*x509.Certificate
	// Leaf is Certs[0] when at least one certificate parsed cleanly, else nil.
	Leaf *x509.Certificate
	// EarliestNotAfter is the minimum NotAfter across all certificates in Certs.
	EarliestNotAfter time.Time
	// HasCert is true when at least one certificate parsed cleanly.
	HasCert bool
	// LeafErr is non-nil when the very first CERTIFICATE PEM block failed
	// x509.ParseCertificate (before any valid certificate was decoded).
	LeafErr error
	// ParseErrors collects every x509.ParseCertificate error encountered
	// across CERTIFICATE blocks in the bundle.
	ParseErrors []error
}

// ParsePEMChain decodes every CERTIFICATE PEM block in bundle (leaf +
// intermediates + roots), recording all parsed certificates, the earliest
// NotAfter across the entire chain, and any per-block parse errors.
func ParsePEMChain(bundle []byte) PEMChainInfo {
	var info PEMChainInfo
	rest := bundle
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			if !info.HasCert && info.LeafErr == nil {
				info.LeafErr = err
			}
			info.ParseErrors = append(info.ParseErrors, err)
			continue
		}
		info.Certs = append(info.Certs, cert)
		if !info.HasCert {
			info.Leaf = cert
			info.EarliestNotAfter = cert.NotAfter
			info.HasCert = true
		} else if cert.NotAfter.Before(info.EarliestNotAfter) {
			info.EarliestNotAfter = cert.NotAfter
		}
	}
	return info
}

// EarliestPEMNotAfter returns the earliest NotAfter timestamp across every
// valid CERTIFICATE PEM block in bundle (leaf + intermediates + roots), or
// (zero, false) when no CERTIFICATE block parses cleanly.
func EarliestPEMNotAfter(bundle []byte) (time.Time, bool) {
	info := ParsePEMChain(bundle)
	return info.EarliestNotAfter, info.HasCert
}
