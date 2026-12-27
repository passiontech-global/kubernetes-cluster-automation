// pki_cert_drift.go — pki-cert-drift PKI reload drift detection:
//
//	After cert rotation the on-disk cert can be newer than the one
//	a live socket still presents (the daemon never reloaded).
//	Compare SerialNumber + NotAfter of the on-disk file vs the
//	socket-presented leaf for each PKIDriftPair; drift for
//	PKIDriftCycles consecutive cycles latches
//	state-cp-cert-reload-stale and restarts the owning unit under
//	the last-cp-cert-restart budget.
//
//	sa-pub-key-fingerprint: the same Run also exports the SHA-256 fingerprint of
//	the k0s ServiceAccount token signer public key (sa.pub) to the
//	textfile channel — a signer key drifted between control-plane
//	nodes means TokenRequest tokens minted on this node randomly
//	401 on the other apiservers.
package pki

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/promfile"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

// SAPubMetric/SAPubPromFile — the sa-pub-key-fingerprint ServiceAccount signer-key
// fingerprint export: same series the hostmetrics collector exports
// on pods ({sha256} only here — the textfile is already node-local).
// saPubHashHelp is the identical sentence hostmetrics carries in
// its desc: the textfile collector rejects a family whose HELP
// lines disagree across .prom files, so keep them in lockstep.
// SAPubHashHelp / FrontProxyCAHashHelp match the canonical # HELP strings in
// hostmetrics/domains.go: the node_exporter textfile collector rejects a
// family whose HELP lines disagree across .prom files.
const (
	SAPubMetric   = "node_k0s_sa_pub_fingerprint_hash"
	SAPubPromFile = "node-agent-sa-pub-fp.prom"
	SAPubHashHelp = "SHA-256 fingerprint of the k0s ServiceAccount signer public key (sa.pub)."

	FrontProxyCAMetric    = "node_k0s_front_proxy_ca_fingerprint_hash"
	FrontProxyChainMetric = "node_k0s_front_proxy_client_chain_invalid"
	FrontProxyPromFile    = "node-agent-front-proxy-fp.prom"
	FrontProxyCAHashHelp  = "SHA-256 fingerprint of the k0s front-proxy CA certificate (front-proxy-ca.crt)."
	frontProxyChainHelp   = "1 when local front-proxy-client.crt fails cryptographic " +
		"x509 ClientAuth verification against front-proxy-ca.crt, 0 when valid."
)

// emitSAPubFingerprint — sa-pub-key-fingerprint: write
// node_k0s_sa_pub_fingerprint_hash{sha256=...} to the textfile
// channel every cycle. The whole subsystem only runs on
// k0scontroller hosts (unit-file gate in Cycle/ShouldRun), so no
// extra control-plane gate is needed. A missing/unreadable sa.pub
// emits headers-only — the series goes absent, never a fake hash.
func (c *DriftCheck) emitSAPubFingerprint() {
	var p promfile.Builder
	// sa.pub is hashed whole (not parsed): a drifted file must
	// change the fingerprint even when the drift is a stray byte,
	// not a different key.
	sum, err := procfs.Sha256Cached(&c.pkiHashes, filepath.Join(c.d.Cfg.K0sDir, "pki", "sa.pub"))
	if err != nil {
		p.Header(SAPubMetric, SAPubHashHelp)
	} else {
		p.GaugeLabels(SAPubMetric, SAPubHashHelp,
			fmt.Sprintf("sha256=%q", sum), 1)
	}
	c.d.WriteTextfileProm(SAPubPromFile, p.String())
}

// emitFrontProxyTrustAndFingerprint exports
// node_k0s_front_proxy_ca_fingerprint_hash{sha256=...} and verifies that
// local front-proxy-client.crt cryptographically chains (ClientAuth) to
// local front-proxy-ca.crt, emitting node_k0s_front_proxy_client_chain_invalid
// and StateFrontProxyCADrift (Warning Event via nodereporter) when mismatched.
func (c *DriftCheck) emitFrontProxyTrustAndFingerprint() {
	var p promfile.Builder
	caPath := filepath.Join(c.d.Cfg.K0sDir, "pki", "front-proxy-ca.crt")
	clientPath := filepath.Join(c.d.Cfg.K0sDir, "pki", "front-proxy-client.crt")

	if sum, err := procfs.Sha256Cached(&c.pkiHashes, caPath); err != nil {
		p.Header(FrontProxyCAMetric, FrontProxyCAHashHelp)
	} else {
		p.GaugeLabels(FrontProxyCAMetric, FrontProxyCAHashHelp,
			fmt.Sprintf("sha256=%q", sum), 1)
	}

	present, valid, detail := verifyFrontProxyClientChain(caPath, clientPath, c.d.Cfg.Clock.Now())
	switch {
	case !present:
		p.Header(FrontProxyChainMetric, frontProxyChainHelp)
		c.d.StateExit(cdeps.StateFrontProxyCADrift)
	case valid:
		p.Gauge(FrontProxyChainMetric, frontProxyChainHelp, 0)
		c.d.StateExit(cdeps.StateFrontProxyCADrift)
	default:
		p.Gauge(FrontProxyChainMetric, frontProxyChainHelp, 1)
		c.d.State.Enter(cdeps.StateFrontProxyCADrift, detail)
		c.d.State.SuspectLog(cdeps.StateFrontProxyCADrift,
			"suspect: front-proxy trust chain invalid: "+detail,
			c.d.Cfg.SuspectLogCadence)
	}
	c.d.WriteTextfileProm(FrontProxyPromFile, p.String())
}

func verifyFrontProxyClientChain(caPath, clientPath string, now time.Time) (present, valid bool, detail string) {
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, false, ""
		}
		return true, false, fmt.Sprintf("read %s: %v", caPath, err)
	}
	clientPEM, err := os.ReadFile(clientPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, false, ""
		}
		return true, false, fmt.Sprintf("read %s: %v", clientPath, err)
	}
	roots := x509.NewCertPool()
	caCount := 0
	for rest := caPEM; len(rest) > 0; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, perr := x509.ParseCertificate(blk.Bytes)
		if perr != nil {
			return true, false, fmt.Sprintf("parse %s: %v", caPath, perr)
		}
		roots.AddCert(cert)
		caCount++
	}
	if caCount == 0 {
		return true, false, "no PEM certificates in " + caPath
	}

	var clientCerts []*x509.Certificate
	for rest := clientPEM; len(rest) > 0; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, perr := x509.ParseCertificate(blk.Bytes)
		if perr != nil {
			return true, false, fmt.Sprintf("parse %s: %v", clientPath, perr)
		}
		clientCerts = append(clientCerts, cert)
	}
	if len(clientCerts) == 0 {
		return true, false, "no PEM certificates in " + clientPath
	}

	leaf := clientCerts[0]
	for _, cc := range clientCerts {
		if !cc.IsCA {
			leaf = cc
			break
		}
	}
	intermediates := x509.NewCertPool()
	for _, cc := range clientCerts {
		if cc != leaf {
			intermediates.AddCert(cc)
		}
	}
	if _, verr := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); verr != nil {
		return true, false, fmt.Sprintf("front-proxy-client.crt verify against front-proxy-ca.crt failed: %v", verr)
	}
	return true, true, ""
}

// DriftCheck is the pki-cert-drift PKI reload drift detector as a
// Check — per-pair streaks live in consecutive-cp-cert-stale-<i>
// counters, while pinnedPairs remembers which pairs drifted in an
// active episode so an unrelated dead socket cannot pin the latch.
type DriftCheck struct {
	d           *cdeps.Deps
	certCache   procfs.PinnedFileCache[*x509.Certificate]
	pkiHashes   procfs.PinnedFileCache[string]
	k0sExtCache procfs.PinnedFileCache[string]
	pinnedPairs map[int]bool
}

// Name returns the check label / log context.
func (c *DriftCheck) Name() string { return cdeps.CheckPKIDrift }

func (c *DriftCheck) skipPort2379Pair(pair cdeps.PKIDriftPair) bool {
	if !strings.HasSuffix(pair.Addr, ":2379") {
		return false
	}
	etcdPID := c.d.FindProcByCommInCgroup("etcd", cdeps.K0sControllerCgroupSubstr)
	kineStandalonePID := c.d.FindProcByCommInCgroup("kine", cdeps.KineServiceCgroupSubstr)
	kineEmbeddedPID := c.d.FindProcByCommInCgroup("kine", cdeps.K0sControllerCgroupSubstr)
	if pair.Unit == cdeps.KineServiceCgroupSubstr {
		return kineStandalonePID == 0 && (etcdPID != 0 || kineEmbeddedPID != 0)
	}
	return etcdPID == 0 && (kineStandalonePID != 0 || kineEmbeddedPID != 0)
}

// Run — pki-cert-drift. For each pair: read the on-disk leaf and the
// socket-presented leaf; drift means the file describes a NEWER cert
// (later NotAfter, or different serial with a not-older NotAfter)
// than the socket serves. Drift held for PKIDriftCycles consecutive
// cycles latches the state and restarts the owning unit under the
// last-cp-cert-restart budget. sa-pub-key-fingerprint rides the same cycle: the
// sa.pub signer-key fingerprint export runs first so it lands even
// when a pair fails early.
func (c *DriftCheck) Run(ctx context.Context) {
	c.emitSAPubFingerprint()
	c.emitFrontProxyTrustAndFingerprint()
	if c.pinnedPairs == nil {
		c.pinnedPairs = make(map[int]bool)
	}
	anyDrift := false
	anyPinnedInconclusive := false
	konnAddr := konnectivityLiveAddr(c.d.Cfg.PKIDrift.Pairs)
	var konnSockCert *x509.Certificate
	for i, pair := range c.d.Cfg.PKIDrift.Pairs {
		ctr := cdeps.FileCtrPKIDriftPre + strconv.Itoa(i)
		if c.skipPort2379Pair(pair) {
			delete(c.pinnedPairs, i)
			c.d.State.ResetCounter(ctr)
			continue
		}
		disk, err := c.readLeafCertCached(pair.CertFile)
		if err != nil {
			// Cert absent — not a controller / pair not deployed on
			// this host. Reset rather than carry a stale count.
			delete(c.pinnedPairs, i)
			c.d.State.ResetCounter(ctr)
			continue
		}
		sock, err := c.d.Cfg.TLSCertFn(ctx, pair.Addr)
		if err != nil {
			// Socket down is someone else's check — the drift
			// comparison is inconclusive, not evidence; preserve the
			// streak counter and only keep an active latch pinned if
			// THIS pair already drifted or holds an active streak.
			if c.pinnedPairs[i] || c.d.State.Counter(ctr) > 0 {
				anyPinnedInconclusive = true
			}
			continue
		}
		if pair.Addr == konnAddr {
			konnSockCert = sock
		}
		if !CertNewerThan(disk, sock) {
			delete(c.pinnedPairs, i)
			c.d.State.ResetCounter(ctr)
			continue
		}
		anyDrift = true
		c.pinnedPairs[i] = true
		n := c.d.State.Incr(ctr)
		if n < c.d.StreakCycles(c.d.Cfg.PKIDrift.Cycles) {
			continue
		}
		c.d.State.Enter(cdeps.StatePKIReloadStale, fmt.Sprintf(
			"%s newer than %s (disk notAfter=%s socket=%s)",
			pair.CertFile, pair.Addr,
			disk.NotAfter.UTC().Format(time.RFC3339),
			sock.NotAfter.UTC().Format(time.RFC3339)))
		// Budget file follows the unit being restarted: pairs that
		// bounce RestartUnit share the controller-wide
		// FileRateRestart budget with the sig13/cp-freeze heals;
		// other units (kine.service) keep the pki-private file.
		budget := cdeps.FileRatePKIRestart
		if pair.Unit == c.d.Cfg.RestartUnit {
			budget = cdeps.FileRateRestart
		}
		c.d.RestartWithGates(ctx, cdeps.RestartGateSpec{
			Check:         cdeps.CheckPKIDrift,
			State:         cdeps.StatePKIReloadStale,
			Budget:        budget,
			Cooldown:      c.d.Cfg.PKIDrift.RestartInterval,
			NeedQuorum:    pair.Unit == c.d.Cfg.RestartUnit || pair.Unit == cdeps.KineServiceCgroupSubstr,
			HoldPrefix:    "cp-cert-reload-stale " + pair.CertFile,
			Unit:          pair.Unit,
			Mode:          c.d.Cfg.Sig13.Mode,
			ActionLine:    fmt.Sprintf("ACTION: restarting %s - cp-cert-reload-stale %s newer than %s", pair.Unit, pair.CertFile, pair.Addr),
			DryRunLine:    fmt.Sprintf("DRY-RUN: would restart %s - cp-cert-reload-stale %s", pair.Unit, pair.CertFile),
			ActionLabel:   "restart_unit",
			DryRunLabel:   "dryrun_restart",
			BeforeRestart: func() { c.d.State.ResetCounter(ctr) },
		})
	}
	if !anyDrift && !anyPinnedInconclusive {
		c.d.StateExit(cdeps.StatePKIReloadStale)
	}
	c.verifyKonnectivityLiveTLS(ctx, konnAddr, konnSockCert)
	c.d.Cycles.WithLabelValues(cdeps.CheckPKIDrift, "ok").Inc()
}

// CertNewerThan reports whether disk is a rotated-newer cert the
// socket has not loaded: a later NotAfter, or a different serial
// while NotAfter is not older (rotation that keeps the same window).
// An OLDER disk cert (rollback, stale file) is not drift.
func CertNewerThan(disk, sock *x509.Certificate) bool {
	switch {
	case disk.SerialNumber.Cmp(sock.SerialNumber) == 0 &&
		disk.NotAfter.Equal(sock.NotAfter):
		return false // identical cert — loaded
	case disk.NotAfter.After(sock.NotAfter):
		return true
	case disk.SerialNumber.Cmp(sock.SerialNumber) != 0 &&
		disk.NotAfter.Equal(sock.NotAfter):
		return true
	}
	return false
}

func (c *DriftCheck) readLeafCertCached(path string) (*x509.Certificate, error) {
	return c.certCache.Get(path, nil, func(data []byte) (*x509.Certificate, bool, error) {
		crt, _, err := procfs.ParsePEMCertBundle(data)
		if err != nil {
			return nil, false, fmt.Errorf("no PEM certificate in %s", path)
		}
		return crt, true, nil
	})
}

// readLeafCert parses the leaf certificate of a file: the first PEM
// block whose cert is NOT a CA (IsCA == false) — bundles carry the
// chain after the leaf, and comparing the socket cert against an
// intermediate would flag phantom drift. Falls back to the first
// block when the file only holds CA certs.
func readLeafCert(path string) (*x509.Certificate, error) {
	data, _, err := procfs.ReadPinned(path)
	if err != nil {
		return nil, err
	}
	crt, _, err := procfs.ParsePEMCertBundle(data)
	if err != nil {
		return nil, fmt.Errorf("no PEM certificate in %s", path)
	}
	return crt, nil
}
