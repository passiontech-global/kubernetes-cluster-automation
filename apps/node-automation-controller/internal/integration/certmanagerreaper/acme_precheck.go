// acme_precheck.go — P12d lightweight synthetic HTTP-01/DNS-01 pre-check
// (3s timeout, opt-out via CERTMANAGER_REAPER_ACME_PRECHECK_ENABLED=false,
// graceful if DNS/network is unreachable) before burning an Order or
// CertificateRequest reset attempt so broken DNS doesn't waste Let's Encrypt
// rate-limit quota.
package certmanagerreaper

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	acmePreCheckTimeout      = 3 * time.Second
	acmePreCheckMaxBodyBytes = 4096
)

func (r *certManagerReaper) acmePreCheckOrder(
	ctx context.Context,
	log logr.Logger,
	cert *unstructured.Unstructured,
	order *unstructured.Unstructured,
	chals []unstructured.Unstructured,
) bool {
	if r.precheckDisabled {
		return true
	}
	for i := range chals {
		ch := &chals[i]
		if !challengeLinkedToOrder(ch, order) {
			continue
		}
		if !r.acmePreCheckChallenge(ctx, log, cert, ch) {
			return false
		}
	}
	return true
}

func (r *certManagerReaper) acmePreCheckChallenge(
	ctx context.Context,
	log logr.Logger,
	cert *unstructured.Unstructured,
	ch *unstructured.Unstructured,
) bool {
	chType, _ := k8smeta.NestedString(ch.Object, "spec", "type")
	dnsName, _ := k8smeta.NestedString(ch.Object, "spec", "dnsName")
	token, _ := k8smeta.NestedString(ch.Object, "spec", "token")
	keyAuth, _ := k8smeta.NestedString(ch.Object, "spec", "key")

	chType = strings.ToUpper(strings.TrimSpace(chType))
	dnsName = strings.TrimSpace(dnsName)
	if chType == "" || dnsName == "" {
		return true
	}

	pctx, cancel := context.WithTimeout(ctx, acmePreCheckTimeout)
	defer cancel()

	certKey := cert.GetNamespace() + "/" + cert.GetName()
	switch chType {
	case "HTTP-01":
		return r.preCheckHTTP01(pctx, log, certKey, dnsName, token, keyAuth)
	case "DNS-01":
		return r.preCheckDNS01(pctx, log, certKey, dnsName, keyAuth)
	default:
		return true
	}
}

func (r *certManagerReaper) preCheckHTTP01(
	ctx context.Context,
	log logr.Logger,
	certKey, dnsName, token, keyAuth string,
) bool {
	lookupHost := r.lookupHostFn
	if lookupHost == nil {
		lookupHost = (&net.Resolver{}).LookupHost
	}
	addrs, err := lookupHost(ctx, dnsName)
	if err != nil {
		if isDefinitiveDNSNotFound(err) {
			log.Info("SKIP: ACME HTTP-01 pre-check failed (DNS NXDOMAIN) — preserving reset quota",
				"cert", certKey, "dnsName", dnsName, "error", err)
			return false
		}
		// DNS unreachable or timeout: fail graceful and allow normal reaper logic.
		log.V(1).Info("ACME HTTP-01 DNS pre-check inconclusive (unreachable/timeout), proceeding",
			"cert", certKey, "dnsName", dnsName, "error", err)
		return true
	}
	if len(addrs) == 0 {
		log.Info("SKIP: ACME HTTP-01 pre-check failed (empty DNS answer) — preserving reset quota",
			"cert", certKey, "dnsName", dnsName)
		return false
	}
	if token == "" {
		return true
	}

	client := r.httpClient
	if client == nil {
		client = &http.Client{Timeout: acmePreCheckTimeout}
	}
	targetURL := "http://" + dnsName + "/.well-known/acme-challenge/" + token
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return true
	}
	resp, err := client.Do(req)
	if err != nil {
		// Unreachable/connection refused/timeout from controller pod -> fail graceful.
		log.V(1).Info("ACME HTTP-01 synthetic probe unreachable, proceeding gracefully",
			"cert", certKey, "url", targetURL, "error", err)
		return true
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, acmePreCheckMaxBodyBytes))
	httpx.DrainAndClose(resp.Body, acmePreCheckMaxBodyBytes)
	_ = resp.Body.Close()
	body := strings.TrimSpace(string(bodyBytes))

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		log.Info("SKIP: ACME HTTP-01 pre-check returned 404/410 — ingress/solver route broken, preserving reset quota",
			"cert", certKey, "dnsName", dnsName, "status", resp.StatusCode)
		return false
	}
	if resp.StatusCode == http.StatusOK && keyAuth != "" && body != keyAuth {
		log.Info("SKIP: ACME HTTP-01 pre-check keyAuthorization mismatch — preserving reset quota",
			"cert", certKey, "dnsName", dnsName)
		return false
	}
	return true
}

func (r *certManagerReaper) preCheckDNS01(
	ctx context.Context,
	log logr.Logger,
	certKey, dnsName, keyAuth string,
) bool {
	lookupTXT := r.lookupTXTFn
	if lookupTXT == nil {
		lookupTXT = (&net.Resolver{}).LookupTXT
	}
	fqdn := "_acme-challenge." + strings.TrimPrefix(dnsName, "*.")
	txts, err := lookupTXT(ctx, fqdn)
	if err != nil {
		if isDefinitiveDNSNotFound(err) {
			log.Info("SKIP: ACME DNS-01 pre-check failed (TXT NXDOMAIN) — preserving reset quota",
				"cert", certKey, "fqdn", fqdn, "error", err)
			return false
		}
		log.V(1).Info("ACME DNS-01 pre-check inconclusive (unreachable/timeout), proceeding",
			"cert", certKey, "fqdn", fqdn, "error", err)
		return true
	}
	if len(txts) == 0 {
		log.Info("SKIP: ACME DNS-01 pre-check failed (no TXT records) — preserving reset quota",
			"cert", certKey, "fqdn", fqdn)
		return false
	}
	if keyAuth != "" {
		sum := sha256.Sum256([]byte(keyAuth))
		expectedDigest := base64.RawURLEncoding.EncodeToString(sum[:])
		matched := false
		for _, txt := range txts {
			t := strings.TrimSpace(txt)
			if t == expectedDigest || t == keyAuth {
				matched = true
				break
			}
		}
		if !matched {
			log.Info("SKIP: ACME DNS-01 pre-check TXT digest mismatch — preserving reset quota",
				"cert", certKey, "fqdn", fqdn)
			return false
		}
	}
	return true
}

func isDefinitiveDNSNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}
