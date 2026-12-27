// trust_bundle_audit.go — Check D of cert-drift-auditor: days-to-
// expiry for the linkerd trust surface — the
// linkerd-identity-trust-roots ConfigMap (ca-bundle.crt) plus every
// Secret in namespace linkerd carrying ca.crt/crt.pem (Opaque
// included, e.g. linkerd-identity-issuer, which the TLS-secret audit
// cannot see). The issuer-serial rollout watch lives in
// tls_secret_audit.go.
package certdriftauditor

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/certx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// ---------------------------------------------------------------------------
// Check D — linkerd trust-bundle expiry (2.4)
// ---------------------------------------------------------------------------

const (
	// linkerdTrustRootsCM/Key name the trust surface; the namespace
	// is the shared kube.kube.LinkerdNS topology identifier.
	linkerdTrustRootsCM  = "linkerd-identity-trust-roots"
	linkerdTrustRootsKey = "ca-bundle.crt"
)

// auditTrustBundles exports days-to-expiry for the linkerd trust
// surface: the linkerd-identity-trust-roots ConfigMap
// (ca-bundle.crt) plus every Secret in namespace linkerd carrying a
// ca.crt or crt.pem key — linkerd-identity-issuer is a plain Opaque
// Secret (not kubernetes.io/tls), which is exactly why the TLS-secret
// audit above cannot see it. An expired trust root wedges every new
// proxy handshake (no mTLS) while existing connections still work —
// the classic "mesh died silently" failure.
// linkerdIssuerCertKeys lists the Secret data keys examined on Linkerd
// issuer/trust Secrets in canonical priority order (M-30).
var linkerdIssuerCertKeys = []string{"tls.crt", "crt.pem", "ca.crt"}

// extractLinkerdIssuerPEM returns the first Linkerd issuer data key in
// linkerdIssuerCertKeys canonical order that carries at least one parseable
// X.509 certificate, along with the parsed certificates. Shared by
// auditTrustBundles and auditLinkerdIssuer so PEM precedence never diverges.
func extractLinkerdIssuerPEM(s *corev1.Secret) ([]byte, []*x509.Certificate) {
	if s == nil {
		return nil, nil
	}
	for _, key := range linkerdIssuerCertKeys {
		raw := s.Data[key]
		if len(raw) == 0 {
			continue
		}
		if certs := certx.ParsePEMChain(raw).Certs; len(certs) > 0 {
			return raw, certs
		}
	}
	return nil, nil
}

func (a *certDriftAuditor) auditTrustBundles(ctx context.Context) error {
	a.seenTrustBundles.Begin() // drop any aborted sweep's leftover emissions
	// The trust-roots ConfigMap is optional — clusters without
	// linkerd (or a differently-named install) simply skip.
	var trustRootsPEM []byte
	cmAbsent := false
	cm, err := a.cs.CoreV1().ConfigMaps(kube.LinkerdNS).
		Get(ctx, linkerdTrustRootsCM, metav1.GetOptions{})
	switch {
	case err == nil:
		trustRootsPEM = []byte(cm.Data[linkerdTrustRootsKey])
		a.emitTrustBundle(ctx, kube.LinkerdNS, linkerdTrustRootsCM,
			trustRootsPEM)
	case apierrors.IsNotFound(err):
		cmAbsent = true
	case apierrors.IsForbidden(err):
		logf.FromContext(ctx).V(1).Info("skip: Linkerd trust-roots ConfigMap get forbidden (403) — least-privilege RBAC")
	default:
		return fmt.Errorf("get linkerd trust-roots configmap: %w", err)
	}

	var issuerPEM []byte
	issuerSeen := false
	secrets, err := kube.ListAll(ctx,
		metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"},
		kube.Secrets(a.cs, kube.LinkerdNS))
	if err != nil {
		if apierrors.IsForbidden(err) {
			logf.FromContext(ctx).V(1).Info("skip: Linkerd Secret list forbidden (403) — least-privilege RBAC")
			if cmAbsent {
				metrics.LinkerdTrustAnchorSkew.Set(0)
			}
			a.seenTrustBundles.Prune(metrics.TrustBundleDaysToExpiry.DeleteLabelValues)
			return nil
		}
		return fmt.Errorf("list linkerd secrets: %w", err)
	}
	for i := range secrets {
		s := &secrets[i]
		if s.Name == linkerdIssuerSecret {
			issuerSeen = true
			issuerPEM, _ = extractLinkerdIssuerPEM(s)
			a.auditLinkerdIssuer(ctx, s)
		}
		// Concatenate every bundle/cert key — earliest expiry across
		// tls.crt + crt.pem + ca.crt is what the gauge reports (M-30).
		var bundle []byte
		for _, key := range linkerdIssuerCertKeys {
			part := s.Data[key]
			if len(part) == 0 {
				continue
			}
			if len(bundle) > 0 && bundle[len(bundle)-1] != '\n' {
				bundle = append(bundle, '\n')
			}
			bundle = append(bundle, part...)
		}
		if len(bundle) == 0 {
			continue
		}
		a.emitTrustBundle(ctx, s.Namespace, s.Name, bundle)
	}
	a.auditTrustAnchorSkew(ctx, trustRootsPEM, issuerPEM, issuerSeen, cmAbsent)

	// Prune series for bundles deleted since the last sweep — the
	// same seen-set lifecycle as the other two gauges.
	a.seenTrustBundles.Prune(metrics.TrustBundleDaysToExpiry.DeleteLabelValues)
	return nil
}

// emitTrustBundle parses the earliest cert expiry out of a PEM bundle
// and lands it on the gauge — unparseable bundles log + emit nothing.
func (a *certDriftAuditor) emitTrustBundle(ctx context.Context, ns, name string,
	bundle []byte) {
	if len(bundle) == 0 {
		return
	}
	days, ok := earliestCertExpiryDays(bundle, a.now.Now())
	if !ok {
		logf.FromContext(ctx).Info("skip: trust bundle carries no parseable X.509 PEM",
			"object", ns+"/"+name)
		return
	}
	a.seenTrustBundles.Set(metrics.TrustBundleDaysToExpiry, days,
		secretMetricKey{ns, name}, ns, name)
}

// ---------------------------------------------------------------------------
// linkerd-trust-bundle-audit — issuer↔trust-roots chain verification
// ---------------------------------------------------------------------------

// auditTrustAnchorSkew lands the skew verdict on
// LinkerdTrustAnchorSkew: 1 when the issuer cert cannot chain to ANY
// trust root, 0 when it verifies (or when no issuer secret exists —
// an absent pair cannot skew). Unparseable inputs leave the gauge
// untouched: the expiry audit already owns the "bundle carries no
// parseable X.509" signal, and an unverifiable read must not clear
// a real skew.
func (a *certDriftAuditor) auditTrustAnchorSkew(ctx context.Context,
	trustRootsPEM, issuerPEM []byte, issuerSeen, cmAbsent bool) {

	if !issuerSeen || cmAbsent {
		metrics.LinkerdTrustAnchorSkew.Set(0)
		return
	}
	skew, checked := verifyLinkerdIssuerChain(trustRootsPEM, issuerPEM)
	if !checked {
		return
	}
	if skew {
		metrics.LinkerdTrustAnchorSkew.Set(1)
		logf.FromContext(ctx).Info(
			"linkerd identity issuer does not chain to trust roots — new mTLS handshakes will fail",
			"issuer", kube.LinkerdNS+"/"+linkerdIssuerSecret,
			"trustRoots", kube.LinkerdNS+"/"+linkerdTrustRootsCM)
		return
	}
	metrics.LinkerdTrustAnchorSkew.Set(0)
}

// verifyLinkerdIssuerChain reports whether the issuer certificate
// (first CERTIFICATE block of issuerPEM, plus any intermediate CA
// blocks in issuers[1:]) chains to at least one trust root via
// x509.VerifyOptions AND AKI/SKI matching along the verified chain
// (M-31). checked=false means nothing parseable — "can't tell",
// never skew.
func verifyLinkerdIssuerChain(trustRootsPEM, issuerPEM []byte) (skew bool, checked bool) {
	roots := parseCertificatePEMs(trustRootsPEM)
	issuers := parseCertificatePEMs(issuerPEM)
	if len(roots) == 0 || len(issuers) == 0 {
		return false, false
	}
	rootPool := x509.NewCertPool()
	for _, r := range roots {
		rootPool.AddCert(r)
	}
	interPool := x509.NewCertPool()
	for _, inter := range issuers[1:] {
		interPool.AddCert(inter)
	}
	opts := x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: interPool,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	chains, err := issuers[0].Verify(opts)
	var invErr x509.CertificateInvalidError
	if errors.As(err, &invErr) && invErr.Reason == x509.Expired {
		verifyAt := issuers[0].NotBefore
		if issuers[0].NotAfter.Sub(verifyAt) > time.Second {
			verifyAt = verifyAt.Add(time.Second)
		}
		opts.CurrentTime = verifyAt
		chains, err = issuers[0].Verify(opts)
	}
	if err != nil {
		return true, true
	}
	for _, chain := range chains {
		if chainMatchesKeyIDs(chain) {
			return false, true
		}
	}
	return true, true
}

func chainMatchesKeyIDs(chain []*x509.Certificate) bool {
	if len(chain) == 0 {
		return false
	}
	for i := 0; i < len(chain)-1; i++ {
		child, parent := chain[i], chain[i+1]
		if len(parent.SubjectKeyId) > 0 && len(child.AuthorityKeyId) > 0 &&
			!bytes.Equal(parent.SubjectKeyId, child.AuthorityKeyId) {
			return false
		}
	}
	return true
}

// parseCertificatePEMs decodes every CERTIFICATE PEM block in the
// bundle into parsed certs — unparseable blocks are skipped.
func parseCertificatePEMs(bundle []byte) []*x509.Certificate {
	return certx.ParsePEMChain(bundle).Certs
}
