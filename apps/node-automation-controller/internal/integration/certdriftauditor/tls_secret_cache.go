// tls_secret_cache.go — shared TLS Secret metadata/digest cache and scan loop
// used by auditTLSSecrets (tls_secret_audit.go) and collectTLSSecretMeta
// (live_socket_audit.go). On cold start with a metadata client, performs a single
// streamed kube.ListEach warmup; subsequent sweeps use PartialObjectMetadata
// LIST keyed by (UID, ResourceVersion) and only GET changed/new Secrets.
package certdriftauditor

import (
	"context"
	"crypto/sha256"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/certx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func (a *certDriftAuditor) scanTLSSecrets(
	ctx context.Context,
	onHit func(m *metav1.PartialObjectMetadata, entry tlsSecretCacheEntry),
	onSecret func(s *corev1.Secret),
	onTransientErr func(m *metav1.PartialObjectMetadata, key secretMetricKey),
) (map[secretMetricKey]bool, error) {
	log := logf.FromContext(ctx)
	present := map[secretMetricKey]bool{}
	opts := metav1.ListOptions{
		FieldSelector:   "type=kubernetes.io/tls",
		Limit:           kube.DefaultListPageSize,
		ResourceVersion: "0",
	}

	visitFull := func(items []corev1.Secret) error {
		for i := range items {
			s := &items[i]
			if s.Type != corev1.SecretTypeTLS {
				continue
			}
			present[secretMetricKey{s.Namespace, s.Name}] = true
			if onSecret != nil {
				onSecret(s)
			}
		}
		return nil
	}

	var err error
	// Metadata-first path once warmed: avoid pulling Secret bodies across the
	// wire whenever (UID, ResourceVersion) is unchanged in tlsMetaCache. Cold
	// start streams one paged kube.ListEach instead of 1+N sequential Gets.
	if a.meta != nil && (a.tlsMetaCacheWarmed || len(a.tlsMetaCache) > 0) {
		var items []metav1.PartialObjectMetadata
		items, err = k8smeta.ListPartialOrFallback(ctx, a.meta, a.cs, a.dyn,
			corev1.SchemeGroupVersion.WithResource("secrets"),
			metav1.NamespaceAll, opts)
		if err == nil {
			for i := range items {
				if cerr := ctx.Err(); cerr != nil {
					err = cerr
					break
				}
				m := &items[i]
				key := secretMetricKey{m.Namespace, m.Name}
				if entry, hit := a.lookupTLSSecretCacheEntry(key, m.UID, m.ResourceVersion); hit && entry.hasDigest {
					present[key] = true
					if onHit != nil {
						onHit(m, entry)
					}
					continue
				}
				s, getErr := a.cs.CoreV1().Secrets(m.Namespace).Get(ctx, m.Name, metav1.GetOptions{})
				if getErr != nil {
					if cerr := ctx.Err(); cerr != nil {
						err = cerr
						break
					}
					if !apierrors.IsNotFound(getErr) && !apierrors.IsForbidden(getErr) {
						metrics.IncError(a.queue)
						log.Error(getErr, "tls secret get failed", "secret", m.Namespace+"/"+m.Name)
						present[key] = true
						if onTransientErr != nil {
							onTransientErr(m, key)
						}
					}
					continue
				}
				if s.Type != corev1.SecretTypeTLS {
					continue
				}
				present[key] = true
				if onSecret != nil {
					onSecret(s)
				}
			}
		}
		return present, err
	}

	// Server-side type filter + continue-token pagination: single streamed
	// sweep both when meta is absent and for cold-start cache warmup.
	err = kube.ListEach(ctx, opts, kube.Secrets(a.cs, metav1.NamespaceAll), visitFull)
	if err == nil && a.meta != nil {
		a.tlsMetaCacheWarmed = true
	}
	return present, err
}

func (a *certDriftAuditor) lookupTLSSecretCacheEntry(key secretMetricKey, uid types.UID, rv string) (tlsSecretCacheEntry, bool) {
	if uid == "" || rv == "" || a.tlsMetaCache == nil {
		return tlsSecretCacheEntry{}, false
	}
	entry, ok := a.tlsMetaCache[key]
	if !ok || entry.uid != uid || entry.rv != rv {
		return tlsSecretCacheEntry{}, false
	}
	return entry, true
}

func (a *certDriftAuditor) cacheTLSSecretEntry(key secretMetricKey, s *corev1.Secret, entry tlsSecretCacheEntry) {
	if s.UID == "" || s.ResourceVersion == "" {
		return
	}
	if a.tlsMetaCache == nil {
		a.tlsMetaCache = map[secretMetricKey]tlsSecretCacheEntry{}
	}
	entry.uid = s.UID
	entry.rv = s.ResourceVersion
	a.tlsMetaCache[key] = entry
}

func (a *certDriftAuditor) extractTLSSecretMeta(log logr.Logger, s *corev1.Secret) (tlsSecretMeta, bool) {
	key := secretMetricKey{s.Namespace, s.Name}
	if entry, ok := a.lookupTLSSecretCacheEntry(key, s.UID, s.ResourceVersion); ok && entry.hasDigest {
		return entry.meta, !entry.invalid
	}
	crtBytes := s.Data["tls.crt"]
	digest := sha256.Sum256(crtBytes)
	chain := certx.ParsePEMChain(crtBytes)
	if chain.LeafErr != nil {
		log.Error(chain.LeafErr, "tls.crt parse failed",
			"secret", s.Namespace+"/"+s.Name)
		a.cacheTLSSecretEntry(key, s, tlsSecretCacheEntry{
			invalid:   true,
			crtSHA256: digest,
			hasDigest: true,
		})
		return tlsSecretMeta{}, false
	}
	if !chain.HasCert {
		log.Info("skip: tls secret carries no decodable tls.crt PEM",
			"secret", s.Namespace+"/"+s.Name)
		a.cacheTLSSecretEntry(key, s, tlsSecretCacheEntry{
			invalid:   true,
			crtSHA256: digest,
			hasDigest: true,
		})
		return tlsSecretMeta{}, false
	}
	for _, perr := range chain.ParseErrors {
		log.V(1).Info("skip: unparseable chain certificate in tls.crt",
			"secret", s.Namespace+"/"+s.Name, "error", perr)
	}
	leafCert := chain.Leaf
	earliestNotAfter := chain.EarliestNotAfter
	if leafCert.SerialNumber == nil {
		a.cacheTLSSecretEntry(key, s, tlsSecretCacheEntry{
			invalid:   true,
			crtSHA256: digest,
			hasDigest: true,
		})
		return tlsSecretMeta{}, false
	}
	dnsName := ""
	if len(leafCert.DNSNames) > 0 {
		dnsName = leafCert.DNSNames[0]
	}
	meta := tlsSecretMeta{
		name:                s.Name,
		serialHex:           leafCert.SerialNumber.Text(16),
		notBefore:           leafCert.NotBefore,
		notAfter:            earliestNotAfter,
		creationTime:        s.CreationTimestamp.Time,
		hasMustStaple:       certHasMustStaple(leafCert),
		issuerIsLetsEncrypt: certIssuerIsLetsEncrypt(leafCert),
		dnsName:             dnsName,
		dnsNames:            append([]string(nil), leafCert.DNSNames...),
		ipNames:             certIPStrings(leafCert.IPAddresses),
		commonName:          leafCert.Subject.CommonName,
	}
	a.cacheTLSSecretEntry(key, s, tlsSecretCacheEntry{
		meta:      meta,
		crtSHA256: digest,
		hasDigest: true,
	})
	return meta, true
}

func (a *certDriftAuditor) pruneTLSSecretMetaCache(present map[secretMetricKey]bool) {
	for k := range a.tlsMetaCache {
		if !present[k] {
			delete(a.tlsMetaCache, k)
		}
	}
}

// cachedTLSSecretMeta returns the TLS-Secret census Check B built this
// sweep. run() orders auditTLSSecrets before auditLiveSockets, so the
// live-socket audit reuses it instead of listing all TLS Secrets a
// second time. Unit tests that drive auditLiveSockets directly see an
// empty cache and fall back to their own list.
func (a *certDriftAuditor) cachedTLSSecretMeta() map[secretMetricKey]tlsSecretMeta {
	if !a.liveRunSecretSet {
		return nil
	}
	return a.liveRunSecretMeta
}
