// ocsp_shortlived_audit.go — Wave 19 #5 strictly observe-only audit for
// Let's Encrypt 2025 OCSP / must-staple shutdown posture risks and
// lifetime-proportional short-lived certificate expiry / overdue renewals.
//
// Preserves the existing node_automation_tls_secret_expiry_days Ops Contract
// metric byte-identically, emitting additive gauges:
//   - node_automation_cert_ocsp_posture_risk{namespace,name,reason}
//   - node_automation_cert_expiry_warning{namespace,name,reason}
//
// plus cooldown-deduped Warning Events.
package certdriftauditor

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	certOCSPEventCooldown        = 6 * time.Hour
	certOCSPMaxEventsSweep       = 20
	certRenewalOverdueGrace      = 24 * time.Hour
	certLifetimeWarnFraction     = 0.30
	certLifetimeWarnMinThreshold = time.Hour
	certLifetimeWarnMaxThreshold = 14 * 24 * time.Hour

	certReasonX509MustStaple          = "x509_must_staple"
	certReasonCertificateMustStaple   = "certificate_must_staple"
	certReasonIngressOCSPStaplingACME = "ingress_ocsp_stapling_acme"
	certReasonLifetimeThreshold       = "lifetime_threshold_breached"
	certReasonRenewalOverdue          = "renewal_overdue"

	certEventOCSPPostureRisk  = "CertOCSPPostureRisk"
	certEventExpiryWarning    = "CertExpiryWarning"
	certEventRenewalOverdue   = "CertificateRenewalOverdue"
	tlsFeatureStatusRequest   = 5
	tlsFeatureStatusRequestV2 = 17
)

var (
	// oidTLSFeature is RFC 7633 id-pe-tlsfeature (1.3.6.1.5.5.7.1.24).
	oidTLSFeature = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}

	certOCSPPostureRiskGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cert_ocsp_posture_risk",
		Help: "1 while a TLS Secret, cert-manager Certificate, or ACME-backed Ingress carries OCSP stapling or TLS Feature must-staple posture risk (observe-only).",
	}, []string{"namespace", "name", "reason"})

	certExpiryWarningGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cert_expiry_warning",
		Help: "1 while a TLS Secret breaches its lifetime-proportional expiry threshold min(14d, max(1h, 0.30*lifetime)) or a cert-manager Certificate renewalTime is >24h overdue (observe-only).",
	}, []string{"namespace", "name", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		certOCSPPostureRiskGauge,
		certExpiryWarningGauge,
	)
}

type certPostureMetricKey struct {
	namespace string
	name      string
	reason    string
}

// certLifetimeWarnThreshold computes the lifetime-proportional expiry warning
// threshold: min(14d, max(1h, 0.30 * (NotAfter - NotBefore))).
// Falls back to 14d when NotBefore is absent or malformed.
func certLifetimeWarnThreshold(notBefore, notAfter time.Time) time.Duration {
	if notBefore.IsZero() || !notAfter.After(notBefore) {
		return certLifetimeWarnMaxThreshold
	}
	lifetime := notAfter.Sub(notBefore)
	thresh := time.Duration(float64(lifetime) * certLifetimeWarnFraction)
	if thresh < certLifetimeWarnMinThreshold {
		return certLifetimeWarnMinThreshold
	}
	if thresh > certLifetimeWarnMaxThreshold {
		return certLifetimeWarnMaxThreshold
	}
	return thresh
}

// certHasMustStaple reports whether the X.509 certificate carries the RFC 7633
// TLS Feature extension (OID 1.3.6.1.5.5.7.1.24) requiring OCSP stapling
// (status_request=5 or status_request_v2=17).
func certHasMustStaple(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidTLSFeature) {
			continue
		}
		var features []int
		if _, err := asn1.Unmarshal(ext.Value, &features); err != nil {
			// Presence of id-pe-tlsfeature with unparseable value is itself risky.
			return true
		}
		for _, f := range features {
			if f == tlsFeatureStatusRequest || f == tlsFeatureStatusRequestV2 {
				return true
			}
		}
	}
	return false
}

// certIssuerIsLetsEncrypt reports whether the X.509 Issuer identifies Let's Encrypt.
func certIssuerIsLetsEncrypt(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if strings.Contains(strings.ToLower(cert.Issuer.CommonName), "let's encrypt") {
		return true
	}
	for _, org := range cert.Issuer.Organization {
		if strings.Contains(strings.ToLower(org), "let's encrypt") {
			return true
		}
	}
	return false
}

func (a *certDriftAuditor) auditOCSPAndShortLivedCerts(ctx context.Context) error {
	a.seenOCSPPosture.Begin()
	a.seenCertExpiryWarn.Begin()
	log := logf.FromContext(ctx)
	now := a.now.Now()

	ocspEM := k8sevents.NewEventEmitter(a.cs, log, &a.ocspEventCooldown, certOCSPEventCooldown,
		certOCSPMaxEventsSweep, a.queue, now)
	expEM := k8sevents.NewEventEmitter(a.cs, log, &a.expiryWarnEventCooldown, certOCSPEventCooldown,
		certOCSPMaxEventsSweep, a.queue, now)

	var errs []error
	secretScanFailed := false
	secretMeta := a.cachedTLSSecretMeta()
	if a.liveRunSecretForbidden {
		secretScanFailed = true
	} else if secretMeta == nil && a.cs != nil {
		secretMeta = map[secretMetricKey]tlsSecretMeta{}
		if _, err := a.scanTLSSecrets(
			ctx,
			func(m *metav1.PartialObjectMetadata, entry tlsSecretCacheEntry) {
				if !entry.invalid {
					secretMeta[secretMetricKey{m.Namespace, m.Name}] = entry.meta
				}
			},
			func(s *corev1.Secret) {
				if meta, ok := a.extractTLSSecretMeta(log, s); ok {
					secretMeta[secretMetricKey{s.Namespace, s.Name}] = meta
				}
			},
			nil,
		); err != nil {
			secretScanFailed = true
			if apierrors.IsForbidden(err) {
				a.liveRunSecretForbidden = true
				a.liveRunSecretMeta = map[secretMetricKey]tlsSecretMeta{}
				a.liveRunSecretSet = true
				log.V(1).Info("skip: TLS Secret scan forbidden (403) in OCSP/short-lived cert audit — least-privilege RBAC")
			} else {
				log.Error(err, "TLS Secret scan failed in OCSP/short-lived cert audit — preserving active gauges")
				errs = append(errs, fmt.Errorf("ocsp audit tls secrets: %w", err))
			}
		}
	}

	// 1. Audit parsed TLS Secrets for X.509 must-staple and lifetime-proportional expiry.
	if secretScanFailed {
		for k, lv := range a.seenOCSPPosture.Last() {
			if k.reason == certReasonX509MustStaple {
				a.seenOCSPPosture.Emit(k, lv...)
			}
		}
		for k, lv := range a.seenCertExpiryWarn.Last() {
			if k.reason == certReasonLifetimeThreshold {
				a.seenCertExpiryWarn.Emit(k, lv...)
			}
		}
	} else {
		for sk, meta := range secretMeta {
			if meta.hasMustStaple {
				pk := certPostureMetricKey{sk.namespace, sk.name, certReasonX509MustStaple}
				a.seenOCSPPosture.Set(certOCSPPostureRiskGauge, 1, pk, sk.namespace, sk.name, certReasonX509MustStaple)
				ocspEM.Emit(ctx, "ocsp-secret/"+sk.namespace+"/"+sk.name, k8sevents.WarningEvent{
					Name:      k8sevents.TruncatedEventName("cert-ocsp."+sk.name, sk.namespace+"/"+sk.name, now),
					Namespace: sk.namespace,
					Regarding: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Secret",
						Namespace:  sk.namespace,
						Name:       sk.name,
					},
					Reason: certEventOCSPPostureRisk,
					Note: fmt.Sprintf("TLS Secret %s/%s carries X.509 TLS Feature must-staple (OID 1.3.6.1.5.5.7.1.24), which breaks under Let's Encrypt OCSP shutdown",
						sk.namespace, sk.name),
				})
			}

			thresh := certLifetimeWarnThreshold(meta.notBefore, meta.notAfter)
			until := meta.notAfter.Sub(now)
			if until <= thresh {
				ek := certPostureMetricKey{sk.namespace, sk.name, certReasonLifetimeThreshold}
				a.seenCertExpiryWarn.Set(certExpiryWarningGauge, 1, ek, sk.namespace, sk.name, certReasonLifetimeThreshold)
				expEM.Emit(ctx, "expiry-secret/"+sk.namespace+"/"+sk.name, k8sevents.WarningEvent{
					Name:      k8sevents.TruncatedEventName("cert-exp."+sk.name, sk.namespace+"/"+sk.name, now),
					Namespace: sk.namespace,
					Regarding: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Secret",
						Namespace:  sk.namespace,
						Name:       sk.name,
					},
					Reason: certEventExpiryWarning,
					Note: fmt.Sprintf("TLS Secret %s/%s expires in %s (<= lifetime-proportional threshold %s)",
						sk.namespace, sk.name, until.Truncate(time.Minute), thresh.Truncate(time.Minute)),
				})
			}
		}
	}

	// 2. Presence-gated cert-manager.io/v1 Certificate audit:
	//    - status.renewalTime > 24h in the past while Ready != True or cert has not rotated
	//    - spec / annotations requesting must-staple or OCSP stapling
	acmeCertSecrets := map[string]bool{}
	certListFailed := false
	if a.dyn != nil {
		var certs []unstructured.Unstructured
		err := kube.ListEach(ctx, metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"},
			kube.DynamicPage(a.dyn.Resource(certificateGVR).Namespace(metav1.NamespaceAll)),
			func(items []unstructured.Unstructured) error {
				certs = append(certs, items...)
				return nil
			})
		switch {
		case err == nil:
			for i := range certs {
				cert := &certs[i]
				if cert.GetDeletionTimestamp() != nil {
					continue
				}
				ns, name := cert.GetNamespace(), cert.GetName()
				if issuerName, _ := k8smeta.NestedString(cert.Object, "spec", "issuerRef", "name"); isACMEIssuerName(issuerName) {
					if secName, _ := k8smeta.NestedString(cert.Object, "spec", "secretName"); secName != "" {
						acmeCertSecrets[ns+"/"+secName] = true
					}
				}
				if certSpecHasMustStapleOrOCSP(cert) {
					pk := certPostureMetricKey{ns, name, certReasonCertificateMustStaple}
					a.seenOCSPPosture.Set(certOCSPPostureRiskGauge, 1, pk, ns, name, certReasonCertificateMustStaple)
					ocspEM.Emit(ctx, "ocsp-cert/"+ns+"/"+name, k8sevents.WarningEvent{
						Name:      k8sevents.TruncatedEventName("cert-ocsp."+name, ns+"/"+name, now),
						Namespace: ns,
						Regarding: corev1.ObjectReference{
							APIVersion: "cert-manager.io/v1",
							Kind:       "Certificate",
							Namespace:  ns,
							Name:       name,
							UID:        cert.GetUID(),
						},
						Reason: certEventOCSPPostureRisk,
						Note:   fmt.Sprintf("Certificate %s/%s requests must-staple/OCSP posture which is incompatible with OCSP-disabled ACME issuers", ns, name),
					})
				}
				if overdue, detail := certRenewalOverdue(cert, secretMeta, now); overdue {
					ek := certPostureMetricKey{ns, name, certReasonRenewalOverdue}
					a.seenCertExpiryWarn.Set(certExpiryWarningGauge, 1, ek, ns, name, certReasonRenewalOverdue)
					expEM.Emit(ctx, "renewal-overdue/"+ns+"/"+name, k8sevents.WarningEvent{
						Name:      k8sevents.TruncatedEventName("cert-renew."+name, ns+"/"+name, now),
						Namespace: ns,
						Regarding: corev1.ObjectReference{
							APIVersion: "cert-manager.io/v1",
							Kind:       "Certificate",
							Namespace:  ns,
							Name:       name,
							UID:        cert.GetUID(),
						},
						Reason: certEventRenewalOverdue,
						Note:   fmt.Sprintf("Certificate %s/%s renewal is overdue >24h: %s", ns, name, detail),
					})
				}
			}
		case kube.IsCRDAbsent(err):
		case apierrors.IsForbidden(err):
			certListFailed = true
			log.V(1).Info("WARN: cert-manager Certificate list forbidden (403) in OCSP/renewal audit", "error", err)
		default:
			certListFailed = true
			log.Error(err, "cert-manager Certificate list failed in OCSP/renewal audit")
			errs = append(errs, fmt.Errorf("ocsp audit certificates: %w", err))
		}
	}
	if certListFailed {
		for k, lv := range a.seenOCSPPosture.Last() {
			if k.reason == certReasonCertificateMustStaple {
				a.seenOCSPPosture.Emit(k, lv...)
			}
		}
		for k, lv := range a.seenCertExpiryWarn.Last() {
			if k.reason == certReasonRenewalOverdue {
				a.seenCertExpiryWarn.Emit(k, lv...)
			}
		}
	}

	// 3. Presence-gated Ingress audit for ssl-stapling/ocsp annotations targeting ACME/Let's Encrypt.
	if a.cs != nil {
		ingListFailed := false
		var ings []networkingv1.Ingress
		ingErr := kube.ListEach(ctx, metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"},
			func(lctx context.Context, opts metav1.ListOptions) ([]networkingv1.Ingress, string, error) {
				list, err := a.cs.NetworkingV1().Ingresses(metav1.NamespaceAll).List(lctx, opts)
				if err != nil {
					return nil, "", err
				}
				return list.Items, list.Continue, nil
			},
			func(items []networkingv1.Ingress) error {
				ings = append(ings, items...)
				return nil
			})
		switch {
		case ingErr == nil:
			for i := range ings {
				ing := &ings[i]
				if ing.DeletionTimestamp != nil {
					continue
				}
				if !ingressHasOCSPStaplingAnnotation(ing) {
					continue
				}
				if !ingressTargetsACMEIssuer(ing, secretMeta, acmeCertSecrets) {
					continue
				}
				ns, name := ing.Namespace, ing.Name
				pk := certPostureMetricKey{ns, name, certReasonIngressOCSPStaplingACME}
				a.seenOCSPPosture.Set(certOCSPPostureRiskGauge, 1, pk, ns, name, certReasonIngressOCSPStaplingACME)
				ocspEM.Emit(ctx, "ocsp-ing/"+ns+"/"+name, k8sevents.WarningEvent{
					Name:      k8sevents.TruncatedEventName("ing-ocsp."+name, ns+"/"+name, now),
					Namespace: ns,
					Regarding: corev1.ObjectReference{
						APIVersion: "networking.k8s.io/v1",
						Kind:       "Ingress",
						Namespace:  ns,
						Name:       name,
						UID:        ing.UID,
					},
					Reason: certEventOCSPPostureRisk,
					Note: fmt.Sprintf("Ingress %s/%s enables OCSP/ssl-stapling annotations while targeting an ACME/Let's Encrypt issuer",
						ns, name),
				})
			}
		case kube.IsCRDAbsent(ingErr):
		case apierrors.IsForbidden(ingErr):
			ingListFailed = true
			log.V(1).Info("WARN: Ingress list forbidden (403) in OCSP audit", "error", ingErr)
		default:
			ingListFailed = true
			log.Error(ingErr, "Ingress list failed in OCSP audit")
			errs = append(errs, fmt.Errorf("ocsp audit ingresses: %w", ingErr))
		}
		if ingListFailed {
			for k, lv := range a.seenOCSPPosture.Last() {
				if k.reason == certReasonIngressOCSPStaplingACME {
					a.seenOCSPPosture.Emit(k, lv...)
				}
			}
		}
	}

	a.seenOCSPPosture.Prune(certOCSPPostureRiskGauge.DeleteLabelValues)
	a.seenCertExpiryWarn.Prune(certExpiryWarningGauge.DeleteLabelValues)
	return errors.Join(errs...)
}

func certRenewalOverdue(
	cert *unstructured.Unstructured,
	secretMeta map[secretMetricKey]tlsSecretMeta,
	now time.Time,
) (bool, string) {
	renewalStr, ok := k8smeta.NestedString(cert.Object, "status", "renewalTime")
	if !ok || strings.TrimSpace(renewalStr) == "" {
		return false, ""
	}
	renewalTime, err := time.Parse(time.RFC3339, strings.TrimSpace(renewalStr))
	if err != nil {
		return false, ""
	}
	if now.Sub(renewalTime) <= certRenewalOverdueGrace {
		return false, ""
	}
	readyCond, hasReady := k8smeta.ConditionOf(cert.Object, "Ready")
	readyTrue := hasReady && strings.EqualFold(readyCond.Status, "True")

	rotated := false
	if nbStr, ok := k8smeta.NestedString(cert.Object, "status", "notBefore"); ok && nbStr != "" {
		if nb, perr := time.Parse(time.RFC3339, strings.TrimSpace(nbStr)); perr == nil && !nb.Before(renewalTime) {
			rotated = true
		}
	}
	if !rotated {
		if secName, _ := k8smeta.NestedString(cert.Object, "spec", "secretName"); secName != "" {
			if meta, ok := secretMeta[secretMetricKey{cert.GetNamespace(), secName}]; ok && !meta.notBefore.IsZero() && !meta.notBefore.Before(renewalTime) {
				rotated = true
			}
		}
	}
	if !readyTrue {
		return true, fmt.Sprintf("renewalTime %s is %s past due and Ready=%q",
			renewalTime.UTC().Format(time.RFC3339), now.Sub(renewalTime).Truncate(time.Minute), readyCond.Status)
	}
	if !rotated {
		return true, fmt.Sprintf("renewalTime %s is %s past due and certificate has not rotated",
			renewalTime.UTC().Format(time.RFC3339), now.Sub(renewalTime).Truncate(time.Minute))
	}
	return false, ""
}

func certSpecHasMustStapleOrOCSP(cert *unstructured.Unstructured) bool {
	if v, ok := k8smeta.NestedBool(cert.Object, "spec", "mustStaple"); ok && v {
		return true
	}
	if v, ok := k8smeta.NestedBool(cert.Object, "spec", "ocspMustStaple"); ok && v {
		return true
	}
	if usages, ok := k8smeta.NestedSlice(cert.Object, "spec", "usages"); ok {
		for _, raw := range usages {
			s := strings.ToLower(strings.TrimSpace(fmt.Sprint(raw)))
			// Never flag standard "ocsp signing" EKU (for OCSP responder certs).
			if isOCSPStaplingToken(s) {
				return true
			}
		}
	}
	if exts, ok := k8smeta.NestedSlice(cert.Object, "spec", "extensions"); ok {
		for _, raw := range exts {
			s := strings.ToLower(strings.TrimSpace(fmt.Sprint(raw)))
			if strings.Contains(s, "1.3.6.1.5.5.7.1.24") || isOCSPStaplingToken(s) {
				return true
			}
		}
	}
	for k, v := range cert.GetAnnotations() {
		lk := strings.ToLower(k)
		lv := strings.ToLower(strings.TrimSpace(v))
		if isOCSPStaplingToken(lk) && isEnabledFlagValue(lv) {
			return true
		}
	}
	return false
}

func isOCSPStaplingToken(s string) bool {
	if strings.Contains(s, "ocsp signing") || strings.Contains(s, "ocsp-signing") || strings.Contains(s, "ocsp_signing") {
		return false
	}
	return strings.Contains(s, "must-staple") ||
		strings.Contains(s, "must_staple") ||
		strings.Contains(s, "muststaple") ||
		strings.Contains(s, "ssl-stapling") ||
		strings.Contains(s, "ssl_stapling") ||
		strings.Contains(s, "ocsp-stapling") ||
		strings.Contains(s, "ocsp_stapling") ||
		strings.Contains(s, "ocsp-verify") ||
		strings.Contains(s, "ocsp_verify")
}

func ingressHasOCSPStaplingAnnotation(ing *networkingv1.Ingress) bool {
	for k, v := range ing.Annotations {
		lk := strings.ToLower(k)
		lv := strings.ToLower(strings.TrimSpace(v))
		if isOCSPStaplingToken(lk) {
			if isEnabledFlagValue(lv) {
				return true
			}
		}
		if strings.Contains(lk, "snippet") &&
			(strings.Contains(lv, "ssl_stapling on") || strings.Contains(lv, "ssl_stapling_verify on")) {
			return true
		}
	}
	return false
}

func ingressTargetsACMEIssuer(
	ing *networkingv1.Ingress,
	secretMeta map[secretMetricKey]tlsSecretMeta,
	acmeCertSecrets map[string]bool,
) bool {
	annos := ing.Annotations
	if strings.EqualFold(strings.TrimSpace(annos["kubernetes.io/tls-acme"]), "true") {
		return true
	}
	for _, k := range []string{"cert-manager.io/cluster-issuer", "cert-manager.io/issuer"} {
		if isACMEIssuerName(annos[k]) {
			return true
		}
	}
	for _, tls := range ing.Spec.TLS {
		secName := strings.TrimSpace(tls.SecretName)
		if secName == "" {
			continue
		}
		if acmeCertSecrets[ing.Namespace+"/"+secName] {
			return true
		}
		if meta, ok := secretMeta[secretMetricKey{ing.Namespace, secName}]; ok && meta.issuerIsLetsEncrypt {
			return true
		}
	}
	return false
}

func isACMEIssuerName(name string) bool {
	l := strings.ToLower(strings.TrimSpace(name))
	if l == "" {
		return false
	}
	return strings.Contains(l, "letsencrypt") ||
		strings.Contains(l, "lets-encrypt") ||
		strings.Contains(l, "acme")
}

func isEnabledFlagValue(v string) bool {
	switch v {
	case "", "false", "0", "off", "no", "disabled":
		return false
	default:
		return true
	}
}
