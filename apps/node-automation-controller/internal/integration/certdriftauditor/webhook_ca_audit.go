// webhook_ca_audit.go — Check A of cert-drift-auditor: the webhook
// caBundle surface. Every MutatingWebhook / ValidatingWebhook entry
// gets the two annotation-independent checks (caBundle days-to-expiry,
// empty-bundle + failurePolicy=Fail outage flag); configs carrying a
// cainjector inject annotation additionally get their entries'
// caBundle diffed against the resolved injection-source Secret
// (inject-ca-from Certificate → spec.secretName, or
// inject-ca-from-secret directly). The same three checks then run on
// every CustomResourceDefinition whose spec.conversion.strategy is
// Webhook: cainjector injects into conversion clientConfigs through
// the identical annotations, and a drifted or empty bundle there
// fails EVERY CR read for the whole API group — conversion calls
// have no failurePolicy=Ignore escape hatch. Detect-only — the
// config objects are Flux/cainjector-owned.
package certdriftauditor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// ---------------------------------------------------------------------------
// Check A — webhook CA bundle drift
// ---------------------------------------------------------------------------

// crdAuditPageSize bounds one page of the CRD conversion-webhook
// census — tighter than the shared list bound because a CRD page
// carries full OpenAPI schemas (the fattest objects any audit here
// lists); 25 keeps a page's transient heap in the low MiB before
// the visit drops it.
const crdAuditPageSize = 25

func (a *certDriftAuditor) auditWebhookCABundles(ctx context.Context) error {
	a.seenWebhookExpiry.Begin() // drop any aborted sweep's leftover emissions
	a.seenWebhooks.Begin()      // drop any aborted sweep's leftover emissions
	// Fresh injection-source memos — a CA rotated since the last
	// sweep must be re-read, not served from the previous pass.
	a.certMemo = map[string]certSecretMemo{}
	a.secretMemo = map[string]secretCAMemo{}
	a.liveRunInjectDrifted = map[string]bool{}
	mutating, err := kube.ListAll(ctx,
		metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"},
		kube.MutatingWebhookConfigurations(a.cs))
	if err != nil {
		return fmt.Errorf("list mutatingwebhookconfigurations: %w", err)
	}
	validating, err := kube.ListAll(ctx,
		metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"},
		kube.ValidatingWebhookConfigurations(a.cs))
	if err != nil {
		return fmt.Errorf("list validatingwebhookconfigurations: %w", err)
	}
	// Hand the same objects to the live-socket duty — it only needs the
	// clientConfig service refs/ports, so a second MWC/VWC list is pure
	// waste. Set only after BOTH lists succeeded (a partial census would
	// silently drop the references of a failed list).
	a.liveRunMWC, a.liveRunVWC, a.liveRunWebhooksSet = mutating, validating, true

	for i := range mutating {
		m := &mutating[i]
		a.auditOneWebhookConfig(ctx, "MutatingWebhookConfiguration",
			m.Name, m.Annotations, mutatingEntries(m.Webhooks))
	}
	for i := range validating {
		v := &validating[i]
		a.auditOneWebhookConfig(ctx, "ValidatingWebhookConfiguration",
			v.Name, v.Annotations, validatingEntries(v.Webhooks))
	}

	// CRD conversion webhooks share the caBundle surface — the
	// cainjector annotations and the empty/drifted-bundle failure
	// modes are identical. Read from the manager's CRD informer cache
	// first (ListEach over dynamic client is the fallback when no cache
	// reader is wired or the cache read fails). The list runs AFTER
	// the admission-config audits so their emissions land first, and
	// its failure skips the prune below: "can't read the surface"
	// must not delete live drift series.
	a.liveRunCRDRefs = map[string][]int32{}
	if crds, ok := a.listCachedCRDs(ctx); ok {
		for i := range crds {
			crd := &crds[i]
			collectTypedCRDConversionService(crd, a.liveRunCRDRefs)
			entry, ok := typedCRDConversionEntry(crd)
			if !ok {
				continue
			}
			a.auditOneWebhookConfig(ctx, "CustomResourceDefinition",
				crd.Name, crd.Annotations, []webhookEntry{entry})
		}
	} else {
		if a.dyn == nil {
			return errors.New("list customresourcedefinitions: no dynamic client")
		}
		// ListEach at the CRD page bound: the audit consumes each object
		// inside the visit, so a page's full CRDs — OpenAPI schemas are
		// the bulk of a CRD object's heap — are garbage-collected with
		// the page instead of a cluster-wide census pinning ~80–150 MiB
		// for the whole sweep.
		err = kube.ListEach(ctx,
			metav1.ListOptions{Limit: crdAuditPageSize},
			kube.DynamicPage(a.dyn.Resource(k8smeta.GVRCustomResourceDefinition)),
			func(page []unstructured.Unstructured) error {
				for i := range page {
					crd := &page[i]
					// Harvest the conversion service ref while the full
					// CRD schema is already in hand — the live-socket
					// audit must never trigger a second full-schema list.
					collectCRDConversionService(crd, a.liveRunCRDRefs)
					entry, ok := crdConversionEntry(crd)
					if !ok {
						continue
					}
					a.auditOneWebhookConfig(ctx, "CustomResourceDefinition",
						crd.GetName(), crd.GetAnnotations(), []webhookEntry{entry})
				}
				return nil
			})
		if err != nil {
			return fmt.Errorf("list customresourcedefinitions: %w", err)
		}
	}
	a.liveRunCRDRefsSet = true

	// Also audit apiregistration.k8s.io/v1 APIService spec.caBundle expiry
	// and empty service-backed caBundles (same expiry/fail-closed posture).
	a.liveRunAPISvcRefs = map[string][]int32{}
	if a.dyn != nil {
		err := kube.ListEach(ctx,
			metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"},
			kube.DynamicPage(a.dyn.Resource(k8smeta.GVRAPIService)),
			func(page []unstructured.Unstructured) error {
				for i := range page {
					collectAPIServiceRef(&page[i], a.liveRunAPISvcRefs)
					entry, ok := apiServiceCAEntry(&page[i])
					if !ok {
						continue
					}
					a.auditOneWebhookConfig(ctx, "APIService",
						page[i].GetName(), page[i].GetAnnotations(), []webhookEntry{entry})
				}
				return nil
			})
		switch {
		case err == nil:
			a.liveRunAPISvcRefsSet = true
		case apierrors.IsForbidden(err) || kube.IsCRDAbsent(err):
			a.liveRunAPISvcRefsSet = true
		default:
			return fmt.Errorf("list apiservices: %w", err)
		}
	} else {
		a.liveRunAPISvcRefsSet = true
	}

	// Prune series for entries no longer covered — a webhook entry
	// deleted or an annotation removed must not pin drift=1 (or a
	// dead expiry figure) forever.
	a.seenWebhooks.Prune(metrics.WebhookCABundleMismatch.DeleteLabelValues)
	a.seenWebhookExpiry.Prune(metrics.WebhookCABundleDaysToExpiry.DeleteLabelValues)
	a.maybeBounceCAInjector(ctx, a.liveRunInjectDrifted)
	return nil
}

// auditOneWebhookConfig runs the two annotation-independent checks on
// EVERY entry first — caBundle expiry (days-until-NotAfter) and the
// empty-bundle fail-closed flag — then the cainjector drift diff for
// configs carrying an inject annotation. When the source cannot be
// resolved (annotation malformed, Certificate/Secret missing), the
// config's previously-emitted drift series are carried forward into
// `current` — a transient lookup failure must not flap an active
// drift alert off.
func (a *certDriftAuditor) auditOneWebhookConfig(ctx context.Context,
	kind, cfgName string, annos map[string]string,
	entries []webhookEntry) {
	log := logf.FromContext(ctx)

	// 2.4 — full surface: expiry + empty-bundle checks apply with or
	// without a cainjector annotation — a hand-managed webhook
	// expires/breaks identically.
	for _, e := range entries {
		k := webhookMetricKey{kind, cfgName, e.name}
		if len(e.caBundle) == 0 {
			// A service-targeted entry with NO caBundle cannot be
			// verified by the apiserver — with failurePolicy=Fail
			// every call errors: an outage signature, flagged as
			// mismatch=1. url-targeted entries legitimately carry
			// no bundle (public CA), so they skip.
			if e.service != nil && e.fail {
				a.seenWebhooks.Set(metrics.WebhookCABundleMismatch, 1,
					k, k.kind, k.name, k.webhook)
				log.Info("webhook entry has empty caBundle with failurePolicy=Fail — admission calls will fail",
					"kind", kind, "config", cfgName, "webhook", e.name)
			}
			continue
		}
		if days, ok := earliestCertExpiryDays(e.caBundle, a.now.Now()); ok {
			a.seenWebhookExpiry.Set(metrics.WebhookCABundleDaysToExpiry, days,
				k, k.kind, k.name, k.webhook)
		} else {
			log.Info("skip: caBundle carries no parseable X.509 PEM",
				"kind", kind, "config", cfgName, "webhook", e.name)
		}
	}

	// The cainjector annotations cover the WHOLE config — without one,
	// no entry is injected, so the config drops out of the drift diff
	// and any previously-emitted series prunes. Distinguish this from
	// "annotated but the source is unresolvable" below: the former is
	// a clean exit, the latter is "can't tell".
	hasInjectAnno := strings.TrimSpace(annos[injectCAFromAnno]) != "" ||
		strings.TrimSpace(annos[injectCAFromSecretAnno]) != ""
	if !hasInjectAnno {
		return
	}

	ca, ok := a.injectionCA(ctx, kind, cfgName, annos)
	if !ok {
		// Keep any previously-emitted series for this config alive —
		// an unresolved source is "can't tell", not "clean", so the
		// alert must not silently flap off on a transient lookup miss.
		for k, lv := range a.seenWebhooks.Last() {
			if k.kind == kind && k.name == cfgName {
				a.seenWebhooks.Emit(k, lv...)
			}
		}
		return
	}
	hasInjectCAFrom := strings.TrimSpace(annos[injectCAFromAnno]) != ""
	for _, e := range entries {
		k := webhookMetricKey{kind, cfgName, e.name}
		v := 0.0
		if !caBundleContainsSource(e.caBundle, ca) {
			v = 1
			if hasInjectCAFrom && a.liveRunInjectDrifted != nil {
				a.liveRunInjectDrifted[kind+"/"+cfgName] = true
			}
			log.Info("webhook caBundle drifted from cainjector source",
				"kind", kind, "config", cfgName, "webhook", e.name)
		}
		a.seenWebhooks.Set(metrics.WebhookCABundleMismatch, v,
			k, k.kind, k.name, k.webhook)
	}
}

// caBundleContainsSource reports whether bundle matches source directly or
// contains every PEM certificate present in source (tolerating cert-manager
// CA rotation overlap where old and new CAs are concatenated in caBundle).
// Malformed/empty PEM on either side fails closed to false.
func caBundleContainsSource(bundle, source []byte) bool {
	if bytes.Equal(bundle, source) {
		return true
	}
	srcSet, srcOK := parsePEMCertFingerprints(source)
	if !srcOK {
		return false
	}
	bundleSet, bundleOK := parsePEMCertFingerprints(bundle)
	if !bundleOK {
		return false
	}
	for fp := range srcSet {
		if !bundleSet[fp] {
			return false
		}
	}
	return true
}

func parsePEMCertFingerprints(raw []byte) (map[[sha256.Size]byte]bool, bool) {
	rest := raw
	var out map[[sha256.Size]byte]bool
	for len(rest) > 0 {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, false
		}
		if out == nil {
			out = make(map[[sha256.Size]byte]bool)
		}
		out[sha256.Sum256(cert.Raw)] = true
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// injectionCA resolves the CA bytes cainjector is configured to write
// into this webhook config. inject-ca-from wins (it is the canonical
// cert-manager wiring); inject-ca-from-secret is the direct-secret
// fallback. Returns ok=false when there is nothing to compare against
// — no annotation, malformed reference, or an unfetchable source.
func (a *certDriftAuditor) injectionCA(ctx context.Context,
	kind, cfgName string, annos map[string]string) ([]byte, bool) {
	log := logf.FromContext(ctx)

	if ref := strings.TrimSpace(annos[injectCAFromAnno]); ref != "" {
		ns, name, ok := splitNSName(ref)
		if !ok {
			// Malformed — fall THROUGH to inject-ca-from-secret
			// instead of dropping the whole config: cainjector
			// still honors the valid second annotation.
			log.Info("skip: malformed inject-ca-from annotation",
				"kind", kind, "config", cfgName, "value", ref)
		} else {
			secretName, resolved := a.certSecretName(ctx, ns, name)
			if !resolved {
				// Unresolvable source — "can't tell". The caller's
				// carry-forward keeps any emitted series alive.
				return nil, false
			}
			return a.secretCA(ctx, ns, secretName, kind, cfgName)
		}
	}

	if ref := strings.TrimSpace(annos[injectCAFromSecretAnno]); ref != "" {
		ns, name, ok := splitNSName(ref)
		if !ok {
			log.Info("skip: malformed inject-ca-from-secret annotation",
				"kind", kind, "config", cfgName, "value", ref)
			return nil, false
		}
		return a.secretCA(ctx, ns, name, kind, cfgName)
	}

	return nil, false // no inject annotation — config not covered
}

// certSecretName resolves the Secret a Certificate writes to:
// spec.secretName, falling back to the Certificate's own name (the
// de-facto convention and the required fallback when the Certificate
// object or cert-manager CRDs are absent). ok=false means "can't
// resolve": a transient API/RBAC failure must NOT guess the name
// convention — a same-named unrelated Secret would fabricate drift
// (or hide a real one).
func (a *certDriftAuditor) certSecretName(ctx context.Context, ns, certName string) (string, bool) {
	key := ns + "/" + certName
	if a.certMemo != nil {
		if e, ok := a.certMemo[key]; ok {
			return e.name, e.ok
		}
	}
	name, ok := a.certSecretNameUncached(ctx, ns, certName)
	if a.certMemo == nil {
		a.certMemo = map[string]certSecretMemo{}
	}
	a.certMemo[key] = certSecretMemo{name: name, ok: ok}
	return name, ok
}

func (a *certDriftAuditor) certSecretNameUncached(ctx context.Context, ns, certName string) (string, bool) {
	if a.dyn == nil {
		return "", false
	}
	cert, err := a.dyn.Resource(certificateGVR).Namespace(ns).
		Get(ctx, certName, metav1.GetOptions{})
	if err != nil {
		// Only a genuine CRD/object absence falls back to the name convention;
		// every other failure is unresolvable, not a fallback.
		if kube.IsCRDAbsent(err) {
			return certName, true
		}
		logf.FromContext(ctx).Error(err,
			"certificate get failed — injection source unresolvable",
			"cert", ns+"/"+certName)
		return "", false
	}
	if sn, ok := k8smeta.NestedString(
		cert.Object, "spec", "secretName"); ok && sn != "" {
		return sn, true
	}
	return certName, true
}

// secretCA fetches the CA bytes from the injection-source Secret —
// ca.crt is where cainjector reads the bundle from, tls.crt is the
// fallback for secrets that only carry the leaf pair.
func (a *certDriftAuditor) secretCA(ctx context.Context,
	ns, name, kind, cfgName string) ([]byte, bool) {
	key := ns + "/" + name
	if a.secretMemo != nil {
		if e, ok := a.secretMemo[key]; ok {
			return e.ca, e.ok
		}
	}
	ca, ok := a.secretCAUncached(ctx, ns, name, kind, cfgName)
	if a.secretMemo == nil {
		a.secretMemo = map[string]secretCAMemo{}
	}
	a.secretMemo[key] = secretCAMemo{ca: ca, ok: ok}
	return ca, ok
}

func (a *certDriftAuditor) secretCAUncached(ctx context.Context,
	ns, name, kind, cfgName string) ([]byte, bool) {
	log := logf.FromContext(ctx)
	s, err := a.cs.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("skip: inject-source secret get forbidden (403) — least-privilege RBAC",
				"kind", kind, "config", cfgName, "secret", ns+"/"+name)
		} else if !apierrors.IsNotFound(err) {
			log.Error(err, "inject-source secret get failed",
				"kind", kind, "config", cfgName, "secret", ns+"/"+name)
		}
		return nil, false // NotFound is routine (cert not issued yet); Forbidden is least-privilege
	}
	if ca := s.Data["ca.crt"]; len(ca) > 0 {
		return ca, true
	}
	if ca := s.Data["tls.crt"]; len(ca) > 0 {
		return ca, true
	}
	log.Info("skip: inject-source secret has no ca.crt/tls.crt",
		"kind", kind, "config", cfgName, "secret", ns+"/"+name)
	return nil, false
}

// webhookFails resolves failurePolicy — nil means the API default,
// which IS Fail.
func webhookFails(fp *admissionv1.FailurePolicyType) bool {
	return fp == nil || *fp == admissionv1.Fail
}

func mutatingEntries(ws []admissionv1.MutatingWebhook) []webhookEntry {
	out := make([]webhookEntry, 0, len(ws))
	for _, w := range ws {
		out = append(out, webhookEntry{
			name: w.Name, caBundle: w.ClientConfig.CABundle,
			service: w.ClientConfig.Service, fail: webhookFails(w.FailurePolicy)})
	}
	return out
}

func validatingEntries(ws []admissionv1.ValidatingWebhook) []webhookEntry {
	out := make([]webhookEntry, 0, len(ws))
	for _, w := range ws {
		out = append(out, webhookEntry{
			name: w.Name, caBundle: w.ClientConfig.CABundle,
			service: w.ClientConfig.Service, fail: webhookFails(w.FailurePolicy)})
	}
	return out
}

// crdConversionEntry projects one CRD's spec.conversion webhook into
// the audit's uniform entry shape — ok=false for non-Webhook
// strategies, which have no caBundle surface at all. The "webhook"
// label reads "conversion": a CRD carries exactly one conversion
// clientConfig and it has no name of its own. fail is hard-wired —
// unlike admission webhooks, conversion calls have NO failurePolicy
// knob: an unverifiable backend errors the whole CR read for every
// client, so a service-targeted entry with an empty bundle IS the
// outage signature. The bundle decodes from base64 — []byte fields
// serialize that way through the apiserver's JSON.
func crdConversionEntry(crd *unstructured.Unstructured) (webhookEntry, bool) {
	strategy, _ := k8smeta.NestedString(crd.Object, "spec", "conversion", "strategy")
	if strategy != "Webhook" {
		return webhookEntry{}, false
	}
	e := webhookEntry{name: "conversion", fail: true}
	if b64, ok := k8smeta.NestedString(crd.Object,
		"spec", "conversion", "webhook", "clientConfig", "caBundle"); ok && b64 != "" {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			// An undecodable bundle is as broken as an empty one —
			// leave caBundle nil so the fail-closed check flags it.
			logf.Log.Info("skip: CRD conversion caBundle is not valid base64",
				"crd", crd.GetName())
		} else {
			e.caBundle = raw
		}
	}
	ns, _ := k8smeta.NestedString(crd.Object,
		"spec", "conversion", "webhook", "clientConfig", "service", "namespace")
	name, _ := k8smeta.NestedString(crd.Object,
		"spec", "conversion", "webhook", "clientConfig", "service", "name")
	if ns != "" && name != "" {
		e.service = &admissionv1.ServiceReference{Namespace: ns, Name: name}
	}
	return e, true
}

func (a *certDriftAuditor) listCachedCRDs(ctx context.Context) ([]apiextensionsv1.CustomResourceDefinition, bool) {
	if a.nodeReader == nil || !kube.CRDInformerEnabled() {
		return nil, false
	}
	var list apiextensionsv1.CustomResourceDefinitionList
	if err := a.nodeReader.List(ctx, &list); err != nil {
		logf.FromContext(ctx).Info(
			"CRD informer cache read failed — falling back to the dynamic list",
			"error", err)
		return nil, false
	}
	return list.Items, true
}

func typedCRDConversionEntry(crd *apiextensionsv1.CustomResourceDefinition) (webhookEntry, bool) {
	if crd.Spec.Conversion == nil || crd.Spec.Conversion.Strategy != apiextensionsv1.WebhookConverter {
		return webhookEntry{}, false
	}
	e := webhookEntry{name: "conversion", fail: true}
	if wh := crd.Spec.Conversion.Webhook; wh != nil && wh.ClientConfig != nil {
		e.caBundle = wh.ClientConfig.CABundle
		if svc := wh.ClientConfig.Service; svc != nil && svc.Namespace != "" && svc.Name != "" {
			e.service = &admissionv1.ServiceReference{
				Namespace: svc.Namespace,
				Name:      svc.Name,
				Port:      svc.Port,
				Path:      svc.Path,
			}
		}
	}
	return e, true
}

func collectTypedCRDConversionService(crd *apiextensionsv1.CustomResourceDefinition, refs map[string][]int32) {
	if crd.Spec.Conversion == nil || crd.Spec.Conversion.Strategy != apiextensionsv1.WebhookConverter {
		return
	}
	if wh := crd.Spec.Conversion.Webhook; wh != nil && wh.ClientConfig != nil && wh.ClientConfig.Service != nil {
		svc := wh.ClientConfig.Service
		var port int32 = 443
		if svc.Port != nil && *svc.Port > 0 {
			port = *svc.Port
		}
		putRef(refs, svc.Namespace, svc.Name, port)
	}
}

func apiServiceCAEntry(u *unstructured.Unstructured) (webhookEntry, bool) {
	if u.GetDeletionTimestamp() != nil {
		return webhookEntry{}, false
	}
	svcMap, hasSvc := k8smeta.NestedMap(u.Object, "spec", "service")
	if !hasSvc || len(svcMap) == 0 {
		return webhookEntry{}, false
	}
	insecure, _ := k8smeta.NestedBool(u.Object, "spec", "insecureSkipTLSVerify")
	if insecure {
		return webhookEntry{}, false
	}
	ns, _ := k8smeta.NestedString(svcMap, "namespace")
	name, _ := k8smeta.NestedString(svcMap, "name")
	if ns == "" || name == "" {
		return webhookEntry{}, false
	}
	e := webhookEntry{
		name:    "apiservice",
		service: &admissionv1.ServiceReference{Namespace: ns, Name: name},
		fail:    true,
	}
	if b64, ok := k8smeta.NestedString(u.Object, "spec", "caBundle"); ok && b64 != "" {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			logf.Log.Info("skip: APIService caBundle is not valid base64",
				"apiservice", u.GetName())
		} else {
			e.caBundle = raw
		}
	}
	return e, true
}
