// cert-drift-auditor — C5 detect-only sweep for the two silent
// certificate failure modes that take down admission and mTLS with no
// warning until they fire:
//
//  1. Webhook CA bundle drift. cert-manager's cainjector copies the
//     issuing CA into EVERY webhook entry's clientConfig.caBundle on
//     the MutatingWebhookConfiguration / ValidatingWebhookConfiguration
//     objects annotated cert-manager.io/inject-ca-from (resolve the
//     Certificate → spec.secretName) or
//     cert-manager.io/inject-ca-from-secret (direct Secret ref). When
//     the CA rotates but cainjector is down, crashlooping, or denied,
//     the caBundle keeps the OLD CA — the apiserver then rejects every
//     webhook call with x509 unknown-authority errors, and any
//     failurePolicy:Fail webhook turns the cluster read-only for
//     admission. The audit diffs each covered entry's caBundle against
//     the live injection-source Secret (ca.crt, fallback tls.crt) and
//     exports drift per sub-webhook. It never patches: admission
//     config is Flux/cainjector-owned and writing it from here would
//     fight the owning controller.
//  2. TLS secret expiry. Every kubernetes.io/tls Secret's tls.crt is
//     parsed and days-until-NotAfter exported as a gauge — catching
//     the secrets cert-manager does NOT manage (hand-installed vendor
//     certs, bootstrap PKI) that have no Certificate object to alert
//     through. Negative days = already expired.
//  3. Webhook caBundle expiry — every clientConfig.caBundle of every
//     webhook entry (annotated or not) feeds days-to-expiry, and an
//     EMPTY bundle on a service-targeted entry with
//     failurePolicy=Fail flags mismatch=1 (an apiserver that cannot
//     verify TLS + fail-closed = admission outage).
//  4. Linkerd trust bundles — ConfigMap
//     linkerd/linkerd-identity-trust-roots (ca-bundle.crt) and any
//     Secret in namespace linkerd carrying ca.crt/crt.pem (Opaque
//     included, e.g. linkerd-identity-issuer) get days-to-expiry of
//     the earliest cert in the bundle.
//  5. kubernetes-replicator sync drift (replicator-cert-drift) — every TLS Secret
//     carrying replicator.v1.mittwald.de/replicated-from has its
//     tls.crt compared against the source Secret's. A mismatch that
//     persists across >= 2 consecutive scans flags
//     replicated_secret_drift=1 (the replicator missed a watch
//     event or the copy was hand-edited); a single-scan mismatch is
//     ignored because it catches the replicator mid-sync.
//
// Series lifecycle: both gauges keep a seen-set — secrets deleted and
// webhook entries/annotations removed since the last sweep get their
// series pruned via DeleteLabelValues so /metrics cannot pin a stale
// drift alert forever.
//
// Layout: this file holds the shared state/types, the Setup + run
// entry point and the shared helpers; webhook_ca_audit.go Check A,
// tls_secret_audit.go Check B (+ the issuer-serial-watch issuer-serial watch),
// replicated_secret_audit.go Check E, trust_bundle_audit.go Check D.
package certdriftauditor

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// injectCAFromAnno carries "namespace/certificateName" — cainjector
	// resolves the Certificate's spec.secretName to find the CA secret.
	injectCAFromAnno = "cert-manager.io/inject-ca-from"
	// injectCAFromSecretAnno carries "namespace/secretName" — a direct
	// reference, no Certificate hop.
	injectCAFromSecretAnno = "cert-manager.io/inject-ca-from-secret"
	// replicatedFromAnno carries "src-namespace/src-name" — the
	// kubernetes-replicator annotation marking a replicated copy
	// (replicator-cert-drift).
	replicatedFromAnno = "replicator.v1.mittwald.de/replicated-from"
	// replicateToAnno carries a comma-separated list of target
	// namespaces (or regexes) on a push-source Secret.
	replicateToAnno = "replicator.v1.mittwald.de/replicate-to"
	// replicationDriftScans is how many consecutive sweeps a tls.crt
	// mismatch (or missing replicate-to target) must persist before the
	// drift gauge fires — a single-scan diff just catches the
	// replicator mid-sync.
	replicationDriftScans = 2
	// replicationDirectSyncScans is how many consecutive drifted sweeps
	// must elapse before cert-drift-auditor falls back to direct
	// merge-patching data from the source Secret (2 full sweeps / 30m+
	// after stripping replicated-from-version at scan 2).
	replicationDirectSyncScans = 4
	// replicatedFromVersionAnno is the replicator's source-version
	// stamp — removing it on a drifted destination forces
	// kubernetes-replicator to resync the copy (issuer-serial-watch).
	replicatedFromVersionAnno = "replicator.v1.mittwald.de/replicated-from-version"
	replicationResyncCooldown = time.Hour
	// tlsExpiryEmitWindow bounds TLSSecretDaysToExpiry cardinality:
	// the gauge only opens a series for Secrets whose tls.crt expires
	// within this window (or is already expired) — the same budget the
	// downstream alert runs on ("fires <30d, pages <7d"). Far-future
	// certs (the bulk of a cluster's TLS Secrets, and the churners in
	// rotate-name setups) never open a series; one that rotates into
	// the window starts one on the next sweep, and a re-rotation that
	// pushes a tracked Secret back past the window lets the ledger
	// prune its series again.
	tlsExpiryEmitWindow = 30 * 24 * time.Hour
	// linkerd-identity-issuer fingerprint tracking (issuer-serial-watch): the
	// issuer cert's SerialNumber is the fingerprint — a change means
	// cert-manager rotated the issuer and linkerd-identity must
	// re-roll to pick the new bundle up. linkerdIssuerSecret names
	// this module's audit target; the namespace and the Deployment
	// come from the shared kube topology identifiers (LinkerdNS,
	// LinkerdIdentityName).
	linkerdIssuerSecret   = "linkerd-identity-issuer"
	linkerdIssuerCooldown = 30 * time.Minute
)

// certificateGVR resolves a Certificate's spec.secretName — the only
// cert-manager type this module reads.
var certificateGVR = k8smeta.GVRCertificate

// Check A reads the CRD spec.conversion webhook surface through
// kube.GVRCustomResourceDefinition — the typed clientset has no
// apiextensions surface, so CRDs reach through dyn like the
// cert-manager CRDs.

// webhookMetricKey / secretMetricKey are the exact label tuples of the
// two exported gauge vecs — keeping them as map keys makes the
// prune-sweep trivially exact (no string splitting on re-emit).
type webhookMetricKey struct{ kind, name, webhook string }
type secretMetricKey struct{ namespace, name string }
type issuerMetricKey struct{ kind, namespace, name string }

// replicationMetricKey is the exact label tuple of the
// ReplicatedSecretDrift gauge — source is the verbatim
// "src-ns/src-name" annotation value (a slash inside a label VALUE
// is unambiguous).
type replicationMetricKey struct{ namespace, name, source string }

// replicatedSecretRef is one replicated TLS Secret discovered in the
// sweep — the destination identity plus its raw tls.crt for the
// source comparison.
type replicatedSecretRef struct {
	namespace, name, source string
	dest                    []byte
	obj                     *corev1.Secret
}

// replicateToSourceRef is one push-source TLS Secret carrying literal
// namespace names in replicator.v1.mittwald.de/replicate-to.
type replicateToSourceRef struct {
	namespace, name string
	targets         []string
}

// webhookEntry flattens the two webhook entry types (MutatingWebhook /
// ValidatingWebhook share WebhookClientConfig) down to the fields this
// audit compares.
type webhookEntry struct {
	name     string
	caBundle []byte
	// service non-nil means the entry targets an in-cluster Service
	// (vs a url clientConfig) — the only shape where a caBundle is
	// strictly required.
	service *admissionv1.ServiceReference
	// fail resolves spec.failurePolicy == Fail — nil counts too:
	// the API default IS Fail.
	fail bool
}

type tlsSecretCacheEntry struct {
	uid  types.UID
	rv   string
	meta tlsSecretMeta
}

type certDriftAuditor struct {
	cs         kubernetes.Interface
	dyn        dynamic.Interface
	meta       metadata.Interface
	nodeReader kube.CachedNodeReader
	// queue is the module's ops name — stamped from Deps.Name (the
	// registry row) so the periodic's name and every IncError label
	// come from one place.
	queue string
	// now is the clock seam — tests pin it so days-until-expiry and
	// staleness windows are deterministic.
	now shared.Clock
	// seenWebhooks: gauge series emitted last sweep, kept so an entry
	// that disappears (webhook removed, annotation dropped, config
	// deleted) gets its series pruned instead of pinning drift=1
	// forever.
	seenWebhooks state.GaugeLedger[webhookMetricKey]
	// seenSecrets: same lifecycle for the TLS-expiry gauge.
	seenSecrets state.GaugeLedger[secretMetricKey]
	// seenWebhookExpiry / seenTrustBundles: same lifecycle for the
	// caBundle days-to-expiry and linkerd trust-bundle gauges.
	seenWebhookExpiry state.GaugeLedger[webhookMetricKey]
	seenTrustBundles  state.GaugeLedger[secretMetricKey]
	seenIssuers       state.GaugeLedger[issuerMetricKey]
	issuerFirstSeen   state.FirstSeenLedger
	// replicationMismatch counts consecutive scans where a
	// replicated secret's tls.crt differed from its source — drift
	// fires only at replicationDriftScans, so a replicator mid-sync
	// never raises a false alert (replicator-cert-drift). StreakLedger arms itself
	// lazily, so literal-constructed fixtures need no nil dance.
	replicationMismatch state.StreakLedger
	// seenReplication: series ledger for ReplicatedSecretDrift —
	// re-synced or gone replicas get DeleteLabelValues, never a
	// parked 1.
	seenReplication state.GaugeLedger[replicationMetricKey]
	// resyncHeals: replicationMetricKey → last replicated-from-
	// version annotation strip (1h cooldown, in-RAM only).
	resyncHeals state.CooldownSet
	// directSyncHeals: replicationMetricKey → last direct fallback
	// data merge-patch (1h cooldown, in-RAM only).
	directSyncHeals             state.CooldownSet
	disableReplicatedDirectSync bool
	// linkerdIssuerSerial: the tracked issuer fingerprint;
	// linkerdIssuerHeals is the last rollout-stamp moment — the
	// WIDER of the in-RAM stamp and the
	// passiontech.dev/last-linkerd-issuer-rollout annotation on the
	// Deployment (the annotation survives an operator restart, the
	// ledger survives a failed patch) plus the maintenance-mutex
	// verdict memoized for the sweep.
	linkerdIssuerSerial  string
	linkerdIssuerHeals   state.CooldownSet
	linkerdIssuerTracked bool
	// verdict memoizes the maintenance-mutex evaluation across
	// AllowedV calls within the 1m Verdict TTL. This module gates a
	// single target (the linkerd-identity Deployment) once per 15m
	// sweep, so the memo never serves a second call — kept for
	// parity with the per-target heal loops, not for load.
	verdict *maintenance.Verdict
	// certMemo/secretMemo memoize the injectionCA resolution chain
	// for the duration of one auditWebhookCABundles pass — dozens of
	// webhook configs typically share one inject-ca-from
	// Certificate / inject-ca-from-secret Secret, and without the
	// memo each config re-GETs the same objects. auditWebhookCABundles
	// resets both maps at entry so a rotated CA is never diffed
	// against a previous sweep's read; the getters lazy-init for
	// literal-constructed test fixtures.
	certMemo   map[string]certSecretMemo
	secretMemo map[string]secretCAMemo

	// Live-socket TLS drift state (#5):
	// prober is injectable for unit tests; nil uses defaultLiveCertProber.
	prober                liveCertProber
	disableLiveRollout    bool
	liveDriftStreak       state.StreakLedger
	seenLiveDrift         state.GaugeLedger[liveDriftMetricKey]
	liveDriftEventSent    state.CooldownSet
	liveDriftRolloutHeals state.CooldownSet

	// Wave 8 #13a: cert-manager-cainjector auto-bounce on sustained
	// inject-ca-from drift across >= 2 targets for >= 2 sweeps.
	disableCAInjectorBounce bool
	caInjectDriftStreak     state.StreakLedger
	caInjectorHeals         state.CooldownSet
	liveRunInjectDrifted    map[string]bool

	// P1 nebula-pki rotator trigger: 24h cooldown ledger paired with
	// AnnoLastNebulaRotatorTrigger on CronJob/nebula-cert-rotator.
	nebulaRotatorHeals state.CooldownSet

	// Per-run read sharing: run() orders the webhook/TLS audits before
	// auditLiveSockets, which lets the latter reuse the already-read
	// TLS Secret meta, webhook configs and CRD conversion refs instead
	// of re-listing (full-schema CRDs are the expensive one). The *Set
	// flags distinguish "populated this sweep" from "nil because a
	// unit test drives one duty in isolation" — the live audit falls
	// back to its own reads in that case.
	liveRunSecretMeta    map[secretMetricKey]tlsSecretMeta
	liveRunSecretSet     bool
	liveRunMWC           []admissionv1.MutatingWebhookConfiguration
	liveRunVWC           []admissionv1.ValidatingWebhookConfiguration
	liveRunWebhooksSet   bool
	liveRunCRDRefs       map[string]int32
	liveRunCRDRefsSet    bool
	liveRunAPISvcRefs    map[string]int32
	liveRunAPISvcRefsSet bool

	// Shared short-TTL cluster census across periodic modules (nil falls
	// back to direct ListAll/ListEach).
	census *kube.SharedCensus

	// tlsMetaCache memoizes parsed TLS Secret X.509 metadata keyed by
	// namespace/name + (UID, ResourceVersion) so unchanged Secrets skip
	// re-reading data (via ListPartialOrFallback when Meta is set) and skip
	// re-parsing PEM/X.509 certificates every 15m sweep.
	tlsMetaCache map[secretMetricKey]tlsSecretCacheEntry
}

func (a *certDriftAuditor) cachedWebhookConfigs() (
	[]admissionv1.MutatingWebhookConfiguration,
	[]admissionv1.ValidatingWebhookConfiguration, bool) {
	return a.liveRunMWC, a.liveRunVWC, a.liveRunWebhooksSet
}

func (a *certDriftAuditor) cachedCRDRefs() map[string]int32        { return a.liveRunCRDRefs }
func (a *certDriftAuditor) crdRefsCached() bool                    { return a.liveRunCRDRefsSet }
func (a *certDriftAuditor) cachedAPIServiceRefs() map[string]int32 { return a.liveRunAPISvcRefs }
func (a *certDriftAuditor) apiSvcRefsCached() bool                 { return a.liveRunAPISvcRefsSet }

// beginLiveRun clears the per-run read-sharing cache. Called once at
// the top of run() so a failed sweep cannot leak a previous sweep's
// Secret/CRD census into the next one.
func (a *certDriftAuditor) beginLiveRun() {
	a.liveRunSecretMeta = nil
	a.liveRunSecretSet = false
	a.liveRunMWC = nil
	a.liveRunVWC = nil
	a.liveRunWebhooksSet = false
	a.liveRunCRDRefs = nil
	a.liveRunCRDRefsSet = false
	a.liveRunAPISvcRefs = nil
	a.liveRunAPISvcRefsSet = false
}

// certSecretMemo caches one certSecretName resolution.
type certSecretMemo struct {
	name string
	ok   bool
}

// secretCAMemo caches one secretCA resolution — ok=false covers
// both NotFound and fetch failure (the caller treats them alike:
// carry-forward, no drift verdict).
type secretCAMemo struct {
	ca []byte
	ok bool
}

type certDriftConfig struct {
	liveRolloutEnabled          bool
	replicatedDirectSyncEnabled bool
	caInjectorBounceEnabled     bool
}

// Setup registers the 15m sweep — or nothing when the
// cluster opts out (CERT_DRIFT_AUDITOR_ENABLED=false, resolved by
// setupModules into Deps.Disabled): same disabled-flag pattern as
// certmanager-reaper.
func Setup(d shared.Deps) error {
	mgr, cs, dyn := d.Mgr, d.CS, d.Dyn
	return shared.SetupWithConfig(d, func() certDriftConfig {
		return certDriftConfig{
			liveRolloutEnabled:          envx.Gate("CERT_LIVE_DRIFT_ROLLOUT_ENABLED", true),
			replicatedDirectSyncEnabled: envx.Gate("CERT_REPLICATED_DIRECT_SYNC_ENABLED", true),
			caInjectorBounceEnabled:     envx.Gate("CERT_DRIFT_CAINJECTOR_BOUNCE_ENABLED", true),
		}
	}, func(cfg certDriftConfig) error {
		a := &certDriftAuditor{
			verdict:                     d.Maintenance,
			cs:                          cs,
			dyn:                         dyn,
			meta:                        d.Meta,
			nodeReader:                  d.CachedClient(),
			census:                      d.Census,
			queue:                       d.Name,
			now:                         shared.SystemClock,
			disableLiveRollout:          !cfg.liveRolloutEnabled,
			disableReplicatedDirectSync: !cfg.replicatedDirectSyncEnabled,
			disableCAInjectorBounce:     !cfg.caInjectorBounceEnabled,
		}
		return shared.AddPeriodic(mgr, a.queue, 15*time.Minute, a.run)
	})
}

func (a *certDriftAuditor) run(ctx context.Context) error {
	a.beginLiveRun()
	// The audits are independent duties: a broken webhook list must
	// not blind the TLS-expiry gauge (and vice versa), so all four
	// run and their errors join (nil+nil+nil+nil → nil). The periodic
	// wrapper owns run-level IncError, so this run() must not count
	// the error it returns (double-count).
	// linkerdIssuerHeals keys on the single linkerd-identity name —
	// prune before the audits so an early-returning sweep still
	// bounds the ledger.
	now := a.now.Now()
	a.linkerdIssuerHeals.PruneExpired(now, linkerdIssuerCooldown)
	a.liveDriftEventSent.PruneExpired(now, liveDriftEventCooldown)
	a.liveDriftRolloutHeals.PruneExpired(now, liveDriftRolloutCooldown)
	a.caInjectorHeals.PruneExpired(now, caInjectorBounceCooldown)
	a.nebulaRotatorHeals.PruneExpired(now, nebulaRotatorCooldown)
	webhookErr := a.auditWebhookCABundles(ctx)
	tlsErr := a.auditTLSSecrets(ctx)
	trustErr := a.auditTrustBundles(ctx)
	liveErr := a.auditLiveSockets(ctx)
	issuerErr := a.auditIssuers(ctx)
	nebulaErr := a.auditNebulaPKI(ctx)
	return errors.Join(webhookErr, tlsErr, trustErr, liveErr, issuerErr, nebulaErr)
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

// splitNSName parses the "namespace/name" annotation value format —
// exactly two non-empty segments or the reference is malformed.
func splitNSName(ref string) (ns, name string, ok bool) {
	ns, name, ok = strings.Cut(ref, "/")
	if !ok || ns == "" || name == "" || strings.Contains(name, "/") {
		return "", "", false
	}
	return ns, name, true
}

// earliestCertExpiryDays returns days until the earliest NotAfter
// across every CERTIFICATE PEM block in the bundle — a bundle is as
// dead as its first-to-expire cert for alerting purposes. ok=false
// when nothing parses.
func earliestCertExpiryDays(bundle []byte, now time.Time) (float64, bool) {
	var earliest *time.Time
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
			continue
		}
		t := cert.NotAfter
		if earliest == nil || t.Before(*earliest) {
			earliest = &t
		}
	}
	if earliest == nil {
		return 0, false
	}
	return earliest.Sub(now).Hours() / 24, true
}
