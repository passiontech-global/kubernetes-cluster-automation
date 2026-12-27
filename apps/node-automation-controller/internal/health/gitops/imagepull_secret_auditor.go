// imagepull_secret_auditor.go — the imagepull-secret-auditor check
// (pullsecret-audit): audits the kubernetes.io/dockerconfigjson Secrets that
// imagePullSecrets actually reference — on Pods, ServiceAccounts and
// Deployment/StatefulSet/DaemonSet pod templates — and flags ones
// that are missing, malformed, the wrong type, or carrying an
// embedded JWT expiring inside 7 days (or already expired). Also audits
// active Pods and workload templates pulling private-registry images without
// any imagePullSecrets on either the Pod/template or its effective
// ServiceAccount (K8s 1.35+ KubeletEnsureSecretPulledImages readiness).
package gitops

import (
	"context"
	"encoding/base64"
	json "encoding/json/v2"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// imagePullSecretAuditorCheck is the pullsecret-audit pull-secret hygiene
// auditor.
type imagePullSecretAuditorCheck struct {
	*probefw.Deps

	// missingEmitted is the emitted-gauge ledger for private-registry images
	// lacking imagePullSecrets on Pod/template and ServiceAccount.
	missingEmitted state.GaugeLedger[string]

	// unusedMissingEmitted tracks boilerplate ServiceAccount imagePullSecrets
	// that are missing in namespaces with zero private-registry workloads.
	unusedMissingEmitted state.GaugeLedger[string]

	// cadence gates the full pull-secret census on HeavyScanCycles
	// (~30m) and carries the completed Result forward between scans.
	cadence probefw.HeavyCadence

	// secretCache memoizes fetched Secret payloads by (UID, RV) across
	// HeavyScanCycles so unchanged pull secrets avoid repeated GETs.
	secretCache map[pullSecretRef]cachedPullSecret

	publicPrefixes    []string
	publicPrefixesSet bool

	liveProbeEnabled  bool
	allowPrivateHosts privateHostAllowlist
	liveProbeCache    map[string]cachedLiveProbeResult
	refresherHeals    state.CooldownSet
	ssrfMu            sync.Mutex
	ssrfTransports    map[ssrfTransportKey]*http.Transport
	dialResolver      *net.Resolver
}

type cachedPullSecret struct {
	uid             types.UID
	resourceVersion string
	// secret retains full .Data only when liveProbeEnabled is true; otherwise
	// Data/StringData are stripped to avoid pinning plaintext credentials in heap.
	secret        *corev1.Secret
	staticReason  string    // "", "unexpected_type", or "malformed_json"
	earliestJWT   time.Time // zero if no embedded JWT
	parsedSummary bool
}

// NewImagePullSecretAuditorCheck builds the pullsecret-audit check — the
// emitted ledgers are zero-value usable.
func NewImagePullSecretAuditorCheck(d *probefw.Deps) probefw.Check {
	prefixes := parsePublicImagePrefixes(envx.LookupString(envImagePullPublicPrefixes, defaultImagePullPublicPrefixes))
	liveEnabled := envx.Gate(envImagePullLiveProbeEnabled, false)
	allowPrivate := parseAllowPrivateHosts(envx.LookupString(envImagePullProbeAllowPrivateHosts, ""))
	c := &imagePullSecretAuditorCheck{
		Deps:              d,
		publicPrefixes:    prefixes,
		publicPrefixesSet: true,
		liveProbeEnabled:  liveEnabled,
		allowPrivateHosts: allowPrivate,
		cadence: probefw.HeavyCadence{
			Cycles:     probefw.HeavyScanCycles,
			StaggerKey: CheckNameImagePullSecretAuditor,
		},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameImagePullSecretAuditor,
		Gauge:         imagePullSecretUnhealthyGauge,
		WhyPrefix:     "unhealthy image pull secrets: ",
		EventCooldown: imagePullMissingSecretEventCooldown,
		EventMaxSweep: imagePullMissingSecretMaxEvents,
		Run:           c.run,
	})
}

func newImagePullSecretAuditorCheckForTest(d *probefw.Deps) (*imagePullSecretAuditorCheck, probefw.Check) {
	prefixes := parsePublicImagePrefixes(envx.LookupString(envImagePullPublicPrefixes, defaultImagePullPublicPrefixes))
	liveEnabled := envx.Gate(envImagePullLiveProbeEnabled, false)
	allowPrivate := parseAllowPrivateHosts(envx.LookupString(envImagePullProbeAllowPrivateHosts, ""))
	c := &imagePullSecretAuditorCheck{
		Deps:              d,
		publicPrefixes:    prefixes,
		publicPrefixesSet: true,
		liveProbeEnabled:  liveEnabled,
		allowPrivateHosts: allowPrivate,
		cadence: probefw.HeavyCadence{
			Cycles:     probefw.HeavyScanCycles,
			StaggerKey: CheckNameImagePullSecretAuditor,
		},
	}
	return c, probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameImagePullSecretAuditor,
		Gauge:         imagePullSecretUnhealthyGauge,
		WhyPrefix:     "unhealthy image pull secrets: ",
		EventCooldown: imagePullMissingSecretEventCooldown,
		EventMaxSweep: imagePullMissingSecretMaxEvents,
		Run:           c.run,
	})
}

const (
	// CheckNameImagePullSecretAuditor is the check's
	// kuberhealthy_check label value — pullsecret-audit; not a ported
	// HealthCheck but reports under its own check name so the
	// generic FAIL alerting path covers it.
	CheckNameImagePullSecretAuditor = "imagepull-secret-auditor"
	// imagePullJWTSoonWindow is the expiry horizon an embedded JWT
	// must clear — a registry token inside it is already on the
	// path to ImagePullBackOff.
	imagePullJWTSoonWindow = 7 * 24 * time.Hour

	imagePullMissingSecretEventReason   = "MissingImagePullSecret"
	imagePullMissingSecretEventCooldown = 6 * time.Hour
	imagePullMissingSecretMaxEvents     = 20
)

var (
	// pullsecret-audit — pull-secret hygiene.
	imagePullSecretUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_imagepull_secret_unhealthy",
		Help: "1 while an imagePullSecrets-referenced Secret is missing, malformed, wrong-typed, or carries a JWT expiring <7d — pullsecret-audit.",
	}, []string{"namespace", "secret", "reason"})

	// K8s 1.35+ KubeletEnsureSecretPulledImages readiness.
	imagePullMissingSecretGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_imagepull_missing_secret",
		Help: "1 while an active Pod or workload template pulls a private-registry image without imagePullSecrets on itself or its ServiceAccount (K8s 1.35+ KubeletEnsureSecretPulledImages readiness).",
	}, []string{"namespace", "kind", "name", "registry"})

	imagePullSecretUnusedMissingGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_imagepull_secret_unused_missing",
		Help: "1 while a ServiceAccount-only imagePullSecrets entry references a missing Secret in a namespace with no active private-registry workloads using that ServiceAccount.",
	}, []string{"namespace", "secret"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		imagePullSecretUnhealthyGauge,
		imagePullMissingSecretGauge,
		imagePullSecretUnusedMissingGauge,
	)
}

// pullSecretRef is the (namespace, name) identity of a referenced
// pull Secret — a struct key, not a joined string, so the emit path
// never SplitN's it back apart.
type pullSecretRef struct {
	ns, name string
}

type dockerAuthEntry struct {
	Username      string `json:"username,case:ignore"`
	Auth          string `json:"auth,case:ignore"`
	IdentityToken string `json:"identitytoken,case:ignore"`
	Password      string `json:"password,case:ignore"`
}

// dockerConfig mirrors the .dockerconfigjson document — only the
// fields the audit reads.
type dockerConfig struct {
	Auths map[string]dockerAuthEntry `json:"auths,case:ignore"`
}

// Run enumerates every pull secret in use — pod
// spec.imagePullSecrets (the admission-resolved set, which already
// folds in the ServiceAccount's), ServiceAccount imagePullSecrets,
// and the pod templates of Deployments/StatefulSets/DaemonSets (so a
// scaled-to-zero workload's secret is still audited) — then audits
// each referenced Secret: missing, unexpected type, unparseable
// .dockerconfigjson, or an embedded JWT whose exp lands inside the
// 7-day horizon (or already passed). Any census failure aborts as
// Infra — auditing on a partial reference set risks flagging on
// incomplete data.
func (p *imagePullSecretAuditorCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	log := sc.Log
	now := sc.Now
	p.refresherHeals.PruneExpired(now, imagePullRefresherCooldown)
	if p.cadence.Cycles == 0 && p.cadence.Interval == 0 {
		p.cadence.Cycles = probefw.HeavyScanCycles
	}
	if p.cadence.StaggerKey == "" {
		p.cadence.StaggerKey = CheckNameImagePullSecretAuditor
	}

	return p.cadence.RunIn(ctx, now, func() probefw.Result {
		em := sc.Events
		census, err := p.collectPullSecretCensus(ctx)
		if err != nil {
			return probefw.Result{Infra: err}
		}

		// Metadata-only census via AllSecretMeta replaces the cluster-wide
		// full-Secret payload LIST; referenced secrets are fetched lazily
		// via GetSecret and cached by (UID, ResourceVersion) across scans.
		metaList, err := p.AllSecretMeta(ctx)
		if err != nil {
			if apierrors.IsForbidden(err) {
				log.V(1).Info("skip: pull secret list forbidden (403) — least-privilege RBAC")
				// Carry previously emitted gauges without marking the check failed
				// (avoids caching Pass=false for 30m under least-privilege RBAC).
				for k, lv := range sc.Last() {
					sc.Report.Carry(k, lv)
				}
				var unusedMissingRep probefw.SweepReport
				for k, lv := range p.unusedMissingEmitted.Last() {
					unusedMissingRep.Carry(k, lv)
				}
				unusedMissingRep.Close(&p.unusedMissingEmitted, imagePullSecretUnusedMissingGauge.DeleteLabelValues)

				var missingRep probefw.SweepReport
				p.auditMissingPullSecrets(ctx, em, census, &sc.Report, &missingRep)
				missingRep.Close(&p.missingEmitted, imagePullMissingSecretGauge.DeleteLabelValues)
				return sc.Finish()
			}
			return probefw.Result{Infra: fmt.Errorf("list pull secrets: %w", err)}
		}
		metaByRef := make(map[pullSecretRef]metav1.PartialObjectMetadata, len(metaList))
		for i := range metaList {
			m := &metaList[i]
			metaByRef[pullSecretRef{ns: m.Namespace, name: m.Name}] = *m
		}
		for ref := range p.secretCache {
			if !census.refs[ref] {
				delete(p.secretCache, ref)
			} else if m, ok := metaByRef[ref]; !ok || m.UID != p.secretCache[ref].uid || m.ResourceVersion != p.secretCache[ref].resourceVersion {
				delete(p.secretCache, ref)
			}
		}

		liveProbeKeys := make(map[string]bool)
		liveProbesUsed := 0
		var unusedMissingRep probefw.SweepReport
		isUnusedSAOnly := func(ref pullSecretRef) bool {
			return !census.directRefs[ref] && !census.privateSARefs[ref] && census.saRefs[ref]
		}
		recordMissing := func(ref pullSecretRef) {
			if isUnusedSAOnly(ref) {
				unusedMissingRep.Flag(imagePullSecretUnusedMissingGauge, ref.ns+"/"+ref.name, []string{ref.ns, ref.name})
				log.V(1).Info("SKIP: missing boilerplate ServiceAccount imagePullSecret (no active private-registry workload uses it)",
					"namespace", ref.ns, "secret", ref.name)
				return
			}
			sc.Emit(ref.ns+"/"+ref.name+"/missing",
				[]string{ref.ns, ref.name, "missing"},
				fmt.Sprintf("%s/%s(missing)", ref.ns, ref.name))
		}
		for ref := range census.refs {
			meta, ok := metaByRef[ref]
			if !ok {
				recordMissing(ref)
				continue
			}
			var cachedEntry cachedPullSecret
			var sec *corev1.Secret
			if cached, hit := p.secretCache[ref]; hit && meta.UID != "" && meta.ResourceVersion != "" &&
				cached.uid == meta.UID && cached.resourceVersion == meta.ResourceVersion {
				cachedEntry = cached
				sec = cached.secret
			} else {
				var gerr error
				sec, gerr = p.GetSecret(ctx, ref.ns, ref.name)
				switch {
				case apierrors.IsNotFound(gerr):
					recordMissing(ref)
					continue
				case apierrors.IsForbidden(gerr):
					log.V(1).Info("skip: pull secret get forbidden (403) — least-privilege RBAC",
						"namespace", ref.ns, "secret", ref.name)
					for k, lv := range sc.Last() {
						if len(lv) == 3 && lv[0] == ref.ns && lv[1] == ref.name {
							sc.Report.Carry(k, lv)
						}
					}
					continue
				case gerr != nil:
					// A single unreadable Secret is a tolerated
					// sub-failure: the audit continues on the rest and the
					// sweep still reports the Infra so the error counts.
					// The ref's last-emitted tuple(s) Carry + re-Find —
					// "can't tell" is not "resolved": dropping them here
					// would prune a live series and read the flap as a
					// healed secret.
					sc.Report.InfraErr(fmt.Errorf("get secret %s/%s: %w",
						ref.ns, ref.name, gerr))
					for k, lv := range sc.Last() {
						if len(lv) == 3 && lv[0] == ref.ns && lv[1] == ref.name {
							sc.Report.Carry(k, lv)
							sc.Report.Find(fmt.Sprintf("%s/%s(%s)", lv[0], lv[1], lv[2]))
						}
					}
					continue
				}
				staticReason, earliestJWT := parsePullSecretSummary(sec)
				cachedSec := sec
				if !p.liveProbeEnabled && sec != nil {
					// Drop plaintext .dockerconfigjson payloads from heap when live
					// probing is disabled; retain only ObjectMeta + Type for refresher/audit.
					cachedSec = &corev1.Secret{
						ObjectMeta: *sec.ObjectMeta.DeepCopy(),
						Type:       sec.Type,
					}
				}
				cachedEntry = cachedPullSecret{
					uid:             sec.UID,
					resourceVersion: sec.ResourceVersion,
					secret:          cachedSec,
					staticReason:    staticReason,
					earliestJWT:     earliestJWT,
					parsedSummary:   true,
				}
				if sec != nil && sec.UID != "" && sec.ResourceVersion != "" {
					if p.secretCache == nil {
						p.secretCache = map[pullSecretRef]cachedPullSecret{}
					}
					p.secretCache[ref] = cachedEntry
				}
			}
			var reasons []string
			if cachedEntry.parsedSummary {
				reasons = evaluatePullSecretSummary(cachedEntry.staticReason, cachedEntry.earliestJWT, now)
			} else {
				reasons = auditPullSecret(sec, now)
			}
			if p.liveProbeEnabled && !slices.Contains(reasons, "malformed_json") {
				for _, lr := range p.probeSecretRegistries(ctx, log, sec, now, liveProbeKeys, &liveProbesUsed) {
					if !slices.Contains(reasons, lr) {
						reasons = append(reasons, lr)
					}
				}
				slices.Sort(reasons)
			}
			p.maybeTriggerRefresherCronJob(ctx, log, &sc.Report, sec, reasons, now)
			if len(reasons) == 0 {
				continue
			}
			reason := strings.Join(reasons, "+")
			sc.Emit(ref.ns+"/"+ref.name+"/"+reason,
				[]string{ref.ns, ref.name, reason},
				fmt.Sprintf("%s/%s(%s)", ref.ns, ref.name, reason))
		}
		p.pruneLiveProbeCache(liveProbeKeys, now)
		unusedMissingRep.Close(&p.unusedMissingEmitted, imagePullSecretUnusedMissingGauge.DeleteLabelValues)

		var missingRep probefw.SweepReport
		p.auditMissingPullSecrets(ctx, em, census, &sc.Report, &missingRep)
		missingRep.Close(&p.missingEmitted, imagePullMissingSecretGauge.DeleteLabelValues)

		return sc.Finish()
	})
}

type pullSecretCensus struct {
	refs             map[pullSecretRef]bool
	directRefs       map[pullSecretRef]bool
	saRefs           map[pullSecretRef]bool
	privateSARefs    map[pullSecretRef]bool
	saHasPullSecrets map[string]bool
	pods             []corev1.Pod
	deps             []appsv1.Deployment
	stss             []appsv1.StatefulSet
	dss              []appsv1.DaemonSet
	rss              []appsv1.ReplicaSet
}

// collectPullSecretCensus gathers the deduped (ns,name) set of every
// pull secret in use plus the Pod/ServiceAccount/workload lists needed for
// K8s 1.35+ private-registry pull-secret readiness auditing (zero extra API calls).
func (p *imagePullSecretAuditorCheck) collectPullSecretCensus(ctx context.Context) (*pullSecretCensus, error) {
	c := &pullSecretCensus{
		refs:             map[pullSecretRef]bool{},
		directRefs:       map[pullSecretRef]bool{},
		saRefs:           map[pullSecretRef]bool{},
		privateSARefs:    map[pullSecretRef]bool{},
		saHasPullSecrets: map[string]bool{},
	}
	saSecretNames := map[string][]string{}
	prefixes := p.activePublicPrefixes()
	addDirect := func(ns string, lrefs []corev1.LocalObjectReference) {
		for _, r := range lrefs {
			if r.Name != "" {
				ref := pullSecretRef{ns: ns, name: r.Name}
				c.refs[ref] = true
				c.directRefs[ref] = true
			}
		}
	}
	markPrivateSA := func(ns, saName string, spec *corev1.PodSpec) {
		if saName == "" {
			saName = "default"
		}
		key := ns + "/" + saName
		names := saSecretNames[key]
		if len(names) == 0 {
			return
		}
		if len(privateRegistriesForPodSpec(spec, prefixes)) == 0 {
			return
		}
		for _, n := range names {
			c.privateSARefs[pullSecretRef{ns: ns, name: n}] = true
		}
	}

	pods, err := p.AllPods(ctx)
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	c.pods = pods
	for i := range pods {
		if pods[i].DeletionTimestamp != nil ||
			pods[i].Status.Phase == corev1.PodSucceeded ||
			pods[i].Status.Phase == corev1.PodFailed {
			continue
		}
		addDirect(pods[i].Namespace, pods[i].Spec.ImagePullSecrets)
	}

	sas, err := p.AllServiceAccounts(ctx)
	if err != nil {
		return nil, fmt.Errorf("list serviceaccounts: %w", err)
	}
	for i := range sas {
		saKey := sas[i].Namespace + "/" + sas[i].Name
		for _, r := range sas[i].ImagePullSecrets {
			if r.Name != "" {
				ref := pullSecretRef{ns: sas[i].Namespace, name: r.Name}
				c.refs[ref] = true
				c.saRefs[ref] = true
				c.saHasPullSecrets[saKey] = true
				saSecretNames[saKey] = append(saSecretNames[saKey], r.Name)
			}
		}
	}

	for i := range pods {
		if pods[i].DeletionTimestamp != nil ||
			pods[i].Status.Phase == corev1.PodSucceeded ||
			pods[i].Status.Phase == corev1.PodFailed {
			continue
		}
		saName := pods[i].Spec.ServiceAccountName
		if saName == "" {
			saName = pods[i].Spec.DeprecatedServiceAccount
		}
		markPrivateSA(pods[i].Namespace, saName, &pods[i].Spec)
	}

	deps, err := p.AllDeployments(ctx)
	if err != nil {
		return nil, fmt.Errorf("list deployments: %w", err)
	}
	c.deps = deps
	for i := range deps {
		addDirect(deps[i].Namespace, deps[i].Spec.Template.Spec.ImagePullSecrets)
		saName := deps[i].Spec.Template.Spec.ServiceAccountName
		if saName == "" {
			saName = deps[i].Spec.Template.Spec.DeprecatedServiceAccount
		}
		markPrivateSA(deps[i].Namespace, saName, &deps[i].Spec.Template.Spec)
	}

	stss, err := p.AllStatefulSets(ctx)
	if err != nil {
		return nil, fmt.Errorf("list statefulsets: %w", err)
	}
	c.stss = stss
	for i := range stss {
		addDirect(stss[i].Namespace, stss[i].Spec.Template.Spec.ImagePullSecrets)
		saName := stss[i].Spec.Template.Spec.ServiceAccountName
		if saName == "" {
			saName = stss[i].Spec.Template.Spec.DeprecatedServiceAccount
		}
		markPrivateSA(stss[i].Namespace, saName, &stss[i].Spec.Template.Spec)
	}

	dss, err := p.AllDaemonSets(ctx)
	if err != nil {
		return nil, fmt.Errorf("list daemonsets: %w", err)
	}
	c.dss = dss
	for i := range dss {
		addDirect(dss[i].Namespace, dss[i].Spec.Template.Spec.ImagePullSecrets)
		saName := dss[i].Spec.Template.Spec.ServiceAccountName
		if saName == "" {
			saName = dss[i].Spec.Template.Spec.DeprecatedServiceAccount
		}
		markPrivateSA(dss[i].Namespace, saName, &dss[i].Spec.Template.Spec)
	}

	rss, err := p.AllTypedReplicaSets(ctx)
	if err != nil {
		return nil, fmt.Errorf("list replicasets: %w", err)
	}
	for i := range rss {
		rs := &rss[i]
		// Skip deleting or inactive 0-replica historical ReplicaSets
		// (retained after a Deployment removes imagePullSecrets).
		if rs.DeletionTimestamp != nil || isInactiveZeroReplicaSet(rs) {
			continue
		}
		c.rss = append(c.rss, rss[i])
		addDirect(rs.Namespace, rs.Spec.Template.Spec.ImagePullSecrets)
		saName := rs.Spec.Template.Spec.ServiceAccountName
		if saName == "" {
			saName = rs.Spec.Template.Spec.DeprecatedServiceAccount
		}
		markPrivateSA(rs.Namespace, saName, &rs.Spec.Template.Spec)
	}

	return c, nil
}

func isInactiveZeroReplicaSet(rs *appsv1.ReplicaSet) bool {
	return rs.Spec.Replicas != nil && *rs.Spec.Replicas == 0 && rs.Status.Replicas == 0
}

// auditPullSecret classifies one referenced Secret — returns the
// sorted list of reason strings, empty when healthy.
func auditPullSecret(sec *corev1.Secret, now time.Time) []string {
	staticReason, earliest := parsePullSecretSummary(sec)
	return evaluatePullSecretSummary(staticReason, earliest, now)
}

func parsePullSecretSummary(sec *corev1.Secret) (staticReason string, earliest time.Time) {
	if sec == nil {
		return "malformed_json", time.Time{}
	}
	switch sec.Type {
	case corev1.SecretTypeDockercfg:
		// kubernetes.io/dockercfg is a valid pull-secret type — the
		// legacy single-registry document. No JWT decode (the format
		// predates it); presence and type are the audit.
		return "", time.Time{}
	case corev1.SecretTypeDockerConfigJson:
	default:
		return "unexpected_type", time.Time{}
	}
	raw, ok := sec.Data[corev1.DockerConfigJsonKey]
	if !ok || len(raw) == 0 {
		return "malformed_json", time.Time{}
	}
	var cfg dockerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return "malformed_json", time.Time{}
	}
	// The earliest embedded credential expiry wins — one auths
	// entry expiring makes the whole secret unreliable.
	for _, entry := range cfg.Auths {
		for _, token := range pullSecretTokens(entry.Auth, entry.Password, entry.IdentityToken) {
			exp, ok := jwtExpiry(token)
			if !ok {
				continue
			}
			if earliest.IsZero() || exp.Before(earliest) {
				earliest = exp
			}
		}
	}
	return "", earliest
}

func evaluatePullSecretSummary(staticReason string, earliest, now time.Time) []string {
	if staticReason != "" {
		return []string{staticReason}
	}
	switch {
	case earliest.IsZero():
		return nil // no JWTs — opaque passwords carry no clock
	case !earliest.After(now):
		return []string{"jwt_expired"}
	case earliest.Before(now.Add(imagePullJWTSoonWindow)):
		return []string{"jwt_expiring"}
	default:
		return nil
	}
}

// pullSecretTokens collects the credential candidate strings from one
// auths entry: the password half of the base64 "user:pass" auth
// blob, the plaintext password field, and the identitytoken. Not
// every entry carries every field.
func pullSecretTokens(auth, password, identityToken string) []string {
	var out []string
	if auth != "" {
		if decoded, err := base64.StdEncoding.DecodeString(auth); err == nil {
			// "username:password" — the password half may be a JWT;
			// split once so a ':' inside the password survives.
			if _, pass, found := strings.Cut(string(decoded), ":"); found && pass != "" {
				out = append(out, pass)
			}
		}
	}
	if password != "" {
		out = append(out, password)
	}
	if identityToken != "" {
		out = append(out, identityToken)
	}
	return out
}

// jwtExpiry extracts the exp claim from a compact-serialized JWT —
// three base64url segments, the middle one JSON. ok=false on any
// deviation: an opaque password that happens not to be a JWT is not
// evidence, it's just a password.
func jwtExpiry(token string) (time.Time, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp == 0 {
		return time.Time{}, false
	}
	return time.Unix(claims.Exp, 0), true
}
