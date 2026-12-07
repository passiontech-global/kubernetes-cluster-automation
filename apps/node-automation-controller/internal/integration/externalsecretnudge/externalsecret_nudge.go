// externalsecret-nudge — workaround for external-secrets/
// external-secrets#4340: when a ClusterSecretStore flaps to
// Ready=False every ExternalSecret depending on it lands in a long
// exponential reconcile backoff, and when the store recovers the ESs
// stay backed-off (up to hours) instead of resyncing immediately.
//
// Detection: poll ClusterSecretStores and remember each one's last
// Ready state in memory — a previously-False store now reporting True
// is a "store recovered" transition (stores never seen before only
// seed the map; no transition on first sight). The False→True edge is
// only the FAST path: a store currently reporting Ready=True also
// arms the state-based path, so an ExternalSecret wedged in backoff
// while its store is healthy is nudged even when the restart wiped
// the edge bookkeeping before it could fire.
//
// Action: for every ExternalSecret still Ready=False for >15m whose
// referenced ClusterSecretStore is Ready=True (or any stuck ES right
// after a recovery edge), merge-patch the annotation
// `force-sync=<unix>` — the literal annotation key ESO watches; a
// changed value forces an immediate reconcile that skips the
// remaining backoff. Rate-limited to one nudge per ES per hour by
// the persisted stamp itself — an ES whose force-sync (or
// passiontech.dev/last-es-nudge) is younger than an hour is already
// poked, so a flapping store cannot stampede the API even across
// controller restarts.
//
// empty-key-audit rides the same sweep: a Ready=True ES whose target Secret
// carries a missing/empty/whitespace-only key is flagged on
// node_automation_externalsecret_empty_key (ESO happily reports
// SecretSynced while the app reads an empty credential), and a
// Ready=False ES whose ESO-owned target Secret is a len(Data)==0
// skeleton has it deleted right before the force-sync stamp.
package externalsecretnudge

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	esNudgeInterval = 10 * time.Minute
	esStuckAge      = 15 * time.Minute // Ready=False this long before nudging
	esNudgeCooldown = time.Hour        // max 1 force-sync stamp per ES
	esForceSyncAnno = "force-sync"     // literal key — ESO watches it
	// esLastNudgeAnno is the human-readable half of the persisted
	// cooldown — force-sync is a bare unix stamp ESO consumes,
	// passiontech.dev/last-es-nudge is the same moment for operators.
	esLastNudgeAnno = kube.AnnoLastESNudge
	// externalsecret-storm-guard — storm guard + 1Password Connect auto-heal thresholds.
	// A storm is >=5 failing ExternalSecrets making up >=half the
	// population; either a ClusterSecretStore down or a storm must
	// persist esConnectHealMinAge before the connect pod is bounced,
	// and the bounce itself is capped at one per esConnectHealCooldown.
	esStormMinFailing     = 5
	esConnectHealMinAge   = 15 * time.Minute
	esConnectHealCooldown = time.Hour
	// esConnectSyncContainer is the sync-plane container inside the
	// 1Password Connect pods — connect-api keeps answering reads from
	// its local SQLite cache while a wedged connect-sync stops
	// refreshing it, so pod-level readiness stays green on stale
	// data. esConnectSyncRestartMax is the crashloop ceiling.
	esConnectSyncContainer  = "connect-sync"
	esConnectSyncRestartMax = 3
	// esConnectSyncCrashloopWindow: RestartCount >= max only counts
	// as a live crashloop while the pod is in CrashLoopBackOff or
	// the last termination finished within this window — a stale
	// restart count from hours ago is history, not a current loop.
	esConnectSyncCrashloopWindow = 15 * time.Minute
	// esConnectSyncCrashloopGrace: pods younger than this are
	// exempt from the restart-based trigger — a freshly-created pod
	// burning its startup retries is not yet a proven crashloop.
	esConnectSyncCrashloopGrace = 5 * time.Minute
)

// esConnectNamespaces are where the 1Password Connect pod can live —
// the ESO namespace on these clusters, or a dedicated connect ns.
// esConnectPodPrefix matches the helm-release pod names
// (onepassword-connect-<replica-hash>).
var (
	esConnectNamespaces = []string{"external-secrets", "onepassword"}
	esConnectPodPrefix  = "onepassword-connect"
)

// The external-secrets API exists at v1 AND v1beta1 — both GVRs are
// listed so either serving version works (each List is tolerant of a
// not-installed GVR). SecretStore joins ClusterSecretStore: ESO
// defaults spec.secretStoreRef.kind to the namespaced SecretStore,
// which is the common shape on these clusters.
var (
	clusterSecretStoreGVRs = k8smeta.ClusterSecretStoreGVRs
	secretStoreGVRs        = k8smeta.SecretStoreGVRs
	externalSecretGVRs     = k8smeta.ExternalSecretGVRs
)

// esEmptyKey identifies one emitted ExternalSecretEmptyKey series —
// the namespace/ES-name/secret-key triple needed to delete it again
// once the key syncs populated (or the ES is annotated/gone).
type esEmptyKey struct {
	ns, name, key string
}

type externalSecretNudge struct {
	cs     kubernetes.Interface // connect-pod heal target lists + deletes
	dyn    dynamic.Interface
	meta   metadata.Interface // ListPartialOrFallback's preferred read for the secret index
	census *kube.SharedCensus
	// queue is the module's ops name — stamped from Deps.Name (the
	// registry row) so the periodic's name and every IncError label
	// come from one place.
	queue string
	// now is the clock seam — tests pin it so the stuck/cooldown
	// windows are deterministic. nil → time.Now.
	now shared.Clock
	// storeReady: clustersecretstore name → last observed Ready state.
	// Seeded on first sight; the False→True edge is what fires nudges.
	storeReady map[string]bool
	// storeDownSince: store key → first sweep that observed
	// Ready=False — the persistence clock for the connect auto-heal
	// (a transient first False must not bounce the pod).
	storeDownSince state.FirstSeenLedger
	// stormSince: first sweep of the current ExternalSecret failure
	// storm — same persistence clock, storm-triggered heal path.
	stormSince time.Time
	// connectHeals: last delivered connect-pod bounce — the 1/hour
	// cooldown keyed on the heal target (esConnectPodPrefix).
	// In-memory only: a restart re-arms it, which is safe because
	// the heal still needs 15m of fresh down/storm observations
	// first.
	connectHeals state.CooldownSet
	// verdict memoizes the maintenance-mutex evaluation for the
	// sweep's heal preambles — one evaluation per Verdict TTL
	// instead of three API reads per target.
	verdict *maintenance.Verdict
	// emptyKeyEmitted: the ns/ES/key triples the empty-key-audit empty-key
	// audit flagged on the previous sweep — a key that synced
	// populated (or an ES that vanished) gets its series deleted so
	// /metrics never leaks a stale "empty" series.
	emptyKeyEmitted state.GaugeLedger[esEmptyKey]
	// secretReads memoizes one nudge pass's target-Secret Gets by
	// "ns/name" — the cache-miss path of secretVerdict re-reads the
	// same Secret for a stuck ES's audit + skeleton check, so
	// identical ns/name lookups collapse to one Get each. Reset at
	// the top of every nudge pass: it must never outlive the pass.
	secretReads map[string]secretRead
	// secretIndex / secretIndexOK are the per-pass metadata LIST
	// census of target Secrets (secret_probe.go): index["ns/name"]
	// carries UID+resourceVersion, indexOK marks the namespaces
	// whose LIST actually succeeded. Rebuilt every nudge pass.
	secretIndex   map[string]secretMeta
	secretIndexOK map[string]bool
	// secretVerdicts is the persistent RV-keyed verdict cache —
	// an entry replays only while the ES's RV, the target Secret's
	// UID and RV all still match (validFor), so steady-state passes
	// cost zero Secret GETs. Entries for vanished ExternalSecrets
	// are pruned each pass alongside storeReady.
	secretVerdicts map[string]esSecretVerdict
	// syncDegradedSince: "ns/pod" of a connect pod whose connect-sync
	// container is degraded → first sweep it was observed — the
	// persistence clock for the connect-sync auto-heal trigger (a
	// pod back to healthy or gone re-arms the window).
	syncDegradedSince state.FirstSeenLedger
	// passStores holds per-pass SecretStore/ClusterSecretStore metadata
	// and status 429 markers for ratelimit_guard.go; cleared after nudge().
	passStores             map[string]esoStoreInfo
	storeRateLimitEmitted  state.GaugeLedger[string]
	shortRefreshEmitted    state.GaugeLedger[string]
	storeRateLimitEvents   state.CooldownSet
	shortRefreshEvents     state.CooldownSet
	controllerHealDisabled bool
	controllerHeals        state.CooldownSet
	deletionRiskEmitted    state.GaugeLedger[esoDeletionRiskKey]
	staleRefreshEmitted    state.GaugeLedger[string]
	hardeningEvents        state.CooldownSet
}

// secretRead is one memoized Secrets().Get result — errors included
// (a NotFound is as cacheable as a hit: the verdict is identical for
// the rest of the pass).
type secretRead struct {
	secret *corev1.Secret
	err    error
}

// Setup registers the 10-minute sweep — or nothing when the cluster
// opts out. EXTERNALSECRET_NUDGE_ENABLED is the module's REGISTRATION
// gate (opt-in: only "true" registers), resolved by setupModules into
// Deps.Disabled — clusters without ESO never run the sweep at all.
func Setup(d shared.Deps) error {
	return shared.SetupWithConfig(d, func() bool {
		return envx.Gate("EXTERNALSECRET_CONTROLLER_TOKEN_HEAL_ENABLED", true)
	}, func(tokenHealEnabled bool) error {
		n := &externalSecretNudge{
			verdict:                d.Maintenance,
			cs:                     d.CS,
			dyn:                    d.Dyn,
			meta:                   d.Meta,
			census:                 d.Census,
			queue:                  d.Name,
			now:                    shared.SystemClock,
			storeReady:             map[string]bool{},
			controllerHealDisabled: !tokenHealEnabled,
		}
		return shared.AddPeriodic(d.Mgr, n.queue, esNudgeInterval, n.run)
	})
}

// resetESOState drops every ESO-scoped in-memory tracking map when
// the ExternalSecret/SecretStore CRDs disappear — the verified-empty
// census counterpart of the per-pass prunes: store readiness edges,
// down/storm/degradation persistence clocks, the verdict cache and
// the connect-heal cooldown all describe objects that no longer
// exist, and a reinstall must start from a clean slate.
func (n *externalSecretNudge) resetESOState() {
	n.storeReady = map[string]bool{}
	n.storeDownSince.Prune(func(string) bool { return false })
	n.stormSince = time.Time{}
	n.syncDegradedSince.Prune(func(string) bool { return false })
	n.connectHeals.Prune(func(string, time.Time) bool { return false })
	if n.secretVerdicts != nil {
		n.secretVerdicts = map[string]esSecretVerdict{}
	}
	n.passStores = nil
	n.storeRateLimitEmitted.Begin()
	n.storeRateLimitEmitted.Prune(metrics.ESOStoreRateLimited.DeleteLabelValues)
	n.shortRefreshEmitted.Begin()
	n.shortRefreshEmitted.Prune(metrics.ESOShortRefreshInterval.DeleteLabelValues)
	n.deletionRiskEmitted.Begin()
	n.deletionRiskEmitted.Prune(ESOStoreDeletionPolicyRisk.DeleteLabelValues)
	n.staleRefreshEmitted.Begin()
	n.staleRefreshEmitted.Prune(esoStaleRefreshGauge.DeleteLabelValues)
	n.controllerHeals.Prune(func(string, time.Time) bool { return false })
}

func (n *externalSecretNudge) run(ctx context.Context) error {
	log := logf.FromContext(ctx)

	stores, err := n.listFirst(ctx, clusterSecretStoreGVRs)
	if err != nil {
		// ESO CRDs absent on this cluster (flag enabled but the
		// operator is not installed yet — e.g. a component opted in
		// before the ESO rollout finished). Not an operational
		// error — skip quietly instead of spamming "could not find
		// the requested resource" every 10 minutes.
		if kube.IsCRDAbsent(err) {
			// CRD removal is a verified-empty census, not an
			// unverifiable read: prune every emitted empty-key
			// series so gauges flagged while ESO was installed do
			// not linger after the CRDs go away. Begin first so a
			// previously-aborted sweep's leftover "current"
			// emissions cannot survive the prune as pinned series.
			n.emptyKeyEmitted.Begin()
			n.emptyKeyEmitted.Prune(metrics.ExternalSecretEmptyKey.DeleteLabelValues)
			// The storm-suppression gauge and every ESO-scoped
			// in-memory map/ledger reset with the CRDs — a
			// reinstall must re-observe store health, storm
			// persistence and connect-pod degradation from zero
			// instead of inheriting the uninstalled operator's
			// stale clocks.
			metrics.ExternalSecretStormSuppressed.Set(0)
			n.resetESOState()
			log.Info("skip: external-secrets CRDs not installed")
			return nil
		}
		return fmt.Errorf("list clustersecretstores: %w", err)
	}
	namespacedStores, err := n.listFirst(ctx, secretStoreGVRs)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			namespacedStores = nil // SecretStore absent — cluster-only install
		} else {
			return fmt.Errorf("list secretstores: %w", err)
		}
	}

	recovered := false
	seen := map[string]bool{}
	n.passStores = map[string]esoStoreInfo{}
	now := n.now.Now()
	recordStore := func(kind, ns, name string, s *unstructured.Unstructured) {
		key := kind + "/" + ns + "/" + name
		rtl, rtlMsg := storeConditionRateLimited(s)
		n.passStores[key] = esoStoreInfo{
			kind:              kind,
			namespace:         ns,
			name:              name,
			apiVersion:        s.GetAPIVersion(),
			uid:               s.GetUID(),
			statusRateLimited: rtl,
			statusReason:      rtlMsg,
			isOnePassword:     storeIsOnePassword(s),
			expiredToken:      storeConditionExpiredToken(s),
		}
	}
	track := func(kind, ns, name string, isReady bool) {
		key := kind + "/" + ns + "/" + name
		seen[key] = true
		prev, tracked := n.storeReady[key]
		n.storeReady[key] = isReady
		// externalsecret-storm-guard — the down-since clock for the connect auto-heal:
		// first observed False starts it, True or vanish clears it.
		if isReady {
			n.storeDownSince.Forget(key)
		} else {
			n.storeDownSince.Observe(key, now)
		}
		if tracked && !prev && isReady {
			recovered = true
			log.Info("SecretStore recovered (Ready False→True) — nudging stuck ExternalSecrets",
				"store", key)
		}
	}
	// Missing Ready condition (store not yet reconciled) must not start
	// the down clock — absence is not a False, and starting it would
	// bounce the connect pod on a freshly created store.
	for i := range stores.Items {
		s := &stores.Items[i]
		recordStore("ClusterSecretStore", "", s.GetName(), s)
		c, ok := k8smeta.ConditionOf(s.Object, "Ready")
		if !ok {
			continue
		}
		track("ClusterSecretStore", "", s.GetName(), c.Status == "True")
	}
	if namespacedStores != nil {
		for i := range namespacedStores.Items {
			s := &namespacedStores.Items[i]
			recordStore("SecretStore", s.GetNamespace(), s.GetName(), s)
			c, ok := k8smeta.ConditionOf(s.Object, "Ready")
			if !ok {
				continue
			}
			track("SecretStore", s.GetNamespace(), s.GetName(), c.Status == "True")
		}
	}
	// Drop vanished stores so a delete+recreate re-seeds fresh —
	// storeReady and storeDownSince prune together.
	for name := range n.storeReady {
		if !seen[name] {
			delete(n.storeReady, name)
			n.storeDownSince.Forget(name)
		}
	}
	// A store currently Ready=True arms the state-based nudge — the
	// in-RAM False→True edge is only the fast path. Without either,
	// there is nobody to poke (an ES hanging off a broken store
	// must stay in backoff; poking it early is pure churn).
	anyReady := false
	for _, ready := range n.storeReady {
		if ready {
			anyReady = true
			break
		}
	}
	// externalsecret-storm-guard — always census the ExternalSecrets: the storm guard
	// and the connect auto-heal must see a mass-failure storm even
	// when NO store is healthy and no recovery edge fired — a full
	// ESO/1Password outage is exactly that case, and skipping the
	// list here would blind both features to it.
	return n.nudge(ctx, recovered, anyReady)
}
