// replicated_secret_audit.go — Check E of cert-drift-auditor
// (replicator-cert-drift): diffs each replicator.v1.mittwald.de/replicated-from TLS
// copy's tls.crt against its source. A mismatch that persists for
// replicationDriftScans consecutive sweeps flags
// replicated_secret_drift=1 and (issuer-serial-watch) strips the
// replicated-from-version stamp to force a kubernetes-replicator
// resync — rate-limited to once per destination per hour.
package certdriftauditor

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	json "encoding/json/v2"
	"errors"
	"regexp"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// ---------------------------------------------------------------------------
// Check E — kubernetes-replicator sync drift (replicator-cert-drift)
// ---------------------------------------------------------------------------

// replStreakKey flattens the replicationMetricKey tuple into the
// StreakLedger's string key space (the gauge ledger keeps the struct
// key; StreakLedger is string-keyed — a slash inside the source VALUE
// is unambiguous, same contract as the metric labels).
func replStreakKey(k replicationMetricKey) string {
	return k.namespace + "/" + k.name + "/" + k.source
}

// parseLiteralReplicateTo parses a comma-separated replicate-to
// annotation into deduplicated literal target namespace names, skipping
// empty tokens, regex-metacharacter patterns, and the source namespace.
func parseLiteralReplicateTo(srcNS, raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	var seen map[string]bool
	for tok := range strings.SplitSeq(raw, ",") {
		ns := strings.TrimSpace(tok)
		if ns == "" || ns == srcNS {
			continue
		}
		if strings.ContainsAny(ns, `*?+[]()^$|\`) {
			continue
		}
		if seen == nil {
			seen = map[string]bool{}
		}
		if seen[ns] {
			continue
		}
		seen[ns] = true
		out = append(out, ns)
	}
	return out
}

// splitReplicationNamespacePatterns splits a comma-separated pattern list
// without breaking on commas inside regex quantifiers ({m,n}) or character
// classes ([...]).
func splitReplicationNamespacePatterns(raw string) []string {
	var out []string
	start := 0
	braceDepth := 0
	bracketDepth := 0
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if escaped {
			escaped = false
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
		case '{':
			if bracketDepth == 0 {
				braceDepth++
			}
		case '}':
			if bracketDepth == 0 && braceDepth > 0 {
				braceDepth--
			}
		case ',':
			if braceDepth == 0 && bracketDepth == 0 {
				out = append(out, raw[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, raw[start:])
	return out
}

// matchesReplicationNamespaceList evaluates kubernetes-replicator CSV/regex
// namespace patterns against destNS. Each comma-separated token is trimmed and
// anchored (^...$) so a literal "app" never matches "app-evil", and invalid
// regex tokens fail closed.
func matchesReplicationNamespaceList(raw, destNS string) bool {
	if raw == "" || destNS == "" {
		return false
	}
	for _, tok := range splitReplicationNamespacePatterns(raw) {
		pat := strings.TrimSpace(tok)
		if pat == "" {
			continue
		}
		if !strings.ContainsAny(pat, ".*?+[]()^$|\\{}") {
			if pat == destNS {
				return true
			}
			continue
		}
		re, err := regexp.Compile(`\A(?:` + pat + `)\z`)
		if err != nil {
			continue
		}
		if re.MatchString(destNS) {
			return true
		}
	}
	return false
}

// sourceAuthorizesReplication enforces kubernetes-replicator's cross-namespace
// authorization policy fail-closed before any resync or direct-sync mutation:
// the source Secret must be kubernetes.io/tls and explicitly authorize destNS
// via push (replicate-to) or pull (replication-allowed == "true" AND
// replication-allowed-namespaces matching destNS).
func sourceAuthorizesReplication(src *corev1.Secret, destNS string) bool {
	if src == nil || destNS == "" || src.Type != corev1.SecretTypeTLS {
		return false
	}
	if matchesReplicationNamespaceList(src.Annotations[replicateToAnno], destNS) {
		return true
	}
	if strings.TrimSpace(src.Annotations[replicationAllowedAnno]) == "true" &&
		matchesReplicationNamespaceList(src.Annotations[replicationAllowedNamespacesAnno], destNS) {
		return true
	}
	return false
}

// auditReplicatedSecrets diffs each replicated TLS secret's tls.crt
// against its source — the source is a direct Secret GET per replica
// (replicated secrets are rare; the audit no longer retains a
// cluster-wide tls.crt map). The comparison is bytes — the replicator
// copies data verbatim, so ANY byte difference is drift (a rotated
// source cert the copy missed, or a hand-edited destination). A
// mismatch must persist replicationDriftScans consecutive sweeps
// before the gauge fires: a single-scan diff is the replicator
// mid-sync, not a wedge. A matched copy resets the streak and drops
// any held series via DeleteLabelValues. It also checks literal
// replicate-to targets against active namespaces to catch silent push
// rejections (e.g. -push-allowed-source-namespaces exclusions).
func (a *certDriftAuditor) auditReplicatedSecrets(ctx context.Context,
	replicated []replicatedSecretRef,
	replicateToSources []replicateToSourceRef,
	presentTLS map[secretMetricKey]bool,
	transientReplFailed map[replicationMetricKey]bool) {
	a.seenReplication.Begin() // drop any aborted sweep's leftover emissions
	log := logf.FromContext(ctx)

	for k := range transientReplFailed {
		if lv, ok := a.seenReplication.Last()[k]; ok {
			a.seenReplication.Emit(k, lv...)
		}
	}

	type srcFetch struct {
		secret    *corev1.Secret
		crtSHA256 [32]byte
		err       error
	}
	srcCache := map[string]srcFetch{}

	for _, d := range replicated {
		k := replicationMetricKey{
			namespace: d.namespace, name: d.name, source: d.source}
		// The source is fetched directly (memoized per sweep across sibling
		// replicas sharing d.source) — replicated secrets are a handful per
		// cluster, so one GET per distinct source beats retaining every
		// TLS secret's tls.crt bytes for the whole audit. A malformed ref
		// or genuinely-missing source is skipped — "can't compare" is not
		// drift. A transient Get failure carries the last verdict forward.
		var srcSecret *corev1.Secret
		var src []byte
		var srcSHA256 [32]byte
		{
			srcNS, srcName, refOK := splitNSName(d.source)
			if !refOK {
				log.Info("skip: malformed replicated-from annotation",
					"secret", d.namespace+"/"+d.name, "value", d.source)
				continue
			}
			cacheKey := srcNS + "/" + srcName
			res, cached := srcCache[cacheKey]
			if !cached {
				res.secret, res.err = a.cs.CoreV1().Secrets(srcNS).Get(ctx, srcName, metav1.GetOptions{})
				if res.err == nil && res.secret != nil {
					res.crtSHA256 = sha256.Sum256(res.secret.Data["tls.crt"])
				}
				srcCache[cacheKey] = res
			}
			switch {
			case res.err == nil:
				// Enforce source replication authorization + TLS type BEFORE
				// inspecting tls.crt or mutating seenReplication / streaks /
				// ReplicatedSecretDrift so unauthorized cross-namespace refs
				// cannot serve as a tls.crt oracle or inject Prometheus series.
				if !sourceAuthorizesReplication(res.secret, d.namespace) {
					log.Info("WARN: skip replicated secret audit: source secret does not authorize destination namespace or is not kubernetes.io/tls",
						"secret", d.namespace+"/"+d.name, "source", d.source, "sourceType", res.secret.Type)
					continue
				}
				srcSecret = res.secret
				src = res.secret.Data["tls.crt"]
				srcSHA256 = res.crtSHA256
				if len(src) == 0 {
					continue // source has no tls.crt — nothing to compare
				}
			case apierrors.IsNotFound(res.err):
				continue // source gone — the replica's problem, not drift
			case apierrors.IsForbidden(res.err):
				log.V(1).Info("skip: replicated source get forbidden (403) — least-privilege RBAC",
					"secret", d.namespace+"/"+d.name, "source", d.source)
				continue
			default:
				if !cached && ctx.Err() == nil && !errors.Is(res.err, context.Canceled) {
					metrics.IncError(cmp.Or(a.queue, "cert-drift-auditor"))
				}
				log.Error(res.err, "replicated source get failed — verdict carried forward",
					"secret", d.namespace+"/"+d.name, "source", d.source, "cached", cached)
				if lv, ok := a.seenReplication.Last()[k]; ok {
					a.seenReplication.Emit(k, lv...)
				}
				continue
			}
		}
		var inSync bool
		if d.hasSHA256 {
			inSync = d.destSHA256 == srcSHA256
		} else {
			inSync = bytes.Equal(d.dest, src)
		}
		if inSync {
			a.replicationMismatch.Reset(replStreakKey(k))
			if _, ok := a.seenReplication.Last()[k]; ok {
				metrics.ReplicatedSecretDrift.
					DeleteLabelValues(k.namespace, k.name, k.source)
			}
			continue
		}
		// Mismatch — register the tuple ONLY now: the ledger entry is
		// what keeps this key in the `live` set the streak Prune
		// reads, so a warmup streak survives to confirm. Emitting for
		// HEALTHY secrets too (the old placement) pinned every replica
		// in the ledger forever — its streak key never pruned and its
		// DeleteLabelValues re-ran every sweep for a series that does
		// not exist.
		a.seenReplication.Emit(k, k.namespace, k.name, k.source)
		streak := a.replicationMismatch.Hit(replStreakKey(k))
		if streak < replicationDriftScans {
			continue // first mismatch — the replicator may be mid-sync
		}
		a.seenReplication.Set(metrics.ReplicatedSecretDrift, 1,
			k, k.namespace, k.name, k.source)
		log.Info("replicated tls secret drifted from source across scans",
			"secret", d.namespace+"/"+d.name, "source", d.source,
			"consecutiveScans", streak)
		if a.disableReplicatedResync {
			continue
		}
		// Escalate to direct data fallback sync if kubernetes-replicator did
		// not converge 2+ sweeps after stripping replicated-from-version.
		if streak >= replicationDirectSyncScans && !a.disableReplicatedDirectSync {
			a.directSyncReplicatedSecret(ctx, d, k, srcSecret)
			continue
		}
		// issuer-serial-watch: a confirmed drift means the replicator missed the
		// update — stripping the replicated-from-version stamp
		// makes it resync on its next reconcile (1h cooldown).
		a.forceReplicationResync(ctx, d, k, srcSecret)
	}

	if len(replicateToSources) > 0 {
		a.auditMissingReplicateToTargets(ctx, replicateToSources, presentTLS)
	}

	// Prune series + streaks for replicas gone (or sources no longer
	// comparable) since the last sweep.
	a.seenReplication.Prune(metrics.ReplicatedSecretDrift.DeleteLabelValues)
	live := map[string]bool{}
	for k := range a.seenReplication.Last() {
		live[replStreakKey(k)] = true
	}
	a.replicationMismatch.Prune(func(key string) bool { return live[key] })
	// Same complete-sweep point, same leak bound as the streaks: the
	// resync/direct-sync cooldown ledgers key on destination names that
	// can be decommissioned, and a stamp past the 1h window can never
	// suppress a future heal anyway — evict it instead of pinning it
	// forever.
	now := a.now.Now()
	a.resyncHeals.PruneExpired(now, replicationResyncCooldown)
	a.directSyncHeals.PruneExpired(now, replicationResyncCooldown)
}

func (a *certDriftAuditor) auditMissingReplicateToTargets(ctx context.Context,
	sources []replicateToSourceRef,
	presentTLS map[secretMetricKey]bool) {
	log := logf.FromContext(ctx)
	nsList, err := kube.ListAll(ctx,
		metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"},
		kube.Namespaces(a.cs))
	if err != nil {
		// Transient namespace-list failure must not prune active
		// replicate-to drift alerts or wipe mismatch streaks: carry
		// forward previously-emitted target entries for these sources.
		log.Info("skip replicate-to target audit: list namespaces failed — carrying prior series", "error", err)
		srcRefs := make(map[string]bool, len(sources))
		for _, src := range sources {
			srcRefs[src.namespace+"/"+src.name] = true
		}
		for k, lv := range a.seenReplication.Last() {
			if len(lv) >= 3 && srcRefs[lv[2]] && !presentTLS[secretMetricKey{k.namespace, k.name}] {
				a.seenReplication.Emit(k, lv...)
			}
		}
		return
	}
	activeNS := make(map[string]bool, len(nsList))
	for i := range nsList {
		ns := &nsList[i]
		if ns.DeletionTimestamp == nil && ns.Status.Phase != corev1.NamespaceTerminating {
			activeNS[ns.Name] = true
		}
	}
	for _, src := range sources {
		sourceRef := src.namespace + "/" + src.name
		for _, targetNS := range src.targets {
			if !activeNS[targetNS] {
				continue
			}
			if presentTLS[secretMetricKey{targetNS, src.name}] {
				continue
			}
			k := replicationMetricKey{
				namespace: targetNS,
				name:      src.name,
				source:    sourceRef,
			}
			a.seenReplication.Emit(k, k.namespace, k.name, k.source)
			streak := a.replicationMismatch.Hit(replStreakKey(k))
			if streak < replicationDriftScans {
				continue
			}
			a.seenReplication.Set(metrics.ReplicatedSecretDrift, 1,
				k, k.namespace, k.name, k.source)
			log.Info("replicated tls secret missing in replicate-to target namespace",
				"namespace", targetNS, "secret", targetNS+"/"+src.name,
				"source", sourceRef, "consecutiveScans", streak)
		}
	}
}

// directSyncReplicatedSecret merge-patches tls.crt (and tls.key, ca.crt
// when present) from the source Secret onto a persistently drifted
// destination when kubernetes-replicator fails to converge after
// replicated-from-version stripping (rate-limited to 1h per destination).
func (a *certDriftAuditor) directSyncReplicatedSecret(ctx context.Context,
	d replicatedSecretRef, k replicationMetricKey, srcSecret *corev1.Secret) {
	log := logf.FromContext(ctx)
	if !sourceAuthorizesReplication(srcSecret, d.namespace) {
		log.Info("WARN: refuse direct sync of replicated secret: unauthorized cross-namespace source or non-TLS type",
			"secret", d.namespace+"/"+d.name, "source", d.source)
		return
	}
	now := a.now.Now()
	if last, ok := a.directSyncHeals.Last(replStreakKey(k)); ok &&
		now.Sub(last) < replicationResyncCooldown {
		log.Info("skip direct sync: replicated secret inside cooldown",
			"secret", d.namespace+"/"+d.name,
			"ago", now.Sub(last).Truncate(time.Minute))
		return
	}
	// Live re-GET destination Secret right before patching tls.crt/tls.key/ca.crt
	// so a concurrent type change, annotation removal, or convergence is never
	// overwritten on stale list/cache state, and pin metadata.resourceVersion.
	liveDest, err := a.cs.CoreV1().Secrets(d.namespace).Get(ctx, d.name, metav1.GetOptions{})
	if err != nil {
		switch {
		case apierrors.IsNotFound(err):
			log.Info("skip direct-sync-replicated-secret: destination secret vanished before patch",
				"secret", d.namespace+"/"+d.name, "source", d.source)
		case apierrors.IsForbidden(err):
			log.V(1).Info("skip direct-sync-replicated-secret: destination secret get forbidden (403) — least-privilege RBAC",
				"secret", d.namespace+"/"+d.name, "source", d.source)
		default:
			if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				metrics.IncError(a.queue)
			}
			log.Error(err, "direct-sync-replicated-secret live destination get failed",
				"secret", d.namespace+"/"+d.name, "source", d.source)
		}
		return
	}
	if liveDest.DeletionTimestamp != nil || liveDest.Type != corev1.SecretTypeTLS ||
		strings.TrimSpace(liveDest.Annotations[replicatedFromAnno]) != d.source {
		log.Info("skip direct-sync-replicated-secret: live destination no longer matches replicated TLS contract",
			"secret", d.namespace+"/"+d.name, "source", d.source, "type", liveDest.Type,
			"replicatedFrom", liveDest.Annotations[replicatedFromAnno])
		return
	}
	if bytes.Equal(liveDest.Data["tls.crt"], srcSecret.Data["tls.crt"]) {
		log.Info("skip direct-sync-replicated-secret: live destination already converged",
			"secret", d.namespace+"/"+d.name, "source", d.source)
		return
	}
	d.obj = liveDest

	patchData := map[string][]byte{}
	for _, key := range []string{"tls.crt", "tls.key", "ca.crt"} {
		if v := srcSecret.Data[key]; len(v) > 0 {
			patchData[key] = v
		}
	}
	if len(patchData) == 0 {
		return
	}
	patchBody := map[string]any{"data": patchData}
	if liveDest.ResourceVersion != "" {
		patchBody["metadata"] = map[string]any{"resourceVersion": liveDest.ResourceVersion}
	}
	payload, err := json.Marshal(patchBody)
	if err != nil {
		return
	}
	if a.patchReplicatedSecret(ctx, d, &a.directSyncHeals, k, "direct-sync-replicated-secret", payload, now) {
		log.Info("ACTION: direct-synced drifted replicated TLS secret from source (kubernetes-replicator did not converge)",
			"secret", d.namespace+"/"+d.name, "source", d.source)
	}
}

// forceReplicationResync strips the replicated-from-version
// annotation on a drifted destination so kubernetes-replicator copies
// the source fresh on its next pass — rate-limited to once per
// destination per hour (in-RAM: the annotation removal is the heal;
// CooldownSet arms itself lazily for literal-constructed fixtures).
func (a *certDriftAuditor) forceReplicationResync(ctx context.Context,
	d replicatedSecretRef, k replicationMetricKey, srcSecret *corev1.Secret) {
	log := logf.FromContext(ctx)
	if !sourceAuthorizesReplication(srcSecret, d.namespace) {
		log.Info("WARN: refuse forced replication resync: unauthorized cross-namespace source or non-TLS type",
			"secret", d.namespace+"/"+d.name, "source", d.source)
		return
	}
	now := a.now.Now()
	if last, ok := a.resyncHeals.Last(replStreakKey(k)); ok &&
		now.Sub(last) < replicationResyncCooldown {
		log.Info("skip resync: replicated secret inside cooldown",
			"secret", d.namespace+"/"+d.name,
			"ago", now.Sub(last).Truncate(time.Minute))
		return
	}
	payload, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"annotations": map[string]any{
			replicatedFromVersionAnno: nil,
		}},
	})
	if err != nil {
		return
	}
	if a.patchReplicatedSecret(ctx, d, &a.resyncHeals, k, "force-replication-resync", payload, now) {
		log.Info("ACTION: stripped replicated-from-version — forcing kubernetes-replicator resync",
			"secret", d.namespace+"/"+d.name, "source", d.source)
	}
}

func (a *certDriftAuditor) patchReplicatedSecret(ctx context.Context,
	d replicatedSecretRef, ledger *state.CooldownSet, k replicationMetricKey,
	action string, payload []byte, now time.Time) bool {
	log := logf.FromContext(ctx)
	targetKey := d.namespace + "/" + d.name
	proceed, unverifiable := heal.Gate(ctx, log, a.verdict, a.cs, a.dyn, targetKey, now)
	if unverifiable {
		metrics.IncError(a.queue)
		return false
	}
	if !proceed {
		return false
	}
	var targetObj metav1.Object
	if d.obj != nil {
		targetObj = d.obj
	} else {
		targetObj = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: d.namespace, Name: d.name}}
	}
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            a.cs,
		Obj:           targetObj,
		Action:        action,
		Now:           now,
		BudgetGranted: true,
		FluxKind:      "secret",
		FluxKey:       "replicated-secret-audit:" + targetKey,
	}, func(ctx context.Context) error {
		_, perr := a.cs.CoreV1().Secrets(d.namespace).Patch(ctx, d.name,
			types.MergePatchType, payload, metav1.PatchOptions{})
		return perr
	})
	if err != nil {
		if apierrors.IsNotFound(err) {
			log.Info("skip "+action+": replicated secret vanished mid-patch",
				"secret", targetKey, "source", d.source)
			return false
		}
		if apierrors.IsConflict(err) {
			log.Info("skip "+action+": replicated secret changed concurrently (409) — retry next sweep",
				"secret", targetKey, "source", d.source)
			return false
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("skip "+action+": replicated secret patch forbidden (403) — least-privilege RBAC",
				"secret", targetKey, "source", d.source)
			return false
		}
		if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
			metrics.IncError(a.queue)
		}
		log.Error(err, action+" failed",
			"secret", targetKey, "source", d.source)
		return false
	}
	if !executed {
		return false
	}
	ledger.Stamp(replStreakKey(k), now)
	return true
}
