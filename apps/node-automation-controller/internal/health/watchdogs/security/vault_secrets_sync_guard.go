// vault_secrets_sync_guard.go — health check "vault-secrets-sync-guard"
// (Wave 13B.4): strictly presence-gated guard for HashiCorp Vault and Vault
// Secrets Operator (VSO) secret synchronization.
//
// Presence-gate: checks secrets.hashicorp.com/v1beta1 (VaultAuth,
// VaultStaticSecret, VaultDynamicSecret) via SafeAllUnstructured AND AllPods
// for vault / vault-agent-injector pods. If absent, returns Pass=true with
// zero PromQL queries.
//
// Signals:
//   - VaultAuth / VaultStaticSecret / VaultDynamicSecret with Valid=False,
//     SecretSynced=False, or Synced=False sustained >=15m.
//   - Vault Sealed detection via vault-sealed=true pod label, unready Vault
//     server pods, or optional vault_core_unsealed == 0 PromQL.
//   - Pods stuck in vault-agent-init initContainer >=10m.
//
// Emits node_automation_vault_secrets_degraded{kind,namespace,name,reason} and
// cooldown-deduped Warning Events (VaultSecretsDegraded).
//
// Default-on remediation (NODE_AUTOMATION_VAULT_SECRETS_NUDGE_ENABLED, default
// true; opt-out with "false"): stamps a sync-nudge annotation on wedged VaultStaticSecret /
// VaultAuth CRs via heal.PatchObject STRICTLY ONLY when Vault is NOT sealed.
//
// SYMBOL HYGIENE: every package-private symbol uses the vaultSync* prefix.
package security

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameVaultSecretsSyncGuard is the registry check name for 13B.4.
	CheckNameVaultSecretsSyncGuard = "vault-secrets-sync-guard"

	vaultSyncNudgeEnv       = "NODE_AUTOMATION_VAULT_SECRETS_NUDGE_ENABLED"
	vaultSyncCRMinAge       = 15 * time.Minute
	vaultSyncInitMinAge     = 10 * time.Minute
	vaultSyncEventCooldown  = 30 * time.Minute
	vaultSyncMaxEventsSweep = 20
	vaultSyncNudgeCooldown  = 30 * time.Minute
	vaultSyncMaxNudgesSweep = 10
	vaultSyncNudgeAnno      = "passiontech.dev/vault-sync-nudge"
	vaultSyncEventReason    = "VaultSecretsDegraded"

	vaultSyncReasonSealed      = "vault_sealed"
	vaultSyncReasonAuthInvalid = "auth_invalid"
	vaultSyncReasonSyncFailed  = "sync_failed"
	vaultSyncReasonInitStuck   = "vault_agent_init_stuck"
)

var (
	vaultSyncGVRVaultAuth = schema.GroupVersionResource{
		Group: "secrets.hashicorp.com", Version: "v1beta1", Resource: "vaultauths",
	}
	vaultSyncGVRVaultStaticSecret = schema.GroupVersionResource{
		Group: "secrets.hashicorp.com", Version: "v1beta1", Resource: "vaultstaticsecrets",
	}
	vaultSyncGVRVaultDynamicSecret = schema.GroupVersionResource{
		Group: "secrets.hashicorp.com", Version: "v1beta1", Resource: "vaultdynamicsecrets",
	}

	vaultSyncSpecs = []struct {
		gvr  schema.GroupVersionResource
		kind string
	}{
		{vaultSyncGVRVaultAuth, "VaultAuth"},
		{vaultSyncGVRVaultStaticSecret, "VaultStaticSecret"},
		{vaultSyncGVRVaultDynamicSecret, "VaultDynamicSecret"},
	}

	vaultSyncPromQueries = []probefw.PromSweepQuery{
		{
			Name:     "vault_unsealed",
			Query:    `vault_core_unsealed == 0`,
			Optional: true,
		},
	}

	vaultSyncDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_vault_secrets_degraded",
		Help: "1 while Vault is sealed or a VaultAuth/VaultStaticSecret/VaultDynamicSecret/vault-agent-init is degraded.",
	}, []string{"kind", "namespace", "name", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(vaultSyncDegradedGauge)
}

type vaultSyncGuardCheck struct {
	*probefw.Deps

	nudgeEnabled  bool
	firstSeen     state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
	nudgeCooldown state.CooldownSet
}

// NewVaultSecretsSyncGuardCheck constructs the vault-secrets-sync-guard check.
func NewVaultSecretsSyncGuardCheck(d *probefw.Deps) probefw.Check {
	return &vaultSyncGuardCheck{
		Deps:         d,
		nudgeEnabled: envx.Gate(vaultSyncNudgeEnv, true),
	}
}

type vaultSyncCR struct {
	gvr  schema.GroupVersionResource
	kind string
	obj  *unstructured.Unstructured
}

type vaultSyncFinding struct {
	apiVersion string
	kind       string
	ns         string
	name       string
	uid        types.UID
	reason     string
	detail     string
	nudgeCR    *vaultSyncCR
}

func (c *vaultSyncGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, vaultSyncEventCooldown)
	c.nudgeCooldown.PruneExpired(now, vaultSyncNudgeCooldown)

	var rep probefw.SweepReport
	var crs []vaultSyncCR
	failedKinds := map[string]bool{}

	if c.Dyn != nil {
		for _, sp := range vaultSyncSpecs {
			kind := sp.kind
			items, avail, blocked := c.ListOptionalCRD(ctx, log, sp.gvr, probefw.OptionalCRDOpts{
				Kind:   kind,
				Rep:    &rep,
				Ledger: &c.emitted,
				CarryPred: func(_ string, lv []string) bool {
					return len(lv) > 0 && lv[0] == kind
				},
			})
			if blocked {
				failedKinds[kind] = true
				continue
			}
			if avail {
				for i := range items {
					if items[i].GetDeletionTimestamp() == nil {
						crs = append(crs, vaultSyncCR{gvr: sp.gvr, kind: kind, obj: &items[i]})
					}
				}
			}
		}
	}

	pods, podErr := c.AllPods(ctx)
	if podErr != nil {
		if apierrors.IsForbidden(podErr) {
			log.V(1).Info("Pod list skipped (403) in vault-secrets-sync-guard", "error", podErr)
		} else {
			rep.InfraErr(fmt.Errorf("list pods: %w", podErr))
		}
		rep.CarryLedgerWhere(&c.emitted, "pod list error", func(_ string, lv []string) bool {
			return len(lv) > 0 && (lv[0] == "Vault" || lv[0] == "Pod")
		})
	}

	var vaultPods []*corev1.Pod
	var vaultServerPods []*corev1.Pod
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		if vaultSyncIsVaultOrInjectorPod(p) {
			vaultPods = append(vaultPods, p)
			if vaultSyncIsServerPod(p) {
				vaultServerPods = append(vaultServerPods, p)
			}
		}
	}

	// Strictly presence-gated: if neither Vault CRs nor vault/vault-agent-injector
	// pods exist, return Pass=true with ZERO PromQL queries.
	if len(crs) == 0 && len(vaultPods) == 0 {
		c.firstSeen.Prune(func(k string) bool {
			for kind := range failedKinds {
				if strings.HasPrefix(k, "cr/"+kind+"/") {
					return true
				}
			}
			return podErr != nil && strings.HasPrefix(k, "init/")
		})
		return rep.Result(&c.emitted, vaultSyncDegradedGauge.DeleteLabelValues,
			"vault secrets sync degraded: ", ", ")
	}

	liveFirstSeen := map[string]bool{}
	var findings []vaultSyncFinding
	vaultSealed := false

	// 1. Sealed Vault detection (pod label / unready server pod / optional PromQL).
	for _, vp := range vaultServerPods {
		if vp.Labels["vault-sealed"] == "true" || !kube.PodReadyCond(vp) || vp.Status.Phase != corev1.PodRunning {
			vaultSealed = true
			findings = append(findings, vaultSyncFinding{
				apiVersion: "v1",
				kind:       "Vault",
				ns:         vp.Namespace,
				name:       vp.Name,
				uid:        vp.UID,
				reason:     vaultSyncReasonSealed,
				detail:     fmt.Sprintf("Vault pod %s/%s is sealed or unready", vp.Namespace, vp.Name),
			})
		}
	}

	promRes := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{
		Queries: vaultSyncPromQueries,
	})
	if !promRes.Skipped() {
		if qr, ok := promRes.ByName("vault_unsealed"); ok && qr.Err == nil && len(qr.Samples) > 0 {
			vaultSealed = true
			for _, s := range qr.Samples {
				ns := cmp.Or(s.Label("namespace"), "vault")
				name := cmp.Or(s.Label("pod"), s.Label("instance"), "vault")
				findings = append(findings, vaultSyncFinding{
					kind:   "Vault",
					ns:     ns,
					name:   name,
					reason: vaultSyncReasonSealed,
					detail: fmt.Sprintf("Vault %s/%s reports vault_core_unsealed=0", ns, name),
				})
			}
		}
	}

	// 2. VaultAuth / VaultStaticSecret / VaultDynamicSecret condition checks (>=15m).
	for i := range crs {
		cr := &crs[i]
		if f, ok := c.evaluateVaultCR(log, now, cr, liveFirstSeen); ok {
			findings = append(findings, f)
		}
	}

	// 3. Pods stuck in vault-agent-init initContainer >=10m.
	if podErr == nil {
		for i := range pods {
			p := &pods[i]
			if p.DeletionTimestamp != nil {
				continue
			}
			if f, ok := c.evaluateInitStuckPod(log, now, p, liveFirstSeen); ok {
				findings = append(findings, f)
			}
		}
	}

	c.firstSeen.Prune(func(k string) bool {
		if liveFirstSeen[k] {
			return true
		}
		for kind := range failedKinds {
			if strings.HasPrefix(k, "cr/"+kind+"/") {
				return true
			}
		}
		if podErr != nil && strings.HasPrefix(k, "init/") {
			return true
		}
		return false
	})

	em := k8sevents.NewEventEmitter(c.CS, log, &c.eventCooldown, vaultSyncEventCooldown, vaultSyncMaxEventsSweep, cmp.Or(c.Name, CheckNameVaultSecretsSyncGuard), now)
	deduped := vaultSyncDedupAndSort(findings)
	for _, f := range deduped {
		tk := f.kind + "/" + f.ns + "/" + f.name + "/" + f.reason
		rep.Emit(vaultSyncDegradedGauge, tk, []string{f.kind, f.ns, f.name, f.reason}, f.detail)
		if !em.Capped() {
			c.emitWarning(ctx, em, f)
		}
	}

	if c.nudgeEnabled && len(deduped) > 0 {
		if vaultSealed {
			log.Info("SKIP: vault secrets sync nudge suppressed — Vault is sealed")
		} else {
			c.nudgeWedgedCRs(ctx, log, now, deduped)
		}
	}

	return rep.Result(&c.emitted, vaultSyncDegradedGauge.DeleteLabelValues,
		"vault secrets sync degraded: ", ", ")
}

func vaultSyncIsVaultOrInjectorPod(p *corev1.Pod) bool {
	for _, k := range []string{"app.kubernetes.io/name", "app", "component"} {
		v := strings.ToLower(p.Labels[k])
		if v == "vault" || strings.Contains(v, "vault-agent-injector") || strings.Contains(v, "vault-secrets-operator") {
			return true
		}
	}
	name := strings.ToLower(p.Name)
	return name == "vault" || strings.HasPrefix(name, "vault-")
}

func vaultIsJobOwnedPod(p *corev1.Pod) bool {
	if ctrl := metav1.GetControllerOf(p); ctrl != nil && ctrl.Kind == "Job" {
		return true
	}
	for i := range p.OwnerReferences {
		if p.OwnerReferences[i].Kind == "Job" {
			return true
		}
	}
	return p.Labels["batch.kubernetes.io/job-name"] != "" || p.Labels["job-name"] != ""
}

func vaultSyncIsServerPod(p *corev1.Pod) bool {
	if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
		return false
	}
	if vaultIsJobOwnedPod(p) {
		return false
	}
	if p.Labels["vault-sealed"] != "" {
		return true
	}
	name := strings.ToLower(p.Name)
	if strings.Contains(name, "agent-injector") || strings.Contains(name, "secrets-operator") ||
		strings.Contains(name, "csi-provider") || strings.Contains(name, "config-operator") {
		return false
	}
	appLabel := strings.ToLower(cmp.Or(p.Labels["app.kubernetes.io/name"], p.Labels["app"]))
	if appLabel == "vault" || strings.EqualFold(p.Labels["component"], "server") {
		return true
	}
	if appLabel != "" && appLabel != "vault" {
		return false
	}
	if name == "vault" || strings.HasPrefix(name, "vault-server") {
		return true
	}
	if strings.HasPrefix(name, "vault-") && p.Labels["component"] != "webhook" {
		rest := strings.TrimPrefix(name, "vault-")
		if len(rest) > 0 && rest[0] >= '0' && rest[0] <= '9' {
			return true
		}
	}
	return false
}

func (c *vaultSyncGuardCheck) evaluateVaultCR(
	log logr.Logger,
	now time.Time,
	cr *vaultSyncCR,
	liveFirstSeen map[string]bool,
) (vaultSyncFinding, bool) {
	u := cr.obj
	ns, name := u.GetNamespace(), u.GetName()
	var reason string
	var cond k8smeta.Condition
	matched := false

	for _, cnd := range k8smeta.Conditions(u.Object, "status", "conditions") {
		if !strings.EqualFold(cnd.Status, "False") {
			continue
		}
		switch cnd.Type {
		case "Valid":
			reason = vaultSyncReasonAuthInvalid
			cond = cnd
			matched = true
		case "SecretSynced", "Synced":
			if !matched {
				reason = vaultSyncReasonSyncFailed
				cond = cnd
				matched = true
			}
		}
	}
	if !matched {
		return vaultSyncFinding{}, false
	}

	since := cond.LastTransitionTime
	if since.IsZero() {
		since = u.GetCreationTimestamp().Time
	}
	fsKey := "cr/" + cr.kind + "/" + ns + "/" + name
	if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, vaultSyncCRMinAge, liveFirstSeen, log) {
		return vaultSyncFinding{}, false
	}

	var nudge *vaultSyncCR
	if cr.kind == "VaultStaticSecret" || cr.kind == "VaultAuth" {
		nudge = cr
	}
	return vaultSyncFinding{
		apiVersion: cr.gvr.GroupVersion().String(),
		kind:       cr.kind,
		ns:         ns,
		name:       name,
		uid:        u.GetUID(),
		reason:     reason,
		detail:     fmt.Sprintf("%s %s/%s %s=False >=%s (%s)", cr.kind, ns, name, cond.Type, vaultSyncCRMinAge, cond.Message),
		nudgeCR:    nudge,
	}, true
}

func (c *vaultSyncGuardCheck) evaluateInitStuckPod(
	log logr.Logger,
	now time.Time,
	pod *corev1.Pod,
	liveFirstSeen map[string]bool,
) (vaultSyncFinding, bool) {
	if pod.Status.Phase == corev1.PodRunning || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
		return vaultSyncFinding{}, false
	}
	for _, ics := range pod.Status.InitContainerStatuses {
		if !strings.Contains(ics.Name, "vault-agent-init") || ics.Ready {
			continue
		}
		if ics.State.Running == nil && ics.State.Waiting == nil {
			continue
		}
		since := pod.CreationTimestamp.Time
		if ics.State.Running != nil && !ics.State.Running.StartedAt.IsZero() {
			since = ics.State.Running.StartedAt.Time
		}
		fsKey := "init/" + pod.Namespace + "/" + pod.Name
		if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, vaultSyncInitMinAge, liveFirstSeen, log) {
			return vaultSyncFinding{}, false
		}
		return vaultSyncFinding{
			apiVersion: "v1",
			kind:       "Pod",
			ns:         pod.Namespace,
			name:       pod.Name,
			uid:        pod.UID,
			reason:     vaultSyncReasonInitStuck,
			detail:     fmt.Sprintf("Pod %s/%s stuck in %s >=%s", pod.Namespace, pod.Name, ics.Name, vaultSyncInitMinAge),
		}, true
	}
	return vaultSyncFinding{}, false
}

func vaultSyncDedupAndSort(findings []vaultSyncFinding) []vaultSyncFinding {
	seen := map[string]bool{}
	out := make([]vaultSyncFinding, 0, len(findings))
	for _, f := range findings {
		k := f.kind + "/" + f.ns + "/" + f.name + "/" + f.reason
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b vaultSyncFinding) int {
		if x := cmp.Compare(a.kind, b.kind); x != 0 {
			return x
		}
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.name, b.name); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})
	return out
}

func (c *vaultSyncGuardCheck) emitWarning(ctx context.Context, em *k8sevents.EventEmitter, f vaultSyncFinding) {
	cdKey := "vaultsync." + f.kind + "." + f.ns + "." + f.name + "." + f.reason
	em.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: f.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: f.apiVersion,
			Kind:       f.kind,
			Namespace:  f.ns,
			Name:       f.name,
			UID:        f.uid,
		},
		Reason: vaultSyncEventReason,
		Note:   f.detail,
	})
}

func (c *vaultSyncGuardCheck) nudgeWedgedCRs(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	findings []vaultSyncFinding,
) {
	if c.Dyn == nil {
		return
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameVaultSecretsSyncGuard)
	nudged := 0
	for _, f := range findings {
		if nudged >= vaultSyncMaxNudgesSweep {
			break
		}
		if f.nudgeCR == nil {
			continue
		}
		cr := f.nudgeCR
		u := cr.obj
		targetKey := cr.kind + "/" + u.GetNamespace() + "/" + u.GetName()
		healKey := probefw.SelfHealKey(CheckNameVaultSecretsSyncGuard, targetKey)
		if c.nudgeCooldown.CooledDown(healKey, vaultSyncNudgeCooldown, now) {
			continue
		}
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Scope: heal.ScopeClusterWideOnly, Key: healKey, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		if allowed, reason := c.TryAcquireTarget(ctx, CheckNameVaultSecretsSyncGuard, targetKey, now); !allowed {
			c.RefundGrant(ctx, now)
			log.Info("DEFER: vault sync nudge target circuit open", "target", targetKey, "reason", reason)
			continue
		}

		patchBytes, err := json.Marshal(map[string]any{
			"metadata": map[string]any{
				"annotations": map[string]string{
					vaultSyncNudgeAnno: now.UTC().Format(time.RFC3339),
				},
			},
		})
		if err != nil {
			c.RefundGrant(ctx, now)
			c.RefundTarget(ctx, CheckNameVaultSecretsSyncGuard, targetKey, now)
			continue
		}

		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           u,
			Action:        "nudge-vault-sync",
			Now:           now,
			BudgetGranted: true,
			FluxKind:      strings.ToLower(cr.kind),
			FluxKey:       u.GetNamespace() + "/" + u.GetName(),
			TargetModule:  CheckNameVaultSecretsSyncGuard,
			TargetKey:     targetKey,
			Policy:        c.Policy,
		}, func(pctx context.Context) error {
			_, err := c.Dyn.Resource(cr.gvr).Namespace(u.GetNamespace()).Patch(
				pctx, u.GetName(), types.MergePatchType, patchBytes, metav1.PatchOptions{})
			return err
		})
		if perr != nil {
			if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
				c.IncError(ctx)
			}
			log.Error(perr, "vault secrets sync nudge patch failed", "target", targetKey)
			continue
		}
		if executed {
			nudged++
			c.nudgeCooldown.Stamp(healKey, now)
			probefw.MergeAnnoPatchLocally(ctx, u, patchBytes)
			log.Info("PATCH: stamped sync-nudge annotation on wedged Vault CR", "target", targetKey)
		}
	}
}
