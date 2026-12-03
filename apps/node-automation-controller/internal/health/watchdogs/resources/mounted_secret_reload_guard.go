// mounted_secret_reload_guard.go — health check "mounted-secret-reload-guard"
// (W10-12): HeavyCadence check scanning Deployments, StatefulSets, and
// DaemonSets carrying opt-in annotation passiontech.dev/reload-on-secret-change: "true".
//
// Tracks the SHA-256 digest of non-subPath mounted Secret data via
// sweep-memoized GetSecret reads. When the digest changes relative to
// the in-memory baseline or stored passiontech.dev/mounted-secret-hash
// annotation, triggers a controlled workload rollout via
// kube.RestartTemplatePatch(now) + heal.PatchObject (via
// PatchWorkloadAndStamp with FluxPatchGate, HealAllowedPersisted,
// BudgetGranted: true, and a 30m cooldown).
//
// Emits node_automation_mounted_secret_drift{namespace,kind,workload}
// plus Normal (reloaded) or Warning (deferred/failed) Events.
package resources

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameMountedSecretReloadGuard is the registry check name for mounted-secret-reload-guard.
	CheckNameMountedSecretReloadGuard = "mounted-secret-reload-guard"

	mountedSecretReloadCooldown = 30 * time.Minute
	mountedSecretEventCooldown  = 30 * time.Minute
	mountedSecretMaxReloadsScan = 8
	mountedSecretMaxEventsScan  = 20
	mountedSecretNormalReason   = "MountedSecretReloaded"
	mountedSecretWarningReason  = "MountedSecretDrift"
	annoReloadOnSecretChange    = "passiontech.dev/reload-on-secret-change"
	annoMountedSecretHash       = "passiontech.dev/mounted-secret-hash"
	annoLastMountedSecretReload = "passiontech.dev/last-mounted-secret-reload"
)

var mountedSecretDriftGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_mounted_secret_drift",
	Help: "1 while an opted-in workload's non-subPath mounted Secret data hash drifted from its baseline/stored digest — mounted-secret-reload-guard.",
}, []string{"namespace", "kind", "workload"})

func init() {
	ctrlmetrics.Registry.MustRegister(mountedSecretDriftGauge)
}

type mountedSecretReloadGuardCheck struct {
	*probefw.Deps

	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
	reloadHeals   state.CooldownSet
	hashes        map[string]string
	cadence       probefw.HeavyCadence
}

// NewMountedSecretReloadGuardCheck constructs the mounted-secret-reload-guard check.
func NewMountedSecretReloadGuardCheck(d *probefw.Deps) probefw.Check {
	return &mountedSecretReloadGuardCheck{
		Deps:   d,
		hashes: map[string]string{},
		cadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameMountedSecretReloadGuard,
		},
	}
}

type mountedSecretWorkload struct {
	driftWorkload
	secrets []string
}

func (c *mountedSecretReloadGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, mountedSecretEventCooldown)
	c.reloadHeals.PruneExpired(now, mountedSecretReloadCooldown)

	if c.cadence.StaggerKey == "" {
		c.cadence.StaggerKey = CheckNameMountedSecretReloadGuard
	}
	return c.cadence.RunIn(ctx, now, func() probefw.Result {
		return c.runScan(ctx, log, now)
	})
}

func (c *mountedSecretReloadGuardCheck) runScan(ctx context.Context, log logr.Logger, now time.Time) probefw.Result {
	workloads, _, err := collectDriftWorkloads(ctx, c.Deps, false)
	if err != nil {
		return probefw.Result{Infra: err}
	}

	needSecs := map[driftObjRef]bool{}
	var active []mountedSecretWorkload
	for _, w := range workloads {
		if !mountedSecretOptedIn(w.ns, w.annos) {
			continue
		}
		if probefw.IsDBQuorumWorkload(w.template) {
			log.V(1).Info("mounted-secret-reload-guard honoring explicit opt-in on DB quorum workload",
				"workload", w.kind+"/"+w.ns+"/"+w.name)
		}
		secs := nonSubPathMountedSecrets(w.podSpec)
		if len(secs) == 0 {
			continue
		}
		active = append(active, mountedSecretWorkload{driftWorkload: w, secrets: secs})
		for _, s := range secs {
			needSecs[driftObjRef{ns: w.ns, name: s}] = true
		}
	}

	fetched, err := fetchDriftRefs(ctx, c.Deps, log, driftFetchOpts{
		CheckTag: CheckNameMountedSecretReloadGuard,
	}, nil, needSecs)
	if err != nil {
		var rep probefw.SweepReport
		rep.CarryLedger(&c.emitted, "secret get error")
		rep.InfraErr(err)
		return rep.Result(&c.emitted, mountedSecretDriftGauge.DeleteLabelValues,
			"mounted secret drift: ", ", ")
	}
	secretData := fetched.secrets
	forbiddenSecs := fetched.forbiddenSecs

	var rep probefw.SweepReport
	seenKeys := map[string]bool{}
	reloads := 0
	eventsEmitted := 0

	for _, w := range active {
		key := w.kind + "/" + w.ns + "/" + w.name
		if workloadUsesForbiddenSecret(w.ns, w.secrets, forbiddenSecs) {
			seenKeys[key] = true
			rep.CarryLedgerWhere(&c.emitted, "secret get forbidden (403)", func(k string, _ []string) bool {
				return k == key
			})
			continue
		}

		digest := computeMountedSecretsDigest(w.ns, w.secrets, secretData)
		seenKeys[key] = true
		storedHash := strings.TrimSpace(w.annos[annoMountedSecretHash])

		baseline, hasMem := c.hashes[key]
		if !hasMem {
			if storedHash == "" {
				c.hashes[key] = digest
				continue
			}
			baseline = storedHash
			c.hashes[key] = storedHash
		}

		effectiveBaseline := cmp.Or(storedHash, baseline)
		if digest == effectiveBaseline {
			c.hashes[key] = digest
			continue
		}

		mayPatch := reloads < mountedSecretMaxReloadsScan
		reloaded, attempted := c.reloadWorkload(ctx, log, w, digest, now, mayPatch)
		if attempted {
			reloads++
		}
		if reloaded {
			c.hashes[key] = digest
			if eventsEmitted < mountedSecretMaxEventsScan {
				if c.emitNormalEvent(ctx, log, w, digest, now) {
					eventsEmitted++
				}
			}
		} else {
			rep.Emit(mountedSecretDriftGauge, key, []string{w.ns, w.kind, w.name}, key)
			if eventsEmitted < mountedSecretMaxEventsScan {
				if c.emitWarningEvent(ctx, log, w, digest, now) {
					eventsEmitted++
				}
			}
		}
	}

	for k := range c.hashes {
		if !seenKeys[k] {
			delete(c.hashes, k)
		}
	}

	return rep.Result(&c.emitted, mountedSecretDriftGauge.DeleteLabelValues,
		"mounted secret drift: ", ", ")
}

func mountedSecretOptedIn(ns string, annos map[string]string) bool {
	if probefw.IsProtectedSystemNamespace(ns) {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(annos[annoReloadOnSecretChange]), "true")
}

func nonSubPathMountedSecrets(podSpec *corev1.PodSpec) []string {
	volSecrets := map[string][]string{}
	for _, v := range podSpec.Volumes {
		if v.Secret != nil && v.Secret.SecretName != "" {
			volSecrets[v.Name] = append(volSecrets[v.Name], v.Secret.SecretName)
		}
		if v.Projected != nil {
			for _, src := range v.Projected.Sources {
				if src.Secret != nil && src.Secret.Name != "" {
					volSecrets[v.Name] = append(volSecrets[v.Name], src.Secret.Name)
				}
			}
		}
	}
	if len(volSecrets) == 0 {
		return nil
	}
	seen := map[string]bool{}
	collectMounts := func(mounts []corev1.VolumeMount) {
		for _, m := range mounts {
			if m.SubPath != "" || m.SubPathExpr != "" {
				continue
			}
			for _, secName := range volSecrets[m.Name] {
				seen[secName] = true
			}
		}
	}
	for i := range podSpec.InitContainers {
		collectMounts(podSpec.InitContainers[i].VolumeMounts)
	}
	for i := range podSpec.Containers {
		collectMounts(podSpec.Containers[i].VolumeMounts)
	}
	for i := range podSpec.EphemeralContainers {
		collectMounts(podSpec.EphemeralContainers[i].VolumeMounts)
	}
	if len(seen) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(seen))
}

func workloadUsesForbiddenSecret(ns string, secrets []string, forbidden map[string]bool) bool {
	if len(forbidden) == 0 {
		return false
	}
	for _, s := range secrets {
		if forbidden[ns+"/"+s] {
			return true
		}
	}
	return false
}

func computeMountedSecretsDigest(ns string, secretNames []string, secretData map[string]*corev1.Secret) string {
	h := sha256.New()
	for _, name := range secretNames {
		_, _ = fmt.Fprintf(h, "secret:%s/%s\n", ns, name)
		sec := secretData[ns+"/"+name]
		if sec == nil {
			_, _ = h.Write([]byte("<absent>\n"))
			continue
		}
		keys := make([]string, 0, len(sec.Data)+len(sec.StringData))
		keySeen := map[string]bool{}
		for k := range sec.Data {
			keys = append(keys, k)
			keySeen[k] = true
		}
		for k := range sec.StringData {
			if !keySeen[k] {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		for _, k := range keys {
			val := sec.Data[k]
			if len(val) == 0 {
				if sv, ok := sec.StringData[k]; ok {
					val = []byte(sv)
				}
			}
			_, _ = fmt.Fprintf(h, "key:%s=%d:", k, len(val))
			_, _ = h.Write(val)
			_, _ = h.Write([]byte("\n"))
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (c *mountedSecretReloadGuardCheck) reloadWorkload(
	ctx context.Context,
	log logr.Logger,
	w mountedSecretWorkload,
	digest string,
	now time.Time,
	mayPatch bool,
) (bool, bool) {
	if !mayPatch {
		return false, false
	}
	key := w.kind + "/" + w.ns + "/" + w.name
	ck := probefw.SelfHealKey(CheckNameMountedSecretReloadGuard, key)
	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Obj: w.obj, AnnoKey: annoLastMountedSecretReload, Heals: &c.reloadHeals, Key: ck, Cooldown: mountedSecretReloadCooldown, Now: now})
	if unverifiable {
		c.IncError(ctx)
		return false, false
	}
	if !proceed {
		return false, false
	}

	payload := mountedSecretPatchPayload(now, digest)
	patched, attempted, err := c.PatchWorkloadAndStamp(ctx, log, probefw.WorkloadPatchOpts{
		Kind:            w.kind,
		Namespace:       w.ns,
		Name:            w.name,
		Obj:             w.obj,
		Action:          "mounted-secret-restart",
		PatchType:       types.StrategicMergePatchType,
		Payload:         payload,
		Now:             now,
		FluxGateKey:     CheckNameMountedSecretReloadGuard + ":" + key,
		WorkloadKey:     w.ns + "/" + w.kind + "/" + w.name,
		BudgetGranted:   true,
		Heals:           &c.reloadHeals,
		HealKey:         ck,
		StampAnno:       annoLastMountedSecretReload,
		RecordAnnoPatch: true,
	})
	if err != nil {
		c.IncError(ctx)
		log.Error(err, "mounted secret reload patch failed", "workload", key)
		return false, attempted
	}
	if !patched {
		return false, false
	}
	log.Info("ACTION: mounted secret changed — triggered workload rollout",
		"workload", key, "digest", digest[:12])
	return true, true
}

func mountedSecretPatchPayload(now time.Time, digest string) []byte {
	base := kube.RestartTemplatePatch(now)
	var doc map[string]any
	if err := json.Unmarshal(base, &doc); err != nil {
		return base
	}
	doc["metadata"] = map[string]any{
		"annotations": map[string]any{
			annoMountedSecretHash: digest,
		},
	}
	out, err := json.Marshal(doc, json.Deterministic(true))
	if err != nil {
		return base
	}
	return out
}

func (c *mountedSecretReloadGuardCheck) emitNormalEvent(
	ctx context.Context,
	log logr.Logger,
	w mountedSecretWorkload,
	digest string,
	now time.Time,
) bool {
	cdKey := "reloaded:" + w.kind + ":" + w.ns + ":" + w.name + ":" + digest[:12]
	if c.eventCooldown.CooledDown(cdKey, mountedSecretEventCooldown, now) {
		return false
	}
	note := fmt.Sprintf("Rolled %s %s/%s after non-subPath mounted Secret change (hash=%s)",
		w.kind, w.ns, w.name, digest[:12])
	err := k8sevents.EmitNormalEvent(ctx, c.CS, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName(cdKey, cdKey, now),
		Namespace: w.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: w.apiVersion,
			Kind:       w.kind,
			Namespace:  w.ns,
			Name:       w.name,
			UID:        w.obj.GetUID(),
		},
		Reason:            mountedSecretNormalReason,
		Note:              note,
		ReportingInstance: cmp.Or(c.Name, CheckNameMountedSecretReloadGuard),
		Now:               now,
	})
	if err != nil {
		log.Info("WARN: mounted secret reload normal event failed (RBAC?)", "error", err)
		return false
	}
	c.eventCooldown.Stamp(cdKey, now)
	return true
}

func (c *mountedSecretReloadGuardCheck) emitWarningEvent(
	ctx context.Context,
	log logr.Logger,
	w mountedSecretWorkload,
	digest string,
	now time.Time,
) bool {
	cdKey := "drift:" + w.kind + ":" + w.ns + ":" + w.name
	note := fmt.Sprintf("Mounted Secret digest changed for %s %s/%s (hash=%s); rollout deferred or blocked",
		w.kind, w.ns, w.name, digest[:12])
	return probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, mountedSecretEventCooldown, now, k8sevents.WarningEvent{
		Namespace: w.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: w.apiVersion,
			Kind:       w.kind,
			Namespace:  w.ns,
			Name:       w.name,
			UID:        w.obj.GetUID(),
		},
		Reason:            mountedSecretWarningReason,
		Note:              note,
		ReportingInstance: cmp.Or(c.Name, CheckNameMountedSecretReloadGuard),
	})
}
