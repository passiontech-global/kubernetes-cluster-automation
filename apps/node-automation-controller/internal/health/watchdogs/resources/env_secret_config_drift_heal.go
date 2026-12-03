// env_secret_config_drift_heal.go — workload collection, content hashing, reload, and Warning Event helpers for env-secret-config-drift.
// Split from env_secret_config_drift.go.
package resources

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (p *envSecretConfigDriftCheck) collectWorkloads(ctx context.Context) ([]envDriftWorkload, error) {
	var workloads []envDriftWorkload

	deps, err := p.AllDeployments(ctx)
	if err != nil {
		return nil, fmt.Errorf("list deployments: %w", err)
	}
	for i := range deps {
		d := &deps[i]
		if d.Spec.Replicas != nil && *d.Spec.Replicas == 0 {
			continue
		}
		workloads = append(workloads, envDriftWorkload{
			kind:     "Deployment",
			ns:       d.Namespace,
			name:     d.Name,
			podSpec:  &d.Spec.Template.Spec,
			selector: d.Spec.Selector,
			template: d.Spec.Template.Labels,
			annos:    kube.EffectiveAnnos(ctx, d),
			obj:      d,
		})
	}

	sts, err := p.AllStatefulSets(ctx)
	if err != nil {
		return nil, fmt.Errorf("list statefulsets: %w", err)
	}
	for i := range sts {
		s := &sts[i]
		if s.Spec.Replicas != nil && *s.Spec.Replicas == 0 {
			continue
		}
		workloads = append(workloads, envDriftWorkload{
			kind:     "StatefulSet",
			ns:       s.Namespace,
			name:     s.Name,
			podSpec:  &s.Spec.Template.Spec,
			selector: s.Spec.Selector,
			template: s.Spec.Template.Labels,
			annos:    kube.EffectiveAnnos(ctx, s),
			obj:      s,
		})
	}

	dss, err := p.AllDaemonSets(ctx)
	if err != nil {
		return nil, fmt.Errorf("list daemonsets: %w", err)
	}
	for i := range dss {
		d := &dss[i]
		workloads = append(workloads, envDriftWorkload{
			kind:     "DaemonSet",
			ns:       d.Namespace,
			name:     d.Name,
			podSpec:  &d.Spec.Template.Spec,
			selector: d.Spec.Selector,
			template: d.Spec.Template.Labels,
			annos:    kube.EffectiveAnnos(ctx, d),
			obj:      d,
		})
	}

	return workloads, nil
}

func envDriftContentHash(ns string, refs envDriftRefs,
	cmData map[string]map[string]string, secretData map[string]map[string][]byte) string {

	var tuples []string

	for _, name := range refs.wholeCMs {
		objKey := ns + "/" + name
		data, ok := cmData[objKey]
		if !ok {
			tuples = append(tuples, "envfrom/cm/"+objKey+"=<absent>")
			continue
		}
		if len(data) == 0 {
			tuples = append(tuples, "envfrom/cm/"+objKey+"=<empty>")
			continue
		}
		keys := make([]string, 0, len(data))
		for k := range data {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			sum := sha256.Sum256([]byte(data[k]))
			tuples = append(tuples, fmt.Sprintf("envfrom/cm/%s/%s=%x", objKey, k, sum))
		}
	}

	for _, name := range refs.wholeSecs {
		objKey := ns + "/" + name
		data, ok := secretData[objKey]
		if !ok {
			tuples = append(tuples, "envfrom/sec/"+objKey+"=<absent>")
			continue
		}
		if len(data) == 0 {
			tuples = append(tuples, "envfrom/sec/"+objKey+"=<empty>")
			continue
		}
		keys := make([]string, 0, len(data))
		for k := range data {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			sum := sha256.Sum256(data[k])
			tuples = append(tuples, fmt.Sprintf("envfrom/sec/%s/%s=%x", objKey, k, sum))
		}
	}

	for _, kr := range refs.cmKeys {
		objKey := ns + "/" + kr.name
		val := "<absent>"
		if data, ok := cmData[objKey]; ok {
			if v, exists := data[kr.key]; exists {
				val = v
			}
		}
		sum := sha256.Sum256([]byte(val))
		tuples = append(tuples, fmt.Sprintf("envkey/cm/%s/%s=%x", objKey, kr.key, sum))
	}

	for _, kr := range refs.secKeys {
		objKey := ns + "/" + kr.name
		valBytes := []byte("<absent>")
		if data, ok := secretData[objKey]; ok {
			if v, exists := data[kr.key]; exists {
				valBytes = v
			}
		}
		sum := sha256.Sum256(valBytes)
		tuples = append(tuples, fmt.Sprintf("envkey/sec/%s/%s=%x", objKey, kr.key, sum))
	}

	if len(tuples) == 0 {
		return ""
	}
	slices.Sort(tuples)
	sum := sha256.Sum256([]byte(strings.Join(tuples, "\n")))
	return hex.EncodeToString(sum[:])
}

func envDriftObjectModTime(obj metav1.Object) time.Time {
	var latest time.Time
	for _, mf := range obj.GetManagedFields() {
		if mf.Time != nil && mf.Time.Time.After(latest) {
			latest = mf.Time.Time
		}
	}
	if !latest.IsZero() {
		return latest
	}
	return obj.GetCreationTimestamp().Time
}

func envDriftLatestRefModTime(ns string, refs envDriftRefs,
	cmModTime, secModTime map[string]time.Time) time.Time {

	var latest time.Time
	for _, name := range refs.allConfigMaps() {
		if ts := cmModTime[ns+"/"+name]; ts.After(latest) {
			latest = ts
		}
	}
	for _, name := range refs.allSecrets() {
		if ts := secModTime[ns+"/"+name]; ts.After(latest) {
			latest = ts
		}
	}
	return latest
}

func envDriftFreshPods(w envDriftWorkload, pods []*corev1.Pod, driftStart time.Time) (bool, int) {
	var sel labels.Selector
	if w.selector != nil {
		parsed, err := metav1.LabelSelectorAsSelector(w.selector)
		if err == nil && !parsed.Empty() {
			sel = parsed
		}
	}
	if sel == nil && len(w.template) > 0 {
		sel = labels.SelectorFromSet(w.template)
	}
	if sel == nil {
		return false, 0
	}

	total, fresh := 0, 0
	for _, p := range pods {
		if p.Namespace != w.ns || p.DeletionTimestamp != nil ||
			p.Status.Phase == corev1.PodSucceeded ||
			p.Status.Phase == corev1.PodFailed {
			continue
		}
		if !sel.Matches(labels.Set(p.Labels)) {
			continue
		}
		total++
		if !p.CreationTimestamp.IsZero() && p.CreationTimestamp.Time.After(driftStart) {
			fresh++
		}
	}
	return total > 0 && fresh == total, total
}

func (p *envSecretConfigDriftCheck) envDriftHealEligible(w envDriftWorkload) bool {
	if probefw.IsProtectedSystemNamespace(w.ns) || probefw.IsDBQuorumWorkload(w.template) {
		return false
	}
	val := strings.TrimSpace(w.annos[annoAutoReloadOnSecretDrift])
	if strings.EqualFold(val, "false") {
		return false
	}
	if strings.EqualFold(val, "true") {
		return true
	}
	return p.reloadEnabled
}

func (p *envSecretConfigDriftCheck) reloadEnvWorkload(ctx context.Context,
	log logr.Logger, w envDriftWorkload, pods []*corev1.Pod,
	driftStart, now time.Time, mayPatch bool) (bool, bool) {

	key := w.kind + "/" + w.ns + "/" + w.name
	if fresh, total := envDriftFreshPods(w, pods, driftStart); fresh {
		log.Info("env-secret-config-drift self-resolved — all pods created post-drift",
			"workload", key, "pods", total)
		return true, false
	}
	if !mayPatch {
		return false, false
	}

	ck := probefw.SelfHealKey(CheckNameEnvSecretConfigDrift, key)
	proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Obj: w.obj, AnnoKey: annoLastEnvSecretConfigReload, Heals: &p.reloadHeals, Key: ck, Cooldown: envDriftReloadCooldown, Now: now})
	if unverifiable {
		p.IncError(ctx)
		return false, false
	}
	if !proceed {
		return false, false
	}

	wKey := w.ns + "/" + w.kind + "/" + w.name
	patched, attempted, err := p.PatchWorkloadAndStamp(ctx, log, probefw.WorkloadPatchOpts{
		Kind:          w.kind,
		Namespace:     w.ns,
		Name:          w.name,
		Obj:           w.obj,
		Action:        "restart-template",
		PatchType:     types.StrategicMergePatchType,
		Payload:       kube.RestartTemplatePatch(now),
		Now:           now,
		FluxGateKey:   CheckNameEnvSecretConfigDrift + ":" + key,
		WorkloadKey:   wKey,
		BudgetGranted: true,
		Heals:         &p.reloadHeals,
		HealKey:       ck,
		StampAnno:     annoLastEnvSecretConfigReload,
	})
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.Info("WARN: env/secret config drift restart-template patch forbidden (RBAC)",
				"workload", key, "error", err)
			return false, false
		}
		p.IncError(ctx)
		log.Error(err, "env/secret config drift restart-template patch failed",
			"workload", key)
		return false, attempted
	}
	if !patched {
		return false, false
	}
	log.Info("ACTION: env/secret config drift — restart template nudge",
		"workload", key)
	return true, true
}

func (p *envSecretConfigDriftCheck) emitEnvDriftEvent(ctx context.Context,
	log logr.Logger, findings []string, now time.Time) {

	if len(findings) == 0 {
		return
	}
	ck := probefw.SelfHealKey(CheckNameEnvSecretConfigDrift, "event")
	if p.eventHealed.CooledDown(ck, envDriftEventCooldown, now) {
		return
	}
	msg := fmt.Sprintf("env/secret config drift: %d workload(s) (%s)",
		len(findings), findings[0])
	if err := kube.EmitWarningEvent(ctx, p.CS, kube.WarningEvent{
		Name:      "env-secret-config-drift-" + now.Format("20060102-150405"),
		Namespace: "kube-system",
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Namespace",
			Name:       "kube-system",
		},
		Reason:            envDriftEventReason,
		Note:              msg,
		ReportingInstance: p.Name,
		Now:               now,
	}); err != nil {
		p.IncError(ctx)
		log.Info("WARN: env/secret config drift event create failed (RBAC?)",
			"error", err)
		return
	}
	p.eventHealed.Stamp(ck, now)
	log.Info("EVENT: EnvSecretConfigDrift", "detail", msg)
}
