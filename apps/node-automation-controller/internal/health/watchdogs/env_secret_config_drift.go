// env_secret_config_drift.go — the env-secret-config-drift check (Wave 8):
// tracks ConfigMaps and Secrets injected into Deployments, StatefulSets, and
// DaemonSets via container envFrom (configMapRef/secretRef) and env[].valueFrom
// (configMapKeyRef/secretKeyRef). Unlike volume mounts, Kubernetes never
// hot-updates environment variables inside running containers when a ConfigMap
// or Secret changes — stale credentials or config remain until pods restart.
//
// Runs on a 30m heavy-scan cadence with bounded concurrency (errgroup limit 4),
// hashing referenced keys/objects and comparing drift onset against matching
// pods' CreationTimestamp (settled >=15m; self-resolved when all active pods
// were created post-drift, checked BEFORE flagging). Secret 403 Forbidden
// skips only the affected workloads cleanly.
//
// Emits node_automation_env_secret_config_drift{namespace,name,kind} and one
// cooldown-deduped Warning Event (EnvSecretConfigDrift). Restart-template
// reloads are strictly opt-in (NODE_AUTOMATION_ENV_CONFIG_DRIFT_RELOAD_ENABLED
// or passiontech.dev/auto-reload-on-secret-drift="true") and guarded by
// non-system, non-DB-quorum, FluxPatchGate, 8/scan cap, and HealAllowed.
package watchdogs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameEnvSecretConfigDrift is the registry check name for env-secret-config-drift.
	CheckNameEnvSecretConfigDrift = "env-secret-config-drift"

	envDriftScanInterval      = 30 * time.Minute
	envDriftMinAge            = 15 * time.Minute
	envDriftEventCooldown     = time.Hour
	envDriftReloadCooldown    = time.Hour
	envDriftMaxReloadsPerScan = 8
	envDriftEventReason       = "EnvSecretConfigDrift"

	annoAutoReloadOnSecretDrift   = "passiontech.dev/auto-reload-on-secret-drift"
	annoLastEnvSecretConfigReload = "passiontech.dev/last-env-secret-config-drift-reload"
)

var envSecretConfigDriftGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_env_secret_config_drift",
	Help: "1 while a workload's envFrom/valueFrom ConfigMap/Secret keys drifted past the settle window — env-secret-config-drift.",
}, []string{"namespace", "name", "kind"})

func init() {
	ctrlmetrics.Registry.MustRegister(envSecretConfigDriftGauge)
}

type envSecretConfigDriftCheck struct {
	*probefw.Deps

	reloadEnabled bool

	emitted     state.GaugeLedger[string]
	eventHealed state.CooldownSet
	reloadHeals state.CooldownSet
	hashes      map[string]string
	driftSince  map[string]time.Time
	lastScan    time.Time
}

// NewEnvSecretConfigDrift constructs the env-secret-config-drift check,
// resolving env knobs once at construction.
func NewEnvSecretConfigDrift(d *probefw.Deps) probefw.Check {
	return &envSecretConfigDriftCheck{
		Deps:          d,
		reloadEnabled: envx.Gate("NODE_AUTOMATION_ENV_CONFIG_DRIFT_RELOAD_ENABLED", false),
		hashes:        map[string]string{},
		driftSince:    map[string]time.Time{},
	}
}

type envDriftWorkload struct {
	kind     string
	ns, name string
	podSpec  *corev1.PodSpec
	selector *metav1.LabelSelector
	template map[string]string
	annos    map[string]string
	obj      metav1.Object
}

type envDriftRefs struct {
	wholeCMs  []string
	wholeSecs []string
	cmKeys    []envKeyRef
	secKeys   []envKeyRef
}

type envKeyRef struct {
	name string
	key  string
}

func (r envDriftRefs) empty() bool {
	return len(r.wholeCMs) == 0 && len(r.wholeSecs) == 0 &&
		len(r.cmKeys) == 0 && len(r.secKeys) == 0
}

func (r envDriftRefs) allConfigMaps() []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range r.wholeCMs {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, k := range r.cmKeys {
		if !seen[k.name] {
			seen[k.name] = true
			out = append(out, k.name)
		}
	}
	return out
}

func (r envDriftRefs) allSecrets() []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range r.wholeSecs {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, k := range r.secKeys {
		if !seen[k.name] {
			seen[k.name] = true
			out = append(out, k.name)
		}
	}
	return out
}

func collectEnvDriftRefs(podSpec *corev1.PodSpec) envDriftRefs {
	var refs envDriftRefs
	wholeCMSeen := map[string]bool{}
	wholeSecSeen := map[string]bool{}
	cmKeySeen := map[envKeyRef]bool{}
	secKeySeen := map[envKeyRef]bool{}

	scanContainer := func(c corev1.Container) {
		for _, ef := range c.EnvFrom {
			if ef.ConfigMapRef != nil && ef.ConfigMapRef.Name != "" {
				if !wholeCMSeen[ef.ConfigMapRef.Name] {
					wholeCMSeen[ef.ConfigMapRef.Name] = true
					refs.wholeCMs = append(refs.wholeCMs, ef.ConfigMapRef.Name)
				}
			}
			if ef.SecretRef != nil && ef.SecretRef.Name != "" {
				if !wholeSecSeen[ef.SecretRef.Name] {
					wholeSecSeen[ef.SecretRef.Name] = true
					refs.wholeSecs = append(refs.wholeSecs, ef.SecretRef.Name)
				}
			}
		}
		for _, e := range c.Env {
			if e.ValueFrom == nil {
				continue
			}
			if r := e.ValueFrom.ConfigMapKeyRef; r != nil && r.Name != "" && r.Key != "" {
				kr := envKeyRef{name: r.Name, key: r.Key}
				if !cmKeySeen[kr] {
					cmKeySeen[kr] = true
					refs.cmKeys = append(refs.cmKeys, kr)
				}
			}
			if r := e.ValueFrom.SecretKeyRef; r != nil && r.Name != "" && r.Key != "" {
				kr := envKeyRef{name: r.Name, key: r.Key}
				if !secKeySeen[kr] {
					secKeySeen[kr] = true
					refs.secKeys = append(refs.secKeys, kr)
				}
			}
		}
	}

	for _, c := range podSpec.InitContainers {
		scanContainer(c)
	}
	for _, c := range podSpec.Containers {
		scanContainer(c)
	}
	return refs
}

func envWorkloadUsesForbiddenSecret(w envDriftWorkload, refs envDriftRefs, forbiddenSecs map[string]bool) bool {
	if len(forbiddenSecs) == 0 {
		return false
	}
	for _, s := range refs.allSecrets() {
		if forbiddenSecs[w.ns+"/"+s] {
			return true
		}
	}
	return false
}

func (p *envSecretConfigDriftCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()
	p.eventHealed.PruneExpired(now, envDriftEventCooldown)
	p.reloadHeals.PruneExpired(now, envDriftReloadCooldown)
	var rep probefw.SweepReport

	if now.Sub(p.lastScan) < envDriftScanInterval && !p.lastScan.IsZero() {
		rep.CarryLedger(&p.emitted, "")
		return rep.Result(&p.emitted, envSecretConfigDriftGauge.DeleteLabelValues,
			"env/secret config drift: ", ", ")
	}

	workloads, err := p.collectWorkloads(ctx)
	if err != nil {
		rep.CarryLedger(&p.emitted, "workload list error")
		rep.InfraErr(err)
		return rep.Result(&p.emitted, envSecretConfigDriftGauge.DeleteLabelValues,
			"env/secret config drift: ", ", ")
	}

	type objRef struct{ ns, name string }
	needCMs := map[objRef]bool{}
	needSecs := map[objRef]bool{}
	type activeItem struct {
		w    envDriftWorkload
		refs envDriftRefs
	}
	var active []activeItem
	for _, w := range workloads {
		refs := collectEnvDriftRefs(w.podSpec)
		if refs.empty() {
			continue
		}
		active = append(active, activeItem{w: w, refs: refs})
		for _, n := range refs.allConfigMaps() {
			needCMs[objRef{w.ns, n}] = true
		}
		for _, n := range refs.allSecrets() {
			needSecs[objRef{w.ns, n}] = true
		}
	}

	cmData := map[string]map[string]string{}
	secretData := map[string]map[string][]byte{}
	cmModTime := map[string]time.Time{}
	secModTime := map[string]time.Time{}
	forbiddenSecs := map[string]bool{}
	var fetchMu sync.Mutex
	eg, egctx := errgroup.WithContext(ctx)
	eg.SetLimit(4)

	for ref := range needCMs {
		eg.Go(func() error {
			cm, gerr := p.CS.CoreV1().ConfigMaps(ref.ns).Get(egctx, ref.name, metav1.GetOptions{})
			if apierrors.IsNotFound(gerr) {
				return nil
			}
			if gerr != nil {
				return fmt.Errorf("get configmap %s/%s: %w", ref.ns, ref.name, gerr)
			}
			merged := make(map[string]string, len(cm.Data)+len(cm.BinaryData))
			for k, v := range cm.Data {
				merged[k] = v
			}
			for k, v := range cm.BinaryData {
				merged[k] = string(v)
			}
			modTime := envDriftObjectModTime(cm)
			fetchMu.Lock()
			cmData[ref.ns+"/"+ref.name] = merged
			cmModTime[ref.ns+"/"+ref.name] = modTime
			fetchMu.Unlock()
			return nil
		})
	}

	for ref := range needSecs {
		eg.Go(func() error {
			sec, gerr := p.CS.CoreV1().Secrets(ref.ns).Get(egctx, ref.name, metav1.GetOptions{})
			if apierrors.IsNotFound(gerr) {
				return nil
			}
			if apierrors.IsForbidden(gerr) {
				log.V(1).Info("env-secret-config-drift skipped secret (403)",
					"secret", ref.ns+"/"+ref.name, "error", gerr)
				fetchMu.Lock()
				forbiddenSecs[ref.ns+"/"+ref.name] = true
				fetchMu.Unlock()
				return nil
			}
			if gerr != nil {
				return fmt.Errorf("get secret %s/%s: %w", ref.ns, ref.name, gerr)
			}
			modTime := envDriftObjectModTime(sec)
			fetchMu.Lock()
			secretData[ref.ns+"/"+ref.name] = sec.Data
			secModTime[ref.ns+"/"+ref.name] = modTime
			fetchMu.Unlock()
			return nil
		})
	}

	if err := eg.Wait(); err != nil {
		rep.CarryLedger(&p.emitted, "config/secret fetch error")
		rep.InfraErr(err)
		return rep.Result(&p.emitted, envSecretConfigDriftGauge.DeleteLabelValues,
			"env/secret config drift: ", ", ")
	}

	seenKeys := map[string]bool{}
	flaggedKeys := map[string]bool{}
	reloads := 0
	podsByNS := map[string][]*corev1.Pod{}

	for _, item := range active {
		w := item.w
		key := w.kind + "/" + w.ns + "/" + w.name
		if envWorkloadUsesForbiddenSecret(w, item.refs, forbiddenSecs) {
			seenKeys[key] = true
			flaggedKeys[key] = true
			rep.CarryLedgerWhere(&p.emitted, "secret get forbidden (403)", func(k string, _ []string) bool {
				return k == key
			})
			continue
		}

		sig := envDriftContentHash(w.ns, item.refs, cmData, secretData)
		if sig == "" {
			continue
		}
		seenKeys[key] = true

		base, seen := p.hashes[key]
		if !seen {
			p.hashes[key] = sig
			continue
		}
		if sig == base {
			delete(p.driftSince, key)
			continue
		}
		refModTime := envDriftLatestRefModTime(w.ns, item.refs, cmModTime, secModTime)
		if _, ok := p.driftSince[key]; !ok {
			since := now
			if !refModTime.IsZero() && refModTime.After(p.lastScan) && !refModTime.After(now) {
				since = refModTime
			}
			p.driftSince[key] = since
		}
		if now.Sub(p.driftSince[key]) < envDriftMinAge {
			continue
		}

		pods, ok := podsByNS[w.ns]
		if !ok {
			pods, err = p.PodsIn(ctx, w.ns)
			if err != nil {
				rep.CarryLedgerWhere(&p.emitted, "pod list error", func(k string, _ []string) bool {
					return !flaggedKeys[k]
				})
				rep.InfraErr(fmt.Errorf("list pods: %w", err))
				return rep.Result(&p.emitted, envSecretConfigDriftGauge.DeleteLabelValues,
					"env/secret config drift: ", ", ")
			}
			podsByNS[w.ns] = pods
		}

		freshSince := p.driftSince[key]
		if !refModTime.IsZero() && refModTime.After(freshSince) && !refModTime.After(now) {
			freshSince = refModTime
		}

		// Check fresh pods BEFORE Flag/Find so workloads whose pods
		// were all created after the CM/Secret change do not false-FAIL.
		if fresh, total := envDriftFreshPods(w, pods, freshSince); fresh {
			log.Info("env-secret-config-drift self-resolved — all pods created post-drift",
				"workload", key, "pods", total)
			p.hashes[key] = sig
			delete(p.driftSince, key)
			continue
		}

		flaggedKeys[key] = true
		rep.Flag(envSecretConfigDriftGauge, key, []string{w.ns, w.name, w.kind})
		rep.Find(key)

		if p.envDriftHealEligible(w) {
			mayPatch := reloads < envDriftMaxReloadsPerScan
			resolved, spent := p.reloadEnvWorkload(ctx, log, w, pods, freshSince, now, mayPatch)
			if spent {
				reloads++
			}
			if resolved {
				p.hashes[key] = sig
				delete(p.driftSince, key)
			}
		}
	}

	for k := range p.hashes {
		if !seenKeys[k] {
			delete(p.hashes, k)
			delete(p.driftSince, k)
		}
	}

	p.lastScan = now
	p.emitEnvDriftEvent(ctx, log, rep.Findings(), now)
	return rep.Result(&p.emitted, envSecretConfigDriftGauge.DeleteLabelValues,
		"env/secret config drift: ", ", ")
}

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
	if p.reloadEnabled {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(w.annos[annoAutoReloadOnSecretDrift]), "true")
}

func envDriftGateKind(kind string) string {
	switch kind {
	case "Deployment":
		return "deployment"
	case "StatefulSet":
		return "statefulset"
	case "DaemonSet":
		return "daemonset"
	default:
		return strings.ToLower(kind)
	}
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
	proceed, unverifiable := p.HealAllowedPersisted(ctx, log,
		&p.reloadHeals, w.obj, annoLastEnvSecretConfigReload, ck,
		envDriftReloadCooldown, now)
	if unverifiable {
		metrics.IncError(p.Name)
		return false, false
	}
	if !proceed {
		return false, false
	}

	wKey := w.ns + "/" + w.kind + "/" + w.name
	if !kube.TryReserveWorkloadKey(ctx, wKey) {
		heal.RefundGrant(now)
		log.Info("SKIP: env/secret config drift nudge — workload already disrupted this sweep",
			"workload", key)
		return false, false
	}
	if !heal.FluxPatchGate(envDriftGateKind(w.kind), w.obj, CheckNameEnvSecretConfigDrift+":"+key, now) {
		kube.ReleaseWorkloadKey(ctx, wKey)
		heal.RefundGrant(now)
		log.Info("SKIP: env/secret config drift nudge — Flux Heal-Revert Loop",
			"workload", key)
		return false, false
	}

	patch := kube.RestartTemplatePatch(now)
	var err error
	switch w.kind {
	case "Deployment":
		_, err = p.CS.AppsV1().Deployments(w.ns).Patch(ctx, w.name,
			types.StrategicMergePatchType, patch, metav1.PatchOptions{})
		if err == nil {
			p.InvalidateDeployments(ctx)
		}
	case "StatefulSet":
		_, err = p.CS.AppsV1().StatefulSets(w.ns).Patch(ctx, w.name,
			types.StrategicMergePatchType, patch, metav1.PatchOptions{})
		if err == nil {
			p.InvalidateStatefulSets(ctx)
		}
	case "DaemonSet":
		_, err = p.CS.AppsV1().DaemonSets(w.ns).Patch(ctx, w.name,
			types.StrategicMergePatchType, patch, metav1.PatchOptions{})
		if err == nil {
			p.InvalidateDaemonSets(ctx)
		}
	}
	if err != nil {
		kube.ReleaseWorkloadKey(ctx, wKey)
		if apierrors.IsForbidden(err) {
			heal.RefundGrant(now)
			log.Info("WARN: env/secret config drift restart-template patch forbidden (RBAC)",
				"workload", key, "error", err)
			return false, false
		}
		metrics.IncError(p.Name)
		log.Error(err, "env/secret config drift restart-template patch failed",
			"workload", key)
		return false, true
	}

	if err := heal.StampPersisted(ctx, w.obj,
		func(ctx context.Context, data []byte) error {
			return p.stampEnvDriftReload(ctx, w, data)
		}, annoLastEnvSecretConfigReload, &p.reloadHeals, ck, now); err != nil {
		metrics.IncError(p.Name)
		log.Error(err, "env/secret config drift reload stamp failed",
			"workload", key)
	}
	log.Info("ACTION: env/secret config drift — restart template nudge",
		"workload", key)
	return true, true
}

func (p *envSecretConfigDriftCheck) stampEnvDriftReload(ctx context.Context,
	w envDriftWorkload, data []byte) error {

	var err error
	switch w.kind {
	case "Deployment":
		_, err = p.CS.AppsV1().Deployments(w.ns).Patch(ctx, w.name,
			types.MergePatchType, data, metav1.PatchOptions{})
	case "StatefulSet":
		_, err = p.CS.AppsV1().StatefulSets(w.ns).Patch(ctx, w.name,
			types.MergePatchType, data, metav1.PatchOptions{})
	case "DaemonSet":
		_, err = p.CS.AppsV1().DaemonSets(w.ns).Patch(ctx, w.name,
			types.MergePatchType, data, metav1.PatchOptions{})
	}
	if err == nil {
		kube.RecordAnnoPatch(ctx, w.obj, data)
	}
	return err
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
		metrics.IncError(p.Name)
		log.Info("WARN: env/secret config drift event create failed (RBAC?)",
			"error", err)
		return
	}
	p.eventHealed.Stamp(ck, now)
	log.Info("EVENT: EnvSecretConfigDrift", "detail", msg)
}
