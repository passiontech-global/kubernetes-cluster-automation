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
package resources

import (
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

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
	envDriftMaxEventsSweep    = 20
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
	cadence     probefw.HeavyCadence
}

// NewEnvSecretConfigDrift constructs the env-secret-config-drift check,
// resolving env knobs once at construction.
func NewEnvSecretConfigDrift(d *probefw.Deps) probefw.Check {
	return &envSecretConfigDriftCheck{
		Deps:          d,
		reloadEnabled: envx.Gate("NODE_AUTOMATION_ENV_CONFIG_DRIFT_RELOAD_ENABLED", false),
		hashes:        map[string]string{},
		driftSince:    map[string]time.Time{},
		cadence: probefw.HeavyCadence{
			Interval:   envDriftScanInterval,
			StaggerKey: CheckNameEnvSecretConfigDrift,
		},
	}
}

type envDriftWorkload = driftWorkload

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
	if p.cadence.StaggerKey == "" {
		p.cadence.StaggerKey = CheckNameEnvSecretConfigDrift
	}
	return p.cadence.RunIn(ctx, now, func() probefw.Result {
		var rep probefw.SweepReport
		return p.runScan(ctx, log, now, &rep)
	})
}

func (p *envSecretConfigDriftCheck) runScan(ctx context.Context, log logr.Logger, now time.Time, rep *probefw.SweepReport) probefw.Result {
	prevScan := p.cadence.LastScan()

	workloads, _, err := collectDriftWorkloads(ctx, p.Deps, true)
	if err != nil {
		rep.CarryLedger(&p.emitted, "workload list error")
		rep.InfraErr(err)
		return rep.Result(&p.emitted, envSecretConfigDriftGauge.DeleteLabelValues,
			"env/secret config drift: ", ", ")
	}

	needCMs := map[driftObjRef]bool{}
	needSecs := map[driftObjRef]bool{}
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
			needCMs[driftObjRef{w.ns, n}] = true
		}
		for _, n := range refs.allSecrets() {
			needSecs[driftObjRef{w.ns, n}] = true
		}
	}

	fetched, err := fetchDriftRefs(ctx, p.Deps, log, driftFetchOpts{
		CheckTag: CheckNameEnvSecretConfigDrift,
	}, needCMs, needSecs)
	if err != nil {
		rep.CarryLedger(&p.emitted, "config/secret fetch error")
		rep.InfraErr(err)
		return rep.Result(&p.emitted, envSecretConfigDriftGauge.DeleteLabelValues,
			"env/secret config drift: ", ", ")
	}
	cmData := fetched.cmData
	secretData := fetched.secretData
	cmModTime := fetched.cmModTime
	secModTime := fetched.secModTime
	forbiddenSecs := fetched.forbiddenSecs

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
			if !refModTime.IsZero() && refModTime.After(prevScan) && !refModTime.After(now) {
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

	p.emitEnvDriftEvent(ctx, log, rep.Findings(), now)
	return rep.Result(&p.emitted, envSecretConfigDriftGauge.DeleteLabelValues,
		"env/secret config drift: ", ", ")
}
