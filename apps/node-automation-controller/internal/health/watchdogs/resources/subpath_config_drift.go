// subpath_config_drift.go — the subpath-config-drift check
// (P1.10): a pod that mounts a ConfigMap/Secret key via subPath
// gets a plain file bind — the kubelet does NOT propagate ConfigMap
// updates into it, and the container never reloads.
//
// Detection runs on a 30m heavy-scan cadence: targeted ConfigMap/Secret
// Gets (bounded concurrency via errgroup.SetLimit(4)) feed SHA-256 content
// digests per workload; changes persisting >=15m trigger restart nudges.
//
// File layout: this file holds the check struct, constants, Run sweep loop,
// and content-hash evaluation; subpath_config_drift_heal.go holds mount
// resolution, fresh-pod checks, restart-template patches, and Warning Events.
package resources

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

type subpathConfigDriftCheck struct {
	*probefw.Deps

	emitted     state.GaugeLedger[string]
	eventHealed state.CooldownSet
	reloadHeals state.CooldownSet
	hashes      map[string]string
	driftSince  map[string]time.Time
	cadence     probefw.HeavyCadence
}

// NewSubPathConfigDriftCheck builds the check.
func NewSubPathConfigDriftCheck(d *probefw.Deps) probefw.Check {
	return &subpathConfigDriftCheck{
		Deps:       d,
		hashes:     map[string]string{},
		driftSince: map[string]time.Time{},
		cadence: probefw.HeavyCadence{
			Interval:   subPathScanInterval,
			StaggerKey: CheckNameSubPathConfigDrift,
		},
	}
}

const (
	CheckNameSubPathConfigDrift = "subpath-config-drift"

	subPathScanInterval      = probefw.HeavyScanInterval
	subPathDriftMinAge       = 15 * time.Minute
	subPathEventCooldown     = time.Hour
	subPathReloadCooldown    = time.Hour
	subPathMaxReloadsPerScan = 8
	subPathMaxEventsSweep    = 20
)

var subPathConfigDriftGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_subpath_config_drift",
	Help: "1 while a workload's subPath-mounted ConfigMap/Secret keys drifted past the settle window — subpath-config-drift.",
}, []string{"namespace", "name", "kind"})

func init() {
	ctrlmetrics.Registry.MustRegister(subPathConfigDriftGauge)
}

type subPathWorkload = driftWorkload

func subPathDrifted(ns string, templateLabels, annos map[string]string) bool {
	if probefw.IsProtectedSystemNamespace(ns) || probefw.IsDBQuorumWorkload(templateLabels) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(annos[kube.AnnoSubPathReloadOptOut])) {
	case "true", "1", "yes":
		return false
	}
	return true
}

func allMounts(podSpec *corev1.PodSpec) []corev1.VolumeMount {
	var out []corev1.VolumeMount
	for _, c := range podSpec.InitContainers {
		out = append(out, c.VolumeMounts...)
	}
	for _, c := range podSpec.Containers {
		out = append(out, c.VolumeMounts...)
	}
	return out
}

func (p *subpathConfigDriftCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()
	p.eventHealed.PruneExpired(now, subPathEventCooldown)
	p.reloadHeals.PruneExpired(now, subPathReloadCooldown)
	if p.cadence.StaggerKey == "" {
		p.cadence.StaggerKey = CheckNameSubPathConfigDrift
	}
	return p.cadence.RunIn(ctx, now, func() probefw.Result {
		var rep probefw.SweepReport
		return p.runScan(ctx, log, now, &rep)
	})
}

func (p *subpathConfigDriftCheck) runScan(ctx context.Context, log logr.Logger, now time.Time, rep *probefw.SweepReport) probefw.Result {
	workloads, errLabel, err := collectDriftWorkloads(ctx, p.Deps, false)
	if err != nil {
		rep.CarryAsInfra(&p.emitted, errLabel, err)
		return rep.Result(&p.emitted, subPathConfigDriftGauge.DeleteLabelValues,
			"subpath config drift: ", ", ")
	}

	needCMs := map[driftObjRef]bool{}
	needSecs := map[driftObjRef]bool{}
	var active []subPathWorkload
	for _, w := range workloads {
		if !subPathDrifted(w.ns, w.template, w.annos) {
			continue
		}
		cms, secs := subPathReferencedObjects(w.podSpec)
		if len(cms) == 0 && len(secs) == 0 {
			continue
		}
		active = append(active, w)
		for _, n := range cms {
			needCMs[driftObjRef{w.ns, n}] = true
		}
		for _, n := range secs {
			needSecs[driftObjRef{w.ns, n}] = true
		}
	}

	fetched, err := fetchDriftRefs(ctx, p.Deps, log, driftFetchOpts{
		CheckTag:            CheckNameSubPathConfigDrift,
		TolerateCMForbidden: true,
	}, needCMs, needSecs)
	if err != nil {
		rep.CarryAsInfra(&p.emitted, "configmap/secret get error", err)
		return rep.Result(&p.emitted, subPathConfigDriftGauge.DeleteLabelValues,
			"subpath config drift: ", ", ")
	}
	cmData := fetched.cmData
	secretData := fetched.secretData
	forbiddenCMs := fetched.forbiddenCMs
	forbiddenSecs := fetched.forbiddenSecs

	seenKeys := map[string]bool{}
	flaggedKeys := map[string]bool{}
	reloads := 0
	podsByNS := map[string][]*corev1.Pod{}
	for _, w := range active {
		key := w.kind + "/" + w.ns + "/" + w.name
		if forbiddenReason := subPathWorkloadForbiddenReason(w, forbiddenCMs, forbiddenSecs); forbiddenReason != "" {
			seenKeys[key] = true
			flaggedKeys[key] = true
			rep.CarryLedgerWhere(&p.emitted, forbiddenReason, func(k string, _ []string) bool {
				return k == key
			})
			continue
		}
		sig := p.subPathContentHash(w.podSpec, w.ns, cmData, secretData)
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
		if _, ok := p.driftSince[key]; !ok {
			p.driftSince[key] = now
		}
		if now.Sub(p.driftSince[key]) < subPathDriftMinAge {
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
				return rep.Result(&p.emitted, subPathConfigDriftGauge.DeleteLabelValues,
					"subpath config drift: ", ", ")
			}
			podsByNS[w.ns] = pods
		}
		// Check self-resolution BEFORE Flag/Find so workloads whose pods
		// all restarted post-drift do not false-FAIL for one sweep.
		if fresh, total := subPathFreshPods(w, pods, p.driftSince[key]); fresh {
			log.Info("subpath drift self-resolved — all pods restarted post-drift",
				"workload", key, "pods", total)
			p.hashes[key] = sig
			delete(p.driftSince, key)
			continue
		}
		flaggedKeys[key] = true
		rep.Flag(subPathConfigDriftGauge, key,
			[]string{w.ns, w.name, w.kind})
		rep.Find(key)
		mayPatch := reloads < subPathMaxReloadsPerScan
		resolved, spent := p.reloadWorkload(ctx, log, w, pods,
			p.driftSince[key], now, mayPatch)
		if spent {
			reloads++
		}
		if resolved {
			p.hashes[key] = sig
			delete(p.driftSince, key)
		}
	}
	for k := range p.hashes {
		if !seenKeys[k] {
			delete(p.hashes, k)
			delete(p.driftSince, k)
		}
	}
	p.emitDriftEvent(ctx, log, rep.Findings(), now)
	return rep.Result(&p.emitted, subPathConfigDriftGauge.DeleteLabelValues,
		"subpath config drift: ", ", ")
}

func (p *subpathConfigDriftCheck) subPathContentHash(podSpec *corev1.PodSpec,
	ns string, cmData map[string]map[string]string,
	secretData map[string]map[string][]byte) string {

	type src struct {
		kind string
		name string
		keys map[string]string
	}
	byName := map[string]src{}
	for _, v := range podSpec.Volumes {
		s := src{keys: map[string]string{}}
		switch {
		case v.ConfigMap != nil:
			s.kind, s.name = "configmap", v.ConfigMap.Name
			for _, it := range v.ConfigMap.Items {
				s.keys[it.Path] = it.Key
			}
		case v.Secret != nil:
			s.kind, s.name = "secret", v.Secret.SecretName
			for _, it := range v.Secret.Items {
				s.keys[it.Path] = it.Key
			}
		default:
			continue
		}
		byName[v.Name] = s
	}
	var tuples []string
	for _, m := range allMounts(podSpec) {
		if m.SubPath == "" {
			continue
		}
		s, ok := byName[m.Name]
		if !ok {
			continue
		}
		key := m.SubPath
		if k, found := s.keys[m.SubPath]; found {
			key = k
		}
		objKey := ns + "/" + s.name
		content := "<absent>"
		if s.kind == "configmap" {
			if data, ok := cmData[objKey]; ok {
				if v, ok := data[key]; ok {
					content = v
				}
			}
		} else {
			if data, ok := secretData[objKey]; ok {
				if v, ok := data[key]; ok {
					content = string(v)
				}
			}
		}
		tuples = append(tuples, s.kind+"/"+objKey+"/"+key+"="+
			fmt.Sprintf("%x", sha256.Sum256([]byte(content))))
	}
	if len(tuples) == 0 {
		return ""
	}
	sort.Strings(tuples)
	sum := sha256.Sum256([]byte(strings.Join(tuples, "\n")))
	return hex.EncodeToString(sum[:])
}
