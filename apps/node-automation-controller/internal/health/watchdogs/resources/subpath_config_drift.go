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

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

type subpathConfigDriftCheck struct {
	reloadHeals state.CooldownSet
	hashes      map[string]string
	driftSince  map[string]time.Time
	cadence     probefw.HeavyCadence
}

// NewSubPathConfigDriftCheck builds the check.
func NewSubPathConfigDriftCheck(d *probefw.Deps) probefw.Check {
	p := &subpathConfigDriftCheck{
		hashes:     map[string]string{},
		driftSince: map[string]time.Time{},
		cadence: probefw.HeavyCadence{
			Interval:   subPathScanInterval,
			StaggerKey: CheckNameSubPathConfigDrift,
		},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameSubPathConfigDrift,
		Gauge:         subPathConfigDriftGauge,
		WhyPrefix:     "subpath config drift: ",
		JoinSep:       ", ",
		EventCooldown: subPathEventCooldown,
		EventMaxSweep: subPathMaxEventsSweep,
		HeavyCadence:  &p.cadence,
		Run:           p.run,
	})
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
	if probefw.IsProtectedSystemNamespace(ns) ||
		probefw.IsK0smotronHostedCPNamespace(ns) ||
		probefw.IsDBQuorumWorkload(templateLabels) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(annos[kube.AnnoSubPathReloadOptOut])) {
	case "true", "1", "yes":
		return false
	}
	return true
}

func (p *subpathConfigDriftCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	deps := sc.Deps
	log := sc.Log
	now := sc.Now
	p.reloadHeals.PruneExpired(now, subPathReloadCooldown)

	workloads, errLabel, err := collectDriftWorkloads(ctx, deps, true)
	if err != nil {
		return sc.CarryInfraFinish(errLabel, err)
	}

	needCMs := map[driftObjRef]bool{}
	needSecs := map[driftObjRef]bool{}
	var active []subPathWorkload
	for _, w := range workloads {
		if !subPathDrifted(w.ns, w.template, w.effectiveAnnos(ctx)) {
			continue
		}
		cms, secs := w.refs.subPathCMs, w.refs.subPathSecs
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

	fetched, err := fetchDriftRefs(ctx, deps, log, driftFetchOpts{
		CheckTag:            CheckNameSubPathConfigDrift,
		TolerateCMForbidden: true,
	}, needCMs, needSecs)
	if err != nil {
		return sc.CarryInfraFinish("configmap/secret get error", err)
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
			sc.Report.CarryLedgerWhere(sc.Check.Emitted(), forbiddenReason, func(k string, _ []string) bool {
				return k == key
			})
			continue
		}
		sig := p.subPathContentHashFromTuples(w.refs.subPathTuples, w.ns, cmData, secretData)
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
			pods, err = deps.PodsIn(ctx, w.ns)
			if err != nil {
				sc.Report.CarryLedgerWhere(sc.Check.Emitted(), "pod list error", func(k string, _ []string) bool {
					return !flaggedKeys[k]
				})
				sc.Report.InfraErr(fmt.Errorf("list pods: %w", err))
				return sc.Finish()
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
		sc.Emit(key, []string{w.ns, w.name, w.kind}, key)
		mayPatch := reloads < subPathMaxReloadsPerScan
		resolved, spent := p.reloadWorkload(ctx, sc, w, pods,
			p.driftSince[key], mayPatch)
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
	p.emitDriftEvent(ctx, sc, sc.Report.Findings())
	return sc.Finish()
}

func (p *subpathConfigDriftCheck) subPathContentHash(podSpec *corev1.PodSpec,
	ns string, cmData map[string]map[string]string,
	secretData map[string]map[string][]byte) string {
	return p.subPathContentHashFromTuples(indexPodSpecRefs(podSpec).subPathTuples, ns, cmData, secretData)
}

func (p *subpathConfigDriftCheck) subPathContentHashFromTuples(mountTuples []subPathMountTuple,
	ns string, cmData map[string]map[string]string,
	secretData map[string]map[string][]byte) string {

	var tuples []string
	for _, mt := range mountTuples {
		objKey := ns + "/" + mt.name
		content := "<absent>"
		if mt.kind == "configmap" {
			if data, ok := cmData[objKey]; ok {
				if v, ok := data[mt.volKey]; ok {
					content = v
				}
			}
		} else {
			if data, ok := secretData[objKey]; ok {
				if v, ok := data[mt.volKey]; ok {
					content = string(v)
				}
			}
		}
		tuples = append(tuples, mt.kind+"/"+objKey+"/"+mt.volKey+"="+
			fmt.Sprintf("%x", sha256.Sum256([]byte(content))))
	}
	if len(tuples) == 0 {
		return ""
	}
	sort.Strings(tuples)
	sum := sha256.Sum256([]byte(strings.Join(tuples, "\n")))
	return hex.EncodeToString(sum[:])
}
