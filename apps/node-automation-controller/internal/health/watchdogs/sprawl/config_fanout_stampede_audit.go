// config_fanout_stampede_audit.go — Wave 3 P2 #8 health check
// "config-fanout-stampede-audit": strictly observe-only audit detecting
// mutable ConfigMaps and Secrets whose watch fanout creates apiserver
// broadcast amplification risk:
//  1. size_fanout: mutable object with size_bytes * mounting_nodes > 50 MiB
//  2. rv_churn: mutable object whose resourceVersion changes >= 5 times/hour
//     while mounted on >= 20 distinct nodes
//
// Uses the sweep's memoized AllPods census (zero extra pod LISTs) and
// memoized GetConfigMap/GetSecret reads, emitting
// node_automation_config_fanout_amplification_risk{kind,namespace,name,reason}
// and cooldown-deduped Warning Event ConfigFanoutAmplificationRisk.
package sprawl

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameConfigFanoutStampedeAudit is the registry check name for
	// config-fanout-stampede-audit.
	CheckNameConfigFanoutStampedeAudit = "config-fanout-stampede-audit"

	configFanoutSizeBytesThreshold  = int64(50 * 1024 * 1024) // 50 MiB
	configFanoutChurnMinNodes       = 20
	configFanoutChurnMinChangesHour = 5
	configFanoutChurnWindow         = time.Hour
	configFanoutMaxObjectsPerKind   = 200
	configFanoutEventCooldown       = 30 * time.Minute
	configFanoutMaxEventsSweep      = 20
	configFanoutEventReason         = "ConfigFanoutAmplificationRisk"
	configFanoutReasonSize          = "size_fanout"
	configFanoutReasonChurn         = "rv_churn"
)

var configFanoutAmplificationRiskGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_config_fanout_amplification_risk",
	Help: "1 while a mutable ConfigMap or Secret poses watch-fanout amplification risk (>50MiB size*nodes or >=5 RV changes/h across >=20 nodes) — observe-only.",
}, []string{"kind", "namespace", "name", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(configFanoutAmplificationRiskGauge)
}

type configFanoutRef struct {
	kind string // "ConfigMap" or "Secret"
	ns   string
	name string
}

type configFanoutRVTrack struct {
	lastRV  string
	changes []time.Time
}

type configFanoutStampedeAuditCheck struct {
	*probefw.ManagedCheck
	deps    *probefw.Deps
	rvTrack map[configFanoutRef]*configFanoutRVTrack
}

// ShedTier classifies config-fanout-stampede-audit as a Tier2Posture audit check.
func (*configFanoutStampedeAuditCheck) ShedTier() probefw.ShedTier {
	return probefw.Tier2Posture
}

// NewConfigFanoutStampedeAudit constructs the observe-only
// config-fanout-stampede-audit check.
func NewConfigFanoutStampedeAudit(d *probefw.Deps) probefw.Check {
	c := &configFanoutStampedeAuditCheck{
		deps:    d,
		rvTrack: map[configFanoutRef]*configFanoutRVTrack{},
	}
	c.ManagedCheck = probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameConfigFanoutStampedeAudit,
		Gauge:         configFanoutAmplificationRiskGauge,
		WhyPrefix:     "config fanout amplification risk: ",
		JoinSep:       "; ",
		EventCooldown: configFanoutEventCooldown,
		EventMaxSweep: configFanoutMaxEventsSweep,
		Run:           c.run,
	})
	return c
}

type configFanoutCandidate struct {
	ref   configFanoutRef
	nodes int
}

func (c *configFanoutStampedeAuditCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	pods, err := c.deps.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			sc.Log.V(1).Info("config-fanout-stampede-audit skipped (403 on pods)", "error", err)
			return sc.CarryFinish("pod list forbidden (403)")
		}
		return sc.CarryInfraFinish("list pods for config fanout audit", fmt.Errorf("list pods: %w", err))
	}

	nodesByRef := map[configFanoutRef]map[string]struct{}{}
	recordMount := func(kind, ns, name, node string) {
		if name == "" || node == "" {
			return
		}
		ref := configFanoutRef{kind: kind, ns: ns, name: name}
		set := nodesByRef[ref]
		if set == nil {
			set = map[string]struct{}{}
			nodesByRef[ref] = set
		}
		set[node] = struct{}{}
	}

	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || p.Spec.NodeName == "" ||
			p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		ns := p.Namespace
		node := p.Spec.NodeName
		for _, v := range p.Spec.Volumes {
			if v.ConfigMap != nil {
				recordMount("ConfigMap", ns, v.ConfigMap.Name, node)
			}
			if v.Secret != nil {
				recordMount("Secret", ns, v.Secret.SecretName, node)
			}
			if v.Projected != nil {
				for _, src := range v.Projected.Sources {
					if src.ConfigMap != nil {
						recordMount("ConfigMap", ns, src.ConfigMap.Name, node)
					}
					if src.Secret != nil {
						recordMount("Secret", ns, src.Secret.Name, node)
					}
				}
			}
		}
		scanContainers := func(ctrs []corev1.Container) {
			for ci := range ctrs {
				for _, ef := range ctrs[ci].EnvFrom {
					if ef.ConfigMapRef != nil {
						recordMount("ConfigMap", ns, ef.ConfigMapRef.Name, node)
					}
					if ef.SecretRef != nil {
						recordMount("Secret", ns, ef.SecretRef.Name, node)
					}
				}
				for _, env := range ctrs[ci].Env {
					if env.ValueFrom == nil {
						continue
					}
					if env.ValueFrom.ConfigMapKeyRef != nil {
						recordMount("ConfigMap", ns, env.ValueFrom.ConfigMapKeyRef.Name, node)
					}
					if env.ValueFrom.SecretKeyRef != nil {
						recordMount("Secret", ns, env.ValueFrom.SecretKeyRef.Name, node)
					}
				}
			}
		}
		scanContainers(p.Spec.InitContainers)
		scanContainers(p.Spec.Containers)
		for ci := range p.Spec.EphemeralContainers {
			ec := &p.Spec.EphemeralContainers[ci]
			for _, ef := range ec.EnvFrom {
				if ef.ConfigMapRef != nil {
					recordMount("ConfigMap", ns, ef.ConfigMapRef.Name, node)
				}
				if ef.SecretRef != nil {
					recordMount("Secret", ns, ef.SecretRef.Name, node)
				}
			}
			for _, env := range ec.Env {
				if env.ValueFrom == nil {
					continue
				}
				if env.ValueFrom.ConfigMapKeyRef != nil {
					recordMount("ConfigMap", ns, env.ValueFrom.ConfigMapKeyRef.Name, node)
				}
				if env.ValueFrom.SecretKeyRef != nil {
					recordMount("Secret", ns, env.ValueFrom.SecretKeyRef.Name, node)
				}
			}
		}
	}

	// Skip low-fanout objects before issuing live GetConfigMap/GetSecret calls
	// so single-node Secrets/ConfigMaps never cause 400 GETs/sweep. Both
	// rv_churn (>=20 nodes) and >50MiB size_fanout (under etcd's 1.5MiB object
	// limit, ~35+ nodes) are unreachable below this floor.
	const configFanoutCandidateMinNodes = 10

	var cmCandidates, secCandidates []configFanoutCandidate
	for ref, nodeSet := range nodesByRef {
		if len(nodeSet) < configFanoutCandidateMinNodes {
			continue
		}
		cand := configFanoutCandidate{ref: ref, nodes: len(nodeSet)}
		if ref.kind == "ConfigMap" {
			cmCandidates = append(cmCandidates, cand)
		} else {
			secCandidates = append(secCandidates, cand)
		}
	}
	sortCandidates := func(list []configFanoutCandidate) []configFanoutCandidate {
		slices.SortFunc(list, func(a, b configFanoutCandidate) int {
			if d := cmp.Compare(b.nodes, a.nodes); d != 0 {
				return d
			}
			if d := cmp.Compare(a.ref.ns, b.ref.ns); d != 0 {
				return d
			}
			return cmp.Compare(a.ref.name, b.ref.name)
		})
		if len(list) > configFanoutMaxObjectsPerKind {
			return list[:configFanoutMaxObjectsPerKind]
		}
		return list
	}
	cmCandidates = sortCandidates(cmCandidates)
	secCandidates = sortCandidates(secCandidates)

	if c.rvTrack == nil {
		c.rvTrack = map[configFanoutRef]*configFanoutRVTrack{}
	}
	liveRefs := map[configFanoutRef]bool{}
	carryRef := func(ref configFanoutRef, why string) {
		sc.CarryLedgerWhere(why, func(_ string, lv []string) bool {
			return len(lv) >= 3 && lv[0] == ref.kind && lv[1] == ref.ns && lv[2] == ref.name
		})
	}

	now := sc.Now
	evaluate := func(ref configFanoutRef, mountingNodes int, immutable *bool, rv string, uid string, sizeBytes int64) {
		if immutable != nil && *immutable {
			return
		}
		liveRefs[ref] = true
		fanoutBytes := sizeBytes * int64(mountingNodes)
		if fanoutBytes > configFanoutSizeBytesThreshold {
			detail := fmt.Sprintf("%s %s/%s mutable fanout %.1fMiB (%dB x %d nodes > 50MiB)",
				ref.kind, ref.ns, ref.name, float64(fanoutBytes)/(1024*1024), sizeBytes, mountingNodes)
			key := ref.kind + "/" + ref.ns + "/" + ref.name + "/" + configFanoutReasonSize
			sc.Emit(key, []string{ref.kind, ref.ns, ref.name, configFanoutReasonSize}, detail)
			sc.Events.Emit(ctx, "config-fanout/"+key, k8sevents.WarningEvent{
				Namespace: ref.ns,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       ref.kind,
					Namespace:  ref.ns,
					Name:       ref.name,
					UID:        types.UID(uid),
				},
				Reason: configFanoutEventReason,
				Note:   detail,
			})
		}

		rvChanges := c.recordRVChange(ref, rv, now)
		if mountingNodes >= configFanoutChurnMinNodes && rvChanges >= configFanoutChurnMinChangesHour {
			detail := fmt.Sprintf("%s %s/%s mutable RV churned %d times in 1h across %d nodes (>=%d/h on >=%d nodes)",
				ref.kind, ref.ns, ref.name, rvChanges, mountingNodes, configFanoutChurnMinChangesHour, configFanoutChurnMinNodes)
			key := ref.kind + "/" + ref.ns + "/" + ref.name + "/" + configFanoutReasonChurn
			sc.Emit(key, []string{ref.kind, ref.ns, ref.name, configFanoutReasonChurn}, detail)
			sc.Events.Emit(ctx, "config-fanout/"+key, k8sevents.WarningEvent{
				Namespace: ref.ns,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       ref.kind,
					Namespace:  ref.ns,
					Name:       ref.name,
					UID:        types.UID(uid),
				},
				Reason: configFanoutEventReason,
				Note:   detail,
			})
		}
	}

	for _, cand := range cmCandidates {
		cm, gerr := c.deps.GetConfigMap(ctx, cand.ref.ns, cand.ref.name)
		if gerr != nil {
			if apierrors.IsNotFound(gerr) {
				continue
			}
			if apierrors.IsForbidden(gerr) {
				sc.Log.V(1).Info("config-fanout audit skipped ConfigMap (403)", "object", cand.ref.ns+"/"+cand.ref.name)
				carryRef(cand.ref, "configmap get forbidden (403)")
				liveRefs[cand.ref] = true
				continue
			}
			sc.Report.InfraErr(fmt.Errorf("get configmap %s/%s: %w", cand.ref.ns, cand.ref.name, gerr))
			carryRef(cand.ref, "configmap get error")
			liveRefs[cand.ref] = true
			continue
		}
		sz, merr := kube.JSONSize(cm)
		if merr != nil {
			continue
		}
		evaluate(cand.ref, cand.nodes, cm.Immutable, cm.ResourceVersion, string(cm.UID), sz)
	}

	for _, cand := range secCandidates {
		sec, gerr := c.deps.GetSecret(ctx, cand.ref.ns, cand.ref.name)
		if gerr != nil {
			if apierrors.IsNotFound(gerr) {
				continue
			}
			if apierrors.IsForbidden(gerr) {
				sc.Log.V(1).Info("config-fanout audit skipped Secret (403)", "object", cand.ref.ns+"/"+cand.ref.name)
				carryRef(cand.ref, "secret get forbidden (403)")
				liveRefs[cand.ref] = true
				continue
			}
			sc.Report.InfraErr(fmt.Errorf("get secret %s/%s: %w", cand.ref.ns, cand.ref.name, gerr))
			carryRef(cand.ref, "secret get error")
			liveRefs[cand.ref] = true
			continue
		}
		sz, merr := kube.JSONSize(sec)
		if merr != nil {
			continue
		}
		evaluate(cand.ref, cand.nodes, sec.Immutable, sec.ResourceVersion, string(sec.UID), sz)
	}

	for ref := range c.rvTrack {
		if !liveRefs[ref] {
			delete(c.rvTrack, ref)
		}
	}

	return sc.Finish()
}

func (c *configFanoutStampedeAuditCheck) recordRVChange(ref configFanoutRef, rv string, now time.Time) int {
	if rv == "" {
		return 0
	}
	tr := c.rvTrack[ref]
	if tr == nil {
		c.rvTrack[ref] = &configFanoutRVTrack{lastRV: rv}
		return 0
	}
	cutoff := now.Add(-configFanoutChurnWindow)
	kept := tr.changes[:0]
	for _, ts := range tr.changes {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	tr.changes = kept
	if tr.lastRV != "" && tr.lastRV != rv {
		tr.changes = append(tr.changes, now)
	}
	tr.lastRV = rv
	return len(tr.changes)
}
