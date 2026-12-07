// coredns_conntrack_aaaa_audit.go — P2-3 CoreDNS single-request-reopen /
// conntrack AAAA-race posture audit inside coredns-forward-saturation:
// when NodeLocalDNS DaemonSet/pods are absent AND Prometheus reports
// nf_conntrack insert_failed rate > 0 (clean no-op without Prometheus),
// audits high-replica (>=3) Deployments and StatefulSets lacking
// single-request-reopen in spec.template.spec.dnsConfig.options -> emits
// node_automation_coredns_conntrack_aaaa_posture_risk{namespace,kind,name}
// and cooldown-deduped DNSConntrackAAAARaceRisk Warning Events.
// Strictly detect-only (never mutates workload PodTemplates).
package coredns

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	coreDNSConntrackInsertFailedQuery = `(sum(rate(node_host_agent_conntrack_insert_failed_total[5m])) or vector(0)) + (sum(rate(node_nf_conntrack_insert_failed_total[5m])) or vector(0))`
	coreDNSConntrackMinReplicas       = int32(3)
	coreDNSConntrackEventCooldown     = 6 * time.Hour
	coreDNSConntrackEventReason       = "DNSConntrackAAAARaceRisk"
)

var coreDNSConntrackAAAARiskGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_coredns_conntrack_aaaa_posture_risk",
	Help: "1 while NodeLocalDNS is absent, nf_conntrack insert_failed rate > 0, and a high-replica (>=3) Deployment or StatefulSet lacks single-request-reopen in dnsConfig.options.",
}, []string{"namespace", "kind", "name"})

func init() {
	ctrlmetrics.Registry.MustRegister(coreDNSConntrackAAAARiskGauge)
}

type conntrackAAAAOffender struct {
	kind     string
	ns       string
	name     string
	uid      types.UID
	replicas int32
}

func (p *coreDNSForwardSaturationCheck) auditConntrackAAAARace(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	summaryRep *probefw.SweepReport,
	conntrackAAAARep *probefw.SweepReport,
	insertFailedQ probefw.PromQueryResult,
) {
	if insertFailedQ.Err != nil {
		log.Info("WARN: coredns conntrack insert_failed PromQL query failed", "error", insertFailedQ.Err)
		conntrackAAAARep.CarryLedgerTo(&p.conntrackAAAAEmitted, "conntrack insert_failed query failed", summaryRep, nil)
		summaryRep.InfraErr(fmt.Errorf("coredns conntrack insert_failed query: %w", insertFailedQ.Err))
		return
	}

	rate := probefw.SumPromSamples(insertFailedQ.Samples)
	if math.IsNaN(rate) || math.IsInf(rate, 0) || rate <= 0 {
		return
	}

	present, err := p.nodeLocalDNSPresent(ctx, log)
	if err != nil {
		conntrackAAAARep.CarryLedgerTo(&p.conntrackAAAAEmitted, "nodelocaldns presence check failed", summaryRep, nil)
		summaryRep.InfraErr(err)
		return
	}
	if present {
		return
	}

	deps, depsErr := p.AllDeployments(ctx)
	stss, stssErr := p.AllStatefulSets(ctx)
	if depsErr != nil || stssErr != nil {
		for _, item := range []struct {
			kind      string
			labelKind string
			err       error
		}{
			{"deployments", "Deployment", depsErr},
			{"statefulsets", "StatefulSet", stssErr},
		} {
			if item.err == nil {
				continue
			}
			if apierrors.IsForbidden(item.err) {
				log.V(1).Info("conntrack AAAA audit workload list skipped (403)", "kind", item.kind, "error", item.err)
				lk := item.labelKind
				conntrackAAAARep.CarryLedgerTo(&p.conntrackAAAAEmitted, item.kind+" list forbidden (403)", summaryRep, func(_ string, lv []string) bool {
					return len(lv) > 1 && lv[1] == lk
				})
				continue
			}
			conntrackAAAARep.CarryLedgerTo(&p.conntrackAAAAEmitted, "workload list failed", summaryRep, nil)
			summaryRep.InfraErr(fmt.Errorf("list %s for conntrack AAAA audit: %w", item.kind, item.err))
			return
		}
		if apierrors.IsForbidden(depsErr) && apierrors.IsForbidden(stssErr) {
			return
		}
	}

	var offenders []conntrackAAAAOffender
	if depsErr == nil {
		for i := range deps {
			dep := &deps[i]
			if dep.DeletionTimestamp != nil {
				continue
			}
			replicas := int32(1)
			if dep.Spec.Replicas != nil {
				replicas = *dep.Spec.Replicas
			}
			if replicas < coreDNSConntrackMinReplicas || !needsSingleRequestReopen(dep.Spec.Template.Spec) {
				continue
			}
			offenders = append(offenders, conntrackAAAAOffender{
				kind:     "Deployment",
				ns:       dep.Namespace,
				name:     dep.Name,
				uid:      dep.UID,
				replicas: replicas,
			})
		}
	}
	if stssErr == nil {
		for i := range stss {
			sts := &stss[i]
			if sts.DeletionTimestamp != nil {
				continue
			}
			replicas := int32(1)
			if sts.Spec.Replicas != nil {
				replicas = *sts.Spec.Replicas
			}
			if replicas < coreDNSConntrackMinReplicas || !needsSingleRequestReopen(sts.Spec.Template.Spec) {
				continue
			}
			offenders = append(offenders, conntrackAAAAOffender{
				kind:     "StatefulSet",
				ns:       sts.Namespace,
				name:     sts.Name,
				uid:      sts.UID,
				replicas: replicas,
			})
		}
	}

	slices.SortFunc(offenders, func(a, b conntrackAAAAOffender) int {
		if d := cmp.Compare(a.ns, b.ns); d != 0 {
			return d
		}
		if d := cmp.Compare(a.kind, b.kind); d != 0 {
			return d
		}
		return cmp.Compare(a.name, b.name)
	})

	for _, o := range offenders {
		key := o.ns + "/" + o.kind + "/" + o.name
		conntrackAAAARep.Flag(coreDNSConntrackAAAARiskGauge, key, []string{o.ns, o.kind, o.name})
		summaryRep.Find(fmt.Sprintf("%s/%s/%s missing single-request-reopen", o.kind, o.ns, o.name))
		ck := probefw.SelfHealKey(CheckNameCoreDNSForwardSaturation, "conntrack-aaaa/"+key)
		probefw.EmitWarningDeduped(ctx, p.CS, log, &p.conntrackEventCooldown, ck, coreDNSConntrackEventCooldown, now, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("coredns-aaaa."+o.kind+"."+o.ns+"."+o.name, key, now),
			Namespace: o.ns,
			Regarding: corev1.ObjectReference{
				APIVersion: "apps/v1",
				Kind:       o.kind,
				Namespace:  o.ns,
				Name:       o.name,
				UID:        o.uid,
			},
			Reason: coreDNSConntrackEventReason,
			Note: fmt.Sprintf(
				"NodeLocalDNS is absent and nf_conntrack insert_failed rate is %.3f/s; %s %s/%s (%d replicas) lacks spec.template.spec.dnsConfig.options[name=single-request-reopen] (conntrack A/AAAA race risk)",
				rate, o.kind, o.ns, o.name, o.replicas),
			ReportingInstance: p.Name,
		})
	}
}

func (p *coreDNSForwardSaturationCheck) nodeLocalDNSPresent(ctx context.Context, log logr.Logger) (bool, error) {
	dss, dsErr := p.AllDaemonSets(ctx)
	if dsErr != nil {
		if !apierrors.IsForbidden(dsErr) {
			return false, fmt.Errorf("list daemonsets for nodelocaldns check: %w", dsErr)
		}
		log.V(1).Info("daemonset list skipped for nodelocaldns check (403)", "error", dsErr)
	} else {
		for i := range dss {
			ds := &dss[i]
			if ds.DeletionTimestamp != nil {
				continue
			}
			if ds.Name == "node-local-dns" ||
				strings.Contains(ds.Name, "node-local-dns") ||
				ds.Labels["k8s-app"] == "node-local-dns" ||
				ds.Labels["app.kubernetes.io/name"] == "node-local-dns" {
				return true, nil
			}
		}
	}

	pods, podErr := p.AllPods(ctx)
	if podErr != nil {
		if !apierrors.IsForbidden(podErr) {
			return false, fmt.Errorf("list pods for nodelocaldns check: %w", podErr)
		}
		log.V(1).Info("pod list skipped for nodelocaldns check (403)", "error", podErr)
		return false, nil
	}
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		if strings.HasPrefix(pod.Name, "node-local-dns-") ||
			pod.Labels["k8s-app"] == "node-local-dns" ||
			pod.Labels["app.kubernetes.io/name"] == "node-local-dns" {
			return true, nil
		}
	}
	return false, nil
}

func needsSingleRequestReopen(spec corev1.PodSpec) bool {
	if spec.DNSPolicy == corev1.DNSDefault || spec.DNSPolicy == corev1.DNSNone {
		return false
	}
	if spec.DNSConfig == nil {
		return true
	}
	for _, opt := range spec.DNSConfig.Options {
		if opt.Name == "single-request-reopen" {
			return false
		}
	}
	return true
}
