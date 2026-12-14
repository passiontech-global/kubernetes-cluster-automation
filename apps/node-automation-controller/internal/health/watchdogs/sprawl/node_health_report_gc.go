// node_health_report_gc.go — Wave 18 Tier-2 observability and bounded orphan
// GC for per-node NodeHealthReport Leases in node-ops inside
// api-object-sprawl-report-gc (zero registry_health.go row drift).
package sprawl

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	healthReportLeaseFreshMaxAge  = 10 * time.Minute
	healthReportLeaseOrphanMinAge = 10 * time.Minute
	healthReportLeaseMaxDeletes   = 20
)

var nodeHealthReportLeasesGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_node_health_report_leases",
	Help: "Per-node NodeHealthReport Leases in node-ops by health state (fresh|stale|orphan).",
}, []string{"state"})

func init() {
	ctrlmetrics.Registry.MustRegister(nodeHealthReportLeasesGauge)
}

func (p *apiObjectSprawlReportGCCheck) carryHealthReportLeaseMetrics(rep *probefw.SweepReport) {
	for k, lv := range p.emittedHealthReportLeases.Last() {
		rep.Carry(k, lv)
	}
}

func resolveLeaseTargetNode(l *coordinationv1.Lease, decoded *nodecond.NodeHealthReport) string {
	if decoded != nil && strings.TrimSpace(decoded.Node) != "" {
		return strings.TrimSpace(decoded.Node)
	}
	for _, ref := range l.OwnerReferences {
		if ref.Kind == "Node" && ref.Name != "" {
			return ref.Name
		}
	}
	if l.Spec.HolderIdentity != nil && strings.TrimSpace(*l.Spec.HolderIdentity) != "" {
		return strings.TrimSpace(*l.Spec.HolderIdentity)
	}
	if lbl := strings.TrimSpace(l.Labels[nodecond.HealthReportNodeLabel]); lbl != "" {
		return lbl
	}
	return strings.TrimPrefix(l.Name, nodecond.HealthReportLeasePrefix)
}

func healthReportLeaseOrphanAged(l *coordinationv1.Lease, now time.Time) bool {
	hasTimestamp := false
	if !l.CreationTimestamp.IsZero() {
		hasTimestamp = true
		if now.Sub(l.CreationTimestamp.Time) <= healthReportLeaseOrphanMinAge {
			return false
		}
	}
	if l.Spec.RenewTime != nil && !l.Spec.RenewTime.IsZero() {
		hasTimestamp = true
		if now.Sub(l.Spec.RenewTime.Time) <= healthReportLeaseOrphanMinAge {
			return false
		}
	}
	return hasTimestamp
}

// auditAndGCNodeHealthReportLeases observes fresh/stale/orphan node-health-*
// Leases in node-ops and reaps up to 20 confirmed orphan Leases/sweep
// (target Node absent from live AllNodes AND Lease age >10m), gated by
// HealAllowed (maintenance/emergency-freeze/dry-run) and UID-preconditioned.
func (p *apiObjectSprawlReportGCCheck) auditAndGCNodeHealthReportLeases(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	objects, healthLeaseRep *probefw.SweepReport,
) {
	if p.CS == nil {
		return
	}
	leases, err := p.AllNodeHealthReportLeases(ctx)
	if err != nil {
		log.Info("WARN: list NodeHealthReport leases skipped (fail-soft)",
			"namespace", nodecond.HealthReportDefaultNamespace, "error", err)
		p.carryHealthReportLeaseMetrics(healthLeaseRep)
		return
	}
	nodes, err := p.AllNodes(ctx)
	if err != nil {
		log.Info("WARN: list nodes for NodeHealthReport lease audit skipped (fail-soft)",
			"error", err)
		p.carryHealthReportLeaseMetrics(healthLeaseRep)
		return
	}

	if len(nodes) == 0 {
		log.Info("WARN: empty node census — skipping NodeHealthReport lease GC (fail closed)")
		p.carryHealthReportLeaseMetrics(healthLeaseRep)
		return
	}

	liveNodes := make(map[string]bool, len(nodes))
	liveLeaseNames := make(map[string]bool, len(nodes))
	for i := range nodes {
		liveNodes[nodes[i].Name] = true
		liveLeaseNames[nodecond.HealthReportLeaseName(nodes[i].Name)] = true
	}

	freshCount, staleCount, orphanCount := 0, 0, 0
	var reapCandidates []*coordinationv1.Lease

	for i := range leases {
		l := &leases[i]
		if l.Namespace != nodecond.HealthReportDefaultNamespace ||
			l.Labels[nodecond.HealthReportProjectionLabel] != nodecond.HealthReportProjectionValue ||
			!strings.HasPrefix(l.Name, nodecond.HealthReportLeasePrefix) {
			continue
		}
		var decodedPtr *nodecond.NodeHealthReport
		if raw := l.Annotations[nodecond.HealthReportAnnoKey]; raw != "" {
			if dec, decErr := nodecond.DecodeHealthReport(raw); decErr == nil {
				decodedPtr = &dec
			}
		}
		targetNode := resolveLeaseTargetNode(l, decodedPtr)
		isLive := (targetNode != "" && liveNodes[targetNode]) || liveLeaseNames[l.Name]
		if !isLive {
			orphanCount++
			if healthReportLeaseOrphanAged(l, now) {
				reapCandidates = append(reapCandidates, l)
			}
			continue
		}
		if decodedPtr != nil && nodecond.HealthReportFresh(*decodedPtr, now, healthReportLeaseFreshMaxAge) {
			freshCount++
		} else {
			staleCount++
		}
	}

	healthLeaseRep.Set(nodeHealthReportLeasesGauge, float64(freshCount), "fresh", []string{"fresh"})
	healthLeaseRep.Set(nodeHealthReportLeasesGauge, float64(staleCount), "stale", []string{"stale"})
	healthLeaseRep.Set(nodeHealthReportLeasesGauge, float64(orphanCount), "orphan", []string{"orphan"})

	if len(reapCandidates) == 0 {
		return
	}

	slices.SortFunc(reapCandidates, func(a, b *coordinationv1.Lease) int {
		return cmp.Compare(a.Name, b.Name)
	})

	ctx = heal.WithModuleIfUnset(ctx, CheckNameAPIObjectSprawlReportGC)
	deleted := 0
	deletedAny := false

	for _, lease := range reapCandidates {
		if deleted >= healthReportLeaseMaxDeletes {
			break
		}
		if lease.UID == "" {
			continue
		}
		proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{
			Scope:      heal.ScopeClusterWideOnly,
			SkipBudget: true,
			Obj:        lease,
			Key:        probefw.SelfHealKey(CheckNameAPIObjectSprawlReportGC, "health-lease/"+lease.Name),
			Now:        now,
		})
		if unverifiable {
			p.IncError(ctx)
			break
		}
		if !proceed {
			continue
		}
		executed, delErr := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:     p.CS,
			Obj:    lease,
			Action: "gc-orphan-node-health-lease",
			Now:    now,
			Policy: p.Policy,
		}, func(dctx context.Context) error {
			return p.CS.CoordinationV1().Leases(lease.Namespace).Delete(
				dctx, lease.Name, kube.UIDDeleteOptions(lease.UID, ""))
		})
		switch {
		case delErr == nil:
			if executed {
				deleted++
				deletedAny = true
				log.Info("DELETE: orphan NodeHealthReport lease — target node absent",
					"namespace", lease.Namespace, "lease", lease.Name)
			}
		case apierrors.IsNotFound(delErr):
			deleted++
			deletedAny = true
		case apierrors.IsForbidden(delErr):
			log.Info("WARN: orphan NodeHealthReport lease delete forbidden (RBAC pending)",
				"namespace", lease.Namespace, "lease", lease.Name)
		default:
			p.IncError(ctx)
			log.Error(delErr, "orphan NodeHealthReport lease delete failed",
				"namespace", lease.Namespace, "lease", lease.Name)
		}
	}

	if deletedAny {
		p.InvalidateLeases(ctx)
	}
	if remainingAged := len(reapCandidates) - deleted; remainingAged > 0 {
		objects.Find(fmt.Sprintf("%d orphaned node health report leases", remainingAged))
	}
}
