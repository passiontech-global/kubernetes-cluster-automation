// node_health_report.go — Wave 18 Tier-2 off-node NodeHealthReport Lease
// reader and merged Node.status + off-node condition resolution helpers.
package kube

import (
	"context"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

var nodeHealthReportDecodeErrorsTotal = prometheus.NewCounter(prometheus.CounterOpts{
	Name: "node_automation_node_health_report_decode_errors_total",
	Help: "Total corrupt or unparseable NodeHealthReport Lease annotations skipped.",
})

func init() {
	ctrlmetrics.Registry.MustRegister(nodeHealthReportDecodeErrorsTotal)
}

// NodeHealthReportEntry holds one decoded off-node NodeHealthReport together
// with the backing Lease metadata needed for freshness and orphan-GC audits.
type NodeHealthReportEntry struct {
	Report    nodecond.NodeHealthReport
	LeaseName string
	RenewTime time.Time
	CreatedAt time.Time
	LeaseUID  types.UID
}

// ListNodeHealthReportLeases performs a single namespaced RV="0" list of
// coordination.k8s.io/v1 Leases labeled passiontech.dev/projection=node-health-report.
func ListNodeHealthReportLeases(
	ctx context.Context,
	cs kubernetes.Interface,
	namespace string,
) ([]coordinationv1.Lease, error) {
	if cs == nil {
		return nil, nil
	}
	if namespace == "" {
		namespace = nodecond.HealthReportDefaultNamespace
	}
	return ListAll(ctx, metav1.ListOptions{
		ResourceVersion: "0",
		LabelSelector:   nodecond.HealthReportProjectionLabel + "=" + nodecond.HealthReportProjectionValue,
	}, Leases(cs, namespace))
}

// ParseNodeHealthReports decodes NodeHealthReport annotations from leases,
// keying valid entries by report.Node and skipping corrupt/unparseable entries
// with a metric increment and warning log.
func ParseNodeHealthReports(ctx context.Context, leases []coordinationv1.Lease) map[string]NodeHealthReportEntry {
	out := make(map[string]NodeHealthReportEntry, len(leases))
	log := logf.FromContext(ctx)
	for i := range leases {
		l := &leases[i]
		raw := l.Annotations[nodecond.HealthReportAnnoKey]
		rep, err := nodecond.DecodeHealthReport(raw)
		if err != nil {
			nodeHealthReportDecodeErrorsTotal.Inc()
			log.Info("WARN: skipping corrupt NodeHealthReport lease annotation",
				"namespace", l.Namespace, "lease", l.Name, "error", err)
			continue
		}
		if wantName := nodecond.HealthReportLeaseName(rep.Node); l.Name != wantName {
			nodeHealthReportDecodeErrorsTotal.Inc()
			log.Info("WARN: skipping spoofed NodeHealthReport lease (name mismatch)",
				"namespace", l.Namespace, "lease", l.Name, "reportNode", rep.Node, "expectedLease", wantName)
			continue
		}
		var renewTime time.Time
		if l.Spec.RenewTime != nil {
			renewTime = l.Spec.RenewTime.Time
		}
		entry := NodeHealthReportEntry{
			Report:    rep,
			LeaseName: l.Name,
			RenewTime: renewTime,
			CreatedAt: l.CreationTimestamp.Time,
			LeaseUID:  l.UID,
		}
		if existing, dup := out[rep.Node]; dup {
			if rep.UpdatedAt.Before(existing.Report.UpdatedAt) ||
				(rep.UpdatedAt.Equal(existing.Report.UpdatedAt) && l.Name >= existing.LeaseName) {
				continue
			}
		}
		out[rep.Node] = entry
	}
	return out
}

// ListNodeHealthReports performs a single namespaced RV="0" list of
// NodeHealthReport Leases in namespace (default "node-ops") and returns valid
// decoded reports keyed by node name. API/RBAC errors (including 403) fail soft
// by logging and returning an empty map with nil error so callers seamlessly
// fall back to Node.status.Conditions.
func ListNodeHealthReports(
	ctx context.Context,
	cs kubernetes.Interface,
	namespace string,
) (map[string]NodeHealthReportEntry, error) {
	if namespace == "" {
		namespace = nodecond.HealthReportDefaultNamespace
	}
	leases, err := ListNodeHealthReportLeases(ctx, cs, namespace)
	if err != nil {
		logf.FromContext(ctx).Info("WARN: failed to list NodeHealthReport leases (fail-soft)",
			"namespace", namespace, "error", err)
		return map[string]NodeHealthReportEntry{}, nil
	}
	return ParseNodeHealthReports(ctx, leases), nil
}

// NodeConditionWithReport resolves condType from node.Status.Conditions first
// (100% preserving full-mode and Tier-A behavior). If absent from Node.status
// and report is non-nil and fresh (within maxAge when maxAge > 0), falls back
// to synthesizing a corev1.NodeCondition from report.
func NodeConditionWithReport(
	node *corev1.Node,
	report *nodecond.NodeHealthReport,
	condType corev1.NodeConditionType,
	now time.Time,
	maxAge time.Duration,
) *corev1.NodeCondition {
	if node != nil {
		if c := NodeCondition(node, condType); c != nil {
			return c
		}
	}
	if report == nil {
		return nil
	}
	if maxAge > 0 && !nodecond.HealthReportFresh(*report, now, maxAge) {
		return nil
	}
	if maxAge <= 0 && (report.SchemaVersion != nodecond.HealthReportSchemaVersion || report.Node == "" || report.UpdatedAt.IsZero()) {
		return nil
	}
	pc, ok := nodecond.FindProjectedCondition(*report, string(condType))
	if !ok {
		return nil
	}
	hb := pc.LastHeartbeatTime
	if hb.IsZero() {
		hb = report.UpdatedAt
	}
	var ltt metav1.Time
	if !pc.LastTransitionTime.IsZero() {
		ltt = metav1.NewTime(pc.LastTransitionTime)
	}
	return &corev1.NodeCondition{
		Type:               condType,
		Status:             corev1.ConditionStatus(pc.Status),
		Reason:             pc.Reason,
		Message:            pc.Message,
		LastTransitionTime: ltt,
		LastHeartbeatTime:  metav1.NewTime(hb),
	}
}

// NodeConditionTrueWithReport reports whether condType is True with a fresh
// heartbeat (when maxAge > 0): checks node.Status.Conditions first (preserving
// full & Tier-A behavior), falling back to a fresh off-node NodeHealthReport
// when absent from Node.status.
func NodeConditionTrueWithReport(
	node *corev1.Node,
	report *nodecond.NodeHealthReport,
	condType corev1.NodeConditionType,
	now time.Time,
	maxAge time.Duration,
) bool {
	if node != nil {
		if c := NodeCondition(node, condType); c != nil {
			if c.Status != corev1.ConditionTrue {
				return false
			}
			if maxAge <= 0 {
				return true
			}
			return CondHeartbeatLive(c, maxAge, now)
		}
	}
	if report == nil {
		return false
	}
	if maxAge > 0 && !nodecond.HealthReportFresh(*report, now, maxAge) {
		return false
	}
	if maxAge <= 0 && (report.SchemaVersion != nodecond.HealthReportSchemaVersion || report.Node == "" || report.UpdatedAt.IsZero()) {
		return false
	}
	pc, ok := nodecond.FindProjectedCondition(*report, string(condType))
	if !ok || pc.Status != "True" {
		return false
	}
	if maxAge > 0 && !pc.LastHeartbeatTime.IsZero() {
		return now.Sub(pc.LastHeartbeatTime) < maxAge
	}
	return true
}

// NodeConditionFreshHeartbeatWithReport returns the latest fresh heartbeat
// timestamp for condType across node.Status.Conditions and a fresh off-node
// NodeHealthReport.
func NodeConditionFreshHeartbeatWithReport(
	node *corev1.Node,
	report *nodecond.NodeHealthReport,
	condType corev1.NodeConditionType,
	now time.Time,
	maxAge time.Duration,
) (time.Time, bool) {
	var latest time.Time
	found := false

	if node != nil {
		if c := NodeCondition(node, condType); c != nil && !c.LastHeartbeatTime.IsZero() {
			if maxAge <= 0 || now.Sub(c.LastHeartbeatTime.Time) < maxAge {
				latest = c.LastHeartbeatTime.Time
				found = true
			}
		}
	}

	if report != nil && (maxAge <= 0 || nodecond.HealthReportFresh(*report, now, maxAge)) {
		if maxAge > 0 || (report.SchemaVersion == nodecond.HealthReportSchemaVersion && report.Node != "" && !report.UpdatedAt.IsZero()) {
			if pc, ok := nodecond.FindProjectedCondition(*report, string(condType)); ok {
				hb := pc.LastHeartbeatTime
				if hb.IsZero() {
					hb = report.UpdatedAt
				}
				if !hb.IsZero() && (maxAge <= 0 || now.Sub(hb) < maxAge) {
					if !found || hb.After(latest) {
						latest = hb
						found = true
					}
				}
			}
		}
	}

	return latest, found
}
