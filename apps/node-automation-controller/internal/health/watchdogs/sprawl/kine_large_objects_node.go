// kine_large_objects_node.go — observe-only Node.status serialized size
// audit in api-object-sprawl-report-gc: measures each Node's serialized JSON
// footprint and per-section breakdown (conditions, images, annotations,
// managedFields, volumesInUse) directly from cached AllNodes (zero extra API
// calls), emits node_automation_node_object_size_bytes{node}, and emits a
// deduped Warning Event on warn (>=512KiB) and crit (>=1MiB).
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
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	nodeObjectWarnBytes       = kineLargeObjectThreshold     // 512 KiB
	nodeObjectCritBytes       = kineLargeHelmAndCRDThreshold // 1 MiB
	nodeObjectEventCooldown   = 30 * time.Minute
	nodeObjectWarnEventReason = "NodeObjectSizeWarning"
	nodeObjectCritEventReason = "NodeObjectSizeCritical"
)

var nodeObjectSizeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_node_object_size_bytes",
	Help: "Serialized byte size of each Kubernetes Node object measured from cached AllNodes.",
}, []string{"node"})

func init() {
	ctrlmetrics.Registry.MustRegister(nodeObjectSizeGauge)
}

type nodeSectionSize struct {
	name  string
	bytes int64
}

type nodeObjectBreakdown struct {
	totalBytes    int64
	conditions    int64
	images        int64
	annotations   int64
	managedFields int64
	volumesInUse  int64
	condCount     int
	imageCount    int
}

func measureNodeObjectBreakdown(n *corev1.Node) (nodeObjectBreakdown, error) {
	total, err := kube.JSONSize(n)
	if err != nil {
		return nodeObjectBreakdown{}, err
	}
	b := nodeObjectBreakdown{
		totalBytes: total,
		condCount:  len(n.Status.Conditions),
		imageCount: len(n.Status.Images),
	}
	// Skip the 5 per-section JSONSize passes when total is below the 512 KiB
	// warning threshold — per-section contributors are only reported at/above warn.
	if total < nodeObjectWarnBytes {
		return b, nil
	}
	if len(n.Status.Conditions) > 0 {
		if sz, sErr := kube.JSONSize(n.Status.Conditions); sErr == nil {
			b.conditions = sz
		}
	}
	if len(n.Status.Images) > 0 {
		if sz, sErr := kube.JSONSize(n.Status.Images); sErr == nil {
			b.images = sz
		}
	}
	if len(n.Annotations) > 0 {
		if sz, sErr := kube.JSONSize(n.Annotations); sErr == nil {
			b.annotations = sz
		}
	}
	if len(n.ManagedFields) > 0 {
		if sz, sErr := kube.JSONSize(n.ManagedFields); sErr == nil {
			b.managedFields = sz
		}
	}
	if len(n.Status.VolumesInUse) > 0 {
		if sz, sErr := kube.JSONSize(n.Status.VolumesInUse); sErr == nil {
			b.volumesInUse = sz
		}
	}
	return b, nil
}

func (b nodeObjectBreakdown) topContributorsSummary(limit int) string {
	sections := []nodeSectionSize{
		{name: "conditions", bytes: b.conditions},
		{name: "images", bytes: b.images},
		{name: "annotations", bytes: b.annotations},
		{name: "managedFields", bytes: b.managedFields},
		{name: "volumesInUse", bytes: b.volumesInUse},
	}
	slices.SortFunc(sections, func(x, y nodeSectionSize) int {
		if d := cmp.Compare(y.bytes, x.bytes); d != 0 {
			return d
		}
		return cmp.Compare(x.name, y.name)
	})
	if limit > 0 && len(sections) > limit {
		sections = sections[:limit]
	}
	parts := make([]string, 0, len(sections))
	for _, s := range sections {
		if s.bytes <= 0 {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s=%dB", s.name, s.bytes))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

// auditKineNodeObjects measures each Node's serialized JSON size and section
// breakdown from cached AllNodes (0 extra API calls), publishes
// node_automation_node_object_size_bytes{node}, and emits deduped Warning
// Events for nodes >=512KiB (warn) and >=1MiB (crit). Strictly observe-only.
func (p *apiObjectSprawlReportGCCheck) auditKineNodeObjects(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	objects, nodeSizeRep *probefw.SweepReport,
) error {
	nodes, err := p.AllNodes(ctx)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("skip: node size audit forbidden (403)", "error", err)
			for k, lv := range p.emittedNodeSizes.Last() {
				nodeSizeRep.Carry(k, lv)
			}
			return nil
		}
		return fmt.Errorf("list nodes for size audit: %w", err)
	}
	p.nodeSizeEventCooldown.PruneExpired(now, nodeObjectEventCooldown)

	for i := range nodes {
		n := &nodes[i]
		b, mErr := measureNodeObjectBreakdown(n)
		if mErr != nil {
			log.Error(mErr, "measure node for kine size audit", "node", n.Name)
			continue
		}
		nodeSizeRep.Set(nodeObjectSizeGauge, float64(b.totalBytes), n.Name, []string{n.Name})
		if b.totalBytes < nodeObjectWarnBytes {
			continue
		}

		severity := "warn"
		threshold := int64(nodeObjectWarnBytes)
		reason := nodeObjectWarnEventReason
		if b.totalBytes >= nodeObjectCritBytes {
			severity = "crit"
			threshold = nodeObjectCritBytes
			reason = nodeObjectCritEventReason
		}
		top := b.topContributorsSummary(3)
		detail := fmt.Sprintf(
			"node %s carries %d bytes (%s guard %d): top=[%s] conditions=%d images=%d",
			n.Name, b.totalBytes, severity, threshold, top, b.condCount, b.imageCount,
		)
		objects.Find(detail)

		cooldownKey := n.Name + ":" + severity
		probefw.EmitWarningDeduped(ctx, p.CS, log, &p.nodeSizeEventCooldown,
			cooldownKey, nodeObjectEventCooldown, now, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("node-object-size", n.Name+"-"+severity, now),
				Namespace: metav1.NamespaceDefault,
				Reason:    reason,
				Note:      detail,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Node",
					Name:       n.Name,
					UID:        n.UID,
				},
				ReportingInstance: p.Name,
			})
	}
	return nil
}
