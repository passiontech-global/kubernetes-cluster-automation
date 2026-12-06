// spot_termination_coord_guard.go — health check "spot-termination-coord-guard" (12B.6b):
// strictly presence-gated guard coordinating graceful drain during cloud
// spot / preemptible node termination interruptions.
//
// Presence gate:
//   - Inspects AllNodes for cloud nodes (spec.providerID starting with
//     aws://, gce://, azure://) or spot/preemptible termination signals
//     (taints/labels/conditions: aws-node-termination-handler/spot-itn,
//     node.kubernetes.io/spot-termination, SpotTerminationPending,
//     NodeTerminationPending).
//   - If NO node has active spot termination signals, returns Pass=true
//     immediately with ZERO API writes.
//
// Coordination:
//   - When a node has an active spot termination signal and does not already
//     carry a fresh nodecond.AnnoClusterMaintenanceUntil (> now + 1m), stamps
//     nodecond.AnnoClusterMaintenanceUntil = now + 5m via heal.PatchObject
//     (enforcing dry-run, passiontech.dev/self-heal, and per-node cooldown) so
//     L1 (node-host-agent) and L3 checks yield cleanly during spot drain.
//   - Emits node_automation_spot_termination_active{node} and deduped
//     SpotTerminationCoordinated Events.
//
// SYMBOL HYGIENE: every package-private symbol uses the spotTerm* prefix.
package hang

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	// CheckNameSpotTerminationCoordGuard is the registry check name for 12B.6b.
	CheckNameSpotTerminationCoordGuard = "spot-termination-coord-guard"

	spotTermMaintenanceTTL   = 5 * time.Minute
	spotTermFreshMargin      = 1 * time.Minute
	spotTermStampCooldown    = 5 * time.Minute
	spotTermCondMaxAge       = 10 * time.Minute
	spotTermEventCooldown    = 30 * time.Minute
	spotTermEventCoordinated = "SpotTerminationCoordinated"
)

var spotTermSignalKeys = []string{
	"aws-node-termination-handler/spot-itn",
	"node.kubernetes.io/spot-termination",
	nodecond.SpotTerminationPending,
	"NodeTerminationPending",
}

var spotTermActiveGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_spot_termination_active",
	Help: "1 while a cloud node carries an active spot/preemptible termination signal.",
}, []string{"node"})

func init() {
	ctrlmetrics.Registry.MustRegister(spotTermActiveGauge)
}

// NewSpotTerminationCoordGuardCheck constructs the spot-termination-coord-guard check.
func NewSpotTerminationCoordGuardCheck(d *probefw.Deps) probefw.Check {
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameSpotTerminationCoordGuard,
		Gauge:         spotTermActiveGauge,
		WhyPrefix:     "spot termination active: ",
		EventCooldown: spotTermEventCooldown,
		Run:           runSpotTerminationCoordGuard,
	})
}

func runSpotTerminationCoordGuard(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameSpotTerminationCoordGuard)

	nodes, err := sc.Deps.AllNodes(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("node list forbidden (403)")
		}
		return sc.CarryInfraFinish("node list error", fmt.Errorf("list nodes: %w", err))
	}

	type spotTarget struct {
		node   *corev1.Node
		signal string
	}
	var hasCloudNodes bool
	var active []spotTarget
	for i := range nodes {
		n := &nodes[i]
		if n.DeletionTimestamp != nil {
			continue
		}
		isCloud := spotTermIsCloudProviderID(n.Spec.ProviderID)
		sig, hasSig := spotTermActiveSignal(n, sc.Now)
		if isCloud || hasSig {
			hasCloudNodes = true
		}
		if hasSig {
			active = append(active, spotTarget{node: n, signal: sig})
		}
	}

	// Strictly presence-gated: no cloud/spot nodes or no active termination signals -> clean Pass, zero API writes.
	if !hasCloudNodes || len(active) == 0 {
		return sc.Finish()
	}

	for _, tgt := range active {
		n := tgt.node
		sc.Emit(n.Name, []string{n.Name}, fmt.Sprintf("%s (%s)", n.Name, tgt.signal))

		if until, ok := kube.AnnoTimeCtx(ctx, n, nodecond.AnnoClusterMaintenanceUntil); ok &&
			until.After(sc.Now.Add(spotTermFreshMargin)) {
			continue
		}

		healKey := probefw.SelfHealKey(CheckNameSpotTerminationCoordGuard, n.Name)
		if sc.Deps.Heals.CooledDown(healKey, spotTermStampCooldown, sc.Now) {
			continue
		}

		stamp := sc.Now.Add(spotTermMaintenanceTTL).UTC().Format(time.RFC3339)
		patchBytes, err := kube.MergePatchAnnos(map[string]any{
			nodecond.AnnoClusterMaintenanceUntil: stamp,
		})
		if err != nil {
			sc.Report.InfraErr(fmt.Errorf("marshal maintenance patch for %s: %w", n.Name, err))
			continue
		}

		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     sc.Deps.CS,
			Obj:    n,
			Action: "stamp-spot-maintenance",
			Now:    sc.Now,
			Policy: sc.Deps.Policy,
		}, func(pctx context.Context) error {
			_, err := sc.Deps.CS.CoreV1().Nodes().Patch(pctx, n.Name,
				types.MergePatchType, patchBytes, metav1.PatchOptions{})
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) || apierrors.IsNotFound(perr) || apierrors.IsConflict(perr) {
				sc.Log.V(1).Info("spot-termination-coord-guard patch skipped",
					"node", n.Name, "error", perr)
				continue
			}
			sc.Report.InfraErr(fmt.Errorf("patch node %s maintenance annotation: %w", n.Name, perr))
			continue
		}
		if !executed {
			continue
		}

		probefw.MergeAnnoPatchLocally(ctx, n, patchBytes)
		sc.Deps.Heals.Stamp(healKey, sc.Now)
		sc.Log.Info("ACTION: stamped cluster-maintenance-until for spot termination drain",
			"node", n.Name, "signal", tgt.signal, "until", stamp)

		sc.Events.Emit(ctx, probefw.SelfHealKey(CheckNameSpotTerminationCoordGuard, "ev/"+n.Name), k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("spot-coord-"+n.Name, n.Name, sc.Now),
			Namespace: "default",
			Reason:    spotTermEventCoordinated,
			Note: fmt.Sprintf("Node %s has active spot termination signal (%s); stamped %s=%s for graceful drain",
				n.Name, tgt.signal, nodecond.AnnoClusterMaintenanceUntil, stamp),
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Node",
				Name:       n.Name,
				UID:        n.UID,
			},
		})
	}

	return sc.Finish()
}

func spotTermIsCloudProviderID(providerID string) bool {
	p := strings.ToLower(strings.TrimSpace(providerID))
	return strings.HasPrefix(p, "aws://") ||
		strings.HasPrefix(p, "gce://") ||
		strings.HasPrefix(p, "azure://")
}

func spotTermActiveSignal(n *corev1.Node, now time.Time) (string, bool) {
	for _, t := range n.Spec.Taints {
		if spotTermMatchesKey(t.Key) {
			return "taint:" + t.Key, true
		}
	}
	for _, k := range spotTermSignalKeys {
		if v, ok := n.Labels[k]; ok && v != "" && !strings.EqualFold(v, "false") {
			return "label:" + k, true
		}
	}
	for i := range n.Status.Conditions {
		cond := &n.Status.Conditions[i]
		if cond.Status == corev1.ConditionTrue && spotTermMatchesKey(string(cond.Type)) && spotTermCondFresh(cond, now) {
			return "condition:" + string(cond.Type), true
		}
	}
	return "", false
}

func spotTermCondFresh(cond *corev1.NodeCondition, now time.Time) bool {
	ts := cond.LastHeartbeatTime.Time
	if cond.LastHeartbeatTime.IsZero() {
		ts = cond.LastTransitionTime.Time
	}
	if ts.IsZero() {
		return false
	}
	return now.Sub(ts) <= spotTermCondMaxAge
}

func spotTermMatchesKey(key string) bool {
	for _, k := range spotTermSignalKeys {
		if key == k {
			return true
		}
	}
	low := strings.ToLower(key)
	return strings.Contains(low, "spot-itn") || strings.Contains(low, "spot-termination")
}
