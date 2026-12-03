// descheduler_storm_signals.go — the evidence half of the
// descheduler-storm-gate reconcile: the node census (Ready /
// storm conditions / storm taints / active cordons), the
// preemption-cascade event count, and the image-pull stall census,
// all folded into one stormEvidence the verdict reads. Split out
// of descheduler_storm_gate.go — see that file for the gate
// contract.
package deschedulerstormgate

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// stormEvidence bundles one reconcile's storm signals — every
// non-empty slice is storm evidence; all empty means "clear".
type stormEvidence struct {
	notReady    []string
	bad         []string
	tainted     []string
	cordoned    []string
	maintenance []string
	preempted   []string
	imagePull   []string
}

// storming reports whether any collected signal is storm evidence.
func (e *stormEvidence) storming() bool {
	return len(e.notReady) > 0 || len(e.bad) > 0 || len(e.tainted) > 0 ||
		len(e.cordoned) > 0 || len(e.maintenance) > 0 ||
		len(e.preempted) > 0 || len(e.imagePull) > 0
}

// nodeStormSignals scans the cached node list for the four
// node-local storm signals: not-Ready nodes, True storm conditions
// (NPD watchdog latches, kubelet pressure — zombie agent heartbeats
// excluded), storm remediation taints, and actively-cordoned nodes.
func (r *deschedulerStormGate) nodeStormSignals(ctx context.Context,
	now time.Time) (*stormEvidence, error) {
	nodes, err := kube.ListNodesCached(ctx, r.nodeReader, r.cs)
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	if len(nodes) == 0 {
		// An empty-but-successful node list is an apiserver/RBAC
		// flap, never a real cluster — without this gate the scan
		// below yields a "clear" verdict and scales the descheduler
		// back up on blind data (same fail-closed posture as the
		// statefulset-ondelete-roller's nodesSafe check).
		return nil, errors.New("empty node list (API flap) — refusing to compute a verdict")
	}

	workers, nebulaIsolated := 0, 0
	for i := range nodes {
		n := &nodes[i]
		if kube.IsControlPlane(n) {
			continue
		}
		workers++
		if c := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.NebulaIsolated)); c != nil &&
			c.Status == corev1.ConditionTrue &&
			kube.CondHeartbeatLive(c, stormCondHeartbeatMaxAge, now) {
			nebulaIsolated++
		}
	}
	// Match node-hang-precordon / partition-pod-evictor: when >=2 and >=50%
	// of workers report NebulaIsolated simultaneously, it is a mesh-wide
	// lighthouse outage rather than a single-node partition, so do not pin
	// the descheduler at 0/0.
	meshWideNebulaIsolated := nebulaIsolated >= 2 && nebulaIsolated*2 >= workers

	ev := &stormEvidence{}
	for i := range nodes {
		n := &nodes[i]
		if !kube.NodeReady(n) {
			ev.notReady = append(ev.notReady, n.Name)
		}
		// Only an ACTIVE cordon is a storm signal — a node statically
		// cordoned past the cordon window is deliberate state, and
		// counting it would pin the descheduler at 0 forever.
		if kube.NodeActivelyCordoned(n, now) {
			ev.cordoned = append(ev.cordoned, n.Name)
		}
		for _, c := range n.Status.Conditions {
			if c.Status != corev1.ConditionTrue ||
				!slices.Contains(stormConds, c.Type) {
				continue
			}
			// A nodereporter-owned True with a frozen or absent
			// heartbeat is a zombie — the wedged reporter cannot
			// vouch for the condition anymore, so it must not hold
			// the descheduler at 0 forever. Kubelet-native storm
			// conditions (MemoryPressure/DiskPressure/
			// NetworkUnavailable/InodePressure) and the foreign
			// CiliumLRPDegraded spelling are not agent-managed and
			// keep gating on status alone.
			if nodecond.AgentHeartbeatManaged(string(c.Type)) &&
				!kube.CondHeartbeatLive(&c, stormCondHeartbeatMaxAge, now) {
				continue
			}
			if string(c.Type) == nodecond.NebulaIsolated && meshWideNebulaIsolated {
				continue
			}
			ev.bad = append(ev.bad, n.Name+" "+string(c.Type))
		}
		for _, t := range n.Spec.Taints {
			if slices.Contains(stormTaints, t.Key) {
				ev.tainted = append(ev.tainted, n.Name+" "+t.Key)
			}
		}
	}
	return ev, nil
}

// clusterStormSignals runs the two cluster-wide storm reads into
// ev: the preemption-cascade event count and the image-pull stall
// census. Both fail closed — a list error aborts the reconcile,
// never a "clear" verdict on blind data. Callers run this AFTER
// the deployment-exists skip so a cluster without descheduler
// never pays for (or fails on) either scan.
func (r *deschedulerStormGate) clusterStormSignals(ctx context.Context,
	now time.Time, ev *stormEvidence) error {
	// preemption-cascade-signal storm signal (d): a PriorityClass preemption cascade
	// — a domino wave of reason=Preempted events — gates the
	// descheduler so its own evictions do not amplify the storm.
	preemptedCount, err := k8sevents.CountRecentEvents(ctx, r.cs,
		k8sevents.PreemptedEventReason, stormPreemptionWindow, now)
	if err != nil {
		return fmt.Errorf("list preempted events: %w", err)
	}
	if preemptedCount > stormPreemptionMax {
		ev.preempted = append(ev.preempted, fmt.Sprintf(
			"%d Preempted events in %s (>%d)",
			preemptedCount, stormPreemptionWindow, stormPreemptionMax))
	}

	// image-pull-storm-gate storm signal (e): a cluster-wide image-pull storm —
	// enough pods stuck in ImagePullBackOff/ErrImagePull (or hitting a
	// registry-wide 429/outage signature against the same registry host)
	// that rescheduling would just spread unrunnable pods onto more
	// nodes. Same fail-closed posture as the events scan above: a
	// pod-list error aborts the reconcile, never a "clear" verdict
	// on blind data.
	census, err := r.scanImagePullCensus(ctx)
	if err != nil {
		return fmt.Errorf(
			"list pods (image-pull storm census): %w", err)
	}
	if census.StallPods >= stormImagePullMinPods ||
		census.StallNamespaces >= stormImagePullMinNamespaces {
		ev.imagePull = append(ev.imagePull, fmt.Sprintf(
			"image-pull-stall: %d pods in %d namespaces stuck on ImagePullBackOff/ErrImagePull",
			census.StallPods, census.StallNamespaces))
	}
	for _, out := range census.RegistryOutages {
		if (out.PodCount >= stormRegistryOutageMinPodsCrossNS &&
			out.NamespaceCount >= stormRegistryOutageMinNamespaces) ||
			out.PodCount >= stormRegistryOutageMinPodsSingleNS {
			ev.imagePull = append(ev.imagePull, fmt.Sprintf(
				"registry-outage: %s (%d pods in %d namespaces)",
				out.Registry, out.PodCount, out.NamespaceCount))
		}
	}
	return nil
}

func (r *deschedulerStormGate) scanImagePullCensus(ctx context.Context) (kube.ImagePullCensus, error) {
	var out kube.ImagePullCensus
	nsSeen := map[string]bool{}
	regPods := map[string]map[string]bool{}
	regNS := map[string]map[string]bool{}

	err := kube.ListPodsOrCensus(ctx, r.census, r.cs, metav1.ListOptions{
		FieldSelector: "status.phase!=Succeeded,status.phase!=Failed",
		Limit:         kube.DefaultListPageSize,
	}, func(items []corev1.Pod) error {
		for i := range items {
			p := &items[i]
			if p.DeletionTimestamp != nil ||
				p.Status.Phase == corev1.PodSucceeded ||
				p.Status.Phase == corev1.PodFailed {
				continue
			}
			podStalled := false
			podKey := p.Namespace + "/" + p.Name

			recordContainer := func(cs corev1.ContainerStatus, img string) {
				if cs.State.Waiting == nil {
					return
				}
				switch cs.State.Waiting.Reason {
				case "ImagePullBackOff", "ErrImagePull":
				default:
					return
				}
				podStalled = true
				if !kube.IsRegistryOutageMessage(cs.State.Waiting.Message) {
					return
				}
				reg := kube.NormalizedRegistryHost(img)
				if reg == "" {
					reg = "unknown"
				}
				if regPods[reg] == nil {
					regPods[reg] = map[string]bool{}
					regNS[reg] = map[string]bool{}
				}
				regPods[reg][podKey] = true
				regNS[reg][p.Namespace] = true
			}
			findImg := func(specs []corev1.Container, name, fallback string) string {
				for j := range specs {
					if specs[j].Name == name {
						return cmp.Or(specs[j].Image, fallback)
					}
				}
				return fallback
			}

			for _, cs := range p.Status.ContainerStatuses {
				recordContainer(cs, findImg(p.Spec.Containers, cs.Name, cs.Image))
			}
			for _, cs := range p.Status.InitContainerStatuses {
				recordContainer(cs, findImg(p.Spec.InitContainers, cs.Name, cs.Image))
			}
			for _, cs := range p.Status.EphemeralContainerStatuses {
				img := cs.Image
				for j := range p.Spec.EphemeralContainers {
					if p.Spec.EphemeralContainers[j].Name == cs.Name {
						img = cmp.Or(p.Spec.EphemeralContainers[j].Image, img)
						break
					}
				}
				recordContainer(cs, img)
			}
			if podStalled {
				out.StallPods++
				nsSeen[p.Namespace] = true
			}
		}
		return nil
	})
	if err != nil {
		return kube.ImagePullCensus{}, err
	}
	out.StallNamespaces = len(nsSeen)
	if len(regPods) > 0 {
		regs := make([]string, 0, len(regPods))
		for reg := range regPods {
			regs = append(regs, reg)
		}
		slices.Sort(regs)
		out.RegistryOutages = make([]kube.RegistryPullOutage, 0, len(regs))
		for _, reg := range regs {
			pods := make([]string, 0, len(regPods[reg]))
			for pk := range regPods[reg] {
				pods = append(pods, pk)
			}
			slices.Sort(pods)
			if len(pods) > 5 {
				pods = pods[:5]
			}
			out.RegistryOutages = append(out.RegistryOutages, kube.RegistryPullOutage{
				Registry:       reg,
				PodCount:       len(regPods[reg]),
				NamespaceCount: len(regNS[reg]),
				SamplePods:     pods,
			})
		}
	}
	return out, nil
}
