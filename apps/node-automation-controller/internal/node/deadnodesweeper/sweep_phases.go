// sweep_phases.go — the two per-cycle read phases the run() driver
// calls before its verdict loop: the recovered-node reconciliation
// (untaint + node census) and the paged stuck-Terminating pod census.
// Pure extraction from dead_node_sweeper.go — the safety story lives
// in doc.go.
package deadnodesweeper

import (
	"context"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	// deadNodeStuckPodAge: how long a pod may sit in Terminating
	// before its node is suspected. Longer than any legitimate
	// graceful shutdown (default grace 30s, worst-case preStop +
	// 5-10m drains) so normal deletes are never touched.
	deadNodeStuckPodAge = 15 * time.Minute
)

// reconcileRecoveredNodes builds the sweep's node census and untaints
// every node that came back Ready=True while still carrying the
// out-of-service taint — it must not keep the taint or it stays
// unschedulable. The cached census decides WHO looks recovered, but
// the untaint confirms on the LIVE API first — the same discipline as
// the evictor's untaintRecovered: within informer lag a node that
// flipped Ready→Unknown still reads Ready here, and stripping its
// fence then would let new pods schedule onto a dead node for a whole
// lag window. A node that vanished, is not Ready live, or fails to
// confirm keeps its fence this cycle. An untaint failure is tolerated
// (log + IncError + skip that node): the next cycle retries.
func (s *deadNodeSweeper) pacer() *heal.RecoveryPacer {
	if s.recoveryPacer == nil {
		s.recoveryPacer = heal.NewRecoveryPacer(heal.RecoveryPacerConfig{
			Clock:      func() time.Time { return s.now.Now() },
			StormCheck: heal.ActiveStormSignals,
		})
	}
	return s.recoveryPacer
}

func (s *deadNodeSweeper) reconcileRecoveredNodes(ctx context.Context,
	nodes []corev1.Node) (nodeByName map[string]*corev1.Node,
	nodeNames map[string]bool, notReadyNodes []string, untainted int) {
	log := logf.FromContext(ctx)

	nodeByName = make(map[string]*corev1.Node, len(nodes))
	nodeNames = make(map[string]bool, len(nodes))
	var recoveredNames []string
	for i := range nodes {
		n := &nodes[i]
		nodeByName[n.Name] = n
		nodeNames[n.Name] = true
		if !kube.NodeReady(n) {
			notReadyNodes = append(notReadyNodes, n.Name)
		}

		// Recovery first: a node back to Ready=True must not keep
		// the out-of-service taint or it stays unschedulable.
		if kube.HasTaint(n.Spec.Taints, kube.TaintNodeOutOfService) && kube.NodeReady(n) {
			recoveredNames = append(recoveredNames, n.Name)
		}
	}
	slices.Sort(notReadyNodes)

	if len(recoveredNames) == 0 {
		return nodeByName, nodeNames, notReadyNodes, 0
	}

	workerFleet, readySchedulable := heal.FleetCapacityFromNodes(nodes)
	paceRes := s.pacer().Plan(ctx, log, heal.RecoveryPaceInput{
		Eligible:         recoveredNames,
		WorkerFleet:      workerFleet,
		ReadySchedulable: readySchedulable,
	})

	for _, name := range paceRes.Allowed {
		live, err := s.cs.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			// Node deleted since the census — its fence died
			// with it; nothing to lift.
			continue
		}
		if err != nil {
			// Fail closed: unconfirmable means the fence stays up
			// this cycle — the next cycle retries.
			log.Error(err, "live node get failed — untaint skipped this cycle", "node", name)
			metrics.IncError(s.queue)
			continue
		}
		if !kube.NodeReady(live) {
			// Live truth overrides the cache: the Ready flip is
			// stale — the node is dead again. Keep the fence.
			log.Info("node not Ready live — untaint skipped", "node", name)
			continue
		}
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     s.cs,
			Obj:    live,
			Action: "untaint-recovered-dead-node",
			Now:    s.now.Now(),
		}, func(ctx context.Context) error {
			return kube.UntaintNode(ctx, s.cs, name, kube.TaintNodeOutOfService)
		})
		if err != nil {
			log.Error(err, "untaint failed", "node", name)
			metrics.IncError(s.queue)
			continue
		}
		if !executed {
			continue
		}
		untainted++
		// A recovered node's stale skip flag reads as
		// an unfenced dead node forever; clear it with the taint.
		metrics.DeadNodeUnfencedStatefulSkipped.DeleteLabelValues(name)
		log.Info("UNTAINT: node Ready again -> out-of-service removed", "node", name)
	}
	return nodeByName, nodeNames, notReadyNodes, untainted
}

// podHolderSignals records the per-node stateful-holder clues
// collected inline during stuckTerminatingCensus so nodeHasStatefulHolders
// can decide STS/RWO holders without issuing a duplicate Pod LIST.
type podHolderSignals struct {
	hasStatefulSetPod bool
	claimedPVCs       map[string]struct{}
}

// stuckTerminatingCensus counts, per NotReady node, the pods stuck in
// Terminating for longer than deadNodeStuckPodAge, returning the
// counts, the node names in deterministic order so the per-cycle
// cap picks the same node, and per-node stateful-holder signals.
//
// Scoped per NotReady node with server-side phase filter: Ready nodes
// can never be fenced, so listing every pod in the cluster only to
// discard Ready-node pods wastes apiserver bandwidth and deserialization
// across healthy clusters; terminal pods can never be "stuck
// Terminating" evidence either. The in-code phase and spec.nodeName
// checks stay — fake clientsets ignore field selectors and the belt
// costs nothing. Quorum reads (no ResourceVersion="0") ensure fencing
// verdicts never act on stale watch-cache Terminating state.
// Paged per node: 500-per-page flattens memory while folding counts
// inline. `now` is the caller's pinned sweep clock.
func (s *deadNodeSweeper) stuckTerminatingCensus(ctx context.Context,
	notReadyNodes []string, now time.Time) (stuck map[string]int, names []string, holders map[string]*podHolderSignals, err error) {
	stuck = map[string]int{}
	holders = make(map[string]*podHolderSignals, len(notReadyNodes))
	for _, nodeName := range notReadyNodes {
		sig := &podHolderSignals{}
		err = kube.ListEach(ctx, metav1.ListOptions{
			FieldSelector: "spec.nodeName=" + nodeName +
				",status.phase!=Succeeded,status.phase!=Failed",
			Limit: kube.DefaultListPageSize,
		}, kube.Pods(s.cs, metav1.NamespaceAll),
			func(items []corev1.Pod) error {
				for i := range items {
					p := &items[i]
					if p.Status.Phase == corev1.PodSucceeded ||
						p.Status.Phase == corev1.PodFailed {
						continue // mirrors the FieldSelector for fake clients
					}
					if p.Spec.NodeName == "" || p.Spec.NodeName != nodeName {
						continue
					}
					// Collect stateful holder signals across ALL non-terminal pods
					// on the NotReady node (not only >15m Terminating ones).
					if !sig.hasStatefulSetPod {
						for _, ref := range p.OwnerReferences {
							if ref.Kind == "StatefulSet" {
								sig.hasStatefulSetPod = true
								break
							}
						}
					}
					for _, claimName := range kube.PodClaimedPVCs(p) {
						if sig.claimedPVCs == nil {
							sig.claimedPVCs = map[string]struct{}{}
						}
						sig.claimedPVCs[p.Namespace+"/"+claimName] = struct{}{}
					}
					if p.DeletionTimestamp == nil {
						continue
					}
					if now.Sub(p.DeletionTimestamp.Time) <= deadNodeStuckPodAge {
						continue // still inside a legitimate graceful shutdown
					}
					stuck[p.Spec.NodeName]++
				}
				return nil
			})
		if err != nil {
			return nil, nil, nil, err
		}
		holders[nodeName] = sig
	}

	for name := range stuck {
		names = append(names, name)
	}
	slices.Sort(names)
	return stuck, names, holders, nil
}
