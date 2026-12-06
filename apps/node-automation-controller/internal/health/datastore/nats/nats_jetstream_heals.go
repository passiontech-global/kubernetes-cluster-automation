// nats_jetstream_heals.go — the act half of the
// nats-jetstream-health sweep: the quorum-safe member bounce. A
// pod-local wedge past the 10m first-seen window may bounce its
// member, but only under the >=2-OTHER-Ready-members-of-the-same-
// StatefulSet census — a delete that would drop the cluster under
// Raft quorum never fires. Split out of nats_jetstream_health.go —
// see that file for the check and nats_jetstream_signals.go for
// the evidence it consumes.
package nats

import (
	"context"
	"slices"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// bounceWedged deletes at most ONE wedged member per sweep even
// when several qualify — a fleet-wide wedge must heal one member at
// a time so a bad verdict can never halve the cluster in a single
// pass. Only reasons past their persistence window
// (natsHealableReasons ∩ s.past) qualify.
//
// Quorum-safe: a wedged member may still report Ready (the
// gray-failure shape), so the sibling count self-discounts — >=2
// OTHER Ready members of the SAME StatefulSet or the delete could
// drop the cluster under Raft quorum. The key sort makes WHICH
// member goes first deterministic — map order would bounce a
// random one, and the ledger stamp going from missing/stale to
// `now` is how a DELIVERED delete reads (DeletePodHeal swallows
// cooldown/mutex/delete failures).
func (s *natsSweep) bounceWedged(ctx context.Context) {
	healed := false
	bounceKeys := make([]string, 0, len(s.podReasons))
	for key := range s.podReasons {
		bounceKeys = append(bounceKeys, key)
	}
	slices.Sort(bounceKeys)
	for _, key := range bounceKeys {
		rs := s.podReasons[key]
		pod := s.census.memberByName[key]
		healable := false
		for r := range rs {
			if natsHealableReasons[r] && s.past[key][r] {
				healable = true
				break
			}
		}
		if !healable || healed {
			continue
		}
		ctrl := metav1.GetControllerOf(pod)
		if ctrl == nil || ctrl.Kind != "StatefulSet" {
			s.log.Info("skip nats jetstream heal: pod lacks StatefulSet controller reference",
				"pod", key)
			continue
		}
		stsKey := pod.Namespace + "/" + ctrl.Name
		sts := s.census.stsByKey[stsKey]
		if sts == nil || sts.Spec.Replicas == nil ||
			(sts.UID != "" && ctrl.UID != "" && sts.UID != ctrl.UID) {
			s.log.Info("skip nats jetstream heal: owning StatefulSet replicas unknown",
				"pod", key, "sts", stsKey)
			continue
		}
		want := int(*sts.Spec.Replicas)
		if want <= 1 {
			s.log.Info("skip nats jetstream heal: single-replica StatefulSet",
				"pod", key, "sts", stsKey, "want", want)
			continue
		}
		quorum := want/2 + 1
		other := s.census.readyBySTS[stsKey]
		if probefw.PodRunningReady(pod) {
			other--
		}
		if other < quorum {
			s.log.Info("skip nats jetstream heal: deleting pod would drop below Raft quorum",
				"pod", key, "sts", stsKey, "otherReady", other, "quorum", quorum, "want", want)
			continue
		}
		// The heal cooldown keys on the pod's CONTROLLER
		// (kube.PodControllerKey), not the pod name — the wedge
		// evidence (the Prom series and the seen ledger) outlives the
		// pod, so a member recreated under a fresh name must read as
		// the SAME heal target or the 30m window never applies and
		// the member bounces again on the very next sweep (same
		// controller-keyed shape dragonfly_replica_sync_storm keys
		// its restarts on). The pod-name key still decides WHICH
		// member goes first, and the >=2-Ready-siblings quorum census
		// stays grouped per StatefulSet.
		ck := kube.PodControllerKey(pod)
		hk := probefw.SelfHealKey(CheckNameNatsJetstreamHealth, ck)
		before, _ := s.p.Heals.Last(hk)
		s.p.DeletePodHeal(ctx, s.log, probefw.PodHealOpts{Check: CheckNameNatsJetstreamHealth, TargetKey: ck, Pod: pod, Cooldown: natsHealCool, Now: s.now})
		if stamp, ok := s.p.Heals.Last(hk); ok && stamp.After(before) {
			healed = true
		}
	}
}
