// runtime_ephemeral_ports_reap.go — SYN_SENT SOCK_DESTROY reaper and
// CLOSE_WAIT runaway-pod eviction actuation for EphemeralPortsCheck.
// Split out of runtime_ephemeral_ports.go.
package runtime

import (
	"context"
	"fmt"
	"os"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

// reapSynSent destroys wedged SYN_SENT sockets per netns — each
// rep pid's census count gates its own destroy pass inside that
// netns, bounded by the floor and the kill knob. Re-verifies
// /proc/<rep>/ns/net against repNetns[rep] immediately before
// SOCK_DESTROY so a recycled PID cannot enter an unrelated netns.
func (c *EphemeralPortsCheck) reapSynSent(ctx context.Context, e *wdeps.CycleEnv, synSentByRep map[int]int, repNetns map[int]string) {
	if !c.d.Cfg.Wave2.SynSentKillEnabled {
		return
	}
	minRetrans := c.d.Cfg.Wave2.SynSentMinRetrans
	if minRetrans < 1 {
		minRetrans = 1
	} else if minRetrans > 255 {
		minRetrans = 255
	}
	holdChecked := false
	held := false
	for rep, synSent := range synSentByRep {
		if synSent < synSentKillFloor {
			continue
		}
		if wantNS := repNetns[rep]; wantNS != "" {
			curNS, err := os.Readlink(c.d.Proc.File(rep, "ns", "net"))
			if err != nil || curNS != wantNS {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: ephemeral-port-pressure skip netns(pid=%d) syn_sent destroy — netns inode changed (%q -> %q)",
					rep, wantNS, curNS))
				continue
			}
		}
		if !holdChecked {
			holdChecked = true
			held = c.d.CycleHoldLocalAction(ctx, e)
		}
		if held {
			c.d.State.AppendLog(
				"cleanup: ephemeral-port-pressure syn_sent destroy held - cluster maintenance in progress")
			return
		}
		killed, err := netlinkx.DestroyStuckSynSent(rep,
			uint8(minRetrans), c.d.Cfg.Wave2.SynSentMaxKills)
		if err != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: ephemeral-port-pressure netns(pid=%d) syn_sent destroy failed: %v",
				rep, err))
			continue
		}
		if killed > 0 {
			c.d.State.AppendLog(fmt.Sprintf(
				"ACTION: ephemeral-port-pressure destroyed %d stuck SYN_SENT sockets in netns(pid=%d) (census=%d)",
				killed, rep, synSent))
			c.d.Actions.WithLabelValues(wdeps.CheckEphemeralPorts, "syn_sent_destroy").Inc()
		}
	}
}

// evictPortLeakers deletes the pod dominating the CLOSE_WAIT leak —
// gated on the evict knob, a conclusive pod LIST, the shared
// eviction rails, the maintenance hold and a per-pod confirm window
// (PortLeakWindowSec via Store.ConfirmMarker) plus the
// last-port-leak-evict cooldown. Returns false when /proc reads
// were inconclusive so callers can record "abort" and keep markers.
func (c *EphemeralPortsCheck) evictPortLeakers(ctx context.Context,
	e *wdeps.CycleEnv, closeWait, ceiling int, reps, pids []int) bool {
	// An inconclusive pod LIST must never reach the pruning tail: an
	// empty active set there would erase every leak-window first-seen
	// marker and restart ConfirmMarker's window on every API blip.
	if e == nil || !e.APIOK {
		c.d.State.AppendLog(
			"suspect: ephemeral-port-pressure leak evict skipped - pod LIST inconclusive")
		return true
	}
	activeMarkers := map[string]bool{}
	pruneOK := true
	defer func() {
		if !pruneOK {
			return
		}
		c.d.State.PruneMarkers("port-leak-", func(id string) bool {
			return activeMarkers["port-leak-"+id]
		})
	}()
	floor := max(minCloseWaitFloor, int(0.25*float64(ceiling)))
	if !c.d.Cfg.Wave2.PortEvictRunawayPod || closeWait < floor {
		return true
	}
	inodes, inodesOK := c.closeWaitInodes(reps)
	if !inodesOK {
		pruneOK = false
		return false
	}
	if len(inodes) == 0 {
		return true
	}
	byUID, podCWOK := c.podCloseWait(e, inodes, pids)
	if !podCWOK {
		pruneOK = false
		return false
	}
	if len(byUID) == 0 {
		return true
	}
	total := 0
	for _, n := range byUID {
		total += n
	}
	if total == 0 {
		return true
	}
	// Top pod by CLOSE_WAIT share — must clear PortLeakMinPct AND a
	// substantial CLOSE_WAIT floor so 1-10 sockets can never delete a healthy pod.
	var topUID string
	var topN int
	for uid, n := range byUID {
		if n > topN || (n == topN && uid < topUID) {
			topUID, topN = uid, n
		}
	}
	if topN < floor {
		return true
	}
	share := float64(topN) / float64(total)
	if share*100 < float64(c.d.Cfg.Wave2.PortLeakMinPct) {
		c.d.State.SuspectLog(wdeps.CheckEphemeralPorts+"-diffuse", fmt.Sprintf(
			"suspect: ephemeral-port-pressure no pod holds >=%d%% of %d leaking sockets - diffuse leak, no evict",
			c.d.Cfg.Wave2.PortLeakMinPct, total), time.Hour)
		return true
	}
	pod := e.PodByUID()[topUID]
	if pod == nil {
		return true // attributed uid has no live pod object
	}
	if !wdeps.CanEvictPod(pod, wdeps.EvictPolicy{
		RequireController: true,
		RejectMirror:      true,
		RejectPVC:         true,
	}) {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: ephemeral-port-pressure pod %s/%s uid=%s protected by eviction rails - skip",
			pod.Namespace, pod.Name, topUID))
		return true
	}
	// Mark active BEFORE confirming window so PruneMarkers keeps live leakers
	// and cleans resolved ones.
	marker := "port-leak-" + topUID
	activeMarkers[marker] = true
	// Two-phase window: the leak must persist PortLeakWindowSec —
	// ConfirmMarker stamps first-seen and confirms after minAge.
	window := time.Duration(c.d.Cfg.Wave2.PortLeakWindowSec) * time.Second
	if window <= 0 {
		window = 120 * time.Second
	}
	_, confirmed := c.d.State.ConfirmMarker(marker, window)
	if !confirmed {
		return true
	}
	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.AppendLog(
			"cleanup: ephemeral-port-pressure evict held - cluster maintenance in progress")
		return true
	}
	cooldown := time.Duration(c.d.Cfg.Wave2.PortLeakEvictCooldownMin) * time.Minute
	if !c.d.State.RateTrySpend("last-port-leak-evict", cooldown) {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: ephemeral-port-pressure victim %s/%s holds %d/%d CLOSE_WAIT - in evict cooldown, skip",
			pod.Namespace, pod.Name, topN, total))
		return true
	}
	// PodSocketLeakDetected — the plan's named event for the
	// confirmed leak verdict, emitted before the delete so the
	// postmortem survives even if the eviction itself fails.
	now := c.d.Cfg.Seams.Host.Clock.Now()
	_ = c.d.EmitCheckEvent(ctx, wdeps.CheckEvent{
		Name:      fmt.Sprintf("%s.pod-socket-leak.%x", pod.Name, now.UnixNano()),
		Namespace: pod.Namespace,
		Reason:    "PodSocketLeakDetected",
		Note: fmt.Sprintf(
			"node-host-agent: pod holds %d/%d CLOSE_WAIT sockets (%.0f%%) on %s past the %.0fs leak window — evicting",
			topN, total, share*100, c.d.Cfg.NodeName, window.Seconds()),
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  pod.Namespace,
			Name:       pod.Name,
			UID:        pod.UID,
		},
	})
	if err := c.d.EvictPodGraceful(ctx, pod); err != nil {
		if apierrors.IsTooManyRequests(err) {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: ephemeral-port-pressure evict %s/%s deferred by PodDisruptionBudget: %v",
				pod.Namespace, pod.Name, err))
		} else {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: ephemeral-port-pressure evict %s/%s failed: %v",
				pod.Namespace, pod.Name, err))
		}
		return true
	}
	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION %s: pod=%s/%s uid=%s close_wait=%d/%d (%.0f%%)",
		latchdefs.ActionPortLeakEvict, pod.Namespace, pod.Name,
		topUID, topN, total, share*100))
	c.d.Actions.WithLabelValues(wdeps.CheckEphemeralPorts, "pod_delete").Inc()
	return true
}
