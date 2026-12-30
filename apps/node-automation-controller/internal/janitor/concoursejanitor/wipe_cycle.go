// wipe_cycle.go — the per-pod wipe cycle of the concourse work-dir
// janitor: processPod's land → drain → delete → prune → waitReady
// chain, with drain's in-flight-build wait and maybePruneWorker's
// post-delete ATC prune window (split out of concourse_janitor.go —
// see its header for the module contract).
package concoursejanitor

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// processPod runs stats → maybe-wipe for one worker pod and reports
// whether the pod was replaced. Errors abort the run, exactly like
// `set -eu` + `exit 1` did.
func (j *concourseWorkdirJanitor) processPod(ctx context.Context, podName string, flyOK bool, log logr.Logger) (bool, error) {
	pod, err := j.getPod(ctx, podName)
	if err != nil {
		// bash: any `kubectl get pod` failure → skip + continue.
		if apierrors.IsNotFound(err) {
			log.Info("SKIP: pod not found", "pod", podName)
		} else {
			if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				metrics.IncError(cmp.Or(j.queue, "concourse-workdir-janitor"))
			}
			log.Info("SKIP: pod get failed", "pod", podName, "error", err)
		}
		return false, nil
	}

	// A pod created < readyTimeout ago that is still not Ready is
	// almost certainly inside init-rm from an earlier wipe (a full
	// rm -rf can take most of that window) — deleting it again just
	// restarts the wipe without freeing anything new, and it is not
	// serving builds anyway. Once the window passes the guard lifts so
	// a wedged-not-Ready pod can still be replaced (bash had no such
	// guard; an interrupted CronJob could thrash the same pod).
	//
	// The guard runs BEFORE readStats: the stats/summary node-proxy
	// read costs an apiserver→kubelet round trip per worker, and its
	// verdict is moot for a pod this guard skips anyway.
	if !flyOK {
		log.Info("SKIP: ATC unavailable — refusing undrained wipe", "pod", podName)
		return false, nil
	}

	if !kube.PodReadyCond(pod) && j.nowTime().Sub(pod.CreationTimestamp.Time) < j.cfg.readyTimeout {
		log.Info("SKIP: not Ready after creation — mid init-rm",
			"pod", podName,
			"createdAgo", j.nowTime().Sub(pod.CreationTimestamp.Time).Truncate(time.Minute),
			"readyTimeout", j.cfg.readyTimeout)
		return false, nil
	}

	// Minimum steady pod age guard (>= 2h) prevents thrashing recently
	// rebooted or recreated workers.
	if since, ok := kube.PodReadySince(pod); ok && j.nowTime().Sub(since) < cjWipeMinSteadyAge {
		log.Info("SKIP: pod below minimum steady age",
			"pod", podName,
			"readyFor", j.nowTime().Sub(since).Truncate(time.Minute),
			"minSteadyAge", cjWipeMinSteadyAge)
		return false, nil
	}

	// Per-pod wipe cooldown (>= 6h) prevents repeated wipes of the same
	// worker pod.
	if j.wipeCooldowns.CooledDown(podName, cjWipeCooldown, j.nowTime()) {
		log.Info("SKIP: pod inside wipe cooldown",
			"pod", podName,
			"cooldown", cjWipeCooldown)
		return false, nil
	}

	s := j.readStats(ctx, pod)

	maxWorkdirGiB := j.maxWorkdirGiB()
	log.Info("=== stats ===",
		"pod", podName, "node", strOr(s.node, "?"),
		"nodefsUsedGiB", intOr(s.usedGiB, s.nodefsOK),
		"nodefsCapGiB", intOr(s.capGiB, s.nodefsOK),
		"nodefsPct", intOr(s.pct, s.nodefsOK),
		"workdirGiB", intOr(s.workdirGiB, s.workdirOK),
		"workdirCapGiB", maxWorkdirGiB,
		"fromProm", s.fromProm)

	// Fail closed on unreadable or non-Prometheus stats: never wipe
	// based on missing counters or nodefs - imageFs - 32GiB estimates.
	// readStats already metered the failure once on the queue error
	// metric.
	if !s.nodefsOK || !s.workdirOK || !s.fromProm {
		log.Info("WARN: SKIP — unreadable or non-Prometheus stats (fail-closed, no wipe)",
			"pod", podName, "nodefsOK", s.nodefsOK,
			"workdirOK", s.workdirOK, "fromProm", s.fromProm)
		return false, nil
	}

	j.warnIfCombinedWorkdirHigh(ctx, podName, s, log)

	minNodefsPct := j.minNodefsPct()
	minReclaimableGiB := j.minReclaimableGiB()
	// Keep the cache when workdir <= cap AND either nodefs has headroom
	// (< minNodefsPct) OR Concourse reclaimable baggageclaim is too small
	// (< minReclaimableGiB) to justify wiping when non-Concourse PVCs drove
	// nodefs up.
	if s.workdirGiB <= maxWorkdirGiB &&
		(s.pct < minNodefsPct || s.workdirGiB < minReclaimableGiB) {
		// concourse-worker-stall — a steady-state worker can still be
		// dead: the TSA records it `stalled`, or Garden hit
		// max-containers / baggageclaim ran out of volume space. Such
		// a worker takes no builds while the cache looks perfectly
		// healthy — keep-cache would skip it forever. Recovery runs
		// the exact same drain → delete → prune → waitReady chain as
		// the over-cap path (fall through).
		if why := j.staleWorkerReason(ctx, pod, podName, flyOK, log); why != "" {
			log.Info("WIPE: worker unhealthy despite under-cap cache — replacing",
				"pod", podName, "why", why,
				"workdirGiB", s.workdirGiB, "nodefsPct", s.pct)
		} else {
			log.Info("SKIP: under caps — keep cache",
				"pod", podName, "workdirGiB", s.workdirGiB,
				"workdirCapGiB", maxWorkdirGiB,
				"nodefsPct", s.pct, "nodefsMinPct", minNodefsPct,
				"minReclaimableGiB", minReclaimableGiB)
			return false, nil
		}
	}

	// Evaluate maintenance/heal gate BEFORE j.drain (landWorker) so an
	// exhausted heal budget or active hold never lands a worker without
	// deleting/replacing its pod (BUG-10). Keep gateNow for budget refunds
	// since Budget.Refund matches the exact grant timestamp.
	gateNow := j.nowTime()
	proceed, unverifiable := heal.Gate(ctx, log, j.maintenance, j.cs, j.dyn, "concourse-worker/"+podName, gateNow)
	if unverifiable {
		return false, errors.New("maintenance/heal gate unverifiable — pod delete deferred")
	}
	if !proceed {
		return false, nil
	}

	drained := false
	targetWorker := podName
	if _, dry := heal.DryRunReason(ctx, pod); !dry {
		var drainedOK bool
		targetWorker, drainedOK = j.drain(ctx, podName, log)
		if !drainedOK {
			heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "concourse-wipe-cycle", gateNow)
			log.Info("SKIP: drain/active_tasks==0 not confirmed — aborting delete",
				"pod", podName, "worker", targetWorker)
			return false, nil
		}
		drained = true
	}

	// Re-verify maintenance mutex and Ready sibling capacity after a
	// potentially 30-minute drain window before deleting the worker (H22),
	// refunding the budget grant if aborted before deletion.
	if drained {
		held, why, merr := j.maintenanceActive(ctx)
		if merr != nil {
			heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "concourse-wipe-cycle", gateNow)
			return false, merr
		}
		if held {
			heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "concourse-wipe-cycle", gateNow)
			log.Info("DEFER: cluster maintenance started during drain — pod delete skipped",
				"pod", podName, "why", why)
			return false, nil
		}
		pods, lerr := j.listWorkerPods(ctx)
		if lerr != nil {
			heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "concourse-wipe-cycle", gateNow)
			return false, lerr
		}
		atcStates, aerr := j.listATCWorkerStates(ctx, flyOK, log)
		if aerr != nil {
			heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "concourse-wipe-cycle", gateNow)
			return false, aerr
		}
		if readyWorkerSiblings(pods, podName, atcStates) == 0 {
			heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "concourse-wipe-cycle", gateNow)
			log.Info("SKIP: no other Ready worker after drain — aborting delete",
				"pod", podName)
			return false, nil
		}
	}

	// Refresh now after drain (which can block up to 30m) so post-drain
	// mutation timestamps / dry-run events never carry a stale pre-drain time.
	now := j.nowTime()

	// Re-fetch right before delete: the pod snapshot from the top of
	// processPod is stale after prune+stats+drain (up to ~35m) — bash
	// captured old_uid at this exact point too. A pod that vanished
	// mid-drain is a run error, same as bash set -e.
	fresh, err := j.getPod(ctx, podName)
	if err != nil {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "concourse-wipe-cycle", gateNow)
		return false, fmt.Errorf("re-get pod %s before delete: %w", podName, err)
	}
	if pod.UID != "" && fresh.UID != pod.UID {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "concourse-wipe-cycle", gateNow)
		log.Info("SKIP: pod UID changed during drain — replacement pod kept",
			"pod", podName, "oldUID", pod.UID, "freshUID", fresh.UID)
		return false, nil
	}
	oldUID := fresh.UID
	log.Info("=== delete — init-rm will wipe work-dir ===", "pod", podName, "worker", targetWorker)
	deleted, err := j.deletePodBudget(ctx, fresh, true, gateNow, now)
	if err != nil {
		return false, err
	}
	if !deleted {
		return false, nil
	}
	j.wipeCooldowns.Stamp(podName, j.nowTime())

	// Prune while the NEW pod is still inside init-rm — before the
	// worker container re-registers state=running (a running worker
	// cannot be pruned; its ghost volumes would linger in the DB).
	j.maybePruneWorker(ctx, strOr(targetWorker, podName), log)

	if err := j.waitNewPod(ctx, podName, oldUID); err != nil {
		return false, err
	}
	log.Info("=== new pod created — waiting Ready ===", "pod", podName)
	if err := j.waitReady(ctx, podName); err != nil {
		return false, err
	}

	// Post-wipe: log observational stats only (no pod annotation patch).
	if np, err := j.getPod(ctx, podName); err != nil {
		log.Info("WARN: re-read pod after wipe failed", "pod", podName, "error", err)
	} else {
		s2 := j.readStatsMetered(ctx, np, false) // post-wipe re-read feeds no decision — never metered
		log.Info("=== after wipe ===",
			"pod", podName,
			"nodefsUsedGiB", intOr(s2.usedGiB, s2.nodefsOK),
			"nodefsCapGiB", intOr(s2.capGiB, s2.nodefsOK),
			"nodefsPct", intOr(s2.pct, s2.nodefsOK),
			"workdirGiB", intOr(s2.workdirGiB, s2.workdirOK))
	}
	return true, nil
}

func (j *concourseWorkdirJanitor) warnIfCombinedWorkdirHigh(ctx context.Context, podName string, s cjStats, log logr.Logger) {
	if j.prom == nil || s.node == "" || !s.workdirOK || !s.fromProm {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, j.cfg.reqTimeout)
	defer cancel()
	scBytes, ok, err := j.prom.SharedCacheBytes(pctx, s.node)
	if err != nil {
		log.V(1).Info("concourse shared_cache Prometheus query failed — skipping combined workdir warning",
			"pod", podName, "node", s.node, "error", err)
		return
	}
	if !ok || scBytes < 0 {
		return
	}
	bcBytes := s.bcBytes
	warnGiB := j.combinedWarnGiB()
	if scBytes+bcBytes > warnGiB*gib {
		log.Info(fmt.Sprintf("WARN: total concourse workdir (shared+baggageclaim) exceeds %dGiB", warnGiB),
			"pod", podName,
			"node", s.node,
			"sharedCacheGiB", scBytes/gib,
			"baggageclaimGiB", bcBytes/gib,
			"totalGiB", (scBytes+bcBytes)/gib,
			"warnThresholdGiB", warnGiB)
	}
}

// drain lands the matching ATC worker (exact or UID-suffixed) and waits
// until it is either deregistered OR in state "landed"/"retired" with
// active_tasks == 0. Fails closed: on land failure, ATC error, or drain
// timeout it returns ok=false so processPod never deletes an undrained
// worker with active tasks.
func (j *concourseWorkdirJanitor) drain(ctx context.Context, podName string, log logr.Logger) (string, bool) {
	queue := cmp.Or(j.queue, "concourse-workdir-janitor")
	workers, err := j.atc.workers(ctx)
	if err != nil {
		metrics.IncError(queue)
		log.Error(err, "ATC workers list failed before land — aborting delete", "pod", podName)
		return "", false
	}
	target, found := matchATCWorkerRef(workers, podName)
	if !found {
		// Not registered at ATC (e.g. wedged pod before TSA registration).
		log.Info("=== worker not registered at ATC — no drain needed ===", "pod", podName)
		return "", true
	}
	targetName := target.Name
	log.Info("=== land-worker ===", "pod", podName, "worker", targetName)
	if target.State != "landed" && target.State != "retired" {
		if err := j.atc.landWorker(ctx, targetName); err != nil {
			metrics.IncError(queue)
			log.Info("WARN: land-worker failed — aborting delete (fail-closed)",
				"pod", podName, "worker", targetName, "error", err)
			return targetName, false
		}
	}
	dctx, cancel := context.WithTimeout(ctx, j.cfg.drainTimeout)
	defer cancel()
	err = wait.PollUntilContextCancel(dctx, j.cfg.slowPoll, true,
		func(ctx context.Context) (bool, error) {
			ws, werr := j.atc.workers(ctx)
			if werr != nil {
				log.V(1).Info("ATC workers poll failed during drain — keep polling",
					"pod", podName, "worker", targetName, "error", werr)
				return false, nil // transient — keep polling inside drainTimeout
			}
			w, ok := matchATCWorkerRef(ws, targetName)
			if !ok {
				return true, nil // worker deregistered cleanly
			}
			return (w.State == "landed" || w.State == "retired") && w.ActiveTasks == 0, nil
		})
	if err != nil {
		log.Info("WARN: drain/active_tasks==0 exceeded bound — aborting delete (fail-closed)",
			"pod", podName, "worker", targetName, "bound", j.cfg.drainTimeout)
		return targetName, false
	}
	log.Info("=== drained ===", "pod", podName, "worker", targetName)
	return targetName, true
}

// maybePruneWorker issues prune-worker while the ATC still records a
// non-running state — inside the window between the old pod's
// termination and the new worker's re-registration. Supports exact or
// UID-suffixed worker names and prunes the exact matched ATC worker name.
func (j *concourseWorkdirJanitor) maybePruneWorker(ctx context.Context, targetName string, log logr.Logger) {
	pctx, cancel := context.WithTimeout(ctx, j.cfg.pruneStateWait)
	defer cancel()
	var matched workerRef
	var found bool
	var lastErr error
	_ = wait.PollUntilContextCancel(pctx, j.cfg.fastPoll, true,
		func(ctx context.Context) (bool, error) {
			ws, err := j.atc.workers(ctx)
			if err != nil {
				lastErr = err
				log.V(1).Info("worker state poll failed — keep polling",
					"worker", targetName, "error", err)
				return false, nil // transient — keep polling inside the bound
			}
			lastErr = nil
			matched, found = matchATCWorkerRef(ws, targetName)
			if !found {
				return true, nil
			}
			return matched.State != "running", nil
		})
	if lastErr != nil {
		log.Info("WARN: worker state unreadable — no prune",
			"worker", targetName, "error", lastErr)
		return
	}
	if !found {
		log.Info("=== worker state — no prune needed ===",
			"worker", targetName, "workerState", "gone")
		return
	}
	switch matched.State {
	// "landing" too: a drain that timed out mid-land still leaves a
	// ghost worker record (and its claimed volumes) at the ATC — the
	// worker already stopped picking up builds, so pruning is safe.
	case "stalled", "landing", "landed", "retired", "retiring":
		log.Info("=== worker prune before new pod Ready ===",
			"worker", matched.Name, "workerState", matched.State)
		if err := j.atc.pruneWorker(ctx, matched.Name); err != nil {
			log.Info("WARN: prune-worker failed", "worker", matched.Name, "error", err)
		}
	default:
		log.Info("=== worker state — no prune needed ===",
			"worker", matched.Name, "workerState", strOr(matched.State, "gone"))
	}
}
