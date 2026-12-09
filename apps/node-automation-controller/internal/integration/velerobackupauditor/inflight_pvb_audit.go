// inflight_pvb_audit.go — velero-inflight-audit of velero-backup-auditor: the
// in-flight transfer audit. Backups and PodVolumeBackups held
// InProgress|Deleting past veleroStuckMaxAge have lost the thread —
// Backups are mark-only (a delete can abort a real backup); a PVB
// whose node-agent pod provably lost its Kopia thread is deleted and
// the agent bounced so the next backup is not blocked behind it.
package velerobackupauditor

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// ---------------------------------------------------------------------------
// velero-inflight-audit — in-flight Backup / PodVolumeBackup wedge audit
// ---------------------------------------------------------------------------

// auditInFlightTransfers is the velero-inflight-audit sweep: every Backup and
// PodVolumeBackup held InProgress or Deleting past veleroStuckMaxAge
// (6h) has lost the thread — the velero server or node-agent that
// owned it is gone. Backups are mark-only (deleting a Backup CR can
// abort a genuinely-running backup); PodVolumeBackups get the
// stronger treatment the plan calls for: when the owning node-agent
// provably lost its Kopia thread (pod gone, recreated after the PVB
// started, not Running, or a container restarted mid-backup), the
// wedged PVB is deleted AND its node-agent pod bounced so the next
// scheduled backup is not blocked behind it.
func (a *veleroBackupAuditor) auditInFlightTransfers(ctx context.Context,
	stuckBackups []*unstructured.Unstructured) error {
	a.seenStuckBackup.Begin() // drop any aborted sweep's leftover emissions
	log := logf.FromContext(ctx)
	now := a.now.Now()

	// --- Backups: mark-only gauge over the in-flight subset the
	// sweep's single streaming Backup read already collected ---
	for _, b := range stuckBackups {
		phase, _ := k8smeta.NestedString(b.Object, "status", "phase")
		if veleroStuckPhases[phase] != "stuck" {
			continue
		}
		since := inFlightSince(b)
		if since.IsZero() || now.Sub(since) <= veleroStuckMaxAge {
			continue
		}
		k := pausedKey{b.GetNamespace(), b.GetName()}
		a.seenStuckBackup.Set(metrics.VeleroBackupStuck, 1, k, k.namespace, k.schedule)
		log.Info("velero backup wedged in-flight >6h",
			"backup", k.namespace+"/"+k.schedule, "phase", phase)
	}
	a.seenStuckBackup.Prune(metrics.VeleroBackupStuck.DeleteLabelValues)

	// --- PodVolumeBackups + PodVolumeRestores: mark + conditional
	// cleanup (velero-restore-wedge-audit added the restore side — same lost-thread
	// signature, same node-agent bounce) ---
	agentCache := &veleroAgentPodCache{}
	if err := a.auditWedgedTransferKind(ctx, veleroPVBGVR, "pvb",
		metrics.VeleroPodVolumeBackupWedged, &a.seenWedgedPVB, agentCache); err != nil {
		return err
	}
	if err := a.auditWedgedTransferKind(ctx, veleroPVRGVR, "pvr",
		metrics.VeleroPodVolumeRestoreWedged, &a.seenWedgedPVR, agentCache); err != nil {
		return err
	}
	// Cooldown hygiene once per cycle: a stamp past the window can
	// never cool again, so expired entries are dead weight in an
	// otherwise append-only ledger. pvbHealed is shared across both
	// kinds — the cooldown key is the node-agent's node either way.
	a.pvbHealed.Prune(func(_ string, last time.Time) bool {
		return now.Sub(last) < veleroPVBCleanupCooldown
	})
	return nil
}

// auditWedgedTransferKind is the per-GVR body of the
// velero-inflight-audit wedge sweep shared by PodVolumeBackup and
// PodVolumeRestore (velero-restore-wedge-audit): every object held InProgress|Deleting
// past veleroStuckMaxAge (6h) has lost its node-agent thread —
// Backups are mark-only, but a wedged volume transfer whose agent
// provably died gets deleted AND its node-agent pod bounced so the
// next backup/restore is not blocked behind it. CRD absence prunes
// the kind's series and stops quietly.
func (a *veleroBackupAuditor) auditWedgedTransferKind(ctx context.Context,
	gvr schema.GroupVersionResource, kind string,
	gauge *prometheus.GaugeVec, seen *state.GaugeLedger[pausedKey],
	agentCache *veleroAgentPodCache) error {

	seen.Begin() // drop any aborted sweep's leftover emissions
	log := logf.FromContext(ctx)
	now := a.now.Now()

	cleaned := 0
	// Visit each page in the callback — only the per-object signals
	// (series emissions, cleanup counter, cooldown stamps) survive
	// the page; the object bodies die with it.
	err := a.veleroListEach(ctx, gvr, func() { seen.Begin() }, func(page []unstructured.Unstructured) error {
		for i := range page {
			obj := &page[i]
			phase, _ := k8smeta.NestedString(obj.Object, "status", "phase")
			if phase != "InProgress" && phase != "Deleting" {
				continue
			}
			since := inFlightSince(obj)
			if since.IsZero() || now.Sub(since) <= veleroStuckMaxAge {
				continue
			}
			ns, name := obj.GetNamespace(), obj.GetName()
			k := pausedKey{ns, name}
			seen.Set(gauge, 1, k, ns, name)
			log.Info("velero transfer object wedged in-flight >6h",
				"kind", kind, "object", ns+"/"+name, "phase", phase)

			// Only an InProgress object is a cleanup candidate — a
			// Deleting one is already on its way out.
			if phase != "InProgress" || cleaned >= veleroPVBCleanupMaxPerRun {
				continue
			}
			// A PVB the controller has not assigned a node yet owns no
			// node-agent to bounce — skipping beats keying the cooldown
			// (and the heal) on the bogus "node-agent/" target.
			if pvbNode(obj) == "" {
				continue
			}
			// The cleanup cooldown is keyed on the NODE, not the object:
			// the destructive half is the node-agent pod bounce, and
			// several wedged transfers can share one agent — per-object
			// keys would bounce the same pod once per wedged transfer.
			coolKey := "node-agent/" + pvbNode(obj)
			if a.pvbHealed.CooledDown(coolKey, veleroPVBCleanupCooldown, now) {
				continue
			}
			acted, bounced := a.cleanWedgedTransferCached(ctx, gvr, obj, since, now, kind, agentCache)
			if acted {
				cleaned++
				// The cooldown exists to rate-limit the node-agent pod
				// BOUNCE — stamp it only when a bounce actually landed.
				// A cleanup that deleted the wedged object but found the
				// agent already a fresh incarnation must not park the
				// node's cooldown: the next wedged transfer on it still
				// needs its agent evaluated.
				if bounced {
					a.pvbHealed.Stamp(coolKey, now)
				}
			}
		}
		return nil
	})
	if kube.IsCRDAbsent(err) {
		// CRD absent — clear any stale wedge series and stop.
		seen.Prune(gauge.DeleteLabelValues)
		return nil
	}
	if err != nil {
		return fmt.Errorf("list velero %s: %w", gvr.Resource, err)
	}
	seen.Prune(gauge.DeleteLabelValues)
	return nil
}

// ---------------------------------------------------------------------------
// cnpg-backup-audit — velero.io/v2alpha1 DataUpload / DataDownload wedge audit
// ---------------------------------------------------------------------------

// dataMovementStuckPhases are the in-flight phases of the velero
// data-mover CRDs — a DataUpload/DataDownload held in any of these
// past veleroStuckMaxAge has lost its node-agent thread, same wedge
// shape as a PodVolumeBackup (cnpg-backup-audit).
var dataMovementStuckPhases = map[string]bool{
	"InProgress": true,
	"Accepted":   true,
	"Prepared":   true,
	"Canceling":  true,
}

// auditDataMovement scans DataUpload and DataDownload objects for
// wedged in-flight phases, marking
// metrics.VeleroDataMovementWedged{namespace,name,kind} and pruning
// the series the moment the object resolves or is deleted. CRD absence
// (clusters without the data-mover CRDs installed) is a quiet no-op,
// same contract as the rest of the module.
func (a *veleroBackupAuditor) auditDataMovement(ctx context.Context) error {
	a.seenDataMovement.Begin() // drop any aborted sweep's leftover emissions
	log := logf.FromContext(ctx)
	now := a.now.Now()

	for _, gvr := range []schema.GroupVersionResource{
		k8smeta.GVRVeleroDataUpload, k8smeta.GVRVeleroDataDownload,
	} {
		kind := gvr.Resource
		err := a.veleroListEach(ctx, gvr, nil, func(page []unstructured.Unstructured) error {
			for i := range page {
				u := &page[i]
				phase, _ := k8smeta.NestedString(u.Object, "status", "phase")
				if !dataMovementStuckPhases[phase] {
					continue
				}
				since := inFlightSince(u)
				if since.IsZero() || now.Sub(since) <= veleroStuckMaxAge {
					continue
				}
				k := kind + "/" + u.GetNamespace() + "/" + u.GetName()
				a.seenDataMovement.Set(metrics.VeleroDataMovementWedged, 1, k,
					u.GetNamespace(), u.GetName(), kind)
				log.Info("velero data movement object wedged in-flight >6h",
					"kind", kind, "object", u.GetNamespace()+"/"+u.GetName(),
					"phase", phase)
			}
			return nil
		})
		if kube.IsCRDAbsent(err) {
			continue // CRD absent — nothing to scan, stale series still prune below
		}
		if err != nil {
			// List failed — return WITHOUT pruning: the last-emitted
			// wedge series must stay up (a transient API flap is not
			// evidence the objects resolved), and the next successful
			// sweep re-asserts or prunes them itself.
			return fmt.Errorf("list velero %s: %w", kind, err)
		}
	}
	a.seenDataMovement.Prune(metrics.VeleroDataMovementWedged.DeleteLabelValues)
	return nil
}

// pvbNode resolves the node the PVB's Kopia transfer runs on —
// spec.node (the snapshot's node) first, status.node as the
// older-velero fallback so pre-upgrade PVBs still resolve.
func pvbNode(pvb *unstructured.Unstructured) string {
	node, ok := k8smeta.NestedString(pvb.Object, "spec", "node")
	if !ok || node == "" {
		node, _ = k8smeta.NestedString(pvb.Object, "status", "node")
	}
	return node
}

// inFlightSince is the wedge-age clock for an in-flight velero
// object: status.startTimestamp (or status.startedAt) when parseable,
// else creationTimestamp — the same convention flagBadBackup uses.
func inFlightSince(u *unstructured.Unstructured) time.Time {
	return k8smeta.NestedStatusTimeOrCreated(u, "startTimestamp", "startedAt")
}

// cleanWedgedTransfer decides whether the transfer object's
// node-agent provably lost its Kopia thread and, if so, deletes the
// object and bounces the agent pod. kind is "pvb" or "pvr" — it only
// feeds log fields and the cleaned-counter action label. The delete
// phase is destructive on TWO counts — a CR object and a LIVE pod —
// so it gates on heal.AllowedV (cooldown + maintenance mutex, fail
// closed on unverifiable) before any write.
//
// Returns (acted, bounced): acted=true when any mutation landed
// (object delete or pod bounce — the caller's per-run cap counts
// it); bounced=true ONLY when the node-agent pod delete was
// delivered — the caller stamps the node-keyed cooldown on that
// alone, since the cooldown exists to rate-limit pod bounces, not
// object GC.
func (a *veleroBackupAuditor) cleanWedgedTransfer(ctx context.Context,
	gvr schema.GroupVersionResource, obj *unstructured.Unstructured,
	objStart, now time.Time, kind string) (bool, bool) {
	return a.cleanWedgedTransferCached(ctx, gvr, obj, objStart, now, kind, nil)
}

func (a *veleroBackupAuditor) cleanWedgedTransferCached(ctx context.Context,
	gvr schema.GroupVersionResource, obj *unstructured.Unstructured,
	objStart, now time.Time, kind string, agentCache *veleroAgentPodCache) (bool, bool) {
	log := logf.FromContext(ctx)
	agent, err := a.pvbAgentPod(ctx, obj, agentCache)
	if err != nil {
		log.Error(err, "transfer agent pod lookup failed — cleanup skipped",
			"kind", kind, "object", obj.GetNamespace()+"/"+obj.GetName())
		metrics.IncError(a.queue)
		return false, false
	}
	if !pvbAgentWedged(objStart, agent) {
		return false, false // agent still owns the thread — not provably wedged
	}
	ns, name := obj.GetNamespace(), obj.GetName()
	// The whole delete phase (PVB object + node-agent pod bounce)
	// defers while deliberate maintenance covers THAT node — a
	// cordon or k0s upgrade already removes agent pods, a drain
	// scoped to a different node does not, and an unverifiable
	// scope fails closed with the error surfaced on the queue. The
	// cooldown key is the node-agent's node — the same key the
	// caller stamped under.
	nodeKey := "node-agent/" + pvbNode(obj)
	proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{Scope: heal.ScopeNode, NodeName: pvbNode(obj), Verdict: a.verdict, CS: a.cs, Dyn: a.dyn, Heals: &a.pvbHealed, Key: nodeKey, Cooldown: veleroPVBCleanupCooldown, Now: now})
	switch {
	case unverifiable:
		metrics.IncError(a.queue)
		return false, false
	case !proceed:
		return false, false
	}
	live, delOpts, ok := a.reverifyDeleteTarget(ctx, gvr, obj, "InProgress", kind, now)
	if !ok {
		return false, false
	}
	executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
		CS:            a.cs,
		Obj:           live,
		Action:        "delete-wedged-velero-transfer",
		Now:           now,
		BudgetGranted: true,
	}, func(ctx context.Context) error {
		return a.dyn.Resource(gvr).Namespace(ns).Delete(ctx, name, delOpts)
	})
	switch {
	case err == nil && !executed:
		return false, false
	case apierrors.IsNotFound(err) || apierrors.IsConflict(err):
		// Already deleted or modified concurrently (ResourceVersion/UID
		// precondition mismatch) — heal.DeleteObject already refunded the
		// budget grant, so defer cleanly without metering an error or bouncing
		// node-agent unbudgeted.
		return false, false
	case err != nil:
		log.Error(err, "wedged transfer delete failed",
			"kind", kind, "object", ns+"/"+name)
		metrics.IncError(a.queue)
		return false, false
	default:
		metrics.VeleroWedgedObjectsCleanedTotal.
			WithLabelValues(ns, kind+"_deleted").Inc()
		log.Info("ACTION: deleted wedged velero transfer object",
			"kind", kind, "object", ns+"/"+name,
			"agentPod", agentPodName(agent))
	}

	// Bounce the node-agent pod ONLY when it is not already a fresh
	// incarnation. pvbAgentWedged proves the wedge through evidence
	// that POST-DATES the transfer start — the pod's StartTime or a
	// container StartedAt/LastTerminationState after objStart — so a
	// Running agent reaching here already restarted past the wedge:
	// its Kopia thread is dead AND its process is clean, making the
	// bounce pure harm. With several wedged transfers sharing one
	// node, each cooldown-spaced cycle would otherwise kill the same
	// healthy agent pod (interrupting NEW backups) once per leftover
	// PVB. A non-Running agent still gets bounced — the delete makes
	// the DaemonSet recreate a working pod now rather than after its
	// restart backoff; a missing agent needs no bounce (already gone).
	// A FAILED bounce reports not-healed and skips the cooldown
	// stamp: the wedged transfer object itself is already gone, so
	// the skip leaves only the agent restart undelivered — visible in
	// the error log and the IncError, but there is nothing left to
	// re-drive the retry against (the census will not list the
	// deleted PVB/PVR again).
	//
	// The not-Ready half of the bounce is AGE-GATED: a Running pod
	// that never reached Ready AND predates the transfer start was
	// unready through the whole wedge window — its thread is dead
	// and only a recreate fixes it. A pod created AFTER objStart is
	// a fresh replacement still inside init — bouncing it would
	// restart a healthy startup, so it keeps its Phase==Running
	// exemption.
	predatesTransfer := agent != nil &&
		agent.CreationTimestamp.Time.Before(objStart)
	podBounced := false
	if agent != nil && (agent.Status.Phase != corev1.PodRunning ||
		(!kube.PodReadyCond(agent) && predatesTransfer)) {
		// heal.DeletePod carries the shared actuation contract the
		// raw delete skipped: the sweep overlay's L1-yield +
		// quorum-reservation preflight, the UID tombstone, and the
		// delivered-only cooldown stamp under the same node key.
		bounced, derr := heal.DeletePod(ctx, a.cs, &a.pvbHealed,
			nodeKey, agent, now)
		if derr != nil && !apierrors.IsNotFound(derr) {
			log.Error(derr, "node-agent bounce failed",
				"pod", agent.Namespace+"/"+agent.Name)
			metrics.IncError(a.queue)
			return true, false
		} else if bounced {
			a.census.MarkPodDeleted(agent.UID)
			podBounced = true
			metrics.VeleroWedgedObjectsCleanedTotal.
				WithLabelValues(ns, "pod_restarted").Inc()
			log.Info("ACTION: bounced node-agent pod",
				"pod", agent.Namespace+"/"+agent.Name)
		}
	}
	return true, podBounced
}

// pvbAgentPod resolves the node-agent pod that owns the PVB's Kopia
// thread. PodVolumeBackups are created in the WORKLOAD pod's
// namespace, but the velero node-agent DaemonSet runs in velero's
// install namespace (VELERO_NAMESPACE, default "velero") — the
// lookup lands THERE, never in the PVB's namespace (a PVB namespace
// never hosts the agent, so that list always came back empty and
// every absence was misread as a wedge). PodVolumeBackupSpec carries
// spec.pod (the WORKLOAD pod — not the agent); status has no
// pod/node fields. The DaemonSet runs one pod per node, so
// spec.node identifies it. An error return means the lookup itself
// failed (namespace absent / API down) — the caller skips the
// cleanup, it is never wedge evidence. nil,nil means "no agent pod
// found" which IS wedge evidence.
type veleroAgentPodCache struct {
	loaded bool
	pods   []corev1.Pod
	err    error
}

func (a *veleroBackupAuditor) pvbAgentPod(ctx context.Context,
	pvb *unstructured.Unstructured, cache *veleroAgentPodCache) (*corev1.Pod, error) {
	node := pvbNode(pvb)
	if node == "" {
		return nil, nil
	}
	var (
		pods []corev1.Pod
		err  error
	)
	if cache != nil {
		if !cache.loaded {
			if warmPods, warm := a.census.WarmPods(); warm {
				veleroNS := a.veleroInstallNS()
				for i := range warmPods {
					if warmPods[i].Namespace == veleroNS {
						cache.pods = append(cache.pods, warmPods[i])
					}
				}
			} else {
				cache.pods, cache.err = kube.ListAll(ctx, metav1.ListOptions{
					Limit:           kube.DefaultListPageSize,
					ResourceVersion: "0",
				}, kube.Pods(a.cs, a.veleroInstallNS()))
			}
			cache.loaded = true
		}
		pods, err = cache.pods, cache.err
	} else if warmPods, warm := a.census.WarmPods(); warm {
		veleroNS := a.veleroInstallNS()
		for i := range warmPods {
			if warmPods[i].Namespace == veleroNS {
				pods = append(pods, warmPods[i])
			}
		}
	} else {
		pods, err = kube.ListAll(ctx, metav1.ListOptions{
			FieldSelector: "spec.nodeName=" + node,
			Limit:         kube.DefaultListPageSize,
		}, kube.Pods(a.cs, a.veleroInstallNS()))
	}
	if err != nil {
		return nil, err
	}
	// Only an actual node-agent pod counts — the DaemonSet names
	// them "node-agent-*" and stamps its pod template with the
	// name=node-agent label (its own selector). The spec.nodeName
	// check runs in code too (fake clientsets ignore field
	// selectors), and there is NO fallback to "any pod on the
	// node": velero's namespace also hosts the velero server
	// Deployment, and the old pods[0] fallback could hand that
	// server pod to cleanWedgedTransfer's bounce — deleting it
	// would abort every backup in flight.
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName != node {
			continue
		}
		if p.DeletionTimestamp != nil ||
			p.Status.Phase == corev1.PodFailed ||
			p.Status.Phase == corev1.PodSucceeded {
			continue
		}
		if p.Labels["name"] == "node-agent" ||
			strings.Contains(p.Name, "node-agent") {
			return p, nil
		}
	}
	return nil, nil
}

// pvbAgentWedged reports whether the agent pod provably lost its
// Kopia thread: the pod is gone, not Running, was (re)created after
// the PVB started, a container restarted/terminated after the PVB
// started, or the pod never reached Ready — in every case the
// in-process kopia backup is dead while the PVB object still claims
// InProgress. Phase==Running alone is NOT proof the thread lives:
// the node-agent's readiness gate covers the kopia serve path, so a
// pod that stayed Running+NotReady through the whole >6h window
// never owned a working thread (pod-health-audit).
func pvbAgentWedged(pvbStart time.Time, pod *corev1.Pod) bool {
	if pod == nil {
		return true // agent gone — nothing owns the thread
	}
	if pod.Status.Phase != corev1.PodRunning || !kube.PodReadyCond(pod) {
		return true
	}
	if pod.Status.StartTime != nil && pod.Status.StartTime.After(pvbStart) {
		return true
	}
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.State.Running != nil && cs.State.Running.StartedAt.After(pvbStart) {
			return true
		}
		if cs.LastTerminationState.Terminated != nil &&
			cs.LastTerminationState.Terminated.FinishedAt.After(pvbStart) {
			return true
		}
	}
	return false
}

func agentPodName(p *corev1.Pod) string {
	if p == nil {
		return "<none>"
	}
	return p.Namespace + "/" + p.Name
}
