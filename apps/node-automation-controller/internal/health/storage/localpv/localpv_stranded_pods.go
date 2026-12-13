// localpv_stranded_pods.go — the localpv-stranded-pods check
// (localpv-stranded-pods): Pending pods whose bound local PV is nodeAffinity-pinned
// to a dead node get the stranded gauge (and, for disposable
// volumes, a PVC+pod rescue); Pending openebs-hostpath claims with
// Ready workers bounce the localpv provisioner.
package localpv

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

// localPVStrandedCheck is the localpv-stranded-pods local-PV dead-node diagnostic,
// ephemeral-PVC rescue and provisioner watchdog.
type localPVStrandedCheck struct {
	deps *probefw.Deps

	// localpv-stranded-pods watchdog state (serial sweep — unguarded):
	//   - pvcStalledEmitted: "ns/pvc/storageclass" gauge tuples held
	//     at 1 — same lifecycle as the primary ManagedCheck ledger.
	//   - strandedStatefulEmitted: stateful-split-brain ledger for
	//     stranded-stateful-pod tuples — pruned via DeleteLabelValues.
	//   - localPVHealed: "ns/pvc" → last ephemeral-PVC heal — the
	//     30m cooldown (in-RAM: the PVC is deleted, nothing durable
	//     can carry the stamp).
	//   - pvcProvHealed: provisioner → last provisioner pod delete —
	//     the in-RAM half of the 1h cooldown (the
	//     passiontech.dev/last-localpv-provisioner-heal stamp on the
	//     provisioner Deployment is the durable half).
	pvcStalledEmitted       state.GaugeLedger[string]
	strandedStatefulEmitted state.GaugeLedger[string]
	localPVHealed           state.CooldownSet
	pvcProvHealed           state.CooldownSet
	stsHOLEscalated         state.CooldownSet
	stsHOLEventCooldown     state.CooldownSet
	ephemeralHealSeries     map[string][3]string
}

// NewLocalPVStrandedCheck builds the localpv-stranded-pods check backed by
// probefw.NewManagedCheck.
func NewLocalPVStrandedCheck(d *probefw.Deps) probefw.Check {
	c := &localPVStrandedCheck{deps: d}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameLocalPVStranded,
		Gauge:     localPVStrandedPodsGauge,
		WhyPrefix: "localpv-stranded/stalled volumes: ",
		Run:       c.run,
	})
}

// ---------------------------------------------------------------------------
// localpv-stranded-pods (localpv-stranded-pods) — local-PV dead-node diagnostics +
// ephemeral-PVC rescue + provisioner watchdog.
// ---------------------------------------------------------------------------

// localpv-stranded-pods — localpv-stranded-pods knobs.
const (
	// CheckNameLocalPVStranded is the check's kuberhealthy_check
	// label value — agent-added; not a ported HealthCheck but reports under
	// its own check name so the generic FAIL alerting path covers
	// it.
	CheckNameLocalPVStranded = "localpv-stranded-pods"
	// localPVStrandedMinAge: a Pending pod must be this old before
	// its bound PV's node gets audited — younger pods may still be
	// pulling images or waiting on the scheduler, not stranded.
	localPVStrandedMinAge = 5 * time.Minute
	// localPVEphemeralHealMinAge: a stranded ephemeral pod must
	// persist this long before the PVC+pod delete fires — longer
	// than the gauge window so a flap cannot reap a volume.
	localPVEphemeralHealMinAge   = 10 * time.Minute
	localPVEphemeralHealCooldown = 30 * time.Minute
	// localPVEphemeralAnno opts any workload into the disposable-
	// volume heal — set on the pod or its PVC.
	localPVEphemeralAnno = kube.AnnoEphemeralLocalPV
	// concourseWorkerNS/PodPrefix name the workload whose local
	// workdir is disposable by design — losing it on a dead node is
	// the exact rescue the concourse janitor already performs while
	// the node lives.
	concourseWorkerNS        = "concourse"
	concourseWorkerPodPrefix = "concourse-worker"
	// pvcStalledMinAge is the pending window for the provisioner
	// watchdog: a PVC pending this long on the hostpath class while
	// Ready workers exist means the provisioner wedged.
	pvcStalledMinAge           = 15 * time.Minute
	pvcProvisionerHealCooldown = time.Hour
	// pvcProvHealAnno persists the last provisioner heal moment on
	// the provisioner Deployment — the restart-proof half of the 1h
	// cooldown.
	pvcProvHealAnno          = kube.AnnoLastLocalPVProvisionerHeal
	openebsHostpathSC        = "openebs-hostpath"
	openebsProvisionerNS     = "openebs"
	openebsProvisionerPrefix = "openebs-localpv-provisioner"
	openebsProvisionerName   = "openebs-localpv-provisioner"
	// Stranded-reason gauge label values.
	strandedReasonMissingNode  = "missing_node"
	strandedReasonOutOfService = "out_of_service"
	strandedReasonNotReady     = "not_ready"
	strandedReasonCordoned     = "cordoned"

	stsHOLEscalateCooldown = 30 * time.Minute
	stsHOLEventReason      = "OrderedReadySTSHOLBlocked"
	stsHOLGuardrailReason  = "ordered_ready_sts_hol_blocked"
)

var (
	// localpv-stranded-pods — the stranded-pod signal: 1 while the Pod pends on a
	// local PV node-affinity-pinned to an unavailable node. reason is
	// missing_node | out_of_service | not_ready | cordoned.
	localPVStrandedPodsGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_localpv_stranded_pods",
		Help: "1 while the Pod pends on a local PV node-affinity-pinned to an unavailable node.",
	}, []string{"namespace", "pod", "pvc", "node", "reason"})

	// localpv-stranded-pods — ephemeral localpv PVC+pod pairs reaped after their
	// bound node was confirmed gone (missing or out-of-service).
	// Counts delivered heals only.
	localPVEphemeralHealsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_localpv_ephemeral_heals_total",
		Help: "Ephemeral localpv PVC+pod pairs reaped after their bound node was confirmed gone.",
	}, []string{"namespace", "pvc", "node"})

	// stateful-split-brain — the stranded-stateful signal: 1 while a
	// NON-ephemeral LocalPV pod pends on a volume pinned to a
	// confirmed-dead node (missing or out-of-service). The generic
	// stranded gauge carries the pvc+reason detail; this one names
	// the dead node so the alert can route straight to the site.
	localPVStrandedStatefulPodGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_localpv_stranded_stateful_pod",
		Help: "1 while a non-ephemeral LocalPV pod pends on a volume nodeAffinity-pinned to a dead (missing/out-of-service) node — data recovery needed, never auto-healed.",
	}, []string{"namespace", "pod", "dead_node"})

	// localpv-stranded-pods — the stalled-provisioning signal: 1 while the PVC
	// pends on a local provisioner despite Ready schedulable
	// workers existing.
	pvcProvisioningStalledGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pvc_provisioning_stalled",
		Help: "1 while the PVC pends on a local provisioner despite Ready schedulable workers existing.",
	}, []string{"namespace", "pvc", "storageclass"})

	// localpv-stranded-pods — local provisioner pods deleted to unstick Pending
	// claims, by provisioner. Counts delivered heals only.
	pvcProvisionerHealsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_pvc_provisioner_heals_total",
		Help: "Local provisioner pods deleted to unstick Pending claims, by provisioner.",
	}, []string{"provisioner"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		localPVStrandedPodsGauge,
		localPVStrandedStatefulPodGauge,
		localPVEphemeralHealsTotal,
		pvcProvisioningStalledGauge,
		pvcProvisionerHealsTotal)
}

// strandedHeal is one pod+PVC pair eligible for the ephemeral-volume
// rescue — carried out of the pod scan so the maintenance mutex is
// evaluated once per sweep.
type strandedHeal struct {
	pod    *corev1.Pod
	pvc    *corev1.PersistentVolumeClaim
	node   string
	reason string
}

type stsHOLEscalation struct {
	sts      *appsv1.StatefulSet
	pod      *corev1.Pod
	pvc      *corev1.PersistentVolumeClaim
	ordinal  int
	deadNode string
	reason   string
	desired  int32
	ready    int32
	quorum   int32
}

// localPVNodeNames was unified into kube.PVPinnedNodes; retained inline-free.

// strandedNodeReason classifies a PV-pinned node that can never host
// the pod again — "" when the node is fine (the pod pends for some
// other reason: CPU, scheduling, image).
func strandedNodeReason(nodes map[string]*corev1.Node, name string) string {
	n := nodes[name]
	if n == nil {
		return strandedReasonMissingNode
	}
	if kube.HasTaint(n.Spec.Taints, corev1.TaintNodeOutOfService) {
		return strandedReasonOutOfService
	}
	if !kube.NodeReady(n) {
		return strandedReasonNotReady
	}
	if n.Spec.Unschedulable {
		return strandedReasonCordoned
	}
	return ""
}

// localPVIsLocalOrHostpath reports whether the PV/PVC represents a node-local
// or hostpath volume (as opposed to replicated/networked CSI storage).
func localPVIsLocalOrHostpath(pv *corev1.PersistentVolume, pvc *corev1.PersistentVolumeClaim) bool {
	if pv == nil {
		return false
	}
	if pv.Spec.Local != nil || pv.Spec.HostPath != nil {
		return true
	}
	if prov := strings.ToLower(pv.Annotations["pv.kubernetes.io/provisioned-by"]); strings.Contains(prov, "local") || strings.Contains(prov, "hostpath") {
		return true
	}
	if pv.Spec.CSI != nil {
		drv := strings.ToLower(pv.Spec.CSI.Driver)
		if strings.Contains(drv, "local") || strings.Contains(drv, "hostpath") {
			return true
		}
	}
	sc := pv.Spec.StorageClassName
	if sc == "" && pvc != nil && pvc.Spec.StorageClassName != nil {
		sc = *pvc.Spec.StorageClassName
	}
	scLower := strings.ToLower(sc)
	return strings.Contains(scLower, "local") || strings.Contains(scLower, "hostpath")
}

// ephemeralLocalPV reports whether the workload's local volume is
// disposable: concourse-worker workdirs (rebuilt by the init
// container on the new node) or anything explicitly annotated
// passiontech.dev/ephemeral-localpv on the pod or the PVC.
func ephemeralLocalPV(pod *corev1.Pod, pvc *corev1.PersistentVolumeClaim) bool {
	if pod == nil {
		return false
	}
	if pod.Namespace == concourseWorkerNS &&
		strings.HasPrefix(pod.Name, concourseWorkerPodPrefix) {
		return true
	}
	return pod.Annotations[localPVEphemeralAnno] == "true" ||
		(pvc != nil && pvc.Annotations[localPVEphemeralAnno] == "true")
}

// checkLocalPVStrandedPods covers the two local-PV failure shapes
// that leave workloads Pending forever with no signal:
//
//	a) STRANDED — a Pending pod's bound PVC points at a PV whose
//	   nodeAffinity pins it to a node that is missing, out-of-
//	   service, NotReady or cordoned. The volume can never follow
//	   the pod to a new node, so the pod pends forever. Every such
//	   pod emits localpv_stranded_pods=1 — and for workloads whose
//	   volume is disposable (concourse-worker, or pod/PVC annotated
//	   passiontech.dev/ephemeral-localpv) stranded on a confirmed-gone
//	   node (missing or out-of-service) the heal deletes PVC+pod so
//	   the StatefulSet rebinds on a live node while the Released PV
//	   gets swept by the node-host-agent. Database volumes are
//	   NEVER touched — alerting only.
//	b) STALLED — a Pending pod waits on a Pending openebs-hostpath
//	   PVC the provisioner already selected a node for
//	   (volume.kubernetes.io/selected-node) while Ready+schedulable
//	   workers exist: the localpv provisioner wedged mid-provision.
//	   A claim without the annotation was never selected — no
//	   pvc_provisioning_stalled signal. =1 fires and — outside
//	   maintenance, past the 1h cooldown — the provisioner pod is
//	   deleted to force a resync.
func (p *localPVStrandedCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	p.deps = sc.Deps
	log := sc.Log
	now := sc.Now

	// localPVHealed keys "ns/pvc" — claim names outlive the PVC
	// object the heal deletes, so bound the map once per sweep at
	// the ephemeral-heal cooldown. pvcProvHealed keys the
	// provisioner name — a single entry in practice, but prune it
	// on the same pass so a renamed provisioner cannot wedge the
	// 1h cooldown forever.
	p.localPVHealed.PruneExpired(now, localPVEphemeralHealCooldown)
	p.pvcProvHealed.PruneExpired(now, pvcProvisionerHealCooldown)
	p.stsHOLEscalated.PruneExpired(now, stsHOLEscalateCooldown)

	snap, err := p.collectLocalPVSnapshot(ctx, sc)
	if err != nil {
		return probefw.Result{Infra: err}
	}
	for k, labels := range p.ephemeralHealSeries {
		if snap.pvcsByKey[labels[0]+"/"+labels[1]] == nil {
			localPVEphemeralHealsTotal.DeleteLabelValues(labels[0], labels[1], labels[2])
			delete(p.ephemeralHealSeries, k)
		}
	}

	// sc.Report/stalledRep/statefulRep accumulate each live gauge key's
	// label values — the reports feed the ledgers so no key gets
	// SplitN'd apart.
	var stalledRep, statefulRep probefw.SweepReport
	heals, holEscalations := scanStrandedPods(snap, now,
		&sc.Report, &stalledRep, &statefulRep)

	// Prune the gauges' series for tuples not re-seen — same
	// DeleteLabelValues hygiene as stsZeroEmitted; the ledgers hold
	// the label tuples so no key gets re-split.
	stalledRep.Close(&p.pvcStalledEmitted,
		pvcProvisioningStalledGauge.DeleteLabelValues)
	statefulRep.Close(&p.strandedStatefulEmitted,
		localPVStrandedStatefulPodGauge.DeleteLabelValues)

	res := sc.Finish()

	p.emitOrderedReadySTSHOLEscalations(ctx, sc, holEscalations)

	// Heals run last — after the gauge ledgers reconcile — the
	// monolithic Run's exact sequence: alert state lands before
	// remediation (see localpv_heals.go).
	p.healStrandedEphemeral(ctx, log, heals, now)
	if stalledRep.Flagged() > 0 {
		p.healLocalPVProvisioner(ctx, log, now)
	}

	return res
}

// ---------------------------------------------------------------------------
// localpv-stranded-pods (localpv-stranded-pods) — per-sweep collectors (split out of
// the monolithic Run; behavior byte-identical).
// ---------------------------------------------------------------------------

// localPVSnapshot is the sweep inventory the stranded/stalled scan
// classifies against: nodes by name plus the schedulable-worker
// gate, PVs by name, PVCs by "ns/name" and the pod snapshot.
type localPVSnapshot struct {
	nodesByName          map[string]*corev1.Node
	hasSchedulableWorker bool
	pvsByName            map[string]*corev1.PersistentVolume
	pvcsByKey            map[string]*corev1.PersistentVolumeClaim
	stsByKey             map[string]*appsv1.StatefulSet
	pods                 []corev1.Pod
}

// collectLocalPVSnapshot gathers the sweep inventory in the exact
// call order the monolithic Run used — nodes, then the paged
// cluster-wide PV/PVC reads, the shared pod snapshot last. The
// wrapped "list <resource>" errors become Result.Infra verbatim.
func (p *localPVStrandedCheck) collectLocalPVSnapshot(ctx context.Context, sc *probefw.SweepContext) (*localPVSnapshot, error) {
	snap := &localPVSnapshot{}
	nodes, err := p.deps.AllNodes(ctx)
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	snap.nodesByName = make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		snap.nodesByName[nodes[i].Name] = &nodes[i]
		if kube.NodeReady(&nodes[i]) && !nodes[i].Spec.Unschedulable &&
			!kube.IsControlPlane(&nodes[i]) {
			snap.hasSchedulableWorker = true
		}
	}

	// Sweep-memoized cluster-wide reads — the same full-truth
	// posture as the masterless EndpointSlice census: a partial
	// read cannot tell "stranded" from "no data", so a list error
	// aborts the check. AllPersistentVolumes rides the shared
	// snapshot memo so a second PV consumer in the same sweep
	// does not re-list the fleet.
	pvs, err := p.deps.AllPersistentVolumes(ctx)
	if err != nil {
		return nil, fmt.Errorf("list persistentvolumes: %w", err)
	}
	snap.pvsByName = map[string]*corev1.PersistentVolume{}
	for i := range pvs {
		snap.pvsByName[pvs[i].Name] = &pvs[i]
	}
	snap.pvcsByKey = map[string]*corev1.PersistentVolumeClaim{}
	pvcs, err := p.deps.AllPVCs(ctx)
	if err != nil {
		return nil, fmt.Errorf("list persistentvolumeclaims: %w", err)
	}
	for i := range pvcs {
		snap.pvcsByKey[pvcs[i].Namespace+"/"+pvcs[i].Name] = &pvcs[i]
	}

	// Pending pods only — the old status.phase=Pending FieldSelector,
	// evaluated client-side over the shared sweep snapshot.
	snap.pods, err = p.deps.AllPods(ctx)
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}

	if stsList, serr := p.deps.AllStatefulSets(ctx); serr != nil {
		if apierrors.IsForbidden(serr) {
			sc.Log.V(1).Info("localpv-stranded-pods skipped statefulset HOL enrichment (403)", "error", serr)
		} else {
			return nil, fmt.Errorf("list statefulsets: %w", serr)
		}
	} else {
		snap.stsByKey = make(map[string]*appsv1.StatefulSet, len(stsList))
		for i := range stsList {
			snap.stsByKey[stsList[i].Namespace+"/"+stsList[i].Name] = &stsList[i]
		}
	}
	return snap, nil
}

func scanStrandedPods(snap *localPVSnapshot, now time.Time,
	stranded, stalledRep, statefulRep *probefw.SweepReport) ([]strandedHeal, []stsHOLEscalation) {
	var heals []strandedHeal
	var holEscalations []stsHOLEscalation
	holSeen := map[string]bool{}
	for i := range snap.pods {
		pod := &snap.pods[i]
		if pod.Status.Phase != corev1.PodPending {
			continue // mirrors the FieldSelector for fake clients
		}
		age := now.Sub(pod.CreationTimestamp.Time)
		for _, vol := range pod.Spec.Volumes {
			claim := vol.PersistentVolumeClaim
			if claim == nil {
				continue
			}
			pvc := snap.pvcsByKey[pod.Namespace+"/"+claim.ClaimName]
			if pvc == nil {
				continue
			}
			// Branch A — bound local PV where ALL NodeAffinity hostnames are unavailable.
			if age >= localPVStrandedMinAge &&
				pvc.Status.Phase == corev1.ClaimBound &&
				pvc.Spec.VolumeName != "" {
				if pv := snap.pvsByName[pvc.Spec.VolumeName]; pv != nil {
					nodeNames := kube.PVPinnedNodes(pv)
					if len(nodeNames) == 0 {
						continue
					}
					hasHealthyNode := false
					allConfirmedDead := true
					firstDeadNode := ""
					firstDeadReason := ""
					for _, node := range nodeNames {
						reason := strandedNodeReason(snap.nodesByName, node)
						if reason == "" {
							hasHealthyNode = true
							allConfirmedDead = false
							break
						}
						if reason != strandedReasonMissingNode &&
							reason != strandedReasonOutOfService {
							allConfirmedDead = false
						} else if firstDeadNode == "" {
							firstDeadNode = node
							firstDeadReason = reason
						}
					}
					if hasHealthyNode {
						continue
					}
					isLocalPV := localPVIsLocalOrHostpath(pv, pvc)
					for _, node := range nodeNames {
						reason := strandedNodeReason(snap.nodesByName, node)
						if reason == "" {
							continue
						}
						key := pod.Namespace + "/" + pod.Name + "/" +
							pvc.Name + "/" + node + "/" + reason
						stranded.Emit(localPVStrandedPodsGauge, key,
							[]string{pod.Namespace, pod.Name, pvc.Name,
								node, reason}, key)
						// stateful-split-brain — a NON-ephemeral workload
						// whose candidate nodes are ALL confirmed-dead is
						// the data-loss class the ephemeral heal
						// deliberately never touches; the dedicated gauge
						// names the dead node so the alert routes to the site.
						if allConfirmedDead &&
							(reason == strandedReasonMissingNode ||
								reason == strandedReasonOutOfService) &&
							!ephemeralLocalPV(pod, pvc) {
							skey := pod.Namespace + "/" + pod.Name + "/" + node
							statefulRep.Flag(localPVStrandedStatefulPodGauge,
								skey, []string{pod.Namespace, pod.Name, node})
							stranded.Find("stateful:" + skey + "(" + reason + ")")
						}
					}
					if allConfirmedDead &&
						firstDeadNode != "" &&
						!ephemeralLocalPV(pod, pvc) {
						if esc, ok := buildOrderedReadySTSHOLEscalation(snap.stsByKey, pod, pvc, firstDeadNode, firstDeadReason); ok {
							hk := esc.sts.Namespace + "/" + esc.sts.Name + "/" + esc.pod.Name
							if !holSeen[hk] {
								holSeen[hk] = true
								holEscalations = append(holEscalations, esc)
							}
						}
					}
					// Confirmed-gone nodes only: trigger only when ALL
					// candidate nodes across NodeSelectorTerms are dead
					// (missing or out-of-service), never when any sibling
					// candidate is merely NotReady/cordoned or live.
					if allConfirmedDead &&
						firstDeadNode != "" &&
						isLocalPV &&
						ephemeralLocalPV(pod, pvc) &&
						age >= localPVEphemeralHealMinAge {
						heals = append(heals, strandedHeal{
							pod: pod, pvc: pvc, node: firstDeadNode, reason: firstDeadReason})
					}
				}
			}
			// Branch B — claim still Pending on the hostpath
			// provisioner while schedulable workers exist AND the
			// provisioner already picked a node for it
			// (volume.kubernetes.io/selected-node): the annotation
			// is the provisioner's own scheduling decision, so a
			// claim past the window WITHOUT it was never selected —
			// a fresh or queued claim, not wedge evidence.
			pvcCreated := pvc.CreationTimestamp.Time
			if pvcCreated.IsZero() {
				pvcCreated = pod.CreationTimestamp.Time
			}
			if pvc.Status.Phase == corev1.ClaimPending &&
				snap.hasSchedulableWorker &&
				pvc.Spec.StorageClassName != nil &&
				*pvc.Spec.StorageClassName == openebsHostpathSC &&
				pvc.Annotations[kube.AnnoVolumeSelectedNode] != "" &&
				now.Sub(pvcCreated) >= pvcStalledMinAge {
				key := pod.Namespace + "/" + pvc.Name + "/" + openebsHostpathSC
				stalledRep.Flag(pvcProvisioningStalledGauge, key,
					[]string{pod.Namespace, pvc.Name, openebsHostpathSC})
				stranded.Find("stalled:" + key)
			}
		}
	}
	slices.SortFunc(holEscalations, func(a, b stsHOLEscalation) int {
		if x := cmp.Compare(a.sts.Namespace, b.sts.Namespace); x != 0 {
			return x
		}
		if x := cmp.Compare(a.sts.Name, b.sts.Name); x != 0 {
			return x
		}
		return cmp.Compare(a.ordinal, b.ordinal)
	})
	return heals, holEscalations
}

func buildOrderedReadySTSHOLEscalation(
	stsByKey map[string]*appsv1.StatefulSet,
	pod *corev1.Pod,
	pvc *corev1.PersistentVolumeClaim,
	deadNode, reason string,
) (stsHOLEscalation, bool) {
	if len(stsByKey) == 0 || pod == nil || pvc == nil {
		return stsHOLEscalation{}, false
	}
	ctrl := metav1.GetControllerOf(pod)
	if ctrl == nil || ctrl.Kind != "StatefulSet" {
		return stsHOLEscalation{}, false
	}
	sts := stsByKey[pod.Namespace+"/"+ctrl.Name]
	if sts == nil || sts.Spec.PodManagementPolicy == appsv1.ParallelPodManagement {
		return stsHOLEscalation{}, false
	}
	ordStr, ok := strings.CutPrefix(pod.Name, sts.Name+"-")
	if !ok || ordStr == "" {
		return stsHOLEscalation{}, false
	}
	ord, err := strconv.Atoi(ordStr)
	if err != nil || ord < 0 {
		return stsHOLEscalation{}, false
	}
	desired := int32(1)
	if sts.Spec.Replicas != nil {
		desired = *sts.Spec.Replicas
	}
	// OrderedReady HOL blocking occurs when subsequent ordinals or rollouts wait on this ordinal.
	rolling := sts.Status.UpdateRevision != "" && sts.Status.UpdateRevision != sts.Status.CurrentRevision
	if desired <= 1 && !rolling && sts.Status.Replicas >= desired {
		return stsHOLEscalation{}, false
	}
	ready := sts.Status.ReadyReplicas
	quorum := desired/2 + 1
	return stsHOLEscalation{
		sts:      sts,
		pod:      pod,
		pvc:      pvc,
		ordinal:  ord,
		deadNode: deadNode,
		reason:   reason,
		desired:  desired,
		ready:    ready,
		quorum:   quorum,
	}, true
}

func (p *localPVStrandedCheck) emitOrderedReadySTSHOLEscalations(
	ctx context.Context,
	sc *probefw.SweepContext,
	escalations []stsHOLEscalation,
) {
	if len(escalations) == 0 {
		return
	}
	now := sc.Now
	pol := heal.ResolvePolicy(ctx, p.deps.Policy)
	em := k8sevents.NewEventEmitter(p.deps.CS, sc.Log, &p.stsHOLEventCooldown, stsHOLEscalateCooldown, 20, CheckNameLocalPVStranded, now)
	for _, esc := range escalations {
		quorumHealthy := esc.ready >= esc.quorum
		severity := "warning"
		if !quorumHealthy {
			severity = "critical"
		}
		summary := fmt.Sprintf(
			"OrderedReady StatefulSet %s/%s ordinal=%d pod=%s stranded on %s node %s (pvc=%s, ready=%d/%d, quorum=%d, quorum_healthy=%t) — blocking subsequent ordinal rollouts (HOL)",
			esc.sts.Namespace, esc.sts.Name, esc.ordinal, esc.pod.Name, esc.reason, esc.deadNode, esc.pvc.Name, esc.ready, esc.desired, esc.quorum, quorumHealthy,
		)
		cdKey := esc.sts.Namespace + "/" + esc.sts.Name + "/" + esc.pod.Name + "/" + esc.deadNode
		if !p.stsHOLEscalated.CooledDown(cdKey, stsHOLEscalateCooldown, now) {
			p.stsHOLEscalated.Stamp(cdKey, now)
			bundle := httpx.NewForensicBundle(stsHOLGuardrailReason, esc.sts.Namespace+"/"+esc.sts.Name, esc.deadNode, now)
			bundle.AddSnippet("statefulset", esc.sts.Namespace+"/"+esc.sts.Name)
			bundle.AddSnippet("ordinal", strconv.Itoa(esc.ordinal))
			bundle.AddSnippet("ready_replicas", strconv.FormatInt(int64(esc.ready), 10))
			bundle.AddSnippet("desired_replicas", strconv.FormatInt(int64(esc.desired), 10))
			bundle.AddSnippet("quorum_required", strconv.FormatInt(int64(esc.quorum), 10))
			bundle.AddSnippet("quorum_healthy", strconv.FormatBool(quorumHealthy))
			bundle.AddSnippet("missing_node", esc.deadNode)
			bundle.AddSnippet("pod", esc.pod.Name)
			bundle.AddSnippet("pvc", esc.pvc.Name)
			bundle.AddSnippet("reason", esc.reason)
			pol.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameLocalPVStranded,
				Severity:          severity,
				GuardrailReason:   stsHOLGuardrailReason,
				TargetKind:        "StatefulSet",
				TargetNamespace:   esc.sts.Namespace,
				TargetName:        esc.sts.Name,
				EvidenceSummary:   summary,
				ManualRunbookHint: "Verify dead node replacement/data status before manual recovery; NEVER auto-delete stateful DB PVCs.",
				Forensics:         bundle,
			})
		}
		if !em.Capped() {
			em.Emit(ctx, "sts-hol:"+cdKey, k8sevents.WarningEvent{
				Namespace: esc.sts.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "apps/v1",
					Kind:       "StatefulSet",
					Namespace:  esc.sts.Namespace,
					Name:       esc.sts.Name,
					UID:        esc.sts.UID,
				},
				Reason: stsHOLEventReason,
				Note:   summary,
			})
		}
	}
}
