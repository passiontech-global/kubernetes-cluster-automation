// volumesnapshot_lifecycle_guard.go — health check
// "volumesnapshot-lifecycle-guard" (R6-K2): detects VolumeSnapshots and
// VolumeSnapshotContents stuck not-ready, carrying status.error, or stuck
// terminating with remaining finalizers past min age (default 15m via
// NODE_AUTOMATION_VOLUMESNAPSHOT_MIN_AGE).
//
// Emits node_automation_volumesnapshot_stuck{kind,namespace,name,reason} and
// cooldown-deduped Warning Events (VolumeSnapshotStuck), and lazily bounces at
// most one hung CSI snapshot-controller pod per sweep (excluding webhooks)
// when NODE_AUTOMATION_VOLUMESNAPSHOT_HEAL_ENABLED=true (default true).
// Auto-skips cleanly when snapshot.storage.k8s.io/v1 CRDs are absent.
package pvc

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
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/reap"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameVolumeSnapshotLifecycleGuard is the registry check name for R6-K2.
	CheckNameVolumeSnapshotLifecycleGuard = "volumesnapshot-lifecycle-guard"

	volumeSnapshotStuckDefaultMinAge      = 15 * time.Minute
	volumeSnapshotMissingVSCMinAge        = 15 * time.Minute
	volumeSnapshotTerminatingWedgeMinAge  = 30 * time.Minute
	volumeSnapshotFailedMinAge            = 2 * time.Hour
	volumeSnapshotFailedGCMinAge          = 24 * time.Hour
	volumeSnapshotFailedGCCap             = 20
	volumeSnapshotOrphanRetainMinAge      = 24 * time.Hour
	volumeSnapshotOrphanEscCooldown       = 24 * time.Hour
	volumeSnapshotEventCooldown           = 30 * time.Minute
	volumeSnapshotControllerCooldown      = 30 * time.Minute
	volumeSnapshotEventReason             = "VolumeSnapshotStuck"
	volumeSnapshotOrphanRetainEventReason = "VolumeSnapshotContentOrphanRetain"

	vsReasonNotReady         = "not_ready"
	vsReasonStatusError      = "status_error"
	vsReasonTerminatingStuck = "terminating_stuck"
)

var (
	volumeSnapshotStuckGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_volumesnapshot_stuck",
		Help: "1 while a VolumeSnapshot or VolumeSnapshotContent is stuck not-ready, errored, or terminating past min age.",
	}, []string{"kind", "namespace", "name", "reason"})

	volumeSnapshotFailedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_volumesnapshot_failed",
		Help: "1 while a non-terminating VolumeSnapshot has readyToUse!=true or status.error set past 2h.",
	}, []string{"namespace", "snapshot"})

	volumeSnapshotOrphanRetainGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_volumesnapshot_content_orphan_retain_risk",
		Help: "1 while a Retain-policy VolumeSnapshotContent has no existing parent VolumeSnapshot >24h (observe-only).",
	}, []string{"content", "snapshot_namespace", "snapshot_name"})

	volumeSnapshotFailedCollectedTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "node_automation_volumesnapshot_failed_collected_total",
		Help: "Total terminal failed (readyToUse=false) VolumeSnapshots older than 24h garbage-collected when NODE_AUTOMATION_FAILED_SNAPSHOT_GC_ENABLED=true.",
	})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		volumeSnapshotStuckGauge,
		volumeSnapshotFailedGauge,
		volumeSnapshotOrphanRetainGauge,
		volumeSnapshotFailedCollectedTotal,
	)
}

type volumeSnapshotLifecycleGuardCheck struct {
	*probefw.Deps

	minAge                  time.Duration
	healEnabled             bool
	failedSnapshotGCEnabled bool

	firstSeen         state.FirstSeenLedger
	orphanRetainSeen  state.FirstSeenLedger
	vsFailedEmitted   state.GaugeLedger[string]
	orphanRetainEmit  state.GaugeLedger[string]
	orphanEscCooldown state.CooldownSet
}

func loadVolumeSnapshotConfig() (minAge time.Duration, healEnabled, failedGC bool) {
	minAge = envx.GetenvDuration("NODE_AUTOMATION_VOLUMESNAPSHOT_MIN_AGE", volumeSnapshotStuckDefaultMinAge)
	if minAge <= 0 {
		minAge = volumeSnapshotStuckDefaultMinAge
	}
	return minAge,
		envx.Gate("NODE_AUTOMATION_VOLUMESNAPSHOT_HEAL_ENABLED", true),
		envx.Gate("NODE_AUTOMATION_FAILED_SNAPSHOT_GC_ENABLED", false)
}

// NewVolumeSnapshotLifecycleGuardCheck constructs the
// volumesnapshot-lifecycle-guard check, resolving env knobs once at startup.
func NewVolumeSnapshotLifecycleGuardCheck(d *probefw.Deps) probefw.Check {
	minAge, healEnabled, failedGC := loadVolumeSnapshotConfig()
	c := &volumeSnapshotLifecycleGuardCheck{
		Deps:                    d,
		minAge:                  minAge,
		healEnabled:             healEnabled,
		failedSnapshotGCEnabled: failedGC,
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameVolumeSnapshotLifecycleGuard,
		Gauge:     volumeSnapshotStuckGauge,
		WhyPrefix: "volumesnapshot lifecycle guard: ",
		Run:       c.run,
	})
}

func (c *volumeSnapshotLifecycleGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	c.Deps = sc.Deps
	if r := c.RequireDyn("volumesnapshot lifecycle guard"); r != nil {
		return *r
	}

	log := sc.Log
	now := sc.Now
	minAge := c.minAge
	if minAge <= 0 {
		minAge = volumeSnapshotStuckDefaultMinAge
	}
	sc.Check.EventCooldown().PruneExpired(now, volumeSnapshotEventCooldown)
	c.orphanEscCooldown.PruneExpired(now, volumeSnapshotOrphanEscCooldown)

	var vsFailedRep, orphanRetainRep probefw.SweepReport
	liveFirstSeen := map[string]bool{}
	carriedKinds := map[string]bool{}

	vscStuck, vscWedge, vscInfo, vscObjs, vscListed := c.scanSnapshotKind(ctx, sc, minAge, k8smeta.GVRVolumeSnapshotContent, "VolumeSnapshotContent", nil, liveFirstSeen, carriedKinds, nil, false)
	vsStuck, vsWedge, _, vsObjs, vsListed := c.scanSnapshotKind(ctx, sc, minAge, k8smeta.GVRVolumeSnapshot, "VolumeSnapshot", &vsFailedRep, liveFirstSeen, carriedKinds, vscInfo, vscListed)

	c.auditOrphanRetainSnapshotContents(ctx, sc, vscObjs, vscListed, vsObjs, vsListed, carriedKinds, &orphanRetainRep)

	c.firstSeen.Prune(func(k string) bool {
		if liveFirstSeen[k] {
			return true
		}
		for kind := range carriedKinds {
			if strings.HasPrefix(k, kind+"/") {
				return true
			}
		}
		return false
	})

	if c.healEnabled && vsStuck+vscStuck > 0 {
		c.maybeBounceSnapshotController(ctx, log, now, vsWedge+vscWedge > 0)
	}
	if c.failedSnapshotGCEnabled && vsListed && !carriedKinds["VolumeSnapshot"] {
		c.gcFailedVolumeSnapshots(ctx, log, now, vsObjs)
	}

	orphanRetainRep.Close(&c.orphanRetainEmit, volumeSnapshotOrphanRetainGauge.DeleteLabelValues)
	vsFailedRep.Close(&c.vsFailedEmitted, volumeSnapshotFailedGauge.DeleteLabelValues)
	return sc.Finish()
}

func (c *volumeSnapshotLifecycleGuardCheck) auditOrphanRetainSnapshotContents(
	ctx context.Context,
	sc *probefw.SweepContext,
	vscObjs []unstructured.Unstructured,
	vscListed bool,
	vsObjs []unstructured.Unstructured,
	vsListed bool,
	carriedKinds map[string]bool,
	orphanRetainRep *probefw.SweepReport,
) {
	log := sc.Log
	now := sc.Now
	if carriedKinds["VolumeSnapshotContent"] || carriedKinds["VolumeSnapshot"] {
		// Fail-closed: if either list skipped (403/infra), carry held series
		// alongside a SweepReport finding rather than dropping Pass=false.
		orphanRetainRep.CarryLedgerTo(&c.orphanRetainEmit, "volumesnapshot/content list unavailable", &sc.Report, nil)
		return
	}
	if !vscListed || !vsListed {
		// Snapshot CRDs are absent (404/NoMatch): prune observation timers so Close deletes stale gauges.
		c.orphanRetainSeen.Prune(func(string) bool { return false })
		return
	}

	liveVS := make(map[string]bool, len(vsObjs))
	for i := range vsObjs {
		vs := &vsObjs[i]
		liveVS[vs.GetNamespace()+"/"+vs.GetName()] = true
	}

	seenKeep := make(map[string]bool)
	for i := range vscObjs {
		vsc := &vscObjs[i]
		if vsc.GetDeletionTimestamp() != nil {
			continue
		}
		policy, _ := k8smeta.NestedString(vsc.Object, "spec", "deletionPolicy")
		if !strings.EqualFold(strings.TrimSpace(policy), "Retain") {
			continue
		}
		refNS, _ := k8smeta.NestedString(vsc.Object, "spec", "volumeSnapshotRef", "namespace")
		refName, _ := k8smeta.NestedString(vsc.Object, "spec", "volumeSnapshotRef", "name")
		if refName == "" || liveVS[refNS+"/"+refName] {
			continue
		}

		vscName := vsc.GetName()
		seenKey := vscName + "/" + string(vsc.GetUID())
		seenKeep[seenKey] = true
		first, _ := c.orphanRetainSeen.Observe(seenKey, now)
		if now.Sub(first) <= volumeSnapshotOrphanRetainMinAge {
			continue
		}

		detail := fmt.Sprintf("VolumeSnapshotContent %s (deletionPolicy=Retain) orphaned >%s (parent VolumeSnapshot %s/%s absent)",
			vscName, volumeSnapshotOrphanRetainMinAge, refNS, refName)
		orphanRetainRep.Flag(volumeSnapshotOrphanRetainGauge, vscName, []string{vscName, refNS, refName})
		sc.Report.Find(detail)
		probefw.EmitWarningDeduped(ctx, c.CS, log, sc.Check.EventCooldown(), "vs-retain-orphan."+vscName,
			volumeSnapshotEventCooldown, now, k8sevents.WarningEvent{
				Namespace: cmp.Or(refNS, "default"),
				Reason:    volumeSnapshotOrphanRetainEventReason,
				Note:      detail,
				Regarding: corev1.ObjectReference{
					APIVersion: "snapshot.storage.k8s.io/v1",
					Kind:       "VolumeSnapshotContent",
					Name:       vscName,
					UID:        vsc.GetUID(),
				},
				ReportingInstance: c.Name,
			})
		if !c.orphanEscCooldown.CooledDown(seenKey, volumeSnapshotOrphanEscCooldown, now) {
			c.orphanEscCooldown.Stamp(seenKey, now)
			heal.ResolvePolicy(ctx, c.Policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameVolumeSnapshotLifecycleGuard,
				Severity:          "warning",
				GuardrailReason:   "volumesnapshotcontent_orphan_retain",
				TargetKind:        "VolumeSnapshotContent",
				TargetName:        vscName,
				EvidenceSummary:   detail,
				ManualRunbookHint: fmt.Sprintf("Audit orphaned Retain VolumeSnapshotContent %s (snapshot %s/%s); observe-only check never deletes snapshot contents automatically", vscName, refNS, refName),
			})
		}
	}
	c.orphanRetainSeen.Prune(func(k string) bool { return seenKeep[k] })
}

func (c *volumeSnapshotLifecycleGuardCheck) scanSnapshotKind(
	ctx context.Context,
	sc *probefw.SweepContext,
	minAge time.Duration,
	gvr schema.GroupVersionResource,
	kind string,
	vsFailedRep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
	carriedKinds map[string]bool,
	vscInfo map[string]bool,
	vscListed bool,
) (int, int, map[string]bool, []unstructured.Unstructured, bool) {
	log := sc.Log
	now := sc.Now
	items, err := c.AllUnstructured(ctx, gvr)
	switch {
	case kube.IsCRDAbsent(err):
		return 0, 0, nil, nil, false
	case apierrors.IsForbidden(err):
		log.V(1).Info("snapshot resource list skipped (403)", "kind", kind, "error", err)
		carriedKinds[kind] = true
		c.carryKindTuples(sc, kind)
		if vsFailedRep != nil {
			vsFailedRep.CarryLedgerTo(&c.vsFailedEmitted, kind+" list forbidden (403)", &sc.Report, nil)
		}
		return 0, 0, nil, nil, false
	case err != nil:
		sc.Report.InfraErr(fmt.Errorf("list %s: %w", gvr.Resource, err))
		carriedKinds[kind] = true
		c.carryKindTuples(sc, kind)
		if vsFailedRep != nil {
			vsFailedRep.CarryLedgerTo(&c.vsFailedEmitted, kind+" list error", &sc.Report, nil)
		}
		return 0, 0, nil, nil, false
	}

	var outVSCInfo map[string]bool
	if kind == "VolumeSnapshotContent" {
		outVSCInfo = make(map[string]bool, len(items))
	}

	stuckCount := 0
	wedgeCount := 0
	for i := range items {
		obj := &items[i]
		ns, name := obj.GetNamespace(), obj.GetName()
		objID := name
		if ns != "" {
			objID = ns + "/" + name
		}

		delTS := obj.GetDeletionTimestamp()
		var reason string
		var persisted bool
		var age time.Duration

		if delTS != nil {
			if len(obj.GetFinalizers()) == 0 {
				continue
			}
			reason = vsReasonTerminatingStuck
			fsKey := kind + "/" + objID + "/" + reason
			if !delTS.Time.IsZero() {
				age = now.Sub(delTS.Time)
				persisted = age >= minAge
			} else {
				liveFirstSeen[fsKey] = true
				persisted = probefw.Persisted(&c.firstSeen, fsKey, now, minAge, log)
				if seenAge, ok := c.firstSeen.Seen(fsKey, now); ok {
					age = seenAge
				}
			}
		} else {
			readyToUse, _ := k8smeta.NestedBool(obj.Object, "status", "readyToUse")
			errMap, hasErrMap := k8smeta.NestedMap(obj.Object, "status", "error")
			errStr, hasErrStr := k8smeta.NestedString(obj.Object, "status", "error")
			hasErr := (hasErrMap && len(errMap) > 0) || (hasErrStr && errStr != "")
			if outVSCInfo != nil {
				outVSCInfo[name] = hasErr
			}
			if readyToUse && !hasErr {
				continue
			}
			ct := obj.GetCreationTimestamp().Time
			if vsFailedRep != nil && !ct.IsZero() && now.Sub(ct) > volumeSnapshotFailedMinAge {
				vsFailedRep.Flag(volumeSnapshotFailedGauge, objID, []string{ns, name})
			}
			if hasErr {
				reason = vsReasonStatusError
			} else {
				reason = vsReasonNotReady
			}
			fsKey := kind + "/" + objID + "/" + reason
			if !ct.IsZero() {
				age = now.Sub(ct)
				persisted = age >= minAge
			} else {
				liveFirstSeen[fsKey] = true
				persisted = probefw.Persisted(&c.firstSeen, fsKey, now, minAge, log)
				if seenAge, ok := c.firstSeen.Seen(fsKey, now); ok {
					age = seenAge
				}
			}
		}

		if !persisted {
			continue
		}

		stuckCount++
		// Only count genuine snapshot-controller wedges:
		//  - terminating_stuck >= 30m (on VolumeSnapshot or VolumeSnapshotContent)
		//  - unbound VolumeSnapshot missing its VolumeSnapshotContent >= 15m
		// Exclude VolumeSnapshots with non-empty status.boundVolumeSnapshotContentName
		// whose VolumeSnapshotContent has no error (legitimate large upload in progress)
		// and tenant status_error snapshots.
		switch {
		case reason == vsReasonTerminatingStuck && age >= volumeSnapshotTerminatingWedgeMinAge:
			wedgeCount++
		case kind == "VolumeSnapshot" && reason == vsReasonNotReady && age >= volumeSnapshotMissingVSCMinAge:
			boundVSC, _ := k8smeta.NestedString(obj.Object, "status", "boundVolumeSnapshotContentName")
			if boundVSC == "" {
				wedgeCount++
			} else if vscListed {
				if _, exists := vscInfo[boundVSC]; !exists {
					wedgeCount++
				}
			}
		}
		tupleKey := kind + "/" + objID + "/" + reason
		sc.Emit(tupleKey,
			[]string{kind, ns, name, reason},
			fmt.Sprintf("%s/%s (%s)", kind, objID, reason))
		c.emitStuckEvent(ctx, sc, kind, obj, objID, reason)
	}
	return stuckCount, wedgeCount, outVSCInfo, items, true
}

func (c *volumeSnapshotLifecycleGuardCheck) carryKindTuples(sc *probefw.SweepContext, kind string) {
	sc.CarryLedgerWhere(kind+" list skipped", func(_ string, lv []string) bool {
		return len(lv) == 4 && lv[0] == kind
	})
}

func (c *volumeSnapshotLifecycleGuardCheck) emitStuckEvent(
	ctx context.Context,
	sc *probefw.SweepContext,
	kind string,
	obj *unstructured.Unstructured,
	objID, reason string,
) {
	ns, name := obj.GetNamespace(), obj.GetName()
	cooldownKey := "vsstuck." + kind + "." + ns + "." + name + "." + reason
	evNS := ns
	if evNS == "" {
		evNS = "default"
	}
	probefw.EmitWarningDeduped(ctx, c.CS, sc.Log, sc.Check.EventCooldown(), cooldownKey, volumeSnapshotEventCooldown, sc.Now, k8sevents.WarningEvent{
		Namespace: evNS,
		Regarding: corev1.ObjectReference{
			APIVersion: "snapshot.storage.k8s.io/v1",
			Kind:       kind,
			Namespace:  ns,
			Name:       name,
			UID:        obj.GetUID(),
		},
		Reason:            volumeSnapshotEventReason,
		Note:              fmt.Sprintf("%s %s stuck (%s)", kind, objID, reason),
		ReportingInstance: c.Name,
	})
}

func (c *volumeSnapshotLifecycleGuardCheck) maybeBounceSnapshotController(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	hasWedgeSignal bool,
) {
	pods, err := c.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.Info("SKIP: volumesnapshot controller pod list forbidden (403)", "error", err)
			return
		}
		c.IncError(ctx)
		log.Error(err, "volumesnapshot controller pod list failed")
		return
	}

	var candidates []*corev1.Pod
	for i := range pods {
		pod := &pods[i]
		if isSnapshotControllerPod(pod) {
			candidates = append(candidates, pod)
		}
	}
	if len(candidates) == 0 {
		return
	}

	slices.SortFunc(candidates, func(a, b *corev1.Pod) int {
		aReady := kube.PodReadyCond(a)
		bReady := kube.PodReadyCond(b)
		if aReady != bReady {
			if !aReady {
				return -1
			}
			return 1
		}
		if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
			if a.CreationTimestamp.Before(&b.CreationTimestamp) {
				return -1
			}
			return 1
		}
		if d := cmp.Compare(a.Namespace, b.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.Name, b.Name)
	})

	pod := candidates[0]
	if probefw.IsK0smotronHostedCPNamespace(pod.Namespace) {
		return
	}
	// If only tenant VolumeSnapshot status_error exists and the
	// snapshot-controller itself is Ready, skip eviction so a single
	// tenant's broken snapshot cannot churn the cluster-wide controller.
	if !hasWedgeSignal && kube.PodReadyCond(pod) {
		return
	}
	ctrl := metav1.GetControllerOf(pod)
	if ctrl == nil {
		return
	}
	podKey := pod.Namespace + "/" + pod.Name
	ck := probefw.SelfHealKey(CheckNameVolumeSnapshotLifecycleGuard, kube.PodControllerKey(pod))
	targetKey := pod.Namespace + "." + ctrl.Name
	if c.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
		Check:            CheckNameVolumeSnapshotLifecycleGuard,
		HealKey:          ck,
		TargetKey:        targetKey,
		Pod:              pod,
		Heals:            &c.Heals,
		Cooldown:         volumeSnapshotControllerCooldown,
		Now:              now,
		UseTargetBreaker: true,
	}) == probefw.EvictApplied {
		log.Info("EVICT: hung CSI snapshot-controller pod evicted for reschedule", "pod", podKey)
	}
}

// isTrustedSnapshotControllerNS restricts snapshot-controller pod discovery
// to system/storage infrastructure namespaces so a tenant pod carrying
// app=snapshot-controller cannot hijack or suppress controller healing.
func isTrustedSnapshotControllerNS(ns string) bool {
	switch ns {
	case "kube-system", "storage-system", "csi-system", "openebs",
		"ceph-csi", "rook-ceph", "longhorn-system", "democratic-csi",
		"trident", "snapshot-controller":
		return true
	default:
		return false
	}
}

func isSnapshotControllerPod(pod *corev1.Pod) bool {
	if !isTrustedSnapshotControllerNS(pod.Namespace) {
		return false
	}
	if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
		return false
	}
	if metav1.GetControllerOf(pod) == nil {
		return false
	}
	nameLower := strings.ToLower(pod.Name)
	if strings.Contains(nameLower, "webhook") || strings.Contains(nameLower, "validation") {
		return false
	}
	for _, lbl := range []string{
		pod.Labels["app.kubernetes.io/name"],
		pod.Labels["app.kubernetes.io/component"],
		pod.Labels["app"],
	} {
		l := strings.ToLower(lbl)
		if strings.Contains(l, "webhook") || strings.Contains(l, "validation") {
			return false
		}
	}

	for _, lbl := range []string{
		pod.Labels["app.kubernetes.io/name"],
		pod.Labels["app"],
		pod.Labels["app.kubernetes.io/component"],
	} {
		if lbl == "snapshot-controller" || lbl == "csi-snapshot-controller" {
			return true
		}
	}
	if strings.HasPrefix(nameLower, "snapshot-controller-") || strings.HasPrefix(nameLower, "csi-snapshot-controller-") {
		return true
	}
	for i := range pod.Spec.Containers {
		if strings.Contains(strings.ToLower(pod.Spec.Containers[i].Image), "snapshot-controller") {
			return true
		}
	}
	return false
}

func (c *volumeSnapshotLifecycleGuardCheck) gcFailedVolumeSnapshots(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	vsObjs []unstructured.Unstructured,
) {
	var targets []*unstructured.Unstructured
	for i := range vsObjs {
		vs := &vsObjs[i]
		if vs.GetDeletionTimestamp() != nil {
			continue
		}
		ns := vs.GetNamespace()
		if ns == "" || probefw.IsCoreSystemNamespace(ns) || probefw.IsProtectedSystemNamespace(ns) {
			continue
		}
		readyToUse, _ := k8smeta.NestedBool(vs.Object, "status", "readyToUse")
		if readyToUse {
			continue // NEVER touch readyToUse: true snapshots
		}
		if !volumeSnapshotHasError(vs) {
			continue // Only strictly terminal failed snapshots
		}
		ct := vs.GetCreationTimestamp().Time
		if ct.IsZero() || now.Sub(ct) <= volumeSnapshotFailedGCMinAge {
			continue
		}
		targets = append(targets, vs)
	}
	if len(targets) == 0 {
		return
	}

	ctx = heal.WithModuleIfUnset(ctx, CheckNameVolumeSnapshotLifecycleGuard)
	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{
		Key:        probefw.SelfHealKey(CheckNameVolumeSnapshotLifecycleGuard, "failed-snapshot-gc"),
		Now:        now,
		SkipBudget: true,
	})
	if unverifiable {
		c.IncError(ctx)
		return
	}
	if !proceed {
		return
	}

	deleted, failed, capped := reap.Sweep(ctx, log, targets, reap.Options[*unstructured.Unstructured]{
		Cap: volumeSnapshotFailedGCCap,
		Less: func(a, b *unstructured.Unstructured) bool {
			at, bt := a.GetCreationTimestamp().Time, b.GetCreationTimestamp().Time
			if !at.Equal(bt) {
				return at.Before(bt)
			}
			return a.GetNamespace()+"/"+a.GetName() < b.GetNamespace()+"/"+b.GetName()
		},
		Delete: func(dctx context.Context, vs *unstructured.Unstructured) error {
			if err := reap.DeleteObjectAdapter(dctx, heal.MutationOpts{
				CS:     c.CS,
				Obj:    vs,
				Action: "delete-failed-volumesnapshot",
				Now:    now,
				Policy: c.Policy,
			}, func(actx context.Context) error {
				return c.Dyn.Resource(k8smeta.GVRVolumeSnapshot).Namespace(vs.GetNamespace()).Delete(
					actx, vs.GetName(), kube.UIDDeleteOptions(vs.GetUID(), ""))
			}); err != nil {
				return err
			}
			volumeSnapshotFailedCollectedTotal.Inc()
			return nil
		},
		LogTarget: func(log logr.Logger, vs *unstructured.Unstructured) {
			log.Info("DELETE: failed VolumeSnapshot (>24h, readyToUse=false) garbage-collected",
				"volumesnapshot", vs.GetNamespace()+"/"+vs.GetName())
		},
		OnError: func(log logr.Logger, vs *unstructured.Unstructured, err error) {
			if apierrors.IsForbidden(err) {
				log.Info("SKIP: failed VolumeSnapshot GC forbidden (403)",
					"volumesnapshot", vs.GetNamespace()+"/"+vs.GetName(), "error", err)
				return
			}
			reap.DeleteErrorHandler("volumesnapshot",
				func(vs *unstructured.Unstructured) string { return vs.GetNamespace() + "/" + vs.GetName() },
				func() { c.IncError(ctx) })(log, vs, err)
		},
	})
	if capped {
		log.Info("failed-snapshot GC capped — remaining targets drain next sweep",
			"cap", volumeSnapshotFailedGCCap, "remaining", len(targets)-deleted-failed)
	}
}

func volumeSnapshotHasError(obj *unstructured.Unstructured) bool {
	if errMap, ok := k8smeta.NestedMap(obj.Object, "status", "error"); ok && len(errMap) > 0 {
		return true
	}
	if errStr, ok := k8smeta.NestedString(obj.Object, "status", "error"); ok && errStr != "" {
		return true
	}
	return false
}
