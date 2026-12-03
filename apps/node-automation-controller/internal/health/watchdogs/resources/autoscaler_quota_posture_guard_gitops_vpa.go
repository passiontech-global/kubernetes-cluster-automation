// autoscaler_quota_posture_guard_gitops_vpa.go — P0-4 GitOps ↔ HPA/KEDA
// spec.replicas conflict audit (including active clamping escalation) and
// P2-3 VPA unschedulable recommendation / EvictedByVPA thrash audit for
// autoscaler-quota-posture-guard. Strictly detect-only.
package resources

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	autoscalerGitOpsEventReason     = "GitOpsAutoscalerReplicaConflict"
	autoscalerVPAUnschedEventReason = "VPAUnschedulableRecommendation"

	autoscalerGitOpsActiveClampMinAge = 10 * time.Minute
	autoscalerGitOpsRecentSyncMaxAge  = 10 * time.Minute
	autoscalerVPAEvictionWindow       = time.Hour
	autoscalerVPAEvictionFutureSkew   = time.Minute
	autoscalerVPAEvictionThreshold    = 5

	vpaReasonCPUExceedsAlloc = "cpu_exceeds_node_allocatable"
	vpaReasonMemExceedsAlloc = "memory_exceeds_node_allocatable"
	vpaReasonEvictionThrash  = "eviction_thrash"
)

type autoscalerWorkloadInfo struct {
	key            autoscalerPostureTargetKey
	apiVersion     string
	uid            types.UID
	obj            metav1.Object
	statusReplicas int32
}

type autoscalerArgoConflict struct {
	appName  string
	syncTime time.Time
}

func (c *autoscalerPostureCheck) autoscalerPostureAuditGitOpsConflicts(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	gitopsRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	hpas, err := c.AllHPAs(ctx)
	hpaBlocked := false
	if err != nil {
		if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
			log.V(1).Info("HorizontalPodAutoscaler list skipped", "error", err)
		} else {
			summaryRep.InfraErr(fmt.Errorf("list hpas: %w", err))
		}
		hpaBlocked = true
	}

	var sos []unstructured.Unstructured
	kedaBlocked := false
	if c.Dyn != nil {
		var soAvail bool
		sos, soAvail, kedaBlocked = c.ListOptionalCRD(ctx, log, k8smeta.GVRKedaScaledObject, probefw.OptionalCRDOpts{
			Kind:       "ScaledObject",
			Rep:        gitopsRep,
			SummaryRep: summaryRep,
			CarryPred: func(_ string, lv []string) bool {
				return len(lv) >= 5 && strings.HasPrefix(lv[4], "ScaledObject/")
			},
		})
		_ = soAvail
	}

	var argoApps []unstructured.Unstructured
	argoBlocked := false
	if c.Dyn != nil {
		var argoAvail bool
		argoApps, argoAvail, argoBlocked = c.ListOptionalCRD(ctx, log, k8smeta.GVRArgoCDApplication, probefw.OptionalCRDOpts{
			Kind:       "Application",
			Rep:        gitopsRep,
			SummaryRep: summaryRep,
			CarryPred: func(_ string, lv []string) bool {
				return len(lv) >= 4 && lv[3] == "argocd"
			},
		})
		_ = argoAvail
	}

	workloads, wlErr := c.collectAutoscalerTargetWorkloads(ctx, log, summaryRep)
	if wlErr != nil {
		gitopsRep.CarryLedgerTo(&c.gitopsEmitted, "workload list error", summaryRep, nil)
		return
	}
	if hpaBlocked {
		gitopsRep.CarryLedgerTo(&c.gitopsEmitted, "hpa list skipped", summaryRep, func(_ string, lv []string) bool {
			return len(lv) >= 5 && strings.HasPrefix(lv[4], "HPA/")
		})
	}

	argoByTarget := map[autoscalerPostureTargetKey]autoscalerArgoConflict{}
	if !argoBlocked {
		for i := range argoApps {
			app := &argoApps[i]
			if app.GetDeletionTimestamp() != nil {
				continue
			}
			selfHeal, _ := k8smeta.NestedBool(app.Object, "spec", "syncPolicy", "automated", "selfHeal")
			if !selfHeal {
				continue
			}
			c.indexArgoAppConflicts(app, workloads, argoByTarget)
		}
	}

	liveClampKeys := map[string]bool{}
	coveredByAutoscaler := map[autoscalerPostureTargetKey]bool{}
	if hpaBlocked {
		for _, lv := range c.gitopsEmitted.Last() {
			if len(lv) >= 5 && strings.HasPrefix(lv[4], "HPA/") {
				coveredByAutoscaler[autoscalerPostureTargetKey{
					namespace: lv[0],
					kind:      lv[2],
					name:      lv[1],
				}] = true
			}
		}
	}

	if !hpaBlocked {
		for i := range hpas {
			hpa := &hpas[i]
			if hpa.DeletionTimestamp != nil || !isAutoscalerTargetKind(hpa.Spec.ScaleTargetRef.Kind) || hpa.Spec.ScaleTargetRef.Name == "" {
				continue
			}
			tkey := autoscalerPostureTargetKey{
				namespace: hpa.Namespace,
				kind:      hpa.Spec.ScaleTargetRef.Kind,
				name:      hpa.Spec.ScaleTargetRef.Name,
			}
			wl := workloads[tkey]
			argoC, hasArgo := argoByTarget[tkey]
			mfGitops, mfGitopsTime, mfAuto := autoscalerManagedFieldsConflict(wl)

			if !hasArgo && (mfGitops == "" || mfAuto == "") {
				continue
			}
			coveredByAutoscaler[tkey] = true

			gitopsLabel := resolveGitOpsConflictLabel(hasArgo, mfGitops)
			autoscalerLabel := "HPA/" + hpa.Name

			activeClamping := false
			if wl != nil {
				minRep := int32(1)
				if hpa.Spec.MinReplicas != nil {
					minRep = *hpa.Spec.MinReplicas
				}
				if wl.statusReplicas <= minRep && hpa.Status.DesiredReplicas > hpa.Status.CurrentReplicas {
					clampKey := tkey.namespace + "/" + tkey.kind + "/" + tkey.name + "/" + autoscalerLabel
					liveClampKeys[clampKey] = true
					first, ready := c.gitopsClampFirstSeen.Observe(clampKey, now)
					latestSync := maxTime(argoC.syncTime, mfGitopsTime)
					recentSyncOK := !latestSync.IsZero() && now.Sub(latestSync) <= autoscalerGitOpsRecentSyncMaxAge
					if ready && now.Sub(first) >= autoscalerGitOpsActiveClampMinAge && recentSyncOK {
						activeClamping = true
					}
				}
			}

			c.recordGitOpsAutoscalerConflict(ctx, log, now, gitopsRep, summaryRep, tkey, wl,
				corev1.ObjectReference{
					APIVersion: "autoscaling/v2",
					Kind:       "HorizontalPodAutoscaler",
					Namespace:  hpa.Namespace,
					Name:       hpa.Name,
					UID:        hpa.UID,
				},
				gitopsLabel, autoscalerLabel, argoC.appName, activeClamping)
		}
	}
	if !hpaBlocked {
		c.gitopsClampFirstSeen.Prune(func(k string) bool { return liveClampKeys[k] })
	}

	if !kedaBlocked {
		for i := range sos {
			so := &sos[i]
			if so.GetDeletionTimestamp() != nil {
				continue
			}
			targetKind, _ := k8smeta.NestedString(so.Object, "spec", "scaleTargetRef", "kind")
			if targetKind == "" {
				targetKind = "Deployment"
			}
			targetName, _ := k8smeta.NestedString(so.Object, "spec", "scaleTargetRef", "name")
			if !isAutoscalerTargetKind(targetKind) || targetName == "" {
				continue
			}
			tkey := autoscalerPostureTargetKey{
				namespace: so.GetNamespace(),
				kind:      targetKind,
				name:      targetName,
			}
			wl := workloads[tkey]
			argoC, hasArgo := argoByTarget[tkey]
			mfGitops, _, mfAuto := autoscalerManagedFieldsConflict(wl)

			if !hasArgo && (mfGitops == "" || mfAuto == "") {
				continue
			}
			coveredByAutoscaler[tkey] = true

			gitopsLabel := resolveGitOpsConflictLabel(hasArgo, mfGitops)
			autoscalerLabel := "ScaledObject/" + so.GetName()
			c.recordGitOpsAutoscalerConflict(ctx, log, now, gitopsRep, summaryRep, tkey, wl,
				corev1.ObjectReference{
					APIVersion: "keda.sh/v1alpha1",
					Kind:       "ScaledObject",
					Namespace:  so.GetNamespace(),
					Name:       so.GetName(),
					UID:        so.GetUID(),
				},
				gitopsLabel, autoscalerLabel, argoC.appName, false)
		}
	}

	// Also flag workloads whose managedFields show dual ownership of spec.replicas
	// between a GitOps manager and kube-controller-manager/keda-operator even when
	// no matching HPA/ScaledObject was covered above.
	var extraKeys []autoscalerPostureTargetKey
	for tkey, wl := range workloads {
		if coveredByAutoscaler[tkey] {
			continue
		}
		mfGitops, _, mfAuto := autoscalerManagedFieldsConflict(wl)
		if mfGitops == "" || mfAuto == "" {
			continue
		}
		extraKeys = append(extraKeys, tkey)
	}
	slices.SortFunc(extraKeys, func(a, b autoscalerPostureTargetKey) int {
		if x := cmp.Compare(a.namespace, b.namespace); x != 0 {
			return x
		}
		if x := cmp.Compare(a.kind, b.kind); x != 0 {
			return x
		}
		return cmp.Compare(a.name, b.name)
	})
	for _, tkey := range extraKeys {
		wl := workloads[tkey]
		mfGitops, _, mfAuto := autoscalerManagedFieldsConflict(wl)
		gitopsLabel := resolveGitOpsConflictLabel(false, mfGitops)
		c.recordGitOpsAutoscalerConflict(ctx, log, now, gitopsRep, summaryRep, tkey, wl,
			corev1.ObjectReference{
				APIVersion: wl.apiVersion,
				Kind:       wl.key.kind,
				Namespace:  wl.key.namespace,
				Name:       wl.key.name,
				UID:        wl.uid,
			},
			gitopsLabel, mfAuto, "", false)
	}
}

func (c *autoscalerPostureCheck) recordGitOpsAutoscalerConflict(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	gitopsRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	tkey autoscalerPostureTargetKey,
	wl *autoscalerWorkloadInfo,
	fallbackRef corev1.ObjectReference,
	gitopsLabel, autoscalerLabel, argoApp string,
	activeClamping bool,
) {
	tupleKey := tkey.namespace + "/" + tkey.kind + "/" + tkey.name + "/" + gitopsLabel + "/" + autoscalerLabel
	gitopsRep.Flag(autoscalerPostureGitOpsConflictGauge, tupleKey,
		[]string{tkey.namespace, tkey.name, tkey.kind, gitopsLabel, autoscalerLabel})

	sourceHint := gitopsLabel
	if argoApp != "" {
		sourceHint = fmt.Sprintf("ArgoCD Application %s (selfHeal=true missing ignoreDifferences /spec/replicas)", argoApp)
	}
	var detail string
	cdSuffix := ""
	if activeClamping {
		cdSuffix = ".clamping"
		detail = fmt.Sprintf(`reason="active_clamping" %s %s/%s replicas clamped by %s vs %s`,
			tkey.kind, tkey.namespace, tkey.name, sourceHint, autoscalerLabel)
		log.Info("ESCALATE: active GitOps/autoscaler replica clamping",
			"reason", "active_clamping",
			"namespace", tkey.namespace,
			"kind", tkey.kind,
			"workload", tkey.name,
			"gitops", gitopsLabel,
			"autoscaler", autoscalerLabel)
	} else {
		detail = fmt.Sprintf("GitOps %s conflicts with %s on %s %s/%s spec.replicas",
			sourceHint, autoscalerLabel, tkey.kind, tkey.namespace, tkey.name)
	}
	summaryRep.Find(detail)

	regarding := fallbackRef
	if wl != nil {
		regarding = corev1.ObjectReference{
			APIVersion: wl.apiVersion,
			Kind:       wl.key.kind,
			Namespace:  wl.key.namespace,
			Name:       wl.key.name,
			UID:        wl.uid,
		}
	}
	cdKey := "gitops.autoscaler." + tkey.namespace + "." + tkey.kind + "." + tkey.name + "." + autoscalerLabel + cdSuffix
	c.autoscalerPostureEmitEvent(ctx, log, now, tkey.namespace, regarding,
		autoscalerGitOpsEventReason, cdKey, detail)
}

func (c *autoscalerPostureCheck) collectAutoscalerTargetWorkloads(
	ctx context.Context,
	log logr.Logger,
	summaryRep *probefw.SweepReport,
) (map[autoscalerPostureTargetKey]*autoscalerWorkloadInfo, error) {
	out := map[autoscalerPostureTargetKey]*autoscalerWorkloadInfo{}

	deps, err := c.AllDeployments(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			summaryRep.InfraErr(fmt.Errorf("list deployments: %w", err))
		}
		return nil, err
	}
	for i := range deps {
		d := &deps[i]
		if d.DeletionTimestamp != nil {
			continue
		}
		k := autoscalerPostureTargetKey{namespace: d.Namespace, kind: "Deployment", name: d.Name}
		out[k] = &autoscalerWorkloadInfo{
			key:            k,
			apiVersion:     "apps/v1",
			uid:            d.UID,
			obj:            d,
			statusReplicas: d.Status.Replicas,
		}
	}

	stss, err := c.AllStatefulSets(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			summaryRep.InfraErr(fmt.Errorf("list statefulsets: %w", err))
		}
		return nil, err
	}
	for i := range stss {
		s := &stss[i]
		if s.DeletionTimestamp != nil {
			continue
		}
		k := autoscalerPostureTargetKey{namespace: s.Namespace, kind: "StatefulSet", name: s.Name}
		out[k] = &autoscalerWorkloadInfo{
			key:            k,
			apiVersion:     "apps/v1",
			uid:            s.UID,
			obj:            s,
			statusReplicas: s.Status.Replicas,
		}
	}

	if c.Dyn != nil {
		rollouts, roAvail, _ := c.ListOptionalCRD(ctx, log, k8smeta.GVRArgoRollout, probefw.OptionalCRDOpts{
			Kind:       "Rollout",
			SummaryRep: summaryRep,
		})
		if roAvail {
			for i := range rollouts {
				r := &rollouts[i]
				if r.GetDeletionTimestamp() != nil {
					continue
				}
				reps, _ := k8smeta.NestedInt64(r.Object, "status", "replicas")
				k := autoscalerPostureTargetKey{namespace: r.GetNamespace(), kind: "Rollout", name: r.GetName()}
				out[k] = &autoscalerWorkloadInfo{
					key:            k,
					apiVersion:     "argoproj.io/v1alpha1",
					uid:            r.GetUID(),
					obj:            r,
					statusReplicas: int32(reps),
				}
			}
		}
	}

	return out, nil
}

func (c *autoscalerPostureCheck) indexArgoAppConflicts(
	app *unstructured.Unstructured,
	workloads map[autoscalerPostureTargetKey]*autoscalerWorkloadInfo,
	out map[autoscalerPostureTargetKey]autoscalerArgoConflict,
) {
	destNS, _ := k8smeta.NestedString(app.Object, "spec", "destination", "namespace")
	syncTime := argoAppRecentSyncTime(app)
	resources, _ := k8smeta.NestedSlice(app.Object, "status", "resources")

	matched := false
	for _, rawRes := range resources {
		rm, ok := rawRes.(map[string]any)
		if !ok {
			continue
		}
		kind, _ := k8smeta.NestedString(rm, "kind")
		name, _ := k8smeta.NestedString(rm, "name")
		ns, _ := k8smeta.NestedString(rm, "namespace")
		group, _ := k8smeta.NestedString(rm, "group")
		if ns == "" {
			ns = destNS
		}
		if !isAutoscalerTargetKind(kind) || name == "" || ns == "" {
			continue
		}
		matched = true
		if argoAppIgnoresReplicas(app, group, kind, ns, name) {
			continue
		}
		tkey := autoscalerPostureTargetKey{namespace: ns, kind: kind, name: name}
		out[tkey] = autoscalerArgoConflict{appName: app.GetName(), syncTime: syncTime}
	}

	// Fallback for lightweight fixtures or pre-sync apps without status.resources:
	// match tracked workloads via ArgoCD tracking-id annotation or instance label.
	if !matched {
		for tkey, wl := range workloads {
			if wl == nil || wl.obj == nil {
				continue
			}
			if destNS != "" && tkey.namespace != destNS {
				continue
			}
			annos := wl.obj.GetAnnotations()
			labels := wl.obj.GetLabels()
			tracking := annos["argocd.argoproj.io/tracking-id"]
			if !strings.HasPrefix(tracking, app.GetName()+":") && labels["app.kubernetes.io/instance"] != app.GetName() {
				continue
			}
			group := "apps"
			if tkey.kind == "Rollout" {
				group = "argoproj.io"
			}
			if argoAppIgnoresReplicas(app, group, tkey.kind, tkey.namespace, tkey.name) {
				continue
			}
			out[tkey] = autoscalerArgoConflict{appName: app.GetName(), syncTime: syncTime}
		}
	}
}

func argoAppIgnoresReplicas(app *unstructured.Unstructured, group, kind, ns, name string) bool {
	diffs, found := k8smeta.NestedSlice(app.Object, "spec", "ignoreDifferences")
	if !found {
		return false
	}
	for _, rawDiff := range diffs {
		dm, ok := rawDiff.(map[string]any)
		if !ok {
			continue
		}
		dg, _ := k8smeta.NestedString(dm, "group")
		dk, _ := k8smeta.NestedString(dm, "kind")
		dn, _ := k8smeta.NestedString(dm, "name")
		dns, _ := k8smeta.NestedString(dm, "namespace")
		if dg != "" && group != "" && dg != group {
			continue
		}
		if dk != "" && dk != kind {
			continue
		}
		if dn != "" && dn != name {
			continue
		}
		if dns != "" && dns != ns {
			continue
		}
		ptrs, _ := k8smeta.NestedStringSlice(dm, "jsonPointers")
		for _, p := range ptrs {
			clean := strings.TrimSpace(p)
			if clean == "/spec/replicas" || clean == "spec/replicas" || clean == "/spec" || clean == "spec" {
				return true
			}
		}
		jqs, _ := k8smeta.NestedStringSlice(dm, "jqPathExpressions")
		for _, j := range jqs {
			clean := strings.TrimSpace(j)
			if clean == ".spec.replicas" || clean == "spec.replicas" || clean == ".spec.replicas?" || clean == ".spec" {
				return true
			}
		}
	}
	return false
}

func argoAppRecentSyncTime(app *unstructured.Unstructured) time.Time {
	for _, path := range [][]string{
		{"status", "operationState", "finishedAt"},
		{"status", "operationState", "startedAt"},
		{"status", "reconciledAt"},
	} {
		s, ok := k8smeta.NestedString(app.Object, path...)
		if !ok || s == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func autoscalerManagedFieldsConflict(wl *autoscalerWorkloadInfo) (gitopsMgr string, gitopsTime time.Time, autoscalerMgr string) {
	if wl == nil || wl.obj == nil {
		return "", time.Time{}, ""
	}
	if heal.FluxManagerOf(wl.obj) == "" {
		return "", time.Time{}, ""
	}
	for _, mf := range wl.obj.GetManagedFields() {
		if mf.Manager == "" || mf.Subresource == "status" {
			continue
		}
		if !managedFieldsOwnsSpecReplicas(mf.FieldsV1) {
			continue
		}
		lower := strings.ToLower(mf.Manager)
		switch {
		case isGitOpsManagerName(lower):
			if gitopsMgr == "" {
				gitopsMgr = mf.Manager
			}
			if mf.Time != nil && !mf.Time.IsZero() && (gitopsTime.IsZero() || mf.Time.Time.After(gitopsTime)) {
				gitopsTime = mf.Time.Time
			}
		case strings.Contains(lower, "kube-controller-manager"):
			if autoscalerMgr == "" {
				autoscalerMgr = "kube-controller-manager"
			}
		case strings.Contains(lower, "keda-operator"):
			autoscalerMgr = "keda-operator"
		}
	}
	return gitopsMgr, gitopsTime, autoscalerMgr
}

func managedFieldsOwnsSpecReplicas(fv1 *metav1.FieldsV1) bool {
	if fv1 == nil {
		return false
	}
	raw := fv1.GetRawBytes()
	if len(raw) == 0 {
		return false
	}
	var tree map[string]any
	if err := json.Unmarshal(raw, &tree); err != nil {
		return false
	}
	specNode, ok := tree["f:spec"].(map[string]any)
	if !ok {
		return false
	}
	_, hasReplicas := specNode["f:replicas"]
	return hasReplicas
}

func isGitOpsManagerName(lower string) bool {
	return strings.Contains(lower, "helm-controller") ||
		strings.Contains(lower, "kustomize-controller") ||
		strings.Contains(lower, "argocd-controller") ||
		strings.Contains(lower, "argocd-application-controller")
}

func resolveGitOpsConflictLabel(hasArgo bool, mfGitops string) string {
	if hasArgo || strings.Contains(strings.ToLower(mfGitops), "argocd") {
		return "argocd"
	}
	if mfGitops != "" {
		return mfGitops
	}
	return "gitops"
}

func isAutoscalerTargetKind(kind string) bool {
	return kind == "Deployment" || kind == "StatefulSet" || kind == "Rollout"
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// ---------------------------------------------------------------------------
// P2-3 part 1: VPA Unschedulable Recommendation / Eviction Thrash (detect-only)
// ---------------------------------------------------------------------------

type vpaTargetRefEntry struct {
	vpaName string
	ns      string
	kind    string
	target  string
	uid     types.UID
}

func (c *autoscalerPostureCheck) autoscalerPostureAuditVPAUnschedulable(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	vpaUnschedRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	if c.Dyn == nil {
		return
	}
	vpas, vpaAvail, vpaBlocked := c.ListOptionalCRD(ctx, log, autoscalerPostureVPAGVR, probefw.OptionalCRDOpts{
		Kind:       "VerticalPodAutoscaler",
		Rep:        vpaUnschedRep,
		SummaryRep: summaryRep,
	})
	if vpaBlocked || !vpaAvail {
		return
	}

	nodes, nodeErr := c.AllNodes(ctx)
	nodesOK := false
	var maxCPU, maxMem resource.Quantity
	hasReadyWorker := false
	if nodeErr != nil {
		if apierrors.IsForbidden(nodeErr) {
			log.V(1).Info("Node list skipped (403) — VPA allocatable check deferred", "error", nodeErr)
		} else {
			summaryRep.InfraErr(fmt.Errorf("list nodes: %w", nodeErr))
		}
		vpaUnschedRep.CarryLedgerTo(&c.vpaUnschedEmitted, "node list skipped", summaryRep, func(_ string, lv []string) bool {
			return len(lv) >= 3 && (lv[2] == vpaReasonCPUExceedsAlloc || lv[2] == vpaReasonMemExceedsAlloc)
		})
	} else {
		nodesOK = true
		for i := range nodes {
			n := &nodes[i]
			if n.DeletionTimestamp != nil || !kube.IsWorkerNode(n) || !kube.NodeReady(n) {
				continue
			}
			hasReadyWorker = true
			if cpu, ok := n.Status.Allocatable[corev1.ResourceCPU]; ok && cpu.Cmp(maxCPU) > 0 {
				maxCPU = cpu.DeepCopy()
			}
			if mem, ok := n.Status.Allocatable[corev1.ResourceMemory]; ok && mem.Cmp(maxMem) > 0 {
				maxMem = mem.DeepCopy()
			}
		}
	}

	var vpaRefs []vpaTargetRefEntry
	vpaUIDByKey := map[string]types.UID{}
	for i := range vpas {
		vpa := &vpas[i]
		if vpa.GetDeletionTimestamp() != nil {
			continue
		}
		ns := vpa.GetNamespace()
		name := vpa.GetName()
		vpaUIDByKey[ns+"/"+name] = vpa.GetUID()
		tk, _ := k8smeta.NestedString(vpa.Object, "spec", "targetRef", "kind")
		tn, _ := k8smeta.NestedString(vpa.Object, "spec", "targetRef", "name")
		if tn != "" {
			vpaRefs = append(vpaRefs, vpaTargetRefEntry{
				vpaName: name,
				ns:      ns,
				kind:    tk,
				target:  tn,
				uid:     vpa.GetUID(),
			})
		}

		if !nodesOK || !hasReadyWorker {
			continue
		}
		sumCPU, sumMem := vpaTargetRecommendationSums(vpa)
		if !maxCPU.IsZero() && sumCPU.Cmp(maxCPU) > 0 {
			c.flagVPAUnsched(ctx, log, now, vpaUnschedRep, summaryRep, ns, name, vpa.GetUID(),
				vpaReasonCPUExceedsAlloc,
				fmt.Sprintf("VPA %s/%s target CPU %s exceeds max Ready worker allocatable %s",
					ns, name, sumCPU.String(), maxCPU.String()))
		}
		if !maxMem.IsZero() && sumMem.Cmp(maxMem) > 0 {
			c.flagVPAUnsched(ctx, log, now, vpaUnschedRep, summaryRep, ns, name, vpa.GetUID(),
				vpaReasonMemExceedsAlloc,
				fmt.Sprintf("VPA %s/%s target memory %s exceeds max Ready worker allocatable %s",
					ns, name, sumMem.String(), maxMem.String()))
		}
	}

	events, evErr := c.EventsWithReason(ctx, "EvictedByVPA")
	if evErr != nil {
		if apierrors.IsForbidden(evErr) {
			log.V(1).Info("Event list skipped (403) — EvictedByVPA check deferred", "error", evErr)
		} else {
			summaryRep.InfraErr(fmt.Errorf("list events: %w", evErr))
		}
		vpaUnschedRep.CarryLedgerTo(&c.vpaUnschedEmitted, "event list skipped", summaryRep, func(_ string, lv []string) bool {
			return len(lv) >= 3 && lv[2] == vpaReasonEvictionThrash
		})
		return
	}

	evictCounts := map[string]int{}
	evictDisplay := map[string]struct{ ns, vpaName, workload string }{}
	for i := range events {
		ev := &events[i]
		ts := vpaEventTimestamp(ev)
		if ts.IsZero() || now.Sub(ts) > autoscalerVPAEvictionWindow || ts.Sub(now) > autoscalerVPAEvictionFutureSkew {
			continue
		}
		ns := ev.Namespace
		if ns == "" {
			ns = ev.InvolvedObject.Namespace
		}
		if ns == "" {
			continue
		}
		vpaName, workloadLabel := c.resolveVPAThrashAttribution(ctx, ns, ev.InvolvedObject, vpaRefs)
		key := ns + "/" + vpaName
		cnt := vpaEventCountInWindow(ev, now)
		evictCounts[key] += cnt
		if _, ok := evictDisplay[key]; !ok {
			evictDisplay[key] = struct{ ns, vpaName, workload string }{
				ns:       ns,
				vpaName:  vpaName,
				workload: workloadLabel,
			}
		}
	}

	var thrashKeys []string
	for k, cnt := range evictCounts {
		if cnt >= autoscalerVPAEvictionThreshold {
			thrashKeys = append(thrashKeys, k)
		}
	}
	slices.Sort(thrashKeys)
	for _, k := range thrashKeys {
		info := evictDisplay[k]
		cnt := evictCounts[k]
		uid := vpaUIDByKey[info.ns+"/"+info.vpaName]
		c.flagVPAUnsched(ctx, log, now, vpaUnschedRep, summaryRep, info.ns, info.vpaName, uid,
			vpaReasonEvictionThrash,
			fmt.Sprintf("VPA %s/%s eviction thrash: %d EvictedByVPA events in trailing 1h for %s",
				info.ns, info.vpaName, cnt, info.workload))
	}
}

func (c *autoscalerPostureCheck) flagVPAUnsched(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	vpaUnschedRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	ns, vpaName string,
	uid types.UID,
	reason, detail string,
) {
	tupleKey := ns + "/" + vpaName + "/" + reason
	vpaUnschedRep.Flag(autoscalerPostureVPAUnschedGauge, tupleKey, []string{ns, vpaName, reason})
	summaryRep.Find(detail)
	c.autoscalerPostureEmitEvent(ctx, log, now, ns,
		corev1.ObjectReference{
			APIVersion: "autoscaling.k8s.io/v1",
			Kind:       "VerticalPodAutoscaler",
			Namespace:  ns,
			Name:       vpaName,
			UID:        uid,
		},
		autoscalerVPAUnschedEventReason,
		"vpa.unsched."+ns+"."+vpaName+"."+reason,
		detail)
}

func vpaTargetRecommendationSums(vpa *unstructured.Unstructured) (cpuSum, memSum resource.Quantity) {
	recs, found := k8smeta.NestedSlice(vpa.Object, "status", "recommendation", "containerRecommendations")
	if !found {
		return cpuSum, memSum
	}
	for _, raw := range recs {
		rm, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		target, ok := rm["target"].(map[string]any)
		if !ok {
			continue
		}
		if cpuStr, ok := target["cpu"].(string); ok && cpuStr != "" {
			if q, err := resource.ParseQuantity(cpuStr); err == nil {
				cpuSum.Add(q)
			}
		}
		if memStr, ok := target["memory"].(string); ok && memStr != "" {
			if q, err := resource.ParseQuantity(memStr); err == nil {
				memSum.Add(q)
			}
		}
	}
	return cpuSum, memSum
}

func vpaEventTimestamp(ev *corev1.Event) time.Time {
	return k8sevents.EventTime(ev)
}

func vpaEventCountInWindow(ev *corev1.Event, now time.Time) int {
	var seriesCount int32
	if ev.Series != nil {
		seriesCount = ev.Series.Count
	}
	cnt := max(int(ev.Count), int(seriesCount), 1)
	if cnt <= 1 {
		return cnt
	}
	// Cumulative ev.Count / Series.Count over days must not be counted as >=5
	// evictions within the trailing 1h window when FirstTimestamp (or EventTime
	// for an events.k8s.io Series, or CreationTimestamp fallback) predates the
	// window; count only the latest in-window occurrence.
	firstSeen := ev.FirstTimestamp.Time
	if firstSeen.IsZero() && ev.Series != nil {
		firstSeen = ev.EventTime.Time
	}
	if firstSeen.IsZero() {
		firstSeen = ev.CreationTimestamp.Time
	}
	if !firstSeen.IsZero() && now.Sub(firstSeen) > autoscalerVPAEvictionWindow {
		return 1
	}
	return cnt
}

func (c *autoscalerPostureCheck) resolveVPAThrashAttribution(
	ctx context.Context,
	ns string,
	ref corev1.ObjectReference,
	vpaRefs []vpaTargetRefEntry,
) (vpaName, workloadLabel string) {
	if ref.Kind == "VerticalPodAutoscaler" && ref.Name != "" {
		return ref.Name, ref.Name
	}

	targetKind := ref.Kind
	targetName := ref.Name
	if ref.Kind == "Pod" && ref.Name != "" {
		if pod, err := c.Pod(ctx, ns, ref.Name); err == nil && pod != nil {
			if ctrl := metav1.GetControllerOf(pod); ctrl != nil {
				targetKind = ctrl.Kind
				targetName = ctrl.Name
				if ctrl.Kind == "ReplicaSet" {
					if rs, rerr := c.ReplicaSet(ctx, ns, ctrl.Name); rerr == nil && rs != nil {
						if rsCtrl := metav1.GetControllerOf(rs); rsCtrl != nil {
							targetKind = rsCtrl.Kind
							targetName = rsCtrl.Name
						}
					}
				}
			}
		}
	} else if ref.Kind == "ReplicaSet" && ref.Name != "" {
		if rs, rerr := c.ReplicaSet(ctx, ns, ref.Name); rerr == nil && rs != nil {
			if rsCtrl := metav1.GetControllerOf(rs); rsCtrl != nil {
				targetKind = rsCtrl.Kind
				targetName = rsCtrl.Name
			}
		}
	}

	// Exact match against VPA targetRef.
	for _, vr := range vpaRefs {
		if vr.ns == ns && vr.target == targetName && (vr.kind == "" || targetKind == "" || vr.kind == targetKind) {
			return vr.vpaName, targetKind + "/" + targetName
		}
	}

	// Evicted Pod may already be deleted from the pod census: pick longest matching VPA targetRef prefix.
	bestLen := -1
	bestVPA := ""
	bestWL := ""
	for _, vr := range vpaRefs {
		if vr.ns != ns {
			continue
		}
		if ref.Name == vr.target || strings.HasPrefix(ref.Name, vr.target+"-") {
			if len(vr.target) > bestLen {
				bestLen = len(vr.target)
				bestVPA = vr.vpaName
				bestWL = vr.kind + "/" + vr.target
			}
		}
	}
	if bestVPA != "" {
		return bestVPA, bestWL
	}
	if targetKind != "" && targetName != "" {
		return targetName, targetKind + "/" + targetName
	}
	return "unknown", "unknown"
}
