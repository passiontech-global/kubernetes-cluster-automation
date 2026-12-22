// image_resilience_auditor.go — Wave 4C #14 critical workload mutable-image
// resilience auditor (image-resilience-auditor): audits Deployments,
// StatefulSets, DaemonSets, and standalone/orphan Pods in configured critical
// namespaces (NODE_AUTOMATION_IMAGE_AUDIT_NAMESPACES) for imagePullPolicy=Always
// and mutable/unpinned image tags (:latest, :main, :master, or untagged
// without @sha256: digest), skipping terminating workloads and objects carrying
// passiontech.dev/mutable-image-exempt=true.
//
// Emits GaugeLedger-managed node_automation_workload_image_resilience_risk
// {namespace,workload,reason} via SweepReport.Flag and returns PASS by default
// unless NODE_AUTOMATION_IMAGE_RESILIENCE_FAIL_ON_RISK=true.
package lifecycle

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
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	CheckNameImageResilienceAuditor = "image-resilience-auditor"

	defaultImageAuditNamespaces = "kube-system,node-ops,linkerd,cilium,prometheus-operator,victoria-metrics,cert-manager,flux-system,argocd,medik8s"

	imageRiskPullPolicyAlways = "pull_policy_always"
	imageRiskMutableTag       = "mutable_tag"

	emptyDirMediumMemory          = "memory"
	emptyDirMediumDisk            = "disk"
	emptyDirEventCooldown         = time.Hour
	imageResilienceMaxEventsSweep = 20
)

var (
	workloadImageResilienceRiskGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_workload_image_resilience_risk",
		Help: "1 while a critical-namespace workload uses imagePullPolicy=Always or a mutable/unpinned image tag.",
	}, []string{"namespace", "workload", "reason"})

	unboundedEmptyDirGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_unbounded_emptydir",
		Help: "1 while an active workload uses an emptyDir volume without sizeLimit (memory = host OOM vector, disk = inode/DiskPressure vector).",
	}, []string{"namespace", "workload", "medium"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(workloadImageResilienceRiskGauge, unboundedEmptyDirGauge, ghostEphemeralStorageGauge)
}

type imageAuditRisk struct {
	ns       string
	workload string
	reason   string
}

type emptyDirAuditRisk struct {
	ns       string
	workload string
	medium   string
}

type imageResilienceAuditorCheck struct {
	deps *probefw.Deps

	auditNamespaces            map[string]bool
	failOnRisk                 bool
	ephemeralBloatEvictEnabled bool
	cadence                    probefw.HeavyCadence
	lastWorkloadRisks          []imageAuditRisk
	lastEmptyDirRisks          []emptyDirAuditRisk
	emptyDirEmitted            state.GaugeLedger[string]
	ghostEphemeralEmitted      state.GaugeLedger[string]
	imageVolumeEmitted         state.GaugeLedger[string]
	emptyDirEvents             state.CooldownSet
}

// NewImageResilienceAuditorCheck builds the image-resilience-auditor check,
// resolving its namespace allowlist, fail-on-risk gate, and ephemeral-bloat
// eviction gate once at construction.
func NewImageResilienceAuditorCheck(d *probefw.Deps) probefw.Check {
	nsRaw := envx.Getenv("NODE_AUTOMATION_IMAGE_AUDIT_NAMESPACES", defaultImageAuditNamespaces)
	c := &imageResilienceAuditorCheck{
		deps:                       d,
		auditNamespaces:            kube.ParseCommaSet(nsRaw),
		failOnRisk:                 envx.Gate("NODE_AUTOMATION_IMAGE_RESILIENCE_FAIL_ON_RISK", false),
		ephemeralBloatEvictEnabled: envx.Gate("NODE_AUTOMATION_EPHEMERAL_BLOAT_EVICT_ENABLED", false),
		cadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameImageResilienceAuditor,
		},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameImageResilienceAuditor,
		Gauge:     workloadImageResilienceRiskGauge,
		Delete:    workloadImageResilienceRiskGauge.DeleteLabelValues,
		WhyPrefix: "workload image resilience risk: ",
		Run:       c.run,
	})
}

func (c *imageResilienceAuditorCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	now := sc.Now
	log := sc.Log
	c.emptyDirEvents.PruneExpired(now, 2*emptyDirEventCooldown)
	if c.cadence.Interval == 0 && c.cadence.Cycles == 0 {
		c.cadence.Interval = probefw.HeavyScanInterval
	}
	if c.cadence.StaggerKey == "" {
		c.cadence.StaggerKey = CheckNameImageResilienceAuditor
	}

	var pods []corev1.Pod
	if due, _ := c.cadence.DueIn(ctx, now); due {
		var err error
		var workloadRisks []imageAuditRisk
		var emptyDirRisks []emptyDirAuditRisk
		pods, workloadRisks, emptyDirRisks, err = c.scanWorkloadsAndEmptyDirs(ctx, log, now)
		if err != nil {
			return probefw.Result{Infra: err}
		}
		c.lastWorkloadRisks = workloadRisks
		c.lastEmptyDirRisks = emptyDirRisks
		c.cadence.Record(now, probefw.Result{Pass: true})
	} else {
		var err error
		pods, err = c.deps.AllPods(ctx)
		if err != nil {
			return probefw.Result{Infra: fmt.Errorf("list pods: %w", err)}
		}
	}

	var emptyDirRep probefw.SweepReport
	var ghostEphemeralRep probefw.SweepReport
	var imageVolumeRep probefw.SweepReport
	flagged := map[string]bool{}
	emptyDirFlagged := map[string]bool{}

	for _, r := range c.lastWorkloadRisks {
		c.recordRisk(&sc.Report, flagged, r.ns, r.workload, r.reason)
	}
	for _, r := range c.lastEmptyDirRisks {
		key := r.ns + "/" + r.workload + "/" + r.medium
		if emptyDirFlagged[key] {
			continue
		}
		emptyDirFlagged[key] = true
		emptyDirRep.Flag(unboundedEmptyDirGauge, key, []string{r.ns, r.workload, r.medium})
		if c.failOnRisk {
			sc.Report.Find(fmt.Sprintf("%s/%s (unbounded_emptydir_%s)", r.ns, r.workload, r.medium))
		}
	}

	c.auditGhostEphemeralStorage(ctx, log, now, pods, &sc.Report, &ghostEphemeralRep)
	c.auditImageVolumes(ctx, sc, pods, &imageVolumeRep)

	imageVolumeRep.Close(&c.imageVolumeEmitted, metrics.ImageVolumeIssue.DeleteLabelValues)
	ghostEphemeralRep.Close(&c.ghostEphemeralEmitted, ghostEphemeralStorageGauge.DeleteLabelValues)
	emptyDirRep.Close(&c.emptyDirEmitted, unboundedEmptyDirGauge.DeleteLabelValues)
	return sc.Finish()
}

func (c *imageResilienceAuditorCheck) scanWorkloadsAndEmptyDirs(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
) ([]corev1.Pod, []imageAuditRisk, []emptyDirAuditRisk, error) {
	deps, err := c.deps.AllDeployments(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("list deployments: %w", err)
	}
	stss, err := c.deps.AllStatefulSets(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("list statefulsets: %w", err)
	}
	dss, err := c.deps.AllDaemonSets(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("list daemonsets: %w", err)
	}
	pods, err := c.deps.AllPods(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("list pods: %w", err)
	}

	var workloadRisks []imageAuditRisk
	var emptyDirRisks []emptyDirAuditRisk
	seenRisk := map[string]bool{}
	seenEmptyDir := map[string]bool{}
	em := k8sevents.NewEventEmitter(c.deps.CS, log, &c.emptyDirEvents, emptyDirEventCooldown,
		imageResilienceMaxEventsSweep, cmp.Or(c.deps.Name, CheckNameImageResilienceAuditor), now)

	auditImages := func(ns, kind, name string, spec corev1.PodSpec) {
		workload := kind + "/" + name
		checkContainer := func(ctr corev1.Container) {
			if ctr.ImagePullPolicy == corev1.PullAlways {
				k := ns + "/" + workload + "/" + imageRiskPullPolicyAlways
				if !seenRisk[k] {
					seenRisk[k] = true
					workloadRisks = append(workloadRisks, imageAuditRisk{ns: ns, workload: workload, reason: imageRiskPullPolicyAlways})
				}
			}
			if hasMutableImageTag(ctr.Image) {
				k := ns + "/" + workload + "/" + imageRiskMutableTag
				if !seenRisk[k] {
					seenRisk[k] = true
					workloadRisks = append(workloadRisks, imageAuditRisk{ns: ns, workload: workload, reason: imageRiskMutableTag})
				}
			}
		}
		for i := range spec.InitContainers {
			checkContainer(spec.InitContainers[i])
		}
		for i := range spec.Containers {
			checkContainer(spec.Containers[i])
		}
	}

	auditEmptyDirs := func(ns, kind, name string, uid types.UID, objLabels, tmplLabels map[string]string, spec corev1.PodSpec) {
		if probefw.IsProtectedSystemNamespace(ns) {
			return
		}
		var memVols, diskVols []string
		for i := range spec.Volumes {
			v := &spec.Volumes[i]
			if v.EmptyDir == nil {
				continue
			}
			if v.EmptyDir.SizeLimit != nil && !v.EmptyDir.SizeLimit.IsZero() {
				continue
			}
			if isExemptOperatorEmptyDir(ns, kind, name, objLabels, tmplLabels, v.Name) {
				continue
			}
			if v.EmptyDir.Medium == corev1.StorageMediumMemory {
				memVols = append(memVols, v.Name)
			} else {
				diskVols = append(diskVols, v.Name)
			}
		}
		if len(memVols) == 0 && len(diskVols) == 0 {
			return
		}
		workload := kind + "/" + name
		emitMedium := func(medium string, vols []string) {
			if len(vols) == 0 {
				return
			}
			slices.Sort(vols)
			key := ns + "/" + workload + "/" + medium
			if seenEmptyDir[key] {
				return
			}
			seenEmptyDir[key] = true
			emptyDirRisks = append(emptyDirRisks, emptyDirAuditRisk{ns: ns, workload: workload, medium: medium})
			var riskDesc string
			if medium == emptyDirMediumMemory {
				riskDesc = "with medium=Memory and no sizeLimit (host OOM vector)"
			} else {
				riskDesc = "with no sizeLimit (inode/DiskPressure vector)"
			}
			apiVersion := "apps/v1"
			if kind == "Pod" {
				apiVersion = "v1"
			}
			em.Emit(ctx, "emptydir/"+key, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("unbounded-emptydir."+name, key, now),
				Namespace: ns,
				Regarding: corev1.ObjectReference{
					APIVersion: apiVersion,
					Kind:       kind,
					Namespace:  ns,
					Name:       name,
					UID:        uid,
				},
				Reason: "UnboundedEmptyDirRisk",
				Note: fmt.Sprintf("Workload %s/%s mounts unbounded emptyDir volume(s) [%s] %s",
					ns, workload, strings.Join(vols, ", "), riskDesc),
				ReportingInstance: CheckNameImageResilienceAuditor,
				Now:               now,
			})
		}
		emitMedium(emptyDirMediumMemory, memVols)
		emitMedium(emptyDirMediumDisk, diskVols)
	}

	for i := range deps {
		dep := &deps[i]
		if dep.DeletionTimestamp != nil {
			continue
		}
		if c.auditNamespaces[dep.Namespace] && !isMutableImageExempt(ctx, dep) {
			auditImages(dep.Namespace, "Deployment", dep.Name, dep.Spec.Template.Spec)
		}
		if dep.Spec.Replicas == nil || *dep.Spec.Replicas > 0 {
			auditEmptyDirs(dep.Namespace, "Deployment", dep.Name, dep.UID, dep.Labels, dep.Spec.Template.Labels, dep.Spec.Template.Spec)
		}
	}
	for i := range stss {
		sts := &stss[i]
		if sts.DeletionTimestamp != nil {
			continue
		}
		if c.auditNamespaces[sts.Namespace] && !isMutableImageExempt(ctx, sts) {
			auditImages(sts.Namespace, "StatefulSet", sts.Name, sts.Spec.Template.Spec)
		}
		if sts.Spec.Replicas == nil || *sts.Spec.Replicas > 0 {
			auditEmptyDirs(sts.Namespace, "StatefulSet", sts.Name, sts.UID, sts.Labels, sts.Spec.Template.Labels, sts.Spec.Template.Spec)
		}
	}
	for i := range dss {
		ds := &dss[i]
		if ds.DeletionTimestamp != nil {
			continue
		}
		if c.auditNamespaces[ds.Namespace] && !isMutableImageExempt(ctx, ds) {
			auditImages(ds.Namespace, "DaemonSet", ds.Name, ds.Spec.Template.Spec)
		}
		auditEmptyDirs(ds.Namespace, "DaemonSet", ds.Name, ds.UID, ds.Labels, ds.Spec.Template.Labels, ds.Spec.Template.Spec)
	}
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil {
			continue
		}
		if metav1.GetControllerOf(pod) != nil {
			continue
		}
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		if _, mirror := pod.Annotations["kubernetes.io/config.mirror"]; mirror {
			continue
		}
		if c.auditNamespaces[pod.Namespace] && !isMutableImageExempt(ctx, pod) {
			auditImages(pod.Namespace, "Pod", pod.Name, pod.Spec)
		}
		auditEmptyDirs(pod.Namespace, "Pod", pod.Name, pod.UID, pod.Labels, nil, pod.Spec)
	}

	return pods, workloadRisks, emptyDirRisks, nil
}

func (c *imageResilienceAuditorCheck) recordRisk(
	rep *probefw.SweepReport,
	flagged map[string]bool,
	ns, workload, reason string,
) {
	key := ns + "/" + workload + "/" + reason
	if flagged[key] {
		return
	}
	flagged[key] = true
	rep.Flag(workloadImageResilienceRiskGauge, key, []string{ns, workload, reason})
	if c.failOnRisk {
		rep.Find(fmt.Sprintf("%s/%s (%s)", ns, workload, reason))
	}
}

func isMutableImageExempt(ctx context.Context, obj metav1.Object) bool {
	return strings.EqualFold(
		strings.TrimSpace(kube.EffectiveAnno(ctx, obj, kube.AnnoMutableImageExempt)),
		"true")
}

// vmOperatorWorkloadPrefixes mirrors vap-emptydir-sizelimit.yaml
// (scope-victoria-metrics-operator-workloads): victoria-metrics-operator
// unconditionally injects config-reloader emptyDir volumes (config-out,
// rules-out) without a sizeLimit knob.
var vmOperatorWorkloadPrefixes = []string{
	"vmagent-",
	"vmalert-",
	"vmalertmanager-",
	"vmauth-",
	"vmselect-",
	"vminsert-",
	"vmstorage-",
	"vmsingle-",
}

// isExemptOperatorEmptyDir reports whether an unbounded emptyDir volume is an
// upstream operator-injected config-reloader volume that cannot be given a
// sizeLimit via user manifests. Any OTHER unbounded emptyDir on the same
// workload is still audited and flagged.
func isExemptOperatorEmptyDir(ns, kind, name string, objLabels, tmplLabels map[string]string, volName string) bool {
	if volName != "config-out" && volName != "rules-out" {
		return false
	}
	return isVictoriaMetricsOperatorWorkload(ns, kind, name, objLabels, tmplLabels)
}

func isVictoriaMetricsOperatorWorkload(ns, kind, name string, objLabels, tmplLabels map[string]string) bool {
	if ns != "victoria-metrics" {
		return false
	}
	if kind != "Deployment" && kind != "StatefulSet" && kind != "Pod" {
		return false
	}
	if objLabels["app.kubernetes.io/managed-by"] == "victoria-metrics-operator" ||
		tmplLabels["app.kubernetes.io/managed-by"] == "victoria-metrics-operator" {
		return true
	}
	for _, pfx := range vmOperatorWorkloadPrefixes {
		if strings.HasPrefix(name, pfx) {
			return true
		}
	}
	return false
}

func hasMutableImageTag(image string) bool {
	img := strings.TrimSpace(image)
	if img == "" {
		return false
	}
	if idx := strings.Index(img, "@sha256:"); idx >= 0 && len(img) > idx+len("@sha256:") {
		return false
	}
	tail := img
	if slash := strings.LastIndexByte(img, '/'); slash >= 0 {
		tail = img[slash+1:]
	}
	colon := strings.LastIndexByte(tail, ':')
	if colon < 0 {
		return true
	}
	tag := tail[colon+1:]
	return tag == "" || tag == "latest" || tag == "main" || tag == "master"
}

const (
	ghostEphemeralMinBytes         = int64(1 << 30) // 1Gi
	ghostEphemeralEventCooldown    = time.Hour
	ghostEphemeralEvictCooldown    = 30 * time.Minute
	ghostEphemeralCondHeartbeatMax = 10 * time.Minute
	ghostEphemeralEventReason      = "GhostEphemeralStorageLimit"
	ghostEphemeralEvictAnno        = "passiontech.dev/ephemeral-bloat-evict"
	priorityClassSystemClusterCrit = "system-cluster-critical"
	priorityClassSystemNodeCrit    = "system-node-critical"
)

var ghostEphemeralStorageGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_ghost_ephemeral_storage_risk",
	Help: "1 while a running non-system pod sets resources.limits.ephemeral-storage >= 1Gi without an emptyDir volume (K8s #127642 overlayfs bloat vector).",
}, []string{"namespace", "pod", "node"})

func (c *imageResilienceAuditorCheck) auditGhostEphemeralStorage(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pods []corev1.Pod,
	rep *probefw.SweepReport,
	ghostRep *probefw.SweepReport,
) {
	var offenders []*corev1.Pod
	em := k8sevents.NewEventEmitter(c.deps.CS, log, &c.emptyDirEvents, ghostEphemeralEventCooldown,
		imageResilienceMaxEventsSweep, cmp.Or(c.deps.Name, CheckNameImageResilienceAuditor), now)
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || kube.IsPodDeleted(ctx, pod.UID) {
			continue
		}
		if pod.Status.Phase != corev1.PodRunning {
			continue
		}
		if pod.Annotations["kubernetes.io/config.mirror"] != "" {
			continue
		}
		if probefw.IsProtectedSystemNamespace(pod.Namespace) {
			continue
		}
		maxLimit, ok := podGhostEphemeralLimit(pod)
		if !ok {
			continue
		}
		offenders = append(offenders, pod)
		key := pod.Namespace + "/" + pod.Name
		ghostRep.Flag(ghostEphemeralStorageGauge, key, []string{pod.Namespace, pod.Name, pod.Spec.NodeName})
		if c.failOnRisk {
			rep.Find(fmt.Sprintf("%s/%s (ghost_ephemeral_storage_limit)", pod.Namespace, pod.Name))
		}
		em.Emit(ctx, "ghost-ephemeral/"+key, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("ghost-ephemeral."+pod.Name, key, now),
			Namespace: pod.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  pod.Namespace,
				Name:       pod.Name,
				UID:        pod.UID,
			},
			Reason: ghostEphemeralEventReason,
			Note: fmt.Sprintf("Pod %s/%s sets limits.ephemeral-storage=%s without any emptyDir volume (K8s #127642: /tmp writes bypass kubelet eviction in containerd overlayfs)",
				pod.Namespace, pod.Name, maxLimit.String()),
			ReportingInstance: cmp.Or(c.deps.Name, CheckNameImageResilienceAuditor),
			Now:               now,
		})
	}

	if len(offenders) > 0 {
		c.evictGhostEphemeralOffenders(ctx, log, now, offenders)
	}
}

func podGhostEphemeralLimit(pod *corev1.Pod) (resource.Quantity, bool) {
	if podHasEmptyDirVolume(&pod.Spec) {
		return resource.Quantity{}, false
	}
	var maxQty resource.Quantity
	found := false
	checkCtr := func(ctr corev1.Container) {
		q, ok := ctr.Resources.Limits[corev1.ResourceEphemeralStorage]
		if !ok || q.Value() < ghostEphemeralMinBytes {
			return
		}
		if !found || q.Cmp(maxQty) > 0 {
			maxQty = q
			found = true
		}
	}
	for i := range pod.Spec.Containers {
		checkCtr(pod.Spec.Containers[i])
	}
	for i := range pod.Spec.InitContainers {
		checkCtr(pod.Spec.InitContainers[i])
	}
	return maxQty, found
}

func podHasEmptyDirVolume(spec *corev1.PodSpec) bool {
	for i := range spec.Volumes {
		if spec.Volumes[i].EmptyDir != nil {
			return true
		}
	}
	return false
}

func (c *imageResilienceAuditorCheck) evictGhostEphemeralOffenders(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	offenders []*corev1.Pod,
) {
	var candidates []*corev1.Pod
	for _, pod := range offenders {
		anno := strings.TrimSpace(kube.EffectiveAnno(ctx, pod, ghostEphemeralEvictAnno))
		if strings.EqualFold(anno, "false") {
			continue
		}
		optIn := strings.EqualFold(anno, "true")
		if !c.ephemeralBloatEvictEnabled && !optIn {
			continue
		}
		if probefw.IsProtectedSystemNamespace(pod.Namespace) ||
			probefw.IsK0smotronHostedCPNamespace(pod.Namespace) ||
			probefw.IsDBQuorumWorkload(pod.Labels) ||
			pod.Spec.PriorityClassName == priorityClassSystemClusterCrit ||
			pod.Spec.PriorityClassName == priorityClassSystemNodeCrit {
			continue
		}
		ctrl := metav1.GetControllerOf(pod)
		if ctrl == nil || ctrl.Kind == "Job" {
			continue
		}
		if pod.Spec.NodeName == "" {
			continue
		}
		candidates = append(candidates, pod)
	}
	if len(candidates) == 0 {
		return
	}

	nodes, err := c.deps.AllNodes(ctx)
	if err != nil {
		c.deps.IncError(ctx)
		log.Info("WARN: list nodes failed — ghost ephemeral bloat eviction skipped", "error", err)
		return
	}
	bloatedNodes := make(map[string]bool)
	for i := range nodes {
		n := &nodes[i]
		cond := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.ContainerEphemeralBloat))
		if cond != nil && cond.Status == corev1.ConditionTrue &&
			kube.CondHeartbeatLive(cond, ghostEphemeralCondHeartbeatMax, now) {
			bloatedNodes[n.Name] = true
		}
	}
	if len(bloatedNodes) == 0 {
		return
	}

	slices.SortFunc(candidates, func(a, b *corev1.Pod) int {
		if d := cmp.Compare(a.Namespace, b.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.Name, b.Name)
	})

	evictedNodes := make(map[string]bool)
	for _, pod := range candidates {
		if !bloatedNodes[pod.Spec.NodeName] || evictedNodes[pod.Spec.NodeName] {
			continue
		}
		targetKey := "ephemeral-bloat/" + kube.PodControllerKey(pod)
		ck := probefw.SelfHealKey(CheckNameImageResilienceAuditor, targetKey)
		switch c.deps.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
			Check:            CheckNameImageResilienceAuditor,
			HealKey:          ck,
			TargetKey:        targetKey,
			Pod:              pod,
			Cooldown:         ghostEphemeralEvictCooldown,
			Now:              now,
			UseTargetBreaker: true,
		}) {
		case probefw.EvictUnverifiable:
			return
		case probefw.EvictApplied, probefw.EvictDryRun:
			evictedNodes[pod.Spec.NodeName] = true
		}
	}
}
