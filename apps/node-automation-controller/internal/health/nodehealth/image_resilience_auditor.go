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
package nodehealth

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	CheckNameImageResilienceAuditor = "image-resilience-auditor"

	defaultImageAuditNamespaces = "kube-system,node-ops,linkerd,cilium,prometheus-operator,victoria-metrics,cert-manager,flux-system,argocd,medik8s"

	imageRiskPullPolicyAlways = "pull_policy_always"
	imageRiskMutableTag       = "mutable_tag"

	emptyDirMediumMemory  = "memory"
	emptyDirMediumDisk    = "disk"
	emptyDirEventCooldown = time.Hour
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
	*probefw.Deps

	auditNamespaces            map[string]bool
	failOnRisk                 bool
	ephemeralBloatEvictEnabled bool
	cadence                    probefw.HeavyCadence
	lastWorkloadRisks          []imageAuditRisk
	lastEmptyDirRisks          []emptyDirAuditRisk
	emitted                    state.GaugeLedger[string]
	emptyDirEmitted            state.GaugeLedger[string]
	ghostEphemeralEmitted      state.GaugeLedger[string]
	emptyDirEvents             state.CooldownSet
}

// NewImageResilienceAuditorCheck builds the image-resilience-auditor check,
// resolving its namespace allowlist, fail-on-risk gate, and ephemeral-bloat
// eviction gate once at construction.
func NewImageResilienceAuditorCheck(d *probefw.Deps) probefw.Check {
	nsRaw := envx.Getenv("NODE_AUTOMATION_IMAGE_AUDIT_NAMESPACES", defaultImageAuditNamespaces)
	return &imageResilienceAuditorCheck{
		Deps:                       d,
		auditNamespaces:            kube.ParseCommaSet(nsRaw),
		failOnRisk:                 envx.Gate("NODE_AUTOMATION_IMAGE_RESILIENCE_FAIL_ON_RISK", false),
		ephemeralBloatEvictEnabled: envx.Gate("NODE_AUTOMATION_EPHEMERAL_BLOAT_EVICT_ENABLED", false),
		cadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameImageResilienceAuditor,
		},
	}
}

func (c *imageResilienceAuditorCheck) Run(ctx context.Context) probefw.Result {
	now := c.Now()
	log := logf.FromContext(ctx)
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
		pods, err = c.AllPods(ctx)
		if err != nil {
			return probefw.Result{Infra: fmt.Errorf("list pods: %w", err)}
		}
	}

	var rep probefw.SweepReport
	var emptyDirRep probefw.SweepReport
	var ghostEphemeralRep probefw.SweepReport
	flagged := map[string]bool{}
	emptyDirFlagged := map[string]bool{}

	for _, r := range c.lastWorkloadRisks {
		c.recordRisk(&rep, flagged, r.ns, r.workload, r.reason)
	}
	for _, r := range c.lastEmptyDirRisks {
		key := r.ns + "/" + r.workload + "/" + r.medium
		if emptyDirFlagged[key] {
			continue
		}
		emptyDirFlagged[key] = true
		emptyDirRep.Flag(unboundedEmptyDirGauge, key, []string{r.ns, r.workload, r.medium})
		if c.failOnRisk {
			rep.Find(fmt.Sprintf("%s/%s (unbounded_emptydir_%s)", r.ns, r.workload, r.medium))
		}
	}

	c.auditGhostEphemeralStorage(ctx, log, now, pods, &rep, &ghostEphemeralRep)

	ghostEphemeralRep.Close(&c.ghostEphemeralEmitted, ghostEphemeralStorageGauge.DeleteLabelValues)
	emptyDirRep.Close(&c.emptyDirEmitted, unboundedEmptyDirGauge.DeleteLabelValues)
	return rep.Result(&c.emitted, workloadImageResilienceRiskGauge.DeleteLabelValues,
		"workload image resilience risk: ", ", ")
}

func (c *imageResilienceAuditorCheck) scanWorkloadsAndEmptyDirs(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
) ([]corev1.Pod, []imageAuditRisk, []emptyDirAuditRisk, error) {
	deps, err := c.AllDeployments(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("list deployments: %w", err)
	}
	stss, err := c.AllStatefulSets(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("list statefulsets: %w", err)
	}
	dss, err := c.AllDaemonSets(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("list daemonsets: %w", err)
	}
	pods, err := c.AllPods(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("list pods: %w", err)
	}

	var workloadRisks []imageAuditRisk
	var emptyDirRisks []emptyDirAuditRisk
	seenRisk := map[string]bool{}
	seenEmptyDir := map[string]bool{}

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

	auditEmptyDirs := func(ns, kind, name string, uid types.UID, spec corev1.PodSpec) {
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
			probefw.EmitWarningDeduped(ctx, c.CS, log, &c.emptyDirEvents,
				"emptydir/"+key, emptyDirEventCooldown, now, kube.WarningEvent{
					Name:      kube.TruncatedEventName("unbounded-emptydir."+name, key, now),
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
			auditEmptyDirs(dep.Namespace, "Deployment", dep.Name, dep.UID, dep.Spec.Template.Spec)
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
			auditEmptyDirs(sts.Namespace, "StatefulSet", sts.Name, sts.UID, sts.Spec.Template.Spec)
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
		auditEmptyDirs(ds.Namespace, "DaemonSet", ds.Name, ds.UID, ds.Spec.Template.Spec)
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
		auditEmptyDirs(pod.Namespace, "Pod", pod.Name, pod.UID, pod.Spec)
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
