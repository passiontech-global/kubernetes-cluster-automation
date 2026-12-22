// k8s_upgrade_gang_guard.go — health check "k8s-upgrade-gang-guard":
// detect-only pre-upgrade and gang-scheduling guard detecting:
//  1. Live Pods or Workloads (Deployment/StatefulSet/DaemonSet/CronJob)
//     declaring deprecated/removed Kubernetes 1.36 spec.volumes[].gitRepo
//     ("deprecated_gitrepo_volume").
//  2. Gang Scheduling PodGroups (scheduling.k8s.io/v1alpha2 or v1alpha1) or
//     Kueue Workloads (kueue.x-k8s.io/v1beta1) stuck in PreEnqueue or
//     Inadmissible for >= 15m (skipping cleanly on 404/CRD-absent or 403).
//
// Emits node_automation_k8s_upgrade_gang_issue{namespace,kind,name,reason}
// and cooldown-deduped Warning Events (K8sUpgradeGangIssue).
package resources

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameK8sUpgradeGangGuard is the registry check name for k8s-upgrade-gang-guard.
	CheckNameK8sUpgradeGangGuard = "k8s-upgrade-gang-guard"

	gangStuckMinAge           = 15 * time.Minute
	upgradeGangEventCooldown  = 30 * time.Minute
	upgradeGangMaxEventsSweep = 20
	upgradeGangEventReason    = "K8sUpgradeGangIssue"
	reasonDeprecatedGitRepo   = "deprecated_gitrepo_volume"
	reasonGangPodGroupStuck   = "gang_podgroup_stuck"
	reasonKueueWorkloadStuck  = "kueue_workload_stuck"
)

var (
	gvrPodGroupV1Alpha2     = schema.GroupVersionResource{Group: "scheduling.k8s.io", Version: "v1alpha2", Resource: "podgroups"}
	gvrPodGroupV1Alpha1     = schema.GroupVersionResource{Group: "scheduling.k8s.io", Version: "v1alpha1", Resource: "podgroups"}
	podGroupGVRs            = []schema.GroupVersionResource{gvrPodGroupV1Alpha2, gvrPodGroupV1Alpha1}
	gvrKueueWorkloadV1Beta2 = schema.GroupVersionResource{Group: "kueue.x-k8s.io", Version: "v1beta2", Resource: "workloads"}
	gvrKueueWorkload        = schema.GroupVersionResource{Group: "kueue.x-k8s.io", Version: "v1beta1", Resource: "workloads"}
	kueueWorkloadGVRs       = []schema.GroupVersionResource{gvrKueueWorkloadV1Beta2, gvrKueueWorkload}
)

var k8sUpgradeGangIssueGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_k8s_upgrade_gang_issue",
	Help: "1 while a Pod/Workload declares deprecated gitRepo volumes or a PodGroup/Kueue Workload is stuck PreEnqueue/Inadmissible >=15m.",
}, []string{"namespace", "kind", "name", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(k8sUpgradeGangIssueGauge)
}

type k8sUpgradeGangGuardCheck struct {
	autopilotEmitted state.GaugeLedger[string]
}

// NewK8sUpgradeGangGuardCheck constructs the k8s-upgrade-gang-guard check.
func NewK8sUpgradeGangGuardCheck(d *probefw.Deps) probefw.Check {
	c := &k8sUpgradeGangGuardCheck{}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:            CheckNameK8sUpgradeGangGuard,
		Gauge:           k8sUpgradeGangIssueGauge,
		WhyPrefix:       "k8s upgrade/gang issue: ",
		JoinSep:         ", ",
		EventCooldown:   upgradeGangEventCooldown,
		EventMaxSweep:   upgradeGangMaxEventsSweep,
		FirstSeenMinAge: gangStuckMinAge,
		Run:             c.run,
	})
}

type upgradeGangFinding struct {
	apiVersion string
	kind       string
	ns         string
	name       string
	uid        types.UID
	reason     string
	detail     string
}

func (c *k8sUpgradeGangGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	var findings []upgradeGangFinding

	gitFindings, err := c.scanDeprecatedGitRepo(ctx, sc.Deps)
	if err != nil {
		return sc.CarryInfraFinish("gitRepo scan error", err)
	}
	findings = append(findings, gitFindings...)

	var pgErr, kwErr, kqErr, apErr error
	var pgForbidden, kwForbidden, kqForbidden, apForbidden bool
	var autopilotRep probefw.SweepReport
	if sc.Deps.Dyn != nil {
		var pgFindings []upgradeGangFinding
		pgFindings, pgForbidden, pgErr = c.scanPodGroups(ctx, sc)
		if pgErr != nil {
			sc.Report.InfraErr(pgErr)
			sc.Report.CarryLedgerWhere(sc.Check.Emitted(), "podgroup scan error", func(_ string, lv []string) bool {
				return len(lv) > 1 && lv[1] == "PodGroup"
			})
		} else if pgForbidden {
			sc.Report.CarryLedgerWhere(sc.Check.Emitted(), "podgroup list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 1 && lv[1] == "PodGroup"
			})
		}
		findings = append(findings, pgFindings...)

		var kwFindings []upgradeGangFinding
		kwFindings, kwForbidden, kwErr = c.scanKueueWorkloads(ctx, sc)
		if kwErr != nil {
			sc.Report.InfraErr(kwErr)
			sc.Report.CarryLedgerWhere(sc.Check.Emitted(), "kueue workload scan error", func(_ string, lv []string) bool {
				return len(lv) > 1 && lv[1] == "Workload"
			})
		} else if kwForbidden {
			sc.Report.CarryLedgerWhere(sc.Check.Emitted(), "kueue workload list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 1 && lv[1] == "Workload"
			})
		}
		findings = append(findings, kwFindings...)

		var kqFindings []upgradeGangFinding
		kqFindings, kqForbidden, kqErr = c.scanKueueQueues(ctx, sc)
		if kqErr != nil {
			sc.Report.InfraErr(kqErr)
			sc.Report.CarryLedgerWhere(sc.Check.Emitted(), "kueue queue scan error", func(_ string, lv []string) bool {
				return len(lv) > 1 && (lv[1] == "ClusterQueue" || lv[1] == "LocalQueue")
			})
		} else if kqForbidden {
			sc.Report.CarryLedgerWhere(sc.Check.Emitted(), "kueue queue list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 1 && (lv[1] == "ClusterQueue" || lv[1] == "LocalQueue")
			})
		}
		findings = append(findings, kqFindings...)

		apForbidden, apErr = c.scanAutopilotPlans(ctx, sc, &autopilotRep)
		if apErr != nil {
			sc.Report.InfraErr(apErr)
			autopilotRep.CarryLedgerTo(&c.autopilotEmitted, "autopilot plan scan error", &sc.Report, nil)
		} else if apForbidden {
			autopilotRep.CarryLedgerTo(&c.autopilotEmitted, "autopilot plan list forbidden (403)", &sc.Report, nil)
		}
	}
	autopilotRep.Close(&c.autopilotEmitted, metrics.AutopilotPlanStuck.DeleteLabelValues)

	if pgErr != nil || pgForbidden || kwErr != nil || kwForbidden || kqErr != nil || kqForbidden || apErr != nil || apForbidden {
		sc.Check.FirstSeen().Prune(func(k string) bool {
			if ((pgErr != nil || pgForbidden) && strings.HasPrefix(k, "podgroup/")) ||
				((kwErr != nil || kwForbidden) && strings.HasPrefix(k, "kueue/")) ||
				((kqErr != nil || kqForbidden) && strings.HasPrefix(k, "kueue-cohort/")) ||
				((apErr != nil || apForbidden) && strings.HasPrefix(k, "autopilot/")) {
				sc.TrackFirstSeen(k)
			}
			return true
		})
	}

	slices.SortFunc(findings, func(a, b upgradeGangFinding) int {
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.kind, b.kind); x != 0 {
			return x
		}
		if x := cmp.Compare(a.name, b.name); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})

	for _, f := range findings {
		tupleKey := f.ns + "/" + f.kind + "/" + f.name + "/" + f.reason
		sc.Emit(tupleKey,
			[]string{f.ns, f.kind, f.name, f.reason},
			fmt.Sprintf("%s/%s/%s (%s)", f.ns, f.kind, f.name, f.reason))
	}

	c.emitEvents(ctx, sc.Events, findings)

	return sc.Finish()
}

func (c *k8sUpgradeGangGuardCheck) scanDeprecatedGitRepo(ctx context.Context, d *probefw.Deps) ([]upgradeGangFinding, error) {
	var out []upgradeGangFinding

	pods, err := d.AllPods(ctx)
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil ||
			pod.Status.Phase == corev1.PodSucceeded ||
			pod.Status.Phase == corev1.PodFailed {
			continue
		}
		if hasGitRepoVolume(pod.Spec.Volumes) {
			out = append(out, upgradeGangFinding{
				apiVersion: "v1",
				kind:       "Pod",
				ns:         pod.Namespace,
				name:       pod.Name,
				uid:        pod.UID,
				reason:     reasonDeprecatedGitRepo,
				detail:     fmt.Sprintf("Pod %s/%s declares deprecated/removed spec.volumes[].gitRepo", pod.Namespace, pod.Name),
			})
		}
	}

	deps, err := d.AllDeployments(ctx)
	if err != nil {
		return nil, fmt.Errorf("list deployments: %w", err)
	}
	for i := range deps {
		dep := &deps[i]
		if dep.DeletionTimestamp == nil && hasGitRepoVolume(dep.Spec.Template.Spec.Volumes) {
			out = append(out, upgradeGangFinding{
				apiVersion: "apps/v1",
				kind:       "Deployment",
				ns:         dep.Namespace,
				name:       dep.Name,
				uid:        dep.UID,
				reason:     reasonDeprecatedGitRepo,
				detail:     fmt.Sprintf("Deployment %s/%s declares deprecated/removed spec.volumes[].gitRepo", dep.Namespace, dep.Name),
			})
		}
	}

	stsList, err := d.AllStatefulSets(ctx)
	if err != nil {
		return nil, fmt.Errorf("list statefulsets: %w", err)
	}
	for i := range stsList {
		s := &stsList[i]
		if s.DeletionTimestamp == nil && hasGitRepoVolume(s.Spec.Template.Spec.Volumes) {
			out = append(out, upgradeGangFinding{
				apiVersion: "apps/v1",
				kind:       "StatefulSet",
				ns:         s.Namespace,
				name:       s.Name,
				uid:        s.UID,
				reason:     reasonDeprecatedGitRepo,
				detail:     fmt.Sprintf("StatefulSet %s/%s declares deprecated/removed spec.volumes[].gitRepo", s.Namespace, s.Name),
			})
		}
	}

	dsList, err := d.AllDaemonSets(ctx)
	if err != nil {
		return nil, fmt.Errorf("list daemonsets: %w", err)
	}
	for i := range dsList {
		ds := &dsList[i]
		if ds.DeletionTimestamp == nil && hasGitRepoVolume(ds.Spec.Template.Spec.Volumes) {
			out = append(out, upgradeGangFinding{
				apiVersion: "apps/v1",
				kind:       "DaemonSet",
				ns:         ds.Namespace,
				name:       ds.Name,
				uid:        ds.UID,
				reason:     reasonDeprecatedGitRepo,
				detail:     fmt.Sprintf("DaemonSet %s/%s declares deprecated/removed spec.volumes[].gitRepo", ds.Namespace, ds.Name),
			})
		}
	}

	cjList, err := d.AllCronJobs(ctx)
	if err != nil {
		return nil, fmt.Errorf("list cronjobs: %w", err)
	}
	for i := range cjList {
		cj := &cjList[i]
		if cj.DeletionTimestamp == nil && hasGitRepoVolume(cj.Spec.JobTemplate.Spec.Template.Spec.Volumes) {
			out = append(out, upgradeGangFinding{
				apiVersion: "batch/v1",
				kind:       "CronJob",
				ns:         cj.Namespace,
				name:       cj.Name,
				uid:        cj.UID,
				reason:     reasonDeprecatedGitRepo,
				detail:     fmt.Sprintf("CronJob %s/%s declares deprecated/removed spec.volumes[].gitRepo", cj.Namespace, cj.Name),
			})
		}
	}

	return out, nil
}

func hasGitRepoVolume(volumes []corev1.Volume) bool {
	for i := range volumes {
		if volumes[i].GitRepo != nil {
			return true
		}
	}
	return false
}

func (c *k8sUpgradeGangGuardCheck) scanPodGroups(ctx context.Context, sc *probefw.SweepContext) ([]upgradeGangFinding, bool, error) {
	items, gvr, err := kube.ListFirstGVR(ctx, podGroupGVRs, sc.Deps.SafeAllUnstructured)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			sc.Log.V(1).Info("PodGroup list skipped", "error", err)
			return nil, false, nil
		}
		if apierrors.IsForbidden(err) {
			sc.Log.V(1).Info("PodGroup list skipped (403)", "error", err)
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("list podgroups: %w", err)
	}

	apiVersion := gvr.Group + "/" + gvr.Version
	var out []upgradeGangFinding
	for i := range items {
		u := &items[i]
		if u.GetDeletionTimestamp() != nil {
			continue
		}
		stuck, since, detail := isPodGroupStuck(u)
		if !stuck {
			continue
		}
		if !gangAgedAtLeast(sc, since, u, "podgroup") {
			continue
		}
		out = append(out, upgradeGangFinding{
			apiVersion: apiVersion,
			kind:       "PodGroup",
			ns:         u.GetNamespace(),
			name:       u.GetName(),
			uid:        u.GetUID(),
			reason:     reasonGangPodGroupStuck,
			detail:     fmt.Sprintf("PodGroup %s/%s stuck >=%s (%s)", u.GetNamespace(), u.GetName(), gangStuckMinAge, detail),
		})
	}
	return out, false, nil
}

func (c *k8sUpgradeGangGuardCheck) scanKueueWorkloads(ctx context.Context, sc *probefw.SweepContext) ([]upgradeGangFinding, bool, error) {
	items, gvr, err := kube.ListFirstGVR(ctx, kueueWorkloadGVRs, sc.Deps.SafeAllUnstructured)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			sc.Log.V(1).Info("Kueue Workload list skipped", "error", err)
			return nil, false, nil
		}
		if apierrors.IsForbidden(err) {
			sc.Log.V(1).Info("Kueue Workload list skipped (403)", "error", err)
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("list kueue workloads: %w", err)
	}

	apiVersion := gvr.Group + "/" + gvr.Version
	var out []upgradeGangFinding
	for i := range items {
		u := &items[i]
		if u.GetDeletionTimestamp() != nil {
			continue
		}
		stuck, since, detail := isKueueWorkloadStuck(u)
		if !stuck {
			continue
		}
		if !gangAgedAtLeast(sc, since, u, "kueue") {
			continue
		}
		out = append(out, upgradeGangFinding{
			apiVersion: apiVersion,
			kind:       "Workload",
			ns:         u.GetNamespace(),
			name:       u.GetName(),
			uid:        u.GetUID(),
			reason:     reasonKueueWorkloadStuck,
			detail:     fmt.Sprintf("Kueue Workload %s/%s stuck >=%s (%s)", u.GetNamespace(), u.GetName(), gangStuckMinAge, detail),
		})
	}
	return out, false, nil
}

func gangAgedAtLeast(sc *probefw.SweepContext, since time.Time, u *unstructured.Unstructured, prefix string) bool {
	if since.IsZero() {
		since = u.GetCreationTimestamp().Time
	}
	if !since.IsZero() {
		return k8sevents.AgeAtLeast(since, sc.Now, gangStuckMinAge)
	}
	fsKey := prefix + "/" + u.GetNamespace() + "/" + u.GetName() + "/" + string(u.GetUID())
	return sc.Persisted(fsKey)
}

func isPodGroupStuck(u *unstructured.Unstructured) (bool, time.Time, string) {
	phase, _ := k8smeta.NestedString(u.Object, "status", "phase")
	var stuck bool
	var since time.Time
	var detail string

	k8smeta.ForEachCondition(u.Object, func(cond k8smeta.Condition) bool {
		switch {
		case (cond.Type == "PreEnqueue" || cond.Type == "Inadmissible") && strings.EqualFold(cond.Status, "True"):
			stuck = true
			since = cond.LastTransitionTime
			detail = cmp.Or(cond.Reason, cond.Type)
			return false
		case (cond.Type == "PodGroupScheduled" || cond.Type == "Scheduled") && strings.EqualFold(cond.Status, "False") &&
			(cond.Reason == "PreEnqueue" || cond.Reason == "Inadmissible" || cond.Reason == "Unschedulable"):
			stuck = true
			since = cond.LastTransitionTime
			detail = cond.Reason
			return false
		}
		return true
	}, "status", "conditions")

	if stuck {
		return true, since, detail
	}
	if phase == "PreEnqueue" || phase == "Inadmissible" {
		return true, time.Time{}, phase
	}
	return false, time.Time{}, ""
}

func isKueueWorkloadStuck(u *unstructured.Unstructured) (bool, time.Time, string) {
	var finished, stuck bool
	var since time.Time
	var detail string

	k8smeta.ForEachCondition(u.Object, func(cond k8smeta.Condition) bool {
		if cond.Type == "Finished" && strings.EqualFold(cond.Status, "True") {
			finished = true
			return false
		}
		switch {
		case (cond.Type == "PreEnqueue" || cond.Type == "Inadmissible") && strings.EqualFold(cond.Status, "True"):
			stuck = true
			since = cond.LastTransitionTime
			detail = cmp.Or(cond.Reason, cond.Type)
		case (cond.Type == "QuotaReserved" || cond.Type == "Admitted") && strings.EqualFold(cond.Status, "False") &&
			(cond.Reason == "PreEnqueue" || cond.Reason == "Inadmissible"):
			stuck = true
			since = cond.LastTransitionTime
			detail = cond.Reason
		}
		return true
	}, "status", "conditions")

	if finished {
		return false, time.Time{}, ""
	}
	return stuck, since, detail
}

func (c *k8sUpgradeGangGuardCheck) emitEvents(ctx context.Context, em *k8sevents.EventEmitter, findings []upgradeGangFinding) {
	if em == nil {
		return
	}
	for _, f := range findings {
		if em.Capped() {
			break
		}
		cooldownKey := "upgradegang." + f.ns + "." + f.kind + "." + f.name + "." + f.reason
		eventNS := cmp.Or(f.ns, "kube-system")
		em.Emit(ctx, cooldownKey, k8sevents.WarningEvent{
			Namespace: eventNS,
			Regarding: corev1.ObjectReference{
				APIVersion: f.apiVersion,
				Kind:       f.kind,
				Namespace:  f.ns,
				Name:       f.name,
				UID:        f.uid,
			},
			Reason: upgradeGangEventReason,
			Note:   f.detail,
		})
	}
}
