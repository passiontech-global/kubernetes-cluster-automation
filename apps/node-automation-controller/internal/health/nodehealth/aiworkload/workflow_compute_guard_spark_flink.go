// workflow_compute_guard_spark_flink.go — SparkApplication and
// FlinkDeployment orphan executor/TaskManager evaluation, Flink checkpoint
// PromQL monitoring, and confirmed-orphan pod GC for workflow-compute-guard.
package aiworkload

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const wfCompFlinkFailCheckpointThresh = 3

var wfCompFlinkPromQueries = []probefw.PromSweepQuery{
	{
		Name:     "flink_failed_checkpoints",
		Query:    `increase(flink_jobmanager_job_numberOfFailedCheckpoints[15m]) >= 3`,
		Optional: true,
	},
}

func (c *wfCompGuardCheck) evaluateSparkAndFlink(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	sparks []unstructured.Unstructured,
	flinks []unstructured.Unstructured,
	pods []corev1.Pod,
	liveFirstSeen map[string]bool,
	rep *probefw.SweepReport,
) ([]wfCompFinding, []wfCompOrphanPodCand) {
	podsByNS := infEPPGroupPodsByNS(pods)
	var findings []wfCompFinding
	var cands []wfCompOrphanPodCand

	if len(sparks) > 0 {
		f, hc := c.evaluateSparks(log, now, sparks, podsByNS, liveFirstSeen)
		findings = append(findings, f...)
		cands = append(cands, hc...)
	}
	if len(flinks) > 0 {
		f, hc := c.evaluateFlinks(ctx, log, now, flinks, podsByNS, liveFirstSeen, rep)
		findings = append(findings, f...)
		cands = append(cands, hc...)
	}
	return findings, cands
}

func (c *wfCompGuardCheck) evaluateSparks(
	log logr.Logger,
	now time.Time,
	sparks []unstructured.Unstructured,
	podsByNS map[string][]*corev1.Pod,
	liveFirstSeen map[string]bool,
) ([]wfCompFinding, []wfCompOrphanPodCand) {
	var findings []wfCompFinding
	var cands []wfCompOrphanPodCand
	apiVer := k8smeta.GVRSparkApplication.GroupVersion().String()

	for i := range sparks {
		app := &sparks[i]
		if app.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := app.GetNamespace(), app.GetName()
		appState, _ := k8smeta.NestedString(app.Object, "status", "applicationState", "state")
		appID, _ := k8smeta.NestedString(app.Object, "status", "sparkApplicationId")
		crTerminal := wfCompIsSparkTerminalState(appState)

		var termDriverPod *corev1.Pod
		hasLiveDriver := false
		var executors []*corev1.Pod
		for _, p := range podsByNS[ns] {
			if p.DeletionTimestamp != nil || !wfCompPodMatchesSpark(p, name, appID) {
				continue
			}
			switch p.Labels["spark-role"] {
			case "driver":
				if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
					termDriverPod = p
				} else {
					hasLiveDriver = true
				}
			case "executor":
				if p.Status.Phase == corev1.PodRunning || p.Status.Phase == corev1.PodPending {
					executors = append(executors, p)
				}
			}
		}
		if len(executors) == 0 {
			continue
		}

		if hasLiveDriver && !crTerminal {
			continue
		}
		driverDeadOrMissing := crTerminal || !hasLiveDriver
		if !driverDeadOrMissing {
			continue
		}
		since := wfCompSparkOrphanSince(app, termDriverPod)
		fsKey := "spark/" + ns + "/" + name
		if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, wfCompOrphanPodMinAge, liveFirstSeen, log) {
			continue
		}
		findings = append(findings, wfCompFinding{
			apiVersion: cmp.Or(app.GetAPIVersion(), apiVer),
			kind:       "SparkApplication",
			ns:         ns,
			name:       name,
			uid:        app.GetUID(),
			reason:     wfCompReasonSparkOrphan,
			detail:     fmt.Sprintf("SparkApplication %s/%s dead/missing driver (state=%q) left %d orphan executor pod(s) >=%s", ns, name, appState, len(executors), wfCompOrphanPodMinAge),
		})
		driverPodName := ""
		if !hasLiveDriver && termDriverPod != nil {
			driverPodName = termDriverPod.Name
		}
		for _, ex := range executors {
			cands = append(cands, wfCompOrphanPodCand{
				pod:        ex,
				ownerGVR:   k8smeta.GVRSparkApplication,
				ownerNS:    ns,
				ownerName:  name,
				driverPodN: driverPodName,
			})
		}
	}
	return findings, cands
}

func (c *wfCompGuardCheck) evaluateFlinks(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	flinks []unstructured.Unstructured,
	podsByNS map[string][]*corev1.Pod,
	liveFirstSeen map[string]bool,
	rep *probefw.SweepReport,
) ([]wfCompFinding, []wfCompOrphanPodCand) {
	var findings []wfCompFinding
	var cands []wfCompOrphanPodCand
	apiVer := k8smeta.GVRFlinkDeployment.GroupVersion().String()

	for i := range flinks {
		fd := &flinks[i]
		if fd.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := fd.GetNamespace(), fd.GetName()
		jmStatus, _ := k8smeta.NestedString(fd.Object, "status", "jobManagerDeploymentStatus")
		jobState, _ := k8smeta.NestedString(fd.Object, "status", "jobStatus", "state")

		var termJMPod *corev1.Pod
		hasLiveJM := false
		var tmPods []*corev1.Pod
		for _, p := range podsByNS[ns] {
			if p.DeletionTimestamp != nil || p.Labels["app"] != name {
				continue
			}
			switch p.Labels["component"] {
			case "jobmanager":
				if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
					termJMPod = p
				} else {
					hasLiveJM = true
				}
			case "taskmanager":
				if p.Status.Phase == corev1.PodRunning || p.Status.Phase == corev1.PodPending {
					tmPods = append(tmPods, p)
				}
			}
		}

		specJobState, _ := k8smeta.NestedString(fd.Object, "spec", "job", "state")
		suspended := strings.EqualFold(specJobState, "suspended") || strings.EqualFold(jobState, "SUSPENDED")
		jmDead := !suspended && (wfCompIsFlinkJMOrJobDead(jmStatus, jobState) || (!hasLiveJM && len(tmPods) > 0))
		if hasLiveJM && !wfCompIsFlinkJMOrJobDead(jmStatus, jobState) {
			jmDead = false
		}
		if len(tmPods) > 0 && jmDead {
			since := wfCompFlinkOrphanSince(termJMPod)
			fsKey := "flink-tm/" + ns + "/" + name
			if probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, wfCompOrphanPodMinAge, liveFirstSeen, log) {
				findings = append(findings, wfCompFinding{
					apiVersion: cmp.Or(fd.GetAPIVersion(), apiVer),
					kind:       "FlinkDeployment",
					ns:         ns,
					name:       name,
					uid:        fd.GetUID(),
					reason:     wfCompReasonFlinkOrphan,
					detail:     fmt.Sprintf("FlinkDeployment %s/%s dead/missing JobManager (jm=%q, job=%q) left %d orphan TaskManager pod(s) >=%s", ns, name, jmStatus, jobState, len(tmPods), wfCompOrphanPodMinAge),
				})
				jmPodName := ""
				if !hasLiveJM && termJMPod != nil {
					jmPodName = termJMPod.Name
				}
				for _, tm := range tmPods {
					cands = append(cands, wfCompOrphanPodCand{
						pod:        tm,
						ownerGVR:   k8smeta.GVRFlinkDeployment,
						ownerNS:    ns,
						ownerName:  name,
						isFlink:    true,
						driverPodN: jmPodName,
					})
				}
			}
		}

		if errStr, ok := k8smeta.NestedString(fd.Object, "status", "error"); ok &&
			strings.Contains(strings.ToLower(errStr), "checkpoint") {
			findings = append(findings, wfCompFinding{
				apiVersion: cmp.Or(fd.GetAPIVersion(), apiVer),
				kind:       "FlinkDeployment",
				ns:         ns,
				name:       name,
				uid:        fd.GetUID(),
				reason:     wfCompReasonFlinkCheckpoint,
				detail:     fmt.Sprintf("FlinkDeployment %s/%s checkpoint failure: %s", ns, name, wfCompTruncate(errStr, 140)),
			})
		}
	}

	findings = append(findings, c.evaluateFlinkPromOnly(ctx, log, flinks, rep)...)
	return findings, cands
}

func (c *wfCompGuardCheck) evaluateFlinkPromOnly(
	ctx context.Context,
	_ logr.Logger,
	flinks []unstructured.Unstructured,
	rep *probefw.SweepReport,
) []wfCompFinding {
	if len(flinks) == 0 {
		return nil
	}
	promRes := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{
		Queries: wfCompFlinkPromQueries,
	})
	if promRes.Unconfigured {
		return nil
	}
	carryFlinkProm := func() {
		if rep != nil {
			rep.CarryLedgerWhere(&c.emitted, "flink promql error", func(_ string, lv []string) bool {
				return len(lv) >= 4 && lv[0] == "FlinkDeployment" && lv[3] == wfCompReasonFlinkCheckpoint
			})
		}
	}
	if promRes.CircuitOpen || promRes.Err != nil {
		carryFlinkProm()
		return nil
	}
	res, ok := promRes.ByName("flink_failed_checkpoints")
	if !ok || res.Err != nil {
		carryFlinkProm()
		return nil
	}
	if len(res.Samples) == 0 {
		return nil
	}

	fdIndex := make(map[string]*unstructured.Unstructured, len(flinks))
	singleByNS := map[string]string{}
	nsMulti := map[string]bool{}
	for i := range flinks {
		ns, name := flinks[i].GetNamespace(), flinks[i].GetName()
		fdIndex[ns+"/"+name] = &flinks[i]
		if _, seen := singleByNS[ns]; seen {
			nsMulti[ns] = true
		} else {
			singleByNS[ns] = name
		}
	}

	var out []wfCompFinding
	apiVer := k8smeta.GVRFlinkDeployment.GroupVersion().String()
	for _, s := range res.Samples {
		if s.Value < wfCompFlinkFailCheckpointThresh {
			continue
		}
		ns := cmp.Or(s.Label("namespace"), s.Label("exported_namespace"), "default")
		name := cmp.Or(s.Label("job_name"), s.Label("app"))
		if name == "" && !nsMulti[ns] {
			name = singleByNS[ns]
		}
		if name == "" {
			continue
		}
		f := wfCompFinding{
			apiVersion: apiVer,
			kind:       "FlinkDeployment",
			ns:         ns,
			name:       name,
			reason:     wfCompReasonFlinkCheckpoint,
			detail:     fmt.Sprintf("FlinkDeployment %s/%s sustained checkpoint failures (%.0f failed in 15m)", ns, name, s.Value),
		}
		if fd := fdIndex[ns+"/"+name]; fd != nil {
			f.uid = fd.GetUID()
		}
		out = append(out, f)
	}
	return out
}

func (c *wfCompGuardCheck) deleteOrphanExecutorPods(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	cands []wfCompOrphanPodCand,
) {
	if len(cands) == 0 || c.CS == nil || c.Dyn == nil {
		return
	}
	slices.SortFunc(cands, func(a, b wfCompOrphanPodCand) int {
		if x := cmp.Compare(a.pod.Namespace, b.pod.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.pod.Name, b.pod.Name)
	})

	ctx = heal.WithModuleIfUnset(ctx, CheckNameWorkflowComputeGuard)
	confirmCache := &wfCompConfirmCache{
		owners:   map[string]wfCompOwnerEntry{},
		podsByNS: map[string]wfCompPodListEntry{},
	}
	deleted := 0
	for _, cand := range cands {
		if deleted >= wfCompMaxGCPerSweep {
			return
		}
		pod := cand.pod
		if probefw.IsProtectedSystemNamespace(pod.Namespace) || probefw.IsCoreSystemNamespace(pod.Namespace) {
			continue
		}
		if !c.confirmOwnerStillDead(ctx, confirmCache, cand) {
			continue
		}

		targetKey := "pod/" + pod.Namespace + "/" + pod.Name
		healKey := probefw.SelfHealKey(CheckNameWorkflowComputeGuard, targetKey)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: wfCompGCCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		if allowed, reason := c.TryAcquireTarget(ctx, CheckNameWorkflowComputeGuard, targetKey, now); !allowed {
			c.RefundGrant(ctx, now)
			log.Info("DEFER: orphan executor GC target circuit open", "pod", pod.Namespace+"/"+pod.Name, "reason", reason)
			continue
		}

		executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           pod,
			Action:        "gc-orphan-executor",
			Now:           now,
			BudgetGranted: true,
			TargetModule:  CheckNameWorkflowComputeGuard,
			TargetKey:     targetKey,
			Policy:        c.Policy,
		}, func(dctx context.Context) error {
			return c.CS.CoreV1().Pods(pod.Namespace).
				Delete(dctx, pod.Name, kube.UIDDeleteOptions(pod.UID, ""))
		})
		if err != nil {
			if apierrors.IsForbidden(err) {
				log.Info("SKIP: orphan executor pod GC forbidden (403)", "pod", pod.Namespace+"/"+pod.Name, "error", err)
				continue
			}
			c.IncError(ctx)
			log.Error(err, "orphan executor pod GC delete failed", "pod", pod.Namespace+"/"+pod.Name)
			continue
		}
		if !executed {
			if heal.ResolvePolicy(ctx, c.Policy).IsDryRunContext(ctx) {
				return
			}
			continue
		}
		c.Heals.Stamp(healKey, now)
		c.Census.MarkPodDeleted(pod.UID)
		kube.MarkPodDeleted(ctx, pod.UID)
		metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameWorkflowComputeGuard).Inc()
		deleted++
		log.Info("GC: deleted orphan compute executor/taskmanager pod",
			"pod", pod.Namespace+"/"+pod.Name, "owner", cand.ownerNS+"/"+cand.ownerName)
	}
}

type wfCompOwnerEntry struct {
	cr  *unstructured.Unstructured
	err error
}

type wfCompPodListEntry struct {
	pods []corev1.Pod
	err  error
}

type wfCompConfirmCache struct {
	owners   map[string]wfCompOwnerEntry
	podsByNS map[string]wfCompPodListEntry
}

func (m *wfCompConfirmCache) ownerCR(ctx context.Context, c *wfCompGuardCheck, cand wfCompOrphanPodCand) (*unstructured.Unstructured, error) {
	if m == nil {
		return c.Dyn.Resource(cand.ownerGVR).Namespace(cand.ownerNS).Get(ctx, cand.ownerName, metav1.GetOptions{})
	}
	key := cand.ownerGVR.String() + "|" + cand.ownerNS + "|" + cand.ownerName
	if ent, ok := m.owners[key]; ok {
		return ent.cr, ent.err
	}
	cr, err := c.Dyn.Resource(cand.ownerGVR).Namespace(cand.ownerNS).Get(ctx, cand.ownerName, metav1.GetOptions{})
	m.owners[key] = wfCompOwnerEntry{cr: cr, err: err}
	return cr, err
}

func (m *wfCompConfirmCache) livePods(ctx context.Context, c *wfCompGuardCheck, ns string) ([]corev1.Pod, error) {
	if m != nil {
		if ent, ok := m.podsByNS[ns]; ok {
			return ent.pods, ent.err
		}
	}
	// Live quorum list (empty ResourceVersion) so fail-closed orphan
	// confirmation never acts on stale watch-cache pod state.
	pods, err := kube.ListAll(ctx, metav1.ListOptions{
		Limit:           kube.DefaultListPageSize,
		ResourceVersion: "",
	}, kube.Pods(c.CS, ns))
	if m != nil {
		m.podsByNS[ns] = wfCompPodListEntry{pods: pods, err: err}
	}
	return pods, err
}

func wfCompFindPodByName(pods []corev1.Pod, name string) *corev1.Pod {
	for i := range pods {
		if pods[i].Name == name {
			return &pods[i]
		}
	}
	return nil
}

func (c *wfCompGuardCheck) confirmOwnerStillDead(ctx context.Context, cache *wfCompConfirmCache, cand wfCompOrphanPodCand) bool {
	cr, err := cache.ownerCR(ctx, c, cand)
	if err != nil {
		return apierrors.IsNotFound(err)
	}
	if !cand.isFlink {
		st, _ := k8smeta.NestedString(cr.Object, "status", "applicationState", "state")
		if wfCompIsSparkTerminalState(st) {
			return true
		}
		appID, _ := k8smeta.NestedString(cr.Object, "status", "sparkApplicationId")
		pods, perr := cache.livePods(ctx, c, cand.ownerNS)
		if perr != nil {
			return false
		}
		for i := range pods {
			p := &pods[i]
			if p.DeletionTimestamp == nil && wfCompPodMatchesSpark(p, cand.ownerName, appID) &&
				p.Labels["spark-role"] == "driver" &&
				p.Status.Phase != corev1.PodSucceeded && p.Status.Phase != corev1.PodFailed {
				return false
			}
		}
		if cand.driverPodN == "" {
			return true
		}
		drv := wfCompFindPodByName(pods, cand.driverPodN)
		if drv == nil {
			return true
		}
		return drv.Status.Phase == corev1.PodSucceeded || drv.Status.Phase == corev1.PodFailed
	}

	jmStatus, _ := k8smeta.NestedString(cr.Object, "status", "jobManagerDeploymentStatus")
	jobState, _ := k8smeta.NestedString(cr.Object, "status", "jobStatus", "state")
	specJobState, _ := k8smeta.NestedString(cr.Object, "spec", "job", "state")
	if strings.EqualFold(specJobState, "suspended") || strings.EqualFold(jobState, "SUSPENDED") {
		return false
	}
	if wfCompIsFlinkJMOrJobDead(jmStatus, jobState) {
		return true
	}
	pods, perr := cache.livePods(ctx, c, cand.ownerNS)
	if perr != nil {
		return false
	}
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp == nil && p.Labels["app"] == cand.ownerName &&
			p.Labels["component"] == "jobmanager" &&
			p.Status.Phase != corev1.PodSucceeded && p.Status.Phase != corev1.PodFailed {
			return false
		}
	}
	if cand.driverPodN == "" {
		return true
	}
	jm := wfCompFindPodByName(pods, cand.driverPodN)
	if jm == nil {
		return true
	}
	return jm.Status.Phase == corev1.PodSucceeded || jm.Status.Phase == corev1.PodFailed
}

func wfCompPodMatchesSpark(p *corev1.Pod, appName, appID string) bool {
	if p.Labels["sparkoperator.k8s.io/app-name"] == appName {
		return true
	}
	return appID != "" && p.Labels["spark-app-selector"] == appID
}

func wfCompIsSparkTerminalState(state string) bool {
	switch strings.ToUpper(state) {
	case "COMPLETED", "FAILED", "SUBMISSION_FAILED", "INVALIDATING":
		return true
	}
	return false
}

func wfCompIsFlinkJMOrJobDead(jmStatus, jobState string) bool {
	switch strings.ToUpper(jmStatus) {
	case "MISSING", "ERROR":
		return true
	}
	switch strings.ToUpper(jobState) {
	case "FAILED", "FINISHED", "CANCELED", "CANCELLED":
		return true
	}
	return false
}

func wfCompFlinkOrphanSince(jmPod *corev1.Pod) time.Time {
	if jmPod != nil {
		for _, cs := range jmPod.Status.ContainerStatuses {
			if cs.State.Terminated != nil && !cs.State.Terminated.FinishedAt.IsZero() {
				return cs.State.Terminated.FinishedAt.Time
			}
		}
	}
	return time.Time{}
}

func wfCompSparkOrphanSince(app *unstructured.Unstructured, driver *corev1.Pod) time.Time {
	if s, ok := k8smeta.NestedString(app.Object, "status", "terminationTime"); ok && s != "" {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t
		}
	}
	if driver != nil {
		for _, cs := range driver.Status.ContainerStatuses {
			if cs.State.Terminated != nil && !cs.State.Terminated.FinishedAt.IsZero() {
				return cs.State.Terminated.FinishedAt.Time
			}
		}
	}
	return time.Time{}
}

func wfCompTruncate(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
