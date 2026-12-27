// runtimeclass_handler_drift_audit.go — observe-only audit check
// "runtimeclass-handler-drift-audit" (Wave 3 P3 #22): checks cluster
// node.k8s.io/v1 RuntimeClass objects against Pods stuck in
// CreateContainerError / InvalidRuntimeClass / handler-missing container
// statuses or recent Events, and verifies scheduling-matched Ready nodes
// exist for active RuntimeClasses.
//
// Strictly observe-only: emits colocated gauge
// node_automation_runtimeclass_handler_drift{runtimeclass,node,reason} and
// RuntimeClassHandlerMissing Warning Events. Never mutates RuntimeClasses,
// Pods, or Nodes.
package lifecycle

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameRuntimeClassHandlerDriftAudit is the registry check name for runtimeclass-handler-drift-audit.
	CheckNameRuntimeClassHandlerDriftAudit = "runtimeclass-handler-drift-audit"

	runtimeClassReasonHandlerMissing  = "handler_missing"
	runtimeClassReasonMissingObject   = "missing_runtimeclass"
	runtimeClassReasonNoMatchingNodes = "no_matching_ready_nodes"
	runtimeClassEventReason           = "RuntimeClassHandlerMissing"
	runtimeClassEventCooldown         = 30 * time.Minute
	runtimeClassMaxEventsSweep        = 20
	runtimeClassRecentEventWindow     = 15 * time.Minute
)

var runtimeClassHandlerDriftGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_runtimeclass_handler_drift",
	Help: "1 while a RuntimeClass is missing, has no scheduling-matched Ready nodes, or has Pods failing with runtime handler drift errors.",
}, []string{"runtimeclass", "node", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(runtimeClassHandlerDriftGauge)
}

type runtimeClassHandlerDriftAuditCheck struct{}

type runtimeClassTieredCheck struct {
	*probefw.ManagedCheck
}

func (runtimeClassTieredCheck) ShedTier() probefw.ShedTier { return probefw.Tier2Posture }

// NewRuntimeClassHandlerDriftAudit constructs the observe-only
// runtimeclass-handler-drift-audit check.
func NewRuntimeClassHandlerDriftAudit(d *probefw.Deps) probefw.Check {
	c := &runtimeClassHandlerDriftAuditCheck{}
	mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameRuntimeClassHandlerDriftAudit,
		Gauge:         runtimeClassHandlerDriftGauge,
		WhyPrefix:     "RuntimeClass handler drift: ",
		EventCooldown: runtimeClassEventCooldown,
		EventMaxSweep: runtimeClassMaxEventsSweep,
		Run:           c.run,
	})
	return runtimeClassTieredCheck{ManagedCheck: mc}
}

func (c *runtimeClassHandlerDriftAuditCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	rcs, err := sc.Deps.AllRuntimeClasses(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
			return sc.CarryFinish("runtimeclass list skipped")
		}
		return sc.CarryInfraFinish("runtimeclass list error", fmt.Errorf("list runtimeclasses: %w", err))
	}

	pods, err := sc.Deps.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("pod list forbidden (403)")
		}
		return sc.CarryInfraFinish("pod list error", fmt.Errorf("list pods: %w", err))
	}

	rcByName := make(map[string]*nodev1.RuntimeClass, len(rcs))
	for i := range rcs {
		if rcs[i].DeletionTimestamp == nil {
			rcByName[rcs[i].Name] = &rcs[i]
		}
	}

	var rcPods []*corev1.Pod
	activeRCNames := map[string]bool{}
	podByKey := map[string]*corev1.Pod{}
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		podByKey[p.Namespace+"/"+p.Name] = p
		if p.Spec.RuntimeClassName != nil && strings.TrimSpace(*p.Spec.RuntimeClassName) != "" {
			rcName := strings.TrimSpace(*p.Spec.RuntimeClassName)
			rcPods = append(rcPods, p)
			activeRCNames[rcName] = true
		}
	}

	// Presence gate: no RuntimeClasses and no pods requesting one -> clean PASS no-op.
	if len(rcByName) == 0 && len(rcPods) == 0 {
		return sc.Finish()
	}

	nodes, err := sc.Deps.AllNodes(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("node list forbidden (403)")
		}
		return sc.CarryInfraFinish("node list error", fmt.Errorf("list nodes: %w", err))
	}

	var events []corev1.Event
	eventsFailed := false
	if evList, evErr := sc.Deps.AllEvents(ctx); evErr == nil {
		events = evList
	} else {
		eventsFailed = true
		if !apierrors.IsForbidden(evErr) {
			sc.Report.InfraErr(fmt.Errorf("list events: %w", evErr))
		}
	}

	type rcFinding struct {
		rcName    string
		node      string
		reason    string
		detail    string
		ns        string
		regarding corev1.ObjectReference
	}
	var findings []rcFinding
	seenTuple := map[string]bool{}
	addFinding := func(f rcFinding) {
		tk := f.rcName + "/" + f.node + "/" + f.reason
		if seenTuple[tk] {
			return
		}
		seenTuple[tk] = true
		findings = append(findings, f)
	}

	// 1. Check active pods referencing RuntimeClass objects for missing RC or handler-missing status.
	slices.SortFunc(rcPods, func(a, b *corev1.Pod) int {
		if d := cmp.Compare(a.Namespace, b.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.Name, b.Name)
	})
	for _, pod := range rcPods {
		rcName := strings.TrimSpace(*pod.Spec.RuntimeClassName)
		nodeName := cmp.Or(pod.Spec.NodeName, "unscheduled")
		ref := corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  pod.Namespace,
			Name:       pod.Name,
			UID:        pod.UID,
		}
		if _, exists := rcByName[rcName]; !exists {
			addFinding(rcFinding{
				rcName:    rcName,
				node:      nodeName,
				reason:    runtimeClassReasonMissingObject,
				detail:    fmt.Sprintf("Pod %s/%s references missing RuntimeClass %q", pod.Namespace, pod.Name, rcName),
				ns:        pod.Namespace,
				regarding: ref,
			})
			continue
		}
		if reasonMsg, bad := podRuntimeClassHandlerError(pod); bad {
			addFinding(rcFinding{
				rcName:    rcName,
				node:      nodeName,
				reason:    runtimeClassReasonHandlerMissing,
				detail:    fmt.Sprintf("Pod %s/%s on node %s RuntimeClass %q handler error: %s", pod.Namespace, pod.Name, nodeName, rcName, reasonMsg),
				ns:        pod.Namespace,
				regarding: ref,
			})
		}
	}

	// 2. Check recent Pod Events for handler-missing / InvalidRuntimeClass failures
	// scoped to currently active failing/unready pods requesting a RuntimeClass.
	cutoff := sc.Now.Add(-runtimeClassRecentEventWindow)
	for i := range events {
		ev := &events[i]
		if ev.InvolvedObject.Kind != "Pod" {
			continue
		}
		ts := rcEventTimestamp(ev)
		if !ts.IsZero() && ts.Before(cutoff) {
			continue
		}
		if !isRuntimeClassFailureEvent(ev) {
			continue
		}
		podKey := ev.InvolvedObject.Namespace + "/" + ev.InvolvedObject.Name
		pod := podByKey[podKey]
		if pod == nil || pod.Spec.RuntimeClassName == nil {
			continue
		}
		if pod.Status.Phase == corev1.PodSucceeded ||
			(pod.Status.Phase == corev1.PodRunning && kube.PodReadyCond(pod)) {
			continue
		}
		rcName := strings.TrimSpace(*pod.Spec.RuntimeClassName)
		if rcName == "" {
			continue
		}
		nodeName := cmp.Or(strings.TrimSpace(ev.Source.Host), pod.Spec.NodeName, "unscheduled")
		addFinding(rcFinding{
			rcName:    rcName,
			node:      nodeName,
			reason:    runtimeClassReasonHandlerMissing,
			detail:    fmt.Sprintf("Pod %s event %s on node %s (RuntimeClass=%s): %s", podKey, ev.Reason, nodeName, rcName, ev.Message),
			ns:        cmp.Or(ev.InvolvedObject.Namespace, metav1.NamespaceDefault),
			regarding: ev.InvolvedObject,
		})
	}

	// 3. Check scheduling-matched Ready nodes for active RuntimeClasses with nodeSelector.
	readyNodes := make([]*corev1.Node, 0, len(nodes))
	for i := range nodes {
		n := &nodes[i]
		if n.DeletionTimestamp == nil && kube.NodeReady(n) && !n.Spec.Unschedulable {
			readyNodes = append(readyNodes, n)
		}
	}
	rcNames := make([]string, 0, len(activeRCNames))
	for name := range activeRCNames {
		rcNames = append(rcNames, name)
	}
	slices.Sort(rcNames)
	for _, rcName := range rcNames {
		rc := rcByName[rcName]
		if rc == nil || rc.Scheduling == nil || len(rc.Scheduling.NodeSelector) == 0 {
			continue
		}
		sel := labels.SelectorFromSet(rc.Scheduling.NodeSelector)
		matched := false
		for _, n := range readyNodes {
			if sel.Matches(labels.Set(n.Labels)) {
				matched = true
				break
			}
		}
		if !matched {
			addFinding(rcFinding{
				rcName: rcName,
				node:   "cluster",
				reason: runtimeClassReasonNoMatchingNodes,
				detail: fmt.Sprintf("RuntimeClass %q (handler=%s) has 0 Ready schedulable nodes matching scheduling.nodeSelector %v", rcName, rc.Handler, rc.Scheduling.NodeSelector),
				ns:     metav1.NamespaceDefault,
				regarding: corev1.ObjectReference{
					APIVersion: "node.k8s.io/v1",
					Kind:       "RuntimeClass",
					Name:       rc.Name,
					UID:        rc.UID,
				},
			})
		}
	}

	slices.SortFunc(findings, func(a, b rcFinding) int {
		if d := cmp.Compare(a.rcName, b.rcName); d != 0 {
			return d
		}
		if d := cmp.Compare(a.node, b.node); d != 0 {
			return d
		}
		return cmp.Compare(a.reason, b.reason)
	})

	emittedNow := map[string]bool{}
	for _, f := range findings {
		key := f.rcName + "/" + f.node + "/" + f.reason
		emittedNow[key] = true
		sc.Emit(key, []string{f.rcName, f.node, f.reason}, f.detail)
		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "rcdrift."+key, k8sevents.WarningEvent{
				Namespace: cmp.Or(f.ns, metav1.NamespaceDefault),
				Regarding: f.regarding,
				Reason:    runtimeClassEventReason,
				Note:      f.detail,
			})
		}
	}

	if eventsFailed {
		sc.CarryLedgerWhere("event list unavailable", func(k string, lv []string) bool {
			return !emittedNow[k] && len(lv) >= 3 && lv[2] == runtimeClassReasonHandlerMissing
		})
	}

	return sc.Finish()
}

func podRuntimeClassHandlerError(pod *corev1.Pod) (string, bool) {
	checkStatus := func(statuses []corev1.ContainerStatus) (string, bool) {
		for i := range statuses {
			w := statuses[i].State.Waiting
			if w == nil {
				continue
			}
			if w.Reason == "InvalidRuntimeClass" {
				return cmp.Or(w.Message, w.Reason), true
			}
			if (w.Reason == "CreateContainerError" || w.Reason == "CreateContainerConfigError") &&
				isRuntimeHandlerErrorMessage(w.Message) {
				return w.Reason + ": " + w.Message, true
			}
		}
		return "", false
	}
	if msg, ok := checkStatus(pod.Status.InitContainerStatuses); ok {
		return msg, true
	}
	if msg, ok := checkStatus(pod.Status.ContainerStatuses); ok {
		return msg, true
	}
	for i := range pod.Status.Conditions {
		c := &pod.Status.Conditions[i]
		if c.Status == corev1.ConditionFalse &&
			(c.Reason == "InvalidRuntimeClass" || isRuntimeHandlerErrorMessage(c.Message)) {
			return cmp.Or(c.Message, c.Reason), true
		}
	}
	return "", false
}

func isRuntimeClassFailureEvent(ev *corev1.Event) bool {
	if ev.Reason == "InvalidRuntimeClass" {
		return true
	}
	if ev.Reason != "FailedCreatePodSandBox" && ev.Reason != "Failed" && ev.Reason != "FailedCreatePodContainer" {
		return false
	}
	return isRuntimeHandlerErrorMessage(ev.Message)
}

func isRuntimeHandlerErrorMessage(msg string) bool {
	if msg == "" {
		return false
	}
	low := strings.ToLower(msg)
	for _, needle := range []string{
		"no runtime for",
		"failed to get runtime",
		"unknown runtime",
		"runtime handler",
		"invalidruntimeclass",
		"runtimeclass",
		"failed to get sandbox runtime",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func rcEventTimestamp(ev *corev1.Event) time.Time {
	if !ev.LastTimestamp.IsZero() {
		return ev.LastTimestamp.Time
	}
	if !ev.EventTime.IsZero() {
		return ev.EventTime.Time
	}
	if !ev.FirstTimestamp.IsZero() {
		return ev.FirstTimestamp.Time
	}
	return ev.CreationTimestamp.Time
}
