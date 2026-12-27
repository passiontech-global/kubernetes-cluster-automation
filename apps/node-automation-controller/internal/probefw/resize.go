// resize.go — shared in-place Pod container/sidecar resource resize
// primitives (Kubernetes In-Place Pod Vertical Scaling /resize subresource)
// used by cpu-cfs-throttle-guard, oom-inplace-resize-guard, and
// native-sidecar-health-guard.
package probefw

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// ResizeOutcome classifies the outcome of ResizeContainerInPlace so callers
// can branch uniformly (e.g. native-sidecar falls back to pod bounce on
// cap/headroom/unsupported while CPU/OOM guards log and continue).
type ResizeOutcome int

const (
	ResizeSkipped ResizeOutcome = iota
	ResizeApplied
	ResizeDryRun
	ResizeUnverifiable
	ResizeActivePending
	ResizeContainerMissing
	ResizeCapReached
	ResizeNoHeadroom
	ResizeUnsupportedOrGone
	ResizeFailed
)

// ResizeContainerOpts configures ResizeContainerInPlace.
type ResizeContainerOpts struct {
	CheckName     string
	Pod           *corev1.Pod
	Container     string
	InitContainer bool // true targets native sidecar in Spec.InitContainers
	Resource      corev1.ResourceName
	Now           time.Time

	MinBump       int64 // milli-units for CPU, bytes for memory
	RoundStep     int64 // rounding step (>0)
	MaxMultiplier int64 // cap multiplier over original baseline (e.g. 2)

	NodeByName map[string]*corev1.Node
	NodeUsed   map[string]int64 // mutated on applied resize

	Heals    *state.CooldownSet
	HealKey  string
	Cooldown time.Duration

	OrigLimits  map[string]resource.Quantity
	BaselineKey string
	OrigAnno    string
	RecordAct   string // dry-run action label for recording baseline annotation
	ResizeAct   string // dry-run action label for /resize patch
}

// ResizePlan describes the pre-mutation eligibility and target quantities
// computed by CanResizeContainerInPlace.
type ResizePlan struct {
	Eligible   bool
	Outcome    ResizeOutcome
	From       resource.Quantity
	To         resource.Quantity
	Orig       resource.Quantity
	HasOrig    bool
	CurRequest resource.Quantity
}

// NewNodeResizeContext indexes nodes by name and computes per-node allocated
// resource usage across all scheduled pods for res.
func NewNodeResizeContext(nodes []corev1.Node, pods []corev1.Pod,
	res corev1.ResourceName) (nodeByName map[string]*corev1.Node, nodeUsed map[string]int64) {
	nodeByName = make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}
	nodeUsed = NodeAllocatedResource(pods, res)
	return nodeByName, nodeUsed
}

// CanResizeContainerInPlace evaluates whether opts.Pod's container is
// eligible for an in-place /resize bump (not mirror/terminating, no active
// resize, container + limit present, below MaxMultiplier*orig cap, and node
// Allocatable headroom available).
func CanResizeContainerInPlace(ctx context.Context, opts ResizeContainerOpts) ResizePlan {
	pod := opts.Pod
	if pod == nil || pod.DeletionTimestamp != nil || pod.Annotations["kubernetes.io/config.mirror"] != "" {
		return ResizePlan{Outcome: ResizeSkipped}
	}
	if PodHasActiveResize(pod) || kube.IsPodResized(ctx, pod.UID) {
		return ResizePlan{Outcome: ResizeActivePending}
	}
	sc := findSpecContainer(pod, opts.Container, opts.InitContainer)
	if sc == nil {
		return ResizePlan{Outcome: ResizeContainerMissing}
	}
	curLimit := sc.Resources.Limits[opts.Resource]
	curAmount := quantityAmount(curLimit, opts.Resource)
	if curAmount <= 0 {
		return ResizePlan{Outcome: ResizeContainerMissing}
	}
	curReq := sc.Resources.Requests[opts.Resource]

	origLimit, hasOrigAnno := resolveOrigLimit(ctx, pod, opts.Container, opts.Resource,
		curLimit, opts.OrigAnno, opts.OrigLimits, opts.BaselineKey)
	newLimit := ComputeResizedLimit(opts.Resource, curLimit, origLimit,
		opts.MinBump, opts.RoundStep, opts.MaxMultiplier)
	if newLimit.Cmp(curLimit) <= 0 {
		return ResizePlan{
			Outcome:    ResizeCapReached,
			From:       curLimit,
			To:         newLimit,
			Orig:       origLimit,
			HasOrig:    hasOrigAnno,
			CurRequest: curReq,
		}
	}

	neededDelta := quantityAmount(newLimit, opts.Resource) - curAmount
	if opts.NodeByName == nil || !HasNodeHeadroom(opts.NodeByName[pod.Spec.NodeName], opts.Resource, opts.NodeUsed[pod.Spec.NodeName], neededDelta) {
		return ResizePlan{
			Outcome:    ResizeNoHeadroom,
			From:       curLimit,
			To:         newLimit,
			Orig:       origLimit,
			HasOrig:    hasOrigAnno,
			CurRequest: curReq,
		}
	}

	return ResizePlan{
		Eligible:   true,
		From:       curLimit,
		To:         newLimit,
		Orig:       origLimit,
		HasOrig:    hasOrigAnno,
		CurRequest: curReq,
	}
}

// PodHasActiveResize reports whether pod already has a pending or in-progress
// in-place vertical scaling operation.
func PodHasActiveResize(pod *corev1.Pod) bool {
	if pod.Status.Resize != "" {
		return true
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Status != corev1.ConditionTrue {
			continue
		}
		if cond.Type == corev1.PodResizePending || cond.Type == corev1.PodResizeInProgress {
			return true
		}
	}
	return false
}

// NodeAllocatedResource sums scheduled pods' allocated CPU (milli) or memory
// (bytes) per node, accounting for native sidecars, regular init container max,
// app containers, and pod overhead.
func NodeAllocatedResource(pods []corev1.Pod, res corev1.ResourceName) map[string]int64 {
	used := map[string]int64{}
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil ||
			p.Status.Phase == corev1.PodSucceeded ||
			p.Status.Phase == corev1.PodFailed ||
			p.Spec.NodeName == "" {
			continue
		}
		var appSum, sidecarSum, regularInitMax int64
		for _, ic := range p.Spec.InitContainers {
			v := containerResourceAlloc(ic, res)
			if kube.IsNativeSidecarContainer(ic) {
				sidecarSum += v
			} else if v > regularInitMax {
				regularInitMax = v
			}
		}
		for _, c := range p.Spec.Containers {
			appSum += containerResourceAlloc(c, res)
		}
		podTotal := max(appSum+sidecarSum, regularInitMax)
		if oh, ok := p.Spec.Overhead[res]; ok {
			if v := quantityAmount(oh, res); v > 0 {
				podTotal += v
			}
		}
		used[p.Spec.NodeName] += podTotal
	}
	return used
}

// HasNodeHeadroom reports whether node's Allocatable has at least needed
// headroom above used for res.
func HasNodeHeadroom(node *corev1.Node, res corev1.ResourceName, used, needed int64) bool {
	if node == nil {
		return false
	}
	allocQty, ok := node.Status.Allocatable[res]
	if !ok {
		return false
	}
	alloc := quantityAmount(allocQty, res)
	if alloc <= 0 {
		return false
	}
	return alloc-used >= needed
}

func quantityAmount(q resource.Quantity, res corev1.ResourceName) int64 {
	if res == corev1.ResourceCPU {
		return q.MilliValue()
	}
	return q.Value()
}

func newResourceQuantity(amount int64, res corev1.ResourceName) resource.Quantity {
	if res == corev1.ResourceCPU {
		return *resource.NewMilliQuantity(amount, resource.DecimalSI)
	}
	return *resource.NewQuantity(amount, resource.BinarySI)
}

func containerResourceAlloc(c corev1.Container, res corev1.ResourceName) int64 {
	if reqQty, ok := c.Resources.Requests[res]; ok {
		if v := quantityAmount(reqQty, res); v > 0 {
			return v
		}
	}
	if limQty, ok := c.Resources.Limits[res]; ok {
		if v := quantityAmount(limQty, res); v > 0 {
			return v
		}
	}
	return 0
}

func findSpecContainer(pod *corev1.Pod, name string, initContainer bool) *corev1.Container {
	if initContainer {
		for i := range pod.Spec.InitContainers {
			ic := &pod.Spec.InitContainers[i]
			if ic.Name == name && kube.IsNativeSidecarContainer(*ic) {
				return ic
			}
		}
		return nil
	}
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == name {
			return &pod.Spec.Containers[i]
		}
	}
	return nil
}

// ComputeResizedLimit computes a +25% (floored at minBump, rounded up to
// roundStep) bumped Quantity capped at maxMultiplier * origLimit.
func ComputeResizedLimit(res corev1.ResourceName, curLimit, origLimit resource.Quantity,
	minBump, roundStep, maxMultiplier int64) resource.Quantity {
	cur := quantityAmount(curLimit, res)
	delta := max(cur/4, minBump)
	var target int64
	if cur > math.MaxInt64-delta {
		target = math.MaxInt64
	} else {
		target = cur + delta
	}
	rounded := target
	if roundStep > 1 {
		if target > math.MaxInt64-(roundStep-1) {
			rounded = (math.MaxInt64 / roundStep) * roundStep
		} else {
			rounded = ((target + roundStep - 1) / roundStep) * roundStep
		}
	}
	orig := quantityAmount(origLimit, res)
	var maxVal int64
	if maxMultiplier > 0 {
		if orig > math.MaxInt64/maxMultiplier {
			maxVal = math.MaxInt64
		} else {
			maxVal = orig * maxMultiplier
		}
		if rounded > maxVal {
			rounded = maxVal
		}
	}
	return newResourceQuantity(rounded, res)
}

// BuildResizePatch marshals a strategic merge patch payload for Pod /resize.
func BuildResizePatch(container string, initContainer bool, res corev1.ResourceName,
	newLimit resource.Quantity, includeReq bool) ([]byte, error) {
	resources := map[string]any{
		"limits": map[string]any{
			string(res): newLimit.String(),
		},
	}
	if includeReq {
		resources["requests"] = map[string]any{
			string(res): newLimit.String(),
		}
	}
	listKey := "containers"
	if initContainer {
		listKey = "initContainers"
	}
	payload := map[string]any{
		"spec": map[string]any{
			listKey: []map[string]any{
				{
					"name":      container,
					"resources": resources,
				},
			},
		},
	}
	return json.Marshal(payload)
}

// IsResizeUnsupportedOrGone reports whether a /resize patch error is a terminal
// rejection or unsupported feature rather than a transient error.
func IsResizeUnsupportedOrGone(err error) bool {
	if apierrors.IsForbidden(err) ||
		apierrors.IsNotFound(err) ||
		apierrors.IsInvalid(err) ||
		apierrors.IsMethodNotSupported(err) {
		return true
	}
	var se apierrors.APIStatus
	if errors.As(err, &se) {
		code := int(se.Status().Code)
		if code == http.StatusForbidden ||
			code == http.StatusNotFound ||
			code == http.StatusUnprocessableEntity {
			return true
		}
	}
	return false
}

func resolveOrigLimit(ctx context.Context, pod *corev1.Pod, container string,
	res corev1.ResourceName, curLimit resource.Quantity, origAnno string,
	origLimits map[string]resource.Quantity, baselineKey string) (resource.Quantity, bool) {
	if origAnno != "" {
		if raw := strings.TrimSpace(kube.EffectiveAnno(ctx, pod, origAnno)); raw != "" {
			if q, err := resource.ParseQuantity(raw); err == nil && quantityAmount(q, res) > 0 {
				return q, true
			}
			var m map[string]string
			if err := json.Unmarshal([]byte(raw), &m); err == nil {
				if cRaw, ok := m[container]; ok {
					if q, err := resource.ParseQuantity(cRaw); err == nil && quantityAmount(q, res) > 0 {
						return q, true
					}
				}
			}
		}
	}
	if origLimits != nil && baselineKey != "" {
		if q, ok := origLimits[baselineKey]; ok && quantityAmount(q, res) > 0 {
			return q, false
		}
	}
	return curLimit, false
}

func (d *Deps) recordOrigLimit(ctx context.Context, pod *corev1.Pod, container string,
	origLimit resource.Quantity, hasOrigAnno bool, origAnno, recordAct string,
	origLimits map[string]resource.Quantity, baselineKey string, now time.Time) {
	if origLimits != nil && baselineKey != "" {
		if _, ok := origLimits[baselineKey]; !ok {
			origLimits[baselineKey] = origLimit
		}
	}
	if hasOrigAnno || origAnno == "" {
		return
	}
	m := map[string]string{container: origLimit.String()}
	if raw := strings.TrimSpace(kube.EffectiveAnno(ctx, pod, origAnno)); raw != "" {
		var existing map[string]string
		if err := json.Unmarshal([]byte(raw), &existing); err == nil {
			existing[container] = origLimit.String()
			m = existing
		}
	}
	encoded, err := json.Marshal(m)
	if err != nil {
		return
	}
	annoPatch, err := kube.MergePatchAnnos(map[string]any{
		origAnno: string(encoded),
	})
	if err != nil {
		return
	}
	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     d.CS,
		Obj:    pod,
		Action: recordAct,
		Now:    now,
		Policy: d.Policy,
	}, func(pctx context.Context) error {
		_, err := d.CS.CoreV1().Pods(pod.Namespace).Patch(
			pctx, pod.Name, types.MergePatchType, annoPatch, metav1.PatchOptions{},
		)
		return err
	})
	if perr == nil && executed {
		kube.RecordAnnoPatch(ctx, pod, annoPatch)
	}
}

// ResizeContainerInPlace performs the shared in-place Pod /resize sequence:
// eligibility + node headroom check (CanResizeContainerInPlace),
// HealAllowed + target breaker gating, dry-run-safe /resize patch, and
// baseline annotation recording.
func (d *Deps) ResizeContainerInPlace(ctx context.Context, log logr.Logger,
	opts ResizeContainerOpts) (outcome ResizeOutcome, fromQty, toQty, origQty resource.Quantity, err error) {

	if opts.Now.IsZero() {
		opts.Now = d.Now.Now()
	}
	plan := CanResizeContainerInPlace(ctx, opts)
	if !plan.Eligible {
		return plan.Outcome, plan.From, plan.To, plan.Orig, nil
	}
	pod := opts.Pod
	podKey := pod.Namespace + "/" + pod.Name
	curLimit, newLimit, origLimit := plan.From, plan.To, plan.Orig
	hasOrigAnno, curReq := plan.HasOrig, plan.CurRequest
	neededDelta := quantityAmount(newLimit, opts.Resource) - quantityAmount(curLimit, opts.Resource)

	ctx = heal.WithModuleIfUnset(ctx, opts.CheckName)
	pol := heal.ResolvePolicy(ctx, d.Policy)
	if d.Policy != nil {
		ctx = heal.WithPolicy(ctx, d.Policy)
	}
	proceed, unverifiable, disruptionRecorded := d.HealAllowedTracked(ctx, log, heal.GateOpts{
		Heals:    opts.Heals,
		Key:      opts.HealKey,
		Cooldown: opts.Cooldown,
		Now:      opts.Now,
	})
	if unverifiable {
		d.IncError(ctx)
		return ResizeUnverifiable, curLimit, newLimit, origLimit, nil
	}
	if !proceed {
		return ResizeSkipped, curLimit, newLimit, origLimit, nil
	}
	refundBudget := func() {
		if disruptionRecorded {
			d.RefundGrant(ctx, opts.Now)
		} else {
			d.RefundFleetBudget(ctx, opts.Now)
		}
	}

	targetKey := kube.PodControllerKey(pod)
	if allowed, reason := pol.TryAcquireTarget(opts.CheckName, targetKey, opts.Now); !allowed {
		refundBudget()
		log.Info("DEFER: inplace-resize target circuit open",
			"check", opts.CheckName, "pod", podKey, "target", targetKey, "reason", reason)
		return ResizeSkipped, curLimit, newLimit, origLimit, nil
	}

	includeReq := (quantityAmount(curReq, opts.Resource) > 0 && curReq.Cmp(curLimit) == 0) ||
		curReq.Cmp(newLimit) > 0
	patchBytes, berr := BuildResizePatch(opts.Container, opts.InitContainer, opts.Resource, newLimit, includeReq)
	if berr != nil {
		pol.RefundTarget(opts.CheckName, targetKey, opts.Now)
		refundBudget()
		d.IncError(ctx)
		return ResizeFailed, curLimit, newLimit, origLimit, berr
	}

	executed, patchErr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:                   d.CS,
		Obj:                  pod,
		Action:               opts.ResizeAct,
		Now:                  opts.Now,
		BudgetGranted:        true,
		SkipDisruptionRefund: !disruptionRecorded,
		TargetModule:         opts.CheckName,
		TargetKey:            targetKey,
		Policy:               pol,
	}, func(pctx context.Context) error {
		_, perr := d.CS.CoreV1().Pods(pod.Namespace).Patch(
			pctx, pod.Name, types.StrategicMergePatchType, patchBytes, metav1.PatchOptions{}, "resize",
		)
		return perr
	})
	if patchErr != nil {
		if IsResizeUnsupportedOrGone(patchErr) {
			// 403/404/409/AlreadyExists already refunded by heal.PatchObject;
			// 422/MethodNotSupported still need target+budget refund.
			if !apierrors.IsForbidden(patchErr) && !apierrors.IsNotFound(patchErr) &&
				!apierrors.IsConflict(patchErr) && !apierrors.IsAlreadyExists(patchErr) {
				pol.RefundTarget(opts.CheckName, targetKey, opts.Now)
				refundBudget()
			}
			return ResizeUnsupportedOrGone, curLimit, newLimit, origLimit, patchErr
		}
		d.IncError(ctx)
		return ResizeFailed, curLimit, newLimit, origLimit, patchErr
	}
	if !executed {
		return ResizeDryRun, curLimit, newLimit, origLimit, nil
	}

	kube.MarkPodResized(ctx, pod.UID)
	if opts.Heals != nil && opts.HealKey != "" {
		opts.Heals.Stamp(opts.HealKey, opts.Now)
	}
	if opts.NodeUsed != nil && pod.Spec.NodeName != "" {
		opts.NodeUsed[pod.Spec.NodeName] += neededDelta
	}
	d.recordOrigLimit(ctx, pod, opts.Container, origLimit, hasOrigAnno,
		opts.OrigAnno, opts.RecordAct, opts.OrigLimits, opts.BaselineKey, opts.Now)
	metrics.ControlPlanePodHealsTotal.WithLabelValues(opts.CheckName).Inc()
	return ResizeApplied, curLimit, newLimit, origLimit, nil
}
