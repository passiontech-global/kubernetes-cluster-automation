// scheduling_gate_wedge_guard.go — health check "scheduling-gate-wedge-guard":
// detects Pending Pods carrying non-empty spec.schedulingGates past >= 15m.
// Emits node_automation_pod_scheduling_gate_wedged{namespace,gate} and
// cooldown-deduped Warning Events (SchedulingGateWedged).
//
// Opt-in heal (NODE_AUTOMATION_SCHEDULING_GATE_HEAL_ENABLED=true, default false):
// removes spec.schedulingGates ONLY on Pods carrying
// passiontech.dev/scheduling-gate-heal="true", gated behind HealAllowed +
// cooldown + UID-preconditioned resourceVersion merge patch.
package rollout

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameSchedulingGateWedgeGuard is the registry check name for scheduling-gate-wedge-guard.
	CheckNameSchedulingGateWedgeGuard = "scheduling-gate-wedge-guard"

	schedulingGateMinAge           = 15 * time.Minute
	schedulingGateEventCooldown    = 30 * time.Minute
	schedulingGateHealCooldown     = 30 * time.Minute
	schedulingGateMaxEventsSweep   = 20
	schedulingGateMaxHealsPerSweep = 4
	schedulingGateEventReason      = "SchedulingGateWedged"
	schedulingGateHealAnno         = "passiontech.dev/scheduling-gate-heal"
)

var schedulingGateWedgedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_pod_scheduling_gate_wedged",
	Help: "1 while Pending Pods in a namespace carry non-empty spec.schedulingGates past >=15m.",
}, []string{"namespace", "gate"})

func init() {
	ctrlmetrics.Registry.MustRegister(schedulingGateWedgedGauge)
}

// NewSchedulingGateWedgeGuardCheck constructs the scheduling-gate-wedge-guard check.
func NewSchedulingGateWedgeGuardCheck(d *probefw.Deps) probefw.Check {
	healEnabled := envx.Gate("NODE_AUTOMATION_SCHEDULING_GATE_HEAL_ENABLED", false)
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:            CheckNameSchedulingGateWedgeGuard,
		Gauge:           schedulingGateWedgedGauge,
		WhyPrefix:       "scheduling gate wedged: ",
		EventCooldown:   schedulingGateEventCooldown,
		EventMaxSweep:   schedulingGateMaxEventsSweep,
		FirstSeenMinAge: schedulingGateMinAge,
		Run: func(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
			return runSchedulingGateWedgeGuard(ctx, sc, healEnabled)
		},
	})
}

type schedulingGateFinding struct {
	pod   *corev1.Pod
	gates []string
}

func runSchedulingGateWedgeGuard(ctx context.Context, sc *probefw.SweepContext, healEnabled bool) probefw.Result {
	pods, err := sc.Deps.AllPods(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list pods: %w", err)}
	}

	var findings []schedulingGateFinding
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil ||
			pod.Status.Phase != corev1.PodPending ||
			len(pod.Spec.SchedulingGates) == 0 {
			continue
		}

		persisted := false
		if !pod.CreationTimestamp.IsZero() {
			persisted = k8sevents.AgeAtLeast(pod.CreationTimestamp.Time, sc.Now, schedulingGateMinAge)
		} else {
			fsKey := pod.Namespace + "/" + pod.Name + "/" + string(pod.UID)
			persisted = sc.Persisted(fsKey)
		}
		if !persisted {
			continue
		}

		var gates []string
		seenGate := map[string]bool{}
		for _, g := range pod.Spec.SchedulingGates {
			if g.Name == "" || seenGate[g.Name] {
				continue
			}
			seenGate[g.Name] = true
			gates = append(gates, g.Name)
			tupleKey := pod.Namespace + "/" + g.Name
			sc.Flag(tupleKey, pod.Namespace, g.Name)
		}
		if len(gates) == 0 {
			continue
		}
		slices.Sort(gates)
		sc.Report.Find(fmt.Sprintf("%s/%s (gates=%s)", pod.Namespace, pod.Name, strings.Join(gates, ",")))
		findings = append(findings, schedulingGateFinding{pod: pod, gates: gates})
	}

	slices.SortFunc(findings, func(a, b schedulingGateFinding) int {
		if x := cmp.Compare(a.pod.Namespace, b.pod.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.pod.Name, b.pod.Name)
	})

	emitSchedulingGateEvents(ctx, sc.Events, findings)

	if healEnabled && len(findings) > 0 {
		healSchedulingGateOptedInPods(ctx, sc.Deps, sc.Log, sc.Now, findings)
	}

	return sc.Finish()
}

func emitSchedulingGateEvents(ctx context.Context, em *k8sevents.EventEmitter, findings []schedulingGateFinding) {
	for _, f := range findings {
		if em.Capped() {
			break
		}
		cooldownKey := "schedgate." + f.pod.Namespace + "." + f.pod.Name
		note := fmt.Sprintf("Pod %s/%s stuck Pending for >=%s due to schedulingGates [%s]",
			f.pod.Namespace, f.pod.Name, schedulingGateMinAge, strings.Join(f.gates, ", "))
		em.Emit(ctx, cooldownKey, k8sevents.WarningEvent{
			Namespace: f.pod.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  f.pod.Namespace,
				Name:       f.pod.Name,
				UID:        f.pod.UID,
			},
			Reason: schedulingGateEventReason,
			Note:   note,
		})
	}
}

func healSchedulingGateOptedInPods(ctx context.Context, d *probefw.Deps, log logr.Logger, now time.Time, findings []schedulingGateFinding) {
	healed := 0
	invalidated := false
	for _, f := range findings {
		if healed >= schedulingGateMaxHealsPerSweep {
			log.Info("SKIP rest: scheduling-gate-wedge-guard heal cap reached",
				"cap", schedulingGateMaxHealsPerSweep)
			break
		}
		pod := f.pod
		if !strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, pod, schedulingGateHealAnno)), "true") {
			continue
		}

		if probefw.IsProtectedSystemNamespace(pod.Namespace) ||
			probefw.IsK0smotronHostedCPNamespace(pod.Namespace) {
			continue
		}
		podKey := pod.Namespace + "/" + pod.Name
		healKey := probefw.SelfHealKey(CheckNameSchedulingGateWedgeGuard, podKey)
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Heals: &d.Heals, Key: healKey, Cooldown: schedulingGateHealCooldown, Now: now})
		if unverifiable {
			d.IncError(ctx)
			break
		}
		if !proceed {
			continue
		}

		metaPatch := map[string]any{}
		if pod.UID != "" {
			metaPatch["uid"] = string(pod.UID)
		}
		if pod.ResourceVersion != "" {
			metaPatch["resourceVersion"] = pod.ResourceVersion
		}
		patchDoc := map[string]any{
			"spec": map[string]any{"schedulingGates": nil},
		}
		if len(metaPatch) > 0 {
			patchDoc["metadata"] = metaPatch
		}
		payload, err := json.Marshal(patchDoc, json.FormatNilMapAsNull(true))
		if err != nil {
			d.RefundGrant(ctx, now)
			d.IncError(ctx)
			log.Error(err, "marshal schedulingGates clear patch", "pod", podKey)
			continue
		}
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            d.CS,
			Obj:           pod,
			Action:        "clear-pod-scheduling-gates",
			Now:           now,
			BudgetGranted: true,
			Policy:        d.Policy,
		}, func(ctx context.Context) error {
			_, perr := d.CS.CoreV1().Pods(pod.Namespace).Patch(ctx, pod.Name, types.MergePatchType, payload, metav1.PatchOptions{})
			return perr
		})
		if err != nil {
			if apierrors.IsNotFound(err) || apierrors.IsConflict(err) || apierrors.IsForbidden(err) {
				continue
			}
			d.IncError(ctx)
			log.Error(err, "clear schedulingGates failed", "pod", podKey)
			continue
		}
		if !executed {
			continue
		}
		d.Heals.Stamp(healKey, now)
		healed++
		invalidated = true
		log.Info("PATCH: removed stuck schedulingGates from opted-in Pod",
			"pod", podKey, "gates", strings.Join(f.gates, ","))
	}
	if invalidated {
		d.InvalidatePods(ctx)
	}
}
