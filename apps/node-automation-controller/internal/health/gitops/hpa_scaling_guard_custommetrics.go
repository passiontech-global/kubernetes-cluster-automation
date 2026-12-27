// hpa_scaling_guard_custommetrics.go — G7 HPA custom/external metric
// stabilization posture audit and default-ON prometheus-adapter bounce.
//
// Audits HPAs relying solely on custom/external metrics (Pods, Object,
// External) without spec.behavior.scaleDown.stabilizationWindowSeconds >= 180
// (posture gauge + finding, always ON). When non-KEDA HPAs exhibit
// FailedGetPodsMetric / FailedGetExternalMetric / FailedGetObjectMetric /
// custom-metric blindness and prometheus-adapter pods are wedged, bounces
// 1 prometheus-adapter pod via EvictPodHeal (ReadySiblings >= 1, TargetBreaker,
// d.Maintenance, cooldown; default ON via
// NODE_AUTOMATION_PROMETHEUS_ADAPTER_BOUNCE_ENABLED).
package gitops

import (
	"cmp"
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	hpaPromAdapterBounceEnv     = "NODE_AUTOMATION_PROMETHEUS_ADAPTER_BOUNCE_ENABLED"
	hpaCustomMetricMinStabSec   = int32(180)
	hpaPromAdapterBounceCool    = 15 * time.Minute
	hpaPromAdapterBlindMinAge   = 5 * time.Minute
	hpaCustomPostureEventCool   = 6 * time.Hour
	hpaCustomPostureLowStabKey  = "low_stabilization_window"
	hpaPromAdapterComponentName = "prometheus-adapter"
)

var (
	hpaCustomMetricPostureGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_hpa_custom_metric_posture",
		Help: "1 while an HPA relying solely on custom/external metrics lacks scaleDown.stabilizationWindowSeconds >= 180.",
	}, []string{"namespace", "name", "reason"})

	hpaPromAdapterBouncesTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "node_automation_hpa_prometheus_adapter_bounces_total",
		Help: "Cumulative prometheus-adapter pods bounced due to HPA custom/external metric blindness.",
	})
)

func init() {
	ctrlmetrics.Registry.MustRegister(hpaCustomMetricPostureGauge, hpaPromAdapterBouncesTotal)
}

func (p *hpaScalingGuardCheck) reconcileHPACustomMetricPostureAndAdapter(
	ctx context.Context,
	log logr.Logger,
	hpas []autoscalingv2.HorizontalPodAutoscaler,
	grantSpent bool,
	now time.Time,
) string {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameHPAScalingGuard)
	p.promAdapterCooldown.PruneExpired(now, hpaPromAdapterBounceCool)
	p.customPostureEventCool.PruneExpired(now, hpaCustomPostureEventCool)
	var postureRep probefw.SweepReport
	em := k8sevents.NewEventEmitter(p.CS, log, &p.customPostureEventCool, hpaCustomPostureEventCool,
		10, cmp.Or(p.Name, CheckNameHPAScalingGuard), now)

	var blindHPAs []string
	sustainedBlind := false
	blindSeenKeep := map[string]bool{}
	for i := range hpas {
		hpa := &hpas[i]
		if isCustomOrExternalOnlyHPA(hpa) && !hpaHasScaleDownStabilization(hpa, hpaCustomMetricMinStabSec) {
			key := hpa.Namespace + "/" + hpa.Name
			postureRep.Emit(hpaCustomMetricPostureGauge, key,
				[]string{hpa.Namespace, hpa.Name, hpaCustomPostureLowStabKey},
				key+"(low_stabilization_window)")
			_ = em.Emit(ctx, "hpa-custom-stab/"+key, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("hpa-custom-stab", hpa.Name, now),
				Namespace: hpa.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "autoscaling/v2",
					Kind:       "HorizontalPodAutoscaler",
					Namespace:  hpa.Namespace,
					Name:       hpa.Name,
					UID:        hpa.UID,
				},
				Reason: "HPACustomMetricLowStabilization",
				Note:   fmt.Sprintf("HPA %s relies solely on custom/external metrics without scaleDown.stabilizationWindowSeconds >= %d", key, hpaCustomMetricMinStabSec),
			})
		}

		if !isKEDAManagedHPA(hpa) {
			if blind, condAge := hpaHasCustomMetricBlindness(hpa, now); blind {
				hkey := hpa.Namespace + "/" + hpa.Name
				blindHPAs = append(blindHPAs, hkey)
				blindSeenKeep[hkey] = true
				p.promAdapterBlindSeen.Observe(hkey, now)
				if condAge >= hpaPromAdapterBlindMinAge {
					sustainedBlind = true
				} else if seenAge, okSeen := p.promAdapterBlindSeen.Seen(hkey, now); okSeen && seenAge >= hpaPromAdapterBlindMinAge {
					sustainedBlind = true
				}
			}
		}
	}
	p.promAdapterBlindSeen.Prune(func(k string) bool { return blindSeenKeep[k] })
	postureRep.Close(&p.customPostureEmitted, hpaCustomMetricPostureGauge.DeleteLabelValues)

	if len(blindHPAs) > 0 && p.promAdapterBounceEnabled && !grantSpent {
		p.maybeBouncePrometheusAdapter(ctx, log, blindHPAs, sustainedBlind || len(blindHPAs) >= 2, now)
	}

	if len(postureRep.Findings()) == 0 {
		return ""
	}
	return "hpa custom-metric posture: " + strings.Join(postureRep.Sorted(), ", ")
}

func (p *hpaScalingGuardCheck) maybeBouncePrometheusAdapter(
	ctx context.Context,
	log logr.Logger,
	blindHPAs []string,
	sustainedOrMultiBlind bool,
	now time.Time,
) {
	pods, err := p.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("WARN: pod list forbidden (prometheus-adapter bounce check)", "error", err)
		} else {
			p.IncError(ctx)
			log.Error(err, "list pods failed for prometheus-adapter bounce")
		}
		return
	}

	var candidates []*corev1.Pod
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
			continue
		}
		if probefw.IsProtectedSystemNamespace(pod.Namespace) || probefw.IsK0smotronHostedCPNamespace(pod.Namespace) {
			continue
		}
		if metav1.GetControllerOf(pod) == nil {
			continue
		}
		if isPrometheusAdapterPod(pod) {
			candidates = append(candidates, pod)
		}
	}
	if len(candidates) == 0 {
		return
	}

	hasUnreadyAdapter := false
	for _, cand := range candidates {
		if !kube.PodReadyCond(cand) {
			hasUnreadyAdapter = true
			break
		}
	}
	// When all prometheus-adapter pods report Ready=True, require either >=5m sustained
	// custom-metric blindness or >=2 concurrently blind HPAs before bouncing.
	if !hasUnreadyAdapter && !sustainedOrMultiBlind {
		log.Info("OBSERVE: prometheus-adapter pods Ready and single blind HPA not yet sustained >=5m",
			"blindHPAs", strings.Join(blindHPAs, ","))
		return
	}

	// Prefer unready prometheus-adapter pods first, then oldest creation timestamp.
	sort.Slice(candidates, func(i, j int) bool {
		ri, rj := kube.PodReadyCond(candidates[i]), kube.PodReadyCond(candidates[j])
		if ri != rj {
			return !ri
		}
		if !candidates[i].CreationTimestamp.Equal(&candidates[j].CreationTimestamp) {
			return candidates[i].CreationTimestamp.Before(&candidates[j].CreationTimestamp)
		}
		if candidates[i].Namespace != candidates[j].Namespace {
			return candidates[i].Namespace < candidates[j].Namespace
		}
		return candidates[i].Name < candidates[j].Name
	})

	byOwner := probefw.ReadyByOwner(pods)
	for _, target := range candidates {
		if probefw.ReadySiblings(byOwner, target) < 1 {
			log.Info("skip heal: no Ready sibling replica for prometheus-adapter bounce",
				"pod", target.Namespace+"/"+target.Name)
			continue
		}
		targetKey := kube.PodControllerKey(target)
		out := p.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
			Check:            CheckNameHPAScalingGuard,
			HealKey:          "prom-adapter-bounce/" + targetKey,
			TargetKey:        targetKey,
			Pod:              target,
			Heals:            &p.promAdapterCooldown,
			Cooldown:         hpaPromAdapterBounceCool,
			Now:              now,
			Scope:            heal.ScopeAny,
			UseTargetBreaker: true,
		})
		if out == probefw.EvictApplied {
			hpaPromAdapterBouncesTotal.Inc()
			log.Info("HEAL: bounced prometheus-adapter pod on HPA custom-metric blindness",
				"pod", target.Namespace+"/"+target.Name, "blindHPAs", strings.Join(blindHPAs, ","))
			return
		}
		if out == probefw.EvictDeferred || out == probefw.EvictDryRun || out == probefw.EvictUnverifiable || out == probefw.EvictTargetCircuitOpen || out == probefw.EvictForbidden {
			return
		}
	}
}

func isCustomOrExternalOnlyHPA(hpa *autoscalingv2.HorizontalPodAutoscaler) bool {
	if hpa == nil || len(hpa.Spec.Metrics) == 0 {
		return false
	}
	for i := range hpa.Spec.Metrics {
		switch hpa.Spec.Metrics[i].Type {
		case autoscalingv2.PodsMetricSourceType,
			autoscalingv2.ObjectMetricSourceType,
			autoscalingv2.ExternalMetricSourceType:
		default:
			return false
		}
	}
	return true
}

func hpaHasScaleDownStabilization(hpa *autoscalingv2.HorizontalPodAutoscaler, minSec int32) bool {
	if hpa == nil || hpa.Spec.Behavior == nil || hpa.Spec.Behavior.ScaleDown == nil ||
		hpa.Spec.Behavior.ScaleDown.StabilizationWindowSeconds == nil {
		return false
	}
	return *hpa.Spec.Behavior.ScaleDown.StabilizationWindowSeconds >= minSec
}

func hpaHasCustomMetricBlindness(hpa *autoscalingv2.HorizontalPodAutoscaler, now time.Time) (bool, time.Duration) {
	for i := range hpa.Status.Conditions {
		c := &hpa.Status.Conditions[i]
		if c.Status != corev1.ConditionFalse {
			continue
		}
		matched := false
		switch c.Reason {
		case "FailedGetPodsMetric", "FailedGetExternalMetric", "FailedGetObjectMetric":
			matched = true
		case "FailedComputeMetricsReplicas":
			if isCustomOrExternalOnlyHPA(hpa) {
				matched = true
			}
		}
		if matched {
			var age time.Duration
			if !c.LastTransitionTime.IsZero() && now.After(c.LastTransitionTime.Time) {
				age = now.Sub(c.LastTransitionTime.Time)
			}
			return true, age
		}
	}
	return false, 0
}

func isPrometheusAdapterPod(pod *corev1.Pod) bool {
	if pod.Labels["app.kubernetes.io/name"] == hpaPromAdapterComponentName ||
		pod.Labels["app"] == hpaPromAdapterComponentName {
		return true
	}
	return strings.HasPrefix(pod.Name, "prometheus-adapter-")
}
