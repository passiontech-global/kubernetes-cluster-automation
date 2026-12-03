// otel_collector_pipeline_guard_heal.go — Warning Event emission and opt-in
// wedged collector pod eviction for otel-collector-pipeline-guard (never bounces
// on 401/403 authentication/authorization errors).
package watchdogs

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *otelColGuardCheck) emitWarning(ctx context.Context, log logr.Logger, now time.Time, f otelColFinding) {
	cdKey := "otelcol." + f.ns + "." + f.workload + "." + f.reason
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, otelColEventCooldown, now, k8sevents.WarningEvent{
		Namespace: f.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: f.apiVer,
			Kind:       f.kind,
			Namespace:  f.ns,
			Name:       f.objName,
			UID:        f.uid,
		},
		Reason:            otelColEventReason,
		Note:              f.detail,
		ReportingInstance: cmp.Or(c.Name, CheckNameOTelCollectorPipelineGuard),
	})
}

func (c *otelColGuardCheck) healDegradedPods(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	allPods []corev1.Pod,
	otelPods []*corev1.Pod,
	podsByWorkload map[string][]*corev1.Pod,
	findings []otelColFinding,
	promRes probefw.PromSweepResult,
) {
	if otelColPromHasAuthError(promRes) {
		log.Info("SKIP: otel collector heal suppressed — PromQL indicates 401/403 auth error")
		return
	}

	readyByOwner := probefw.ReadyByOwner(allPods)
	var candidates []*corev1.Pod
	seenPod := map[string]bool{}

	for _, f := range findings {
		if f.pod != nil {
			k := f.pod.Namespace + "/" + f.pod.Name
			if !seenPod[k] {
				seenPod[k] = true
				candidates = append(candidates, f.pod)
			}
			continue
		}
		wlPods := podsByWorkload[f.ns+"/"+f.workload]
		if len(wlPods) > 0 {
			for _, p := range wlPods {
				k := p.Namespace + "/" + p.Name
				if !seenPod[k] {
					seenPod[k] = true
					candidates = append(candidates, p)
				}
			}
			continue
		}
		// Fallback when podsByWorkload misses: scope strictly to f.ns,
		// never across all namespaces cluster-wide.
		if f.ns == "" {
			continue
		}
		for _, p := range otelPods {
			if p.Namespace != f.ns {
				continue
			}
			k := p.Namespace + "/" + p.Name
			if !seenPod[k] {
				seenPod[k] = true
				candidates = append(candidates, p)
			}
		}
	}

	slices.SortFunc(candidates, func(a, b *corev1.Pod) int {
		if x := cmp.Compare(a.Namespace, b.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.Name, b.Name)
	})

	ctx = heal.WithModuleIfUnset(ctx, CheckNameOTelCollectorPipelineGuard)
	for _, pod := range candidates {
		if pod.DeletionTimestamp != nil || pod.Spec.NodeName == "" {
			continue
		}
		if probefw.ReadySiblings(readyByOwner, pod) < 1 {
			log.Info("SKIP: otel collector pod heal — ReadySiblings < 1",
				"pod", pod.Namespace+"/"+pod.Name)
			continue
		}
		if c.podHasAuthError(ctx, log, pod) {
			log.Info("SKIP: otel collector pod heal — 401/403 auth error detected in pod logs",
				"pod", pod.Namespace+"/"+pod.Name)
			continue
		}

		targetKey := pod.Namespace + "/" + otelColPodWorkload(pod)
		healKey := probefw.SelfHealKey(CheckNameOTelCollectorPipelineGuard, targetKey)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: otelColHealCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		if allowed, reason := heal.TryAcquireTarget(CheckNameOTelCollectorPipelineGuard, targetKey, now); !allowed {
			heal.RefundGrant(now)
			log.Info("DEFER: otel collector heal target circuit open",
				"target", targetKey, "reason", reason)
			continue
		}

		evicted, refused, notFound, err := heal.EvictPodNotFound(ctx, c.CS, &c.Heals, healKey, pod, now)
		if err != nil {
			if apierrors.IsForbidden(err) {
				kube.ReleaseWorkloadDisruption(ctx, pod)
				heal.RefundGrant(now)
				heal.RefundTarget(CheckNameOTelCollectorPipelineGuard, targetKey, now)
				log.Info("SKIP: otel collector pod evict forbidden (403)",
					"pod", pod.Namespace+"/"+pod.Name, "error", err)
				continue
			}
			c.IncError(ctx)
			log.Error(err, "otel collector pod evict failed", "pod", pod.Namespace+"/"+pod.Name)
			continue
		}
		if refused {
			heal.RefundGrant(now)
			heal.RefundTarget(CheckNameOTelCollectorPipelineGuard, targetKey, now)
			if notFound {
				continue
			}
			if heal.IsDryRunContext(ctx) {
				return
			}
			if heal.ObjectSelfHealMode(ctx, pod) != "" {
				continue
			}
			continue
		}
		if evicted {
			metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameOTelCollectorPipelineGuard).Inc()
			log.Info("EVICT: evicted wedged otel-collector pod",
				"pod", pod.Namespace+"/"+pod.Name)
			return
		}
	}
}

func otelColPromHasAuthError(promRes probefw.PromSweepResult) bool {
	for _, qr := range promRes.Results {
		for _, s := range qr.Samples {
			for _, k := range []string{"status_code", "http_status_code", "http.status_code", "code", "reason", "error"} {
				v := strings.ToLower(s.Label(k))
				if strings.Contains(v, "401") || strings.Contains(v, "403") ||
					strings.Contains(v, "unauthorized") || strings.Contains(v, "forbidden") {
					return true
				}
			}
		}
	}
	return false
}

func (c *otelColGuardCheck) podHasAuthError(ctx context.Context, log logr.Logger, pod *corev1.Pod) bool {
	text, err := kube.ReadPodLogText(ctx, c.CS, pod, kube.PodLogOpts{
		TailLines:    probefw.DefaultTailLines,
		SinceSeconds: 600,
		MaxBytes:     probefw.LogMaxBytes,
		Timeout:      probefw.LogTimeout,
	})
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("otel collector pod log read forbidden — skipping heal conservatively",
				"pod", pod.Namespace+"/"+pod.Name, "error", err)
			return true
		}
		return false
	}
	return otelColTextHasAuthError(text)
}

func otelColTextHasAuthError(text string) bool {
	if text == "" {
		return false
	}
	lower := strings.ToLower(text)
	for _, tok := range []string{
		"status code 401", "status code 403",
		"http 401", "http 403",
		"code = unauthenticated", "code = permissiondenied",
		"unauthorized", "forbidden",
	} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return otelColHasHTTPStatus(lower, "401") || otelColHasHTTPStatus(lower, "403")
}

func otelColHasHTTPStatus(low, code string) bool {
	for idx := 0; idx < len(low); {
		pos := strings.Index(low[idx:], code)
		if pos < 0 {
			return false
		}
		abs := idx + pos
		end := abs + len(code)
		prevOK := abs == 0 || !otelColIsCodeBoundaryChar(low[abs-1])
		nextOK := end == len(low) || !otelColIsCodeBoundaryChar(low[end])
		if prevOK && nextOK && otelColHasHTTPContext(low, abs, end) {
			return true
		}
		idx = end
	}
	return false
}

func otelColIsCodeBoundaryChar(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || b == '.'
}

func otelColHasHTTPContext(low string, start, end int) bool {
	after := strings.TrimLeft(low[end:], " :=")
	for _, noun := range []string{"span", "metric", "log", "record", "item", "batch", "byte", "port", "ms", "sec", "us", "ns"} {
		if strings.HasPrefix(after, noun) {
			return false
		}
	}
	prefixStart := max(0, start-32)
	prefix := low[prefixStart:start]
	for _, cue := range []string{
		"http", "status", "code", "returned", "response", "replied", "responded",
		"export", "otlp", "err:", "err=", "error:", "error=",
	} {
		if strings.Contains(prefix, cue) {
			return true
		}
	}
	suffixEnd := min(len(low), end+32)
	suffix := low[end:suffixEnd]
	for _, cue := range []string{
		"unauthorized", "forbidden", "unauthenticated", "permission",
		"access denied", "auth",
	} {
		if strings.Contains(suffix, cue) {
			return true
		}
	}
	return false
}
