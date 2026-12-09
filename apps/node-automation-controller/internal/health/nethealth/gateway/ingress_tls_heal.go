// ingress_tls_heal.go — PromQL reload confirmation and opt-in controller pod
// eviction helpers extracted from ingress_tls_drift.go.
package gateway

import (
	"context"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (p *ingressHealthGuardCheck) confirmControllerReloadHealthy(ctx context.Context, log logr.Logger) bool {
	sw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{
			Name:  "nginx_reload_healthy",
			Query: ingressNginxReloadSuccessQuery,
		}},
		Limit: 1,
	})
	if sw.Skipped() {
		log.V(1).Info("skip ingress TLS drift heal: Prometheus unconfigured (cannot confirm reload health)")
		return false
	}
	q := sw.At(0)
	if q.Err != nil || len(q.Samples) == 0 {
		log.V(1).Info("skip ingress TLS drift heal: controller reload health metric unavailable", "err", q.Err, "samples", len(q.Samples))
		return false
	}
	for _, s := range q.Samples {
		if s.Value != 1 {
			log.Info("DEFER: ingress TLS drift heal suppressed — controller config reload unhealthy", "value", s.Value)
			return false
		}
	}
	return true
}

func isKnownNonNginxIngressController(ctrlLower, classLower string) bool {
	for _, token := range []string{
		"traefik", "haproxy", "cilium", "envoy", "nginx.org",
		"kong", "contour", "istio", "aws.amazon.com", "cloud.google.com", "gce", "cloudflare",
	} {
		if strings.Contains(ctrlLower, token) || classLower == token {
			return true
		}
	}
	return false
}

func isNginxIngressControllerTarget(t *ingressTLSProbeTarget) bool {
	if t == nil {
		return false
	}
	if t.kind == "Ingress" {
		ctrlLower := strings.ToLower(t.controllerName)
		classLower := strings.ToLower(t.className)
		if strings.Contains(ctrlLower, "ingress-nginx") {
			return true
		}
		if isKnownNonNginxIngressController(ctrlLower, classLower) {
			return false
		}
		if len(t.controllerPods) == 0 {
			return t.controllerName == "" && classLower == "nginx"
		}
	}
	for _, pod := range t.controllerPods {
		if pod == nil {
			continue
		}
		appName := strings.ToLower(pod.Labels["app.kubernetes.io/name"])
		app := strings.ToLower(pod.Labels["app"])
		if appName == "ingress-nginx" || app == "ingress-nginx" {
			return true
		}
		for i := range pod.Spec.Containers {
			img := strings.ToLower(pod.Spec.Containers[i].Image)
			if strings.Contains(img, "ingress-nginx/controller") || strings.Contains(img, "nginx-ingress-controller") {
				return true
			}
		}
	}
	return false
}

func (p *ingressHealthGuardCheck) maybeHealIngressTLSDrift(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pods []corev1.Pod,
	healTargets []*ingressTLSProbeTarget,
) {
	readyByOwner := probefw.ReadyByOwner(pods)
	nginxChecked := false
	nginxHealthy := false

	for _, t := range healTargets {
		// Scope nginx_ingress_controller_config_last_reload_successful strictly
		// to nginx-ingress targets; non-nginx controllers (Envoy/Traefik/Cilium/
		// HAProxy) lack a controller-specific reload health gate here and must
		// not be unlocked or suppressed by nginx's metric.
		if !isNginxIngressControllerTarget(t) {
			log.V(1).Info("DEFER: skip ingress TLS drift eviction — no controller-specific reload health gate for non-nginx target",
				"target", t.kind+"/"+t.ns+"/"+t.name, "controller", t.controllerName, "class", t.className)
			continue
		}
		if !nginxChecked {
			nginxChecked = true
			nginxHealthy = p.confirmControllerReloadHealthy(ctx, log)
		}
		if !nginxHealthy {
			continue
		}
		if len(t.controllerPods) < 2 {
			log.V(1).Info("DEFER: skip ingress TLS drift eviction — singleton controller (<2 Running+Ready pods)",
				"target", t.kind+"/"+t.ns+"/"+t.name, "readyPods", len(t.controllerPods))
			continue
		}
		pod := pickOldestOwnedControllerPod(t.controllerPods, readyByOwner)
		if pod == nil {
			continue
		}
		targetKey := kube.PodControllerKey(pod)
		ck := probefw.SelfHealKey(CheckNameIngressHealthGuard, "tls-drift/"+targetKey)
		outcome := p.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
			Check:            CheckNameIngressHealthGuard,
			HealKey:          ck,
			TargetKey:        targetKey,
			Pod:              pod,
			Heals:            &p.tlsHealCooldown,
			Cooldown:         ingressTLSDriftHealCooldown,
			Now:              now,
			Scope:            probefw.ScopeForPodOwner(pod),
			UseTargetBreaker: true,
		})
		switch outcome {
		case probefw.EvictApplied:
			log.Info("EVICT: bounced controller pod for sustained live TLS serving-cert drift",
				"target", t.kind+"/"+t.ns+"/"+t.name, "host", t.host, "pod", pod.Namespace+"/"+pod.Name)
			return // max 1 controller pod eviction per sweep
		case probefw.EvictUnverifiable:
			return
		case probefw.EvictDeferred:
			log.Info("DEFER: ingress/gateway controller pod eviction deferred (PDB/quorum/L1 hold)", "pod", pod.Namespace+"/"+pod.Name)
		}
	}
}

func pickOldestOwnedControllerPod(pods []*corev1.Pod, readyByOwner map[types.UID]int) *corev1.Pod {
	var oldest *corev1.Pod
	for _, pod := range pods {
		if pod == nil || !isRunningReadyPod(pod) || len(pod.OwnerReferences) == 0 {
			continue
		}
		if probefw.ReadySiblings(readyByOwner, pod) < 1 {
			continue
		}
		if oldest == nil || pod.CreationTimestamp.Before(&oldest.CreationTimestamp) ||
			(pod.CreationTimestamp.Equal(&oldest.CreationTimestamp) &&
				pod.Namespace+"/"+pod.Name < oldest.Namespace+"/"+oldest.Name) {
			oldest = pod
		}
	}
	return oldest
}
