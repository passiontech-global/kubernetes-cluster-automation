// lb_local_drain_race_audit.go — observe-only audit check
// "lb-local-drain-race-audit" (Wave 3 P1 #6): audits LoadBalancer Services
// with externalTrafficPolicy=Local against their matched Pods to verify each
// workload container defines a non-empty preStop sleep >= minPreStopSeconds
// (default 15s, configurable via NODE_AUTOMATION_LB_LOCAL_MIN_PRESTOP_SECONDS)
// and terminationGracePeriodSeconds >= preStop + 15s.
//
// Without an adequate preStop sleep, kube-proxy / cloud-LB healthcheck
// de-registration races pod shutdown on externalTrafficPolicy=Local Services,
// causing transient connection resets / 502s during rolling updates and node
// drains. Strictly observe-only: never mutates Services or Pods.
package services

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameLBLocalDrainRaceAudit is the registry check name for lb-local-drain-race-audit.
	CheckNameLBLocalDrainRaceAudit = "lb-local-drain-race-audit"

	// EnvLBLocalMinPreStopSeconds configures the minimum required preStop sleep
	// duration (in seconds) for pods backing LoadBalancer Services with
	// externalTrafficPolicy=Local (default 15).
	EnvLBLocalMinPreStopSeconds = "NODE_AUTOMATION_LB_LOCAL_MIN_PRESTOP_SECONDS"

	lbLocalDefaultMinPreStopSec = 15
	lbLocalGracePadSec          = 15
	lbLocalDefaultTermGraceSec  = int64(30)
	lbLocalEventReason          = "ExternalTrafficLocalDrainRaceRisk"
	lbLocalEventCooldown        = 6 * time.Hour
	lbLocalMaxEventsSweep       = 20
)

var lbLocalDrainRaceRiskGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_lb_local_drain_race_risk",
	Help: "1 while a LoadBalancer Service with externalTrafficPolicy=Local has matched Pods lacking a preStop sleep >=15s or terminationGracePeriodSeconds >= preStop+15s.",
}, []string{"namespace", "service"})

func init() {
	ctrlmetrics.Registry.MustRegister(lbLocalDrainRaceRiskGauge)
}

type lbLocalDrainRaceAuditCheck struct {
	minPreStopSec int64
}

type lbLocalTieredCheck struct {
	*probefw.ManagedCheck
}

func (lbLocalTieredCheck) ShedTier() probefw.ShedTier { return probefw.Tier2Posture }

// NewLBLocalDrainRaceAudit constructs the observe-only lb-local-drain-race-audit
// check, parsing NODE_AUTOMATION_LB_LOCAL_MIN_PRESTOP_SECONDS once at construction.
func NewLBLocalDrainRaceAudit(d *probefw.Deps) probefw.Check {
	minSec := envx.Int(EnvLBLocalMinPreStopSeconds, lbLocalDefaultMinPreStopSec)
	if minSec < 1 {
		minSec = lbLocalDefaultMinPreStopSec
	}
	c := &lbLocalDrainRaceAuditCheck{
		minPreStopSec: int64(minSec),
	}
	mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameLBLocalDrainRaceAudit,
		Gauge:         lbLocalDrainRaceRiskGauge,
		WhyPrefix:     "LoadBalancer externalTrafficPolicy=Local drain race risk: ",
		EventCooldown: lbLocalEventCooldown,
		EventMaxSweep: lbLocalMaxEventsSweep,
		Run:           c.run,
	})
	return lbLocalTieredCheck{ManagedCheck: mc}
}

func (c *lbLocalDrainRaceAuditCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	svcs, err := sc.Deps.AllServices(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("service list forbidden (403)")
		}
		return sc.CarryInfraFinish("service list error", fmt.Errorf("list services: %w", err))
	}

	var targets []*corev1.Service
	for i := range svcs {
		svc := &svcs[i]
		if svc.DeletionTimestamp != nil {
			continue
		}
		if svc.Spec.Type != corev1.ServiceTypeLoadBalancer ||
			svc.Spec.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyLocal ||
			len(svc.Spec.Selector) == 0 {
			continue
		}
		targets = append(targets, svc)
	}
	if len(targets) == 0 {
		return sc.Finish()
	}

	pods, err := sc.Deps.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("pod list forbidden (403)")
		}
		return sc.CarryInfraFinish("pod list error", fmt.Errorf("list pods: %w", err))
	}

	podsByNS := make(map[string][]*corev1.Pod)
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		podsByNS[p.Namespace] = append(podsByNS[p.Namespace], p)
	}

	slices.SortFunc(targets, func(a, b *corev1.Service) int {
		if d := cmp.Compare(a.Namespace, b.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.Name, b.Name)
	})

	for _, svc := range targets {
		sel := labels.SelectorFromSet(svc.Spec.Selector)
		var matched []*corev1.Pod
		for _, p := range podsByNS[svc.Namespace] {
			if sel.Matches(labels.Set(p.Labels)) {
				matched = append(matched, p)
			}
		}
		if len(matched) == 0 {
			continue
		}
		slices.SortFunc(matched, func(a, b *corev1.Pod) int {
			return cmp.Compare(a.Name, b.Name)
		})

		var issues []string
		for _, pod := range matched {
			if issue := c.checkPodDrainPosture(pod); issue != "" {
				issues = append(issues, fmt.Sprintf("pod %s: %s", pod.Name, issue))
				if len(issues) >= 3 {
					break
				}
			}
		}
		if len(issues) == 0 {
			continue
		}

		key := svc.Namespace + "/" + svc.Name
		detail := fmt.Sprintf("%s (%s)", key, strings.Join(issues, "; "))
		sc.Emit(key, []string{svc.Namespace, svc.Name}, detail)
		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "lblocal."+svc.Namespace+"."+svc.Name, k8sevents.WarningEvent{
				Namespace: svc.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Service",
					Namespace:  svc.Namespace,
					Name:       svc.Name,
					UID:        svc.UID,
				},
				Reason: lbLocalEventReason,
				Note: fmt.Sprintf("LoadBalancer Service %s with externalTrafficPolicy=Local risks connection resets during drain/rollout: %s (require preStop sleep >=%ds and terminationGracePeriodSeconds >= preStop+%ds)",
					key, strings.Join(issues, "; "), c.minPreStopSec, lbLocalGracePadSec),
			})
		}
	}

	return sc.Finish()
}

func (c *lbLocalDrainRaceAuditCheck) checkPodDrainPosture(pod *corev1.Pod) string {
	graceSec := lbLocalDefaultTermGraceSec
	if pod.Spec.TerminationGracePeriodSeconds != nil {
		graceSec = *pod.Spec.TerminationGracePeriodSeconds
	}
	for i := range pod.Spec.Containers {
		if msg := c.checkContainerDrainPosture(&pod.Spec.Containers[i], graceSec); msg != "" {
			return msg
		}
	}
	// Also inspect native sidecar proxies (Spec.InitContainers with RestartPolicy=Always).
	for i := range pod.Spec.InitContainers {
		ctr := &pod.Spec.InitContainers[i]
		if ctr.RestartPolicy == nil || *ctr.RestartPolicy != corev1.ContainerRestartPolicyAlways {
			continue
		}
		if msg := c.checkContainerDrainPosture(ctr, graceSec); msg != "" {
			return msg
		}
	}
	return ""
}

func (c *lbLocalDrainRaceAuditCheck) checkContainerDrainPosture(ctr *corev1.Container, graceSec int64) string {
	if isMeshSidecarContainer(ctr.Name) {
		return ""
	}
	if ctr.Lifecycle == nil || ctr.Lifecycle.PreStop == nil {
		return fmt.Sprintf("container %s missing lifecycle.preStop sleep", ctr.Name)
	}
	sleepSec, ok := extractPreStopSleepSeconds(ctr.Lifecycle.PreStop)
	if !ok {
		return fmt.Sprintf("container %s preStop hook lacks verifiable sleep >=%ds", ctr.Name, c.minPreStopSec)
	}
	if sleepSec < c.minPreStopSec {
		return fmt.Sprintf("container %s preStop sleep %ds < %ds", ctr.Name, sleepSec, c.minPreStopSec)
	}
	minGrace := sleepSec + lbLocalGracePadSec
	if graceSec < minGrace {
		return fmt.Sprintf("container %s terminationGracePeriodSeconds=%ds < preStop(%ds)+%ds (%ds)",
			ctr.Name, graceSec, sleepSec, lbLocalGracePadSec, minGrace)
	}
	return ""
}

func isMeshSidecarContainer(name string) bool {
	switch name {
	case "linkerd-proxy", "istio-proxy", "envoy-sidecar":
		return true
	default:
		return false
	}
}

func extractPreStopSleepSeconds(h *corev1.LifecycleHandler) (int64, bool) {
	if h == nil {
		return 0, false
	}
	if h.Sleep != nil {
		return h.Sleep.Seconds, true
	}
	if h.Exec == nil || len(h.Exec.Command) == 0 {
		return 0, false
	}
	return parseSleepSecondsFromCommand(h.Exec.Command)
}

func parseSleepSecondsFromCommand(cmd []string) (int64, bool) {
	// Direct exec form: ["sleep", "15"] or ["/bin/sleep", "20s"].
	for i := 0; i < len(cmd)-1; i++ {
		tok := strings.TrimSpace(cmd[i])
		if tok == "sleep" || strings.HasSuffix(tok, "/sleep") {
			if sec, ok := parseSleepArgSeconds(cmd[i+1]); ok {
				return sec, true
			}
		}
	}
	// Shell form: ["/bin/sh", "-c", "sleep 15 && ..."].
	for _, arg := range cmd {
		if sec, ok := parseSleepFromShellScript(arg); ok {
			return sec, true
		}
	}
	return 0, false
}

func parseSleepFromShellScript(script string) (int64, bool) {
	// Split on shell command separators while keeping whitespace tokens intact.
	replaced := strings.NewReplacer(";", " ", "&&", " ", "||", " ", "|", " ", "\n", " ", "\t", " ").Replace(script)
	fields := strings.Fields(replaced)
	var maxSec int64
	found := false
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "sleep" || strings.HasSuffix(fields[i], "/sleep") {
			if sec, ok := parseSleepArgSeconds(fields[i+1]); ok {
				if !found || sec > maxSec {
					maxSec = sec
					found = true
				}
			}
		}
	}
	return maxSec, found
}

func parseSleepArgSeconds(raw string) (int64, bool) {
	s := strings.Trim(strings.TrimSpace(raw), `"'`)
	if s == "" {
		return 0, false
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n >= 0 {
		return n, true
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f >= 0 {
		return int64(f), true
	}
	if d, err := time.ParseDuration(s); err == nil && d >= 0 {
		return int64(d / time.Second), true
	}
	return 0, false
}
