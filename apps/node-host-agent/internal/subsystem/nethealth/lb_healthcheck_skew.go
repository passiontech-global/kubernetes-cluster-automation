// lb_healthcheck_skew.go — Wave 19 (#10) externalTrafficPolicy: Local
// healthCheckNodePort skew probe (detect-only).
//
// Compares local Ready endpoints (from EndpointSlices on this node) for each
// LoadBalancer Service with externalTrafficPolicy=Local and
// spec.healthCheckNodePort > 0 against http://127.0.0.1:<port>/healthz (1s
// timeout, capped at 20 Services/cycle, routed through host PID-1 netns when
// containerized). Emits node_host_agent_lb_healthcheck_port_skew{namespace,service}
// and a Warning Event after >= 3 consecutive mismatched cycles.
//
// RBAC safety: if listing Services or EndpointSlices returns HTTP 403
// Forbidden (older cluster RBAC without services list/watch), gracefully skips
// with a single rate-limited log line and zero error spam.
package nethealth

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
)

const (
	lbHealthCheckMaxServicesPerCycle = 20
	lbHealthCheckProbeTimeout        = 1 * time.Second
	lbHealthCheckEventTimeout        = 5 * time.Second
	lbHealthCheckListPageSize        = 500
	lbHealthCheckConfirmCycles       = 3
	lbHealthCheckForbiddenBackoff    = 15 * time.Minute
	lbHealthCheckEventCooldown       = 30 * time.Minute
	lbHealthCheckEventReason         = "LBHealthCheckNodePortSkew"
)

type lbServiceKey struct {
	namespace string
	service   string
}

type lbHealthCheckState struct {
	streaks               map[lbServiceKey]int
	lastEventAt           map[lbServiceKey]time.Time
	knownKeys             map[lbServiceKey]bool
	forbiddenUntil        time.Time
	lastForbiddenLog      time.Time
	eventForbiddenUntil   time.Time
	lastEventForbiddenLog time.Time
}

func (n *NetHealth) ensureLBHealthCheckState() *lbHealthCheckState {
	if n.lbHealthCheck == nil {
		n.lbHealthCheck = &lbHealthCheckState{
			streaks:     make(map[lbServiceKey]int),
			lastEventAt: make(map[lbServiceKey]time.Time),
			knownKeys:   make(map[lbServiceKey]bool),
		}
	}
	return n.lbHealthCheck
}

func (n *NetHealth) logLBForbiddenOnce(st *lbHealthCheckState, now time.Time, resource, reason string) {
	if !st.lastForbiddenLog.IsZero() && now.Sub(st.lastForbiddenLog) < lbHealthCheckForbiddenBackoff {
		return
	}
	st.lastForbiddenLog = now
	logger().Info("lb-healthcheck-port: cluster resource unavailable — skipping probe gracefully",
		"resource", resource, "reason", reason, "node", n.cfg.NodeName)
}

func (n *NetHealth) fetchServicesAndSlicesForLB(ctx context.Context, st *lbHealthCheckState, now time.Time) (
	svcs []kubeutil.CensusService,
	epSlices []kubeutil.CensusEndpointSlice,
	ok bool,
	forbidden bool,
) {
	if !st.forbiddenUntil.IsZero() && now.Before(st.forbiddenUntil) {
		return nil, nil, false, true
	}

	if n.cfg.Census != nil {
		var svcsOK, svcsForb, epsOK, epsForb bool
		svcs, svcsOK, svcsForb = n.cfg.Census.ServicesWithStatus(ctx)
		if svcsForb {
			st.forbiddenUntil = now.Add(lbHealthCheckForbiddenBackoff)
			n.logLBForbiddenOnce(st, now, "services", "403 Forbidden")
			return nil, nil, false, true
		}
		epSlices, epsOK, epsForb = n.cfg.Census.EndpointSlicesWithStatus(ctx)
		if epsForb {
			st.forbiddenUntil = now.Add(lbHealthCheckForbiddenBackoff)
			n.logLBForbiddenOnce(st, now, "endpointslices", "403 Forbidden")
			return nil, nil, false, true
		}
		if svcsOK && epsOK {
			return svcs, epSlices, true, false
		}
	}

	if n.cfg.Client == nil {
		return nil, nil, false, false
	}
	svcOpts := metav1.ListOptions{ResourceVersion: "0", Limit: lbHealthCheckListPageSize}
	for {
		svcList, err := n.cfg.Client.CoreV1().Services("").List(ctx, svcOpts)
		if err != nil {
			if apierrors.IsForbidden(err) || apierrors.IsNotFound(err) {
				st.forbiddenUntil = now.Add(lbHealthCheckForbiddenBackoff)
				n.logLBForbiddenOnce(st, now, "services", err.Error())
				return nil, nil, false, true
			}
			return nil, nil, false, false
		}
		for i := range svcList.Items {
			svcs = append(svcs, kubeutil.ProjectService(&svcList.Items[i]))
		}
		if svcList.Continue == "" {
			break
		}
		svcOpts.Continue = svcList.Continue
		svcOpts.ResourceVersion = ""
	}
	epsOpts := metav1.ListOptions{ResourceVersion: "0", Limit: lbHealthCheckListPageSize}
	for {
		epsList, err := n.cfg.Client.DiscoveryV1().EndpointSlices("").List(ctx, epsOpts)
		if err != nil {
			if apierrors.IsForbidden(err) || apierrors.IsNotFound(err) {
				st.forbiddenUntil = now.Add(lbHealthCheckForbiddenBackoff)
				n.logLBForbiddenOnce(st, now, "endpointslices", err.Error())
				return nil, nil, false, true
			}
			return nil, nil, false, false
		}
		for i := range epsList.Items {
			epSlices = append(epSlices, kubeutil.ProjectEndpointSlice(&epsList.Items[i]))
		}
		if epsList.Continue == "" {
			break
		}
		epsOpts.Continue = epsList.Continue
		epsOpts.ResourceVersion = ""
	}
	return svcs, epSlices, true, false
}

func localReadyEndpointsByService(epSlices []kubeutil.CensusEndpointSlice, nodeName string) map[lbServiceKey]int {
	seen := make(map[lbServiceKey]map[string]struct{})
	for i := range epSlices {
		sl := &epSlices[i]
		if sl.ServiceName == "" {
			continue
		}
		k := lbServiceKey{namespace: sl.Namespace, service: sl.ServiceName}
		for j := range sl.Endpoints {
			ep := &sl.Endpoints[j]
			if ep.NodeName != nodeName {
				continue
			}
			if ep.Ready != nil && !*ep.Ready {
				continue
			}
			addrs := seen[k]
			if addrs == nil {
				addrs = make(map[string]struct{})
				seen[k] = addrs
			}
			if len(ep.Addresses) == 0 {
				addrs[fmt.Sprintf("ep-%d-%d", i, j)] = struct{}{}
				continue
			}
			for _, a := range ep.Addresses {
				addrs[a] = struct{}{}
			}
		}
	}
	out := make(map[lbServiceKey]int, len(seen))
	for k, addrs := range seen {
		out[k] = len(addrs)
	}
	return out
}

func evalLBHealthCheckSkew(localReady int, statusCode int, probeErr error) (skewed bool, detail string) {
	if probeErr != nil {
		if localReady > 0 {
			return true, fmt.Sprintf("healthz probe error (%v) while %d local Ready endpoint(s) exist", probeErr, localReady)
		}
		return false, ""
	}
	if statusCode >= http.StatusOK && statusCode < http.StatusMultipleChoices {
		if localReady == 0 {
			return true, fmt.Sprintf("healthz returned HTTP %d while 0 local Ready endpoints exist (blackhole risk)", statusCode)
		}
		return false, ""
	}
	if statusCode == http.StatusForbidden || statusCode == http.StatusNotFound {
		// Treat 403/404 gracefully without false-firing on non-standard ports or paths.
		return false, ""
	}
	if statusCode >= http.StatusInternalServerError && localReady > 0 {
		return true, fmt.Sprintf("healthz returned HTTP %d while %d local Ready endpoint(s) exist (false drain)", statusCode, localReady)
	}
	return false, ""
}

func (n *NetHealth) checkLBHealthCheckPort(ctx context.Context) {
	st := n.ensureLBHealthCheckState()
	if n.cfg.NodeName == "" || (n.cfg.Census == nil && n.cfg.Client == nil) || n.cfg.lbHealthCheckProbeFn == nil {
		n.cycles.WithLabelValues(checkLBHealthCheckPort, "ok").Inc()
		return
	}
	now := n.cfg.Clock.Now()
	svcs, epSlices, ok, forbidden := n.fetchServicesAndSlicesForLB(ctx, st, now)
	if forbidden || !ok {
		n.cycles.WithLabelValues(checkLBHealthCheckPort, "ok").Inc()
		return
	}

	candidates := make([]kubeutil.CensusService, 0)
	for i := range svcs {
		s := svcs[i]
		if s.Type == corev1.ServiceTypeLoadBalancer &&
			s.ExternalTrafficPolicy == corev1.ServiceExternalTrafficPolicyLocal &&
			s.HealthCheckNodePort > 0 {
			candidates = append(candidates, s)
		}
	}
	slices.SortFunc(candidates, func(a, b kubeutil.CensusService) int {
		if c := cmp.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	if len(candidates) > lbHealthCheckMaxServicesPerCycle {
		candidates = candidates[:lbHealthCheckMaxServicesPerCycle]
	}

	localReadyMap := localReadyEndpointsByService(epSlices, n.cfg.NodeName)
	activeKeys := make(map[lbServiceKey]bool, len(candidates))
	aborted := false

	for _, svc := range candidates {
		if ctx.Err() != nil {
			aborted = true
			break
		}
		key := lbServiceKey{namespace: svc.Namespace, service: svc.Name}

		statusCode, probeErr := n.cfg.lbHealthCheckProbeFn(ctx, svc.HealthCheckNodePort, lbHealthCheckProbeTimeout)
		if ctx.Err() != nil {
			aborted = true
			break
		}
		activeKeys[key] = true
		st.knownKeys[key] = true
		localReady := localReadyMap[key]
		skewed, reason := evalLBHealthCheckSkew(localReady, statusCode, probeErr)
		if skewed {
			st.streaks[key]++
		} else {
			st.streaks[key] = 0
		}

		if st.streaks[key] >= lbHealthCheckConfirmCycles {
			n.lbHealthCheckPortSkew.WithLabelValues(svc.Namespace, svc.Name).Set(1)
			msg := fmt.Sprintf("lb-healthcheck-port skew on node=%s service=%s/%s healthCheckNodePort=%d streak=%d: %s",
				n.cfg.NodeName, svc.Namespace, svc.Name, svc.HealthCheckNodePort, st.streaks[key], reason)
			n.maybeEmitLBHealthCheckSkewEvent(ctx, st, now, key, msg)
		} else {
			n.lbHealthCheckPortSkew.WithLabelValues(svc.Namespace, svc.Name).Set(0)
		}
	}

	// Clean up stale series/streaks for deleted or non-Local Services only when
	// the full candidate list was visited; on ctx cancellation preserve unvisited
	// gauges/streaks so partial cycles never wipe active signals.
	if !aborted && ctx.Err() == nil {
		for k := range st.knownKeys {
			if !activeKeys[k] {
				n.lbHealthCheckPortSkew.DeleteLabelValues(k.namespace, k.service)
				delete(st.knownKeys, k)
				delete(st.streaks, k)
				delete(st.lastEventAt, k)
			}
		}
	}
	n.cycles.WithLabelValues(checkLBHealthCheckPort, "ok").Inc()
}

func (n *NetHealth) maybeEmitLBHealthCheckSkewEvent(ctx context.Context, st *lbHealthCheckState, now time.Time, key lbServiceKey, msg string) {
	if last, ok := st.lastEventAt[key]; ok && now.Sub(last) < lbHealthCheckEventCooldown {
		return
	}
	st.lastEventAt[key] = now
	n.state.AppendLogWarn(msg)
	logger().Warn(msg)
	if n.cfg.Client == nil {
		return
	}
	if !st.eventForbiddenUntil.IsZero() && now.Before(st.eventForbiddenUntil) {
		return
	}
	evNS := key.namespace
	if evNS == "" {
		evNS = "default"
	}
	ev := &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("lb-healthcheck-skew.%s.%s.%d", key.service, n.cfg.NodeName, now.UnixNano()),
			Namespace: evNS,
		},
		InvolvedObject: corev1.ObjectReference{
			Kind:      "Service",
			Namespace: key.namespace,
			Name:      key.service,
		},
		Reason:         lbHealthCheckEventReason,
		Message:        msg,
		Type:           corev1.EventTypeWarning,
		FirstTimestamp: metav1.NewTime(now),
		LastTimestamp:  metav1.NewTime(now),
		Count:          1,
		Source:         corev1.EventSource{Component: "node-host-agent", Host: n.cfg.NodeName},
	}
	evCtx, cancel := context.WithTimeout(ctx, lbHealthCheckEventTimeout)
	defer cancel()
	if _, err := n.cfg.Client.CoreV1().Events(evNS).Create(evCtx, ev, metav1.CreateOptions{}); err != nil {
		switch {
		case apierrors.IsForbidden(err):
			st.eventForbiddenUntil = now.Add(lbHealthCheckForbiddenBackoff)
			if st.lastEventForbiddenLog.IsZero() || now.Sub(st.lastEventForbiddenLog) >= lbHealthCheckForbiddenBackoff {
				st.lastEventForbiddenLog = now
				logger().Info("lb-healthcheck-port: RBAC 403 Forbidden creating warning event — skipping event emission gracefully",
					"namespace", evNS, "node", n.cfg.NodeName)
			}
		case apierrors.IsNotFound(err):
			logger().Debug("lb-healthcheck-port: target namespace not found creating warning event",
				"service", key.namespace+"/"+key.service, "error", err)
		default:
			logger().Warn("lb-healthcheck-port: create warning event failed",
				"service", key.namespace+"/"+key.service, "error", err)
		}
	}
}
