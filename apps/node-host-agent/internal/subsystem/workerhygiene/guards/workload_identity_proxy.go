// workload_identity_proxy.go — Wave-14A local Workload Identity metadata
// proxy probe (wdeps.CheckWorkloadIdentityProxy):
//
// Strictly presence-gated on node pods: runs HTTP probes ONLY when a
// local eks-pod-identity-agent or gke-metadata-server pod is scheduled
// on this node. Probes the local metadata proxy endpoint with a 2s
// timeout; 3 consecutive failures (transport error or HTTP 5xx) enter
// LatchWorkloadIdentityProxyDegraded (WorkloadIdentityProxyDegraded).
// Clears cleanly on probe recovery or when the proxy DaemonSet is absent.
package guards

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	eksPodIdentityURL          = "http://169.254.170.23/"
	gkeMetadataServerURL       = "http://169.254.169.254/"
	wiProxyProbeTimeout        = 2 * time.Second
	wiProxyConfirmFailures     = 3
	wiProxySuspectLogCadence   = 15 * time.Minute
	eksPodIdentityNamePrefix   = "eks-pod-identity-agent"
	gkeMetadataServerNamePrefx = "gke-metadata-server"
)

type wiProxyTarget struct {
	kind string
	url  string
	pod  string
}

// WorkloadIdentityProxyCheck probes local cloud workload-identity
// metadata proxies when present on the node.
type WorkloadIdentityProxyCheck struct {
	d     *wdeps.Deps
	Fails int
}

// Name returns the check label / WD_SIG key.
func (c *WorkloadIdentityProxyCheck) Name() string {
	return wdeps.CheckWorkloadIdentityProxy
}

// Run executes one presence-gated Workload Identity proxy check cycle.
func (c *WorkloadIdentityProxyCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckWorkloadIdentityProxy) {
		return
	}
	if !e.APIOK {
		c.d.CycleResult(wdeps.CheckWorkloadIdentityProxy, "abort")
		return
	}

	targets := detectWIProxyTargets(e.Pods)
	if len(targets) == 0 {
		// Dormant on nodes without eks-pod-identity-agent or gke-metadata-server.
		c.Fails = 0
		c.d.State.ExitClearSuspect(latchdefs.LatchWorkloadIdentityProxyDegraded)
		c.d.CycleResult(wdeps.CheckWorkloadIdentityProxy, "ok")
		return
	}

	var failures []string
	for _, tgt := range targets {
		status, err := c.d.Cfg.Seams.Probe.ProbeHTTPStatus(ctx, tgt.url, "", wiProxyProbeTimeout)
		if ctx.Err() != nil {
			c.d.CycleResult(wdeps.CheckWorkloadIdentityProxy, "abort")
			return
		}
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s(%s) %s: %v", tgt.kind, tgt.pod, tgt.url, err))
			continue
		}
		if status >= 500 {
			failures = append(failures, fmt.Sprintf("%s(%s) %s: HTTP %d", tgt.kind, tgt.pod, tgt.url, status))
		}
	}

	if len(failures) == 0 {
		c.Fails = 0
		c.d.State.ExitClearSuspect(latchdefs.LatchWorkloadIdentityProxyDegraded)
		c.d.CycleResult(wdeps.CheckWorkloadIdentityProxy, "ok")
		return
	}

	detail := strings.Join(failures, "; ")
	if subframe.Pending(wiProxyConfirmFailures, &c.Fails,
		fmt.Sprintf("suspect: %s %s", wdeps.CheckWorkloadIdentityProxy, detail),
		c.d.State.AppendLog) {
		c.d.CycleResult(wdeps.CheckWorkloadIdentityProxy, "ok")
		return
	}

	wasLatched := c.d.State.Exists(latchdefs.LatchWorkloadIdentityProxyDegraded)
	c.d.State.Enter(latchdefs.LatchWorkloadIdentityProxyDegraded, detail)
	c.d.State.SuspectLog(latchdefs.LatchWorkloadIdentityProxyDegraded,
		fmt.Sprintf("suspect: %s degraded: %s", wdeps.CheckWorkloadIdentityProxy, detail),
		wiProxySuspectLogCadence)
	if !wasLatched {
		c.d.Actions.WithLabelValues(wdeps.CheckWorkloadIdentityProxy, "detect").Inc()
	}
	c.d.CycleResult(wdeps.CheckWorkloadIdentityProxy, "ok")
}

func detectWIProxyTargets(pods []corev1.Pod) []wiProxyTarget {
	var hasEKS, hasGKE bool
	var out []wiProxyTarget
	for i := range pods {
		p := &pods[i]
		if p.Namespace != "kube-system" ||
			p.DeletionTimestamp != nil ||
			p.Status.Phase != corev1.PodRunning {
			continue
		}
		switch {
		case !hasEKS && strings.HasPrefix(p.Name, eksPodIdentityNamePrefix):
			hasEKS = true
			out = append(out, wiProxyTarget{
				kind: eksPodIdentityNamePrefix,
				url:  eksPodIdentityURL,
				pod:  p.Namespace + "/" + p.Name,
			})
		case !hasGKE && strings.HasPrefix(p.Name, gkeMetadataServerNamePrefx):
			hasGKE = true
			out = append(out, wiProxyTarget{
				kind: gkeMetadataServerNamePrefx,
				url:  gkeMetadataServerURL,
				pod:  p.Namespace + "/" + p.Name,
			})
		}
	}
	return out
}
