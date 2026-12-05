// cilium_kpr_stale.go — P1-6 host-side Cilium KPR critical-service
// stale-backend detector (strictly detect-only: NEVER restarts cilium-agent
// or deletes pods/BPF entries from workerhygiene).
//
// Reads Cilium BPF service backend IPs via Seams.Cilium.ServiceBackendIPs
// (GET /v1/service) and compares them against Ready EndpointSlices from
// ClusterCensus (falling back to Client EndpointSlices when Census is nil)
// for critical Services:
//   - CNPG primary/replica services (name ending in "-rw" or "-r")
//   - kube-system/kube-dns
//
// When Cilium KPR still maps a backend IP removed from the Service's Ready
// EndpointSlices:
//   - exports node_host_agent_cilium_kpr_stale_backend{namespace,service} = 1
//     (and prunes series cleanly when recovered),
//   - emits a Warning Kubernetes Event (rate-limited per service).
package cilium

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	kprStaleEventReason    = "CiliumKPRStaleBackend"
	kprStaleEventCooldown  = 10 * time.Minute
	kprStaleSuspectCadence = 15 * time.Minute
)

// CiliumKPRStaleCheck is the detect-only P1-6 Cilium KPR failover
// stale-backend detector.
type CiliumKPRStaleCheck struct {
	d *wdeps.Deps
}

// NewKPRStale constructs the P1-6 Cilium KPR stale-backend check.
func NewKPRStale(d *wdeps.Deps) *CiliumKPRStaleCheck {
	return &CiliumKPRStaleCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *CiliumKPRStaleCheck) Name() string { return wdeps.CheckCiliumKPRStale }

type kprStaleFinding struct {
	namespace string
	service   string
	staleIPs  []string
}

// Run executes one Cilium KPR stale-backend check cycle (strictly detect-only).
func (c *CiliumKPRStaleCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCiliumKPRStale) {
		c.resetGauge()
		return
	}
	if ctx.Err() != nil {
		c.d.CycleResult(wdeps.CheckCiliumKPRStale, "abort")
		return
	}
	if _, err := os.Stat(filepath.Join(c.d.Cfg.SysClassNet, "cilium_host")); err != nil {
		c.resetGauge()
		c.d.CycleResult(wdeps.CheckCiliumKPRStale, "ok")
		return
	}
	tasks, reachable := ciliumAgentTasks(c.d, e)
	if !reachable {
		c.d.CycleResult(wdeps.CheckCiliumKPRStale, "abort")
		return
	}
	if len(tasks) == 0 {
		c.resetGauge()
		c.d.CycleResult(wdeps.CheckCiliumKPRStale, "ok")
		return
	}

	if enabled, known := c.ciliumKPRConfigured(); known && !enabled {
		c.resetGauge()
		c.d.CycleResult(wdeps.CheckCiliumKPRStale, "ok")
		return
	}

	if e != nil && !e.APIOK {
		// API unhealthy: fail closed so stale endpoint data never triggers false positives.
		c.d.CycleResult(wdeps.CheckCiliumKPRStale, "abort")
		return
	}

	bpfBackends, err := c.d.Cfg.Seams.Cilium.ServiceBackendIPs(ctx, c.d.Cfg.Cilium.Socket)
	if err != nil {
		c.d.State.SuspectLog("cilium-kpr-stale-svc",
			fmt.Sprintf("suspect: cilium-kpr-stale /v1/service read failed: %v", err),
			kprStaleSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumKPRStale, "abort")
		return
	}

	epSlices, ok := c.endpointSlices(ctx)
	if !ok {
		c.d.State.SuspectLog("cilium-kpr-stale-eps",
			"suspect: cilium-kpr-stale EndpointSlices unreadable — failing closed",
			kprStaleSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumKPRStale, "abort")
		return
	}

	readyBySvc := map[string]map[string]bool{}
	observedSvc := map[string]bool{}
	for _, sl := range epSlices {
		if !isCriticalKPRService(sl.Namespace, sl.ServiceName) {
			continue
		}
		key := sl.Namespace + "/" + sl.ServiceName
		observedSvc[key] = true
		if readyBySvc[key] == nil {
			readyBySvc[key] = map[string]bool{}
		}
		for _, ep := range sl.Endpoints {
			if ep.Ready != nil && !*ep.Ready {
				continue
			}
			for _, addr := range ep.Addresses {
				if norm := normalizeIPStr(addr); norm != "" {
					readyBySvc[key][norm] = true
				}
			}
		}
	}

	var findings []kprStaleFinding
	for key, bpfIPs := range bpfBackends {
		if !observedSvc[key] || len(bpfIPs) == 0 {
			continue
		}
		ns, svc, _ := strings.Cut(key, "/")
		if !isCriticalKPRService(ns, svc) {
			continue
		}
		ready := readyBySvc[key]
		var stale []string
		for _, ip := range bpfIPs {
			norm := normalizeIPStr(ip)
			if norm == "" {
				continue
			}
			if !ready[norm] {
				stale = append(stale, norm)
			}
		}
		if len(stale) > 0 {
			slices.Sort(stale)
			findings = append(findings, kprStaleFinding{
				namespace: ns,
				service:   svc,
				staleIPs:  stale,
			})
		}
	}
	slices.SortFunc(findings, func(a, b kprStaleFinding) int {
		if a.namespace != b.namespace {
			return strings.Compare(a.namespace, b.namespace)
		}
		return strings.Compare(a.service, b.service)
	})

	c.resetGauge()
	now := c.d.Cfg.Seams.Host.Clock.Now()
	for _, f := range findings {
		if c.d.CiliumKPRStaleBackend != nil {
			c.d.CiliumKPRStaleBackend.WithLabelValues(f.namespace, f.service).Set(1)
		}
		c.d.Actions.WithLabelValues(wdeps.CheckCiliumKPRStale, "detect").Inc()
		msg := fmt.Sprintf("Cilium KPR stale backend(s) for critical service %s/%s: bpf_ips=%s not in Ready EndpointSlices",
			f.namespace, f.service, strings.Join(f.staleIPs, ","))
		c.d.State.SuspectLog("cilium-kpr-stale-"+f.namespace+"-"+f.service, "suspect: "+msg, kprStaleSuspectCadence)

		budgetKey := "last-cilium-kpr-stale-" + f.namespace + "-" + f.service
		if c.d.State.RateOK(budgetKey, kprStaleEventCooldown) {
			_ = c.d.EmitCheckEvent(ctx, wdeps.CheckEvent{
				Name:      fmt.Sprintf("%s.cilium-kpr-stale.%s.%s.%x", c.d.Cfg.NodeName, f.namespace, f.service, now.UnixNano()),
				Namespace: c.d.Cfg.Host.EventNamespace,
				Reason:    kprStaleEventReason,
				Note:      msg,
				When:      now,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Node",
					Name:       c.d.Cfg.NodeName,
				},
				Owner: "node " + c.d.Cfg.NodeName,
			})
			c.d.State.RateSpend(budgetKey)
		}
	}
	c.d.CycleResult(wdeps.CheckCiliumKPRStale, "ok")
}

func (c *CiliumKPRStaleCheck) ciliumKPRConfigured() (enabled, known bool) {
	if c.d.Cfg.Cilium.RuntimeConfig == "" {
		return false, false
	}
	data, err := os.ReadFile(c.d.Cfg.Cilium.RuntimeConfig)
	if err != nil {
		return false, false
	}
	return procfs.CiliumKPREnabled(data)
}

func (c *CiliumKPRStaleCheck) endpointSlices(ctx context.Context) ([]kubeutil.CensusEndpointSlice, bool) {
	if c.d.Cfg.Census != nil {
		return c.d.Cfg.Census.EndpointSlices(ctx)
	}
	if c.d.Cfg.Client == nil {
		return nil, false
	}
	list, err := c.d.Cfg.Client.DiscoveryV1().EndpointSlices("").List(ctx, metav1.ListOptions{
		ResourceVersion: "0",
	})
	if err != nil {
		return nil, false
	}
	out := make([]kubeutil.CensusEndpointSlice, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, kubeutil.ProjectEndpointSlice(&list.Items[i]))
	}
	return out, true
}

func (c *CiliumKPRStaleCheck) resetGauge() {
	if c.d.CiliumKPRStaleBackend != nil {
		c.d.CiliumKPRStaleBackend.Reset()
	}
}

func isCriticalKPRService(ns, svc string) bool {
	if svc == "" {
		return false
	}
	if ns == "kube-system" && svc == "kube-dns" {
		return true
	}
	return strings.HasSuffix(svc, "-rw") || strings.HasSuffix(svc, "-r")
}

func normalizeIPStr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if parsed := net.ParseIP(raw); parsed != nil {
		return parsed.String()
	}
	return raw
}
