// kube_proxy_nft_audit.go — kube-proxy nftables segfault log inspection and
// >128-char nftables rule comment auditing extracted from kube_proxy_sync_guard.go.
package routing

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// Wave 3 P2 #11: kubernetes#131765 LoadBalancer + externalIPs + Local posture
	// and early (>10s) kubeproxy_sync_proxy_rules_duration_seconds warning.
	kubeProxyReasonLBExternalIPLocal    = "lb_externalip_local_posture"
	kubeProxyReasonSyncDurationWarn     = "sync_duration_warn"
	kubeProxyEventLBExternalIPLocalRisk = "KubeProxyLBExternalIPLocalRisk"
	kubeProxyEventSyncDurationWarn      = "KubeProxySyncDurationSlow"
	kubeProxyDurationWarnThresholdSec   = 10.0
	kubeProxySyncDurationWarnQuery      = `histogram_quantile(0.99, sum by (node, kubernetes_node, pod, exported_pod, namespace, exported_namespace, instance, le) (rate(kubeproxy_sync_proxy_rules_duration_seconds_bucket[5m]))) > 10`
)

var (
	kubeProxyLBExternalIPLocalRiskGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kube_proxy_lb_externalip_local_risk",
		Help: "1 while a LoadBalancer Service sets non-empty externalIPs with externalTrafficPolicy=Local (kubernetes#131765 nftables/kube-proxy hazard).",
	}, []string{"namespace", "service"})

	kubeProxySyncDurationWarnGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kube_proxy_sync_duration_warn",
		Help: "1 while kubeproxy_sync_proxy_rules_duration_seconds p99 exceeds 10s (observe-only early warning).",
	}, []string{"node"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		kubeProxyLBExternalIPLocalRiskGauge,
		kubeProxySyncDurationWarnGauge,
	)
}

func (c *kubeProxySyncGuardCheck) inspectNFTSegfaults(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	em *k8sevents.EventEmitter,
	kubeProxyPods []*corev1.Pod,
	podByNode map[string]*corev1.Pod,
	nftFailPods map[string]*corev1.Pod,
	anyNFTQueryFailed bool,
	syncRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) map[string]bool {
	liveUIDs := make(map[string]bool, len(kubeProxyPods))
	for _, p := range kubeProxyPods {
		if p.UID != "" {
			liveUIDs[string(p.UID)] = true
		}
	}
	c.nftSegfaultPods.Prune(func(uid string) bool { return liveUIDs[uid] })
	c.nftLogScanCooldown.Prune(func(k string, _ time.Time) bool { return liveUIDs[k] })

	segfaultNodes := map[string]bool{}
	if !anyNFTQueryFailed {
		// Clear segfault state for pods whose node no longer reports nftables_sync_failures.
		activeFailUIDs := map[string]bool{}
		for _, pod := range nftFailPods {
			if pod != nil && pod.UID != "" {
				activeFailUIDs[string(pod.UID)] = true
			}
		}
		c.nftSegfaultPods.Prune(func(uid string) bool { return activeFailUIDs[uid] })
	}

	var toScan []*corev1.Pod
	var scanNodes []string
	var sortedFailNodes []string
	for nodeName := range nftFailPods {
		sortedFailNodes = append(sortedFailNodes, nodeName)
	}
	slices.Sort(sortedFailNodes)

	for _, nodeName := range sortedFailNodes {
		pod := nftFailPods[nodeName]
		if pod == nil || pod.UID == "" {
			continue
		}
		uid := string(pod.UID)
		if c.nftLogScanCooldown.CooledDown(uid, kubeProxyLogScanCooldown, now) {
			continue
		}
		c.nftLogScanCooldown.Stamp(uid, now)
		toScan = append(toScan, pod)
		scanNodes = append(scanNodes, nodeName)
	}

	if len(toScan) > 0 {
		results := kube.ScanPodLogs(ctx, toScan, kubeProxyLogScanWorkers, func(scanCtx context.Context, pod *corev1.Pod) (bool, error) {
			text, readErr := c.readProxyLogs(scanCtx, pod)
			if readErr != nil {
				return false, readErr
			}
			return strings.Contains(strings.ToLower(text), kubeProxyNFTSegfaultMarker), nil
		})
		for i, res := range results {
			pod := toScan[i]
			nodeName := scanNodes[i]
			if res.Err != nil {
				log.V(1).Info("kube-proxy pod log read failed",
					"pod", pod.Namespace+"/"+pod.Name, "node", nodeName, "error", res.Err)
				continue
			}
			uid := string(pod.UID)
			if res.Value {
				c.nftSegfaultPods.Add(uid)
			} else {
				c.nftSegfaultPods.Forget(uid)
			}
		}
	}

	for _, nodeName := range sortedFailNodes {
		pod := nftFailPods[nodeName]
		if pod == nil || pod.UID == "" {
			continue
		}
		if !c.nftSegfaultPods.Has(string(pod.UID)) {
			continue
		}
		segfaultNodes[nodeName] = true
		tupleKey := nodeName + "/" + kubeProxyReasonNFTSegfault
		syncRep.Flag(kubeProxySyncDegradedGauge, tupleKey, []string{nodeName, kubeProxyReasonNFTSegfault})
		summaryRep.Find(fmt.Sprintf("node %s (%s)", nodeName, kubeProxyReasonNFTSegfault))
		if !em.Capped() {
			em.Emit(ctx, "kubeproxy.nftsegfault."+nodeName, k8sevents.WarningEvent{
				Namespace: pod.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  pod.Namespace,
					Name:       pod.Name,
					UID:        pod.UID,
				},
				Reason: kubeProxyEventNFTSegfault,
				Note: fmt.Sprintf("kube-proxy pod %s/%s on node %s hit nft segmentation fault (k8s#136786) — pod bounce suppressed",
					pod.Namespace, pod.Name, nodeName),
			})
		}
	}
	if anyNFTQueryFailed {
		for nodeName, pod := range podByNode {
			if pod != nil && pod.UID != "" && c.nftSegfaultPods.Has(string(pod.UID)) {
				segfaultNodes[nodeName] = true
			}
		}
	}
	return segfaultNodes
}

func (c *kubeProxySyncGuardCheck) readProxyLogs(ctx context.Context, pod *corev1.Pod) (string, error) {
	if c.podLogFn != nil {
		return c.podLogFn(ctx, pod)
	}
	return kube.ReadPodLogText(ctx, c.CS, pod, kube.PodLogOpts{
		TailLines:    kubeProxyNFTSegfaultLogTailLines,
		SinceSeconds: kubeProxyNFTSegfaultLogSinceSec,
		MaxBytes:     probefw.LogMaxBytes,
		Timeout:      probefw.LogTimeout,
	})
}

func (c *kubeProxySyncGuardCheck) auditNFTComments(
	ctx context.Context,
	em *k8sevents.EventEmitter,
	nftRep *probefw.SweepReport,
	lbExtRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	svcs, err := c.AllServices(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			summaryRep.InfraErr(fmt.Errorf("list services: %w", err))
		}
		nftRep.CarryLedgerTo(&c.nftEmitted, "service list error", summaryRep, nil)
		lbExtRep.CarryLedgerTo(&c.lbExtIPEmitted, "service list error", summaryRep, nil)
		return
	}

	type riskItem struct {
		svc     *corev1.Service
		comment string
	}
	var risks []riskItem
	var lbExtRisks []*corev1.Service
	for i := range svcs {
		svc := &svcs[i]
		if svc.DeletionTimestamp != nil || svc.Spec.Type == corev1.ServiceTypeExternalName {
			continue
		}
		if comment, exceeded := kubeProxyServiceExceedsNFTComment(svc); exceeded {
			risks = append(risks, riskItem{svc: svc, comment: comment})
		}
		if kubeProxyServiceHasLBExternalIPLocalHazard(svc) {
			lbExtRisks = append(lbExtRisks, svc)
		}
	}
	slices.SortFunc(risks, func(a, b riskItem) int {
		if x := cmp.Compare(a.svc.Namespace, b.svc.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.svc.Name, b.svc.Name)
	})
	slices.SortFunc(lbExtRisks, func(a, b *corev1.Service) int {
		if x := cmp.Compare(a.Namespace, b.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.Name, b.Name)
	})

	for _, r := range risks {
		svc := r.svc
		key := svc.Namespace + "/" + svc.Name
		nftRep.Flag(kubeProxyNFTCommentRiskGauge, key, []string{svc.Namespace, svc.Name})
		summaryRep.Find(fmt.Sprintf("%s (nft_comment_len=%d>%d)", key, len(r.comment), kubeProxyNFTCommentMaxLen))

		if !em.Capped() {
			cdKey := "kubeproxy.nftcomment." + svc.Namespace + "." + svc.Name
			note := fmt.Sprintf("Service %s/%s generates nftables comment %q (%d chars > %d) risking kube-proxy truncation failure (kubernetes#139515)",
				svc.Namespace, svc.Name, r.comment, len(r.comment), kubeProxyNFTCommentMaxLen)
			em.Emit(ctx, cdKey, k8sevents.WarningEvent{
				Namespace: svc.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Service",
					Namespace:  svc.Namespace,
					Name:       svc.Name,
					UID:        svc.UID,
				},
				Reason: kubeProxyEventNFTCommentRisk,
				Note:   note,
			})
		}
	}

	for _, svc := range lbExtRisks {
		key := svc.Namespace + "/" + svc.Name
		lbExtRep.Flag(kubeProxyLBExternalIPLocalRiskGauge, key, []string{svc.Namespace, svc.Name})
		summaryRep.Find(fmt.Sprintf("%s (%s, externalIPs=%d)", key, kubeProxyReasonLBExternalIPLocal, len(svc.Spec.ExternalIPs)))

		if !em.Capped() {
			cdKey := "kubeproxy.lbextip." + svc.Namespace + "." + svc.Name
			note := fmt.Sprintf("Service %s/%s sets type=LoadBalancer, externalIPs=%v, and externalTrafficPolicy=Local (kubernetes#131765 kube-proxy/nftables hazard)",
				svc.Namespace, svc.Name, svc.Spec.ExternalIPs)
			em.Emit(ctx, cdKey, k8sevents.WarningEvent{
				Namespace: svc.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Service",
					Namespace:  svc.Namespace,
					Name:       svc.Name,
					UID:        svc.UID,
				},
				Reason: kubeProxyEventLBExternalIPLocalRisk,
				Note:   note,
			})
		}
	}
}

func kubeProxyServiceHasLBExternalIPLocalHazard(svc *corev1.Service) bool {
	return svc != nil &&
		svc.Spec.Type == corev1.ServiceTypeLoadBalancer &&
		svc.Spec.ExternalTrafficPolicy == corev1.ServiceExternalTrafficPolicyLocal &&
		len(svc.Spec.ExternalIPs) > 0
}

func kubeProxyServiceExceedsNFTComment(svc *corev1.Service) (string, bool) {
	base := svc.Namespace + "/" + svc.Name
	if len(svc.Spec.Ports) == 0 {
		return base, len(base) > kubeProxyNFTCommentMaxLen
	}
	longest := ""
	for _, p := range svc.Spec.Ports {
		comment := base
		if p.Name != "" {
			comment = base + ":" + p.Name
		}
		if len(comment) > len(longest) {
			longest = comment
		}
	}
	return longest, len(longest) > kubeProxyNFTCommentMaxLen
}
