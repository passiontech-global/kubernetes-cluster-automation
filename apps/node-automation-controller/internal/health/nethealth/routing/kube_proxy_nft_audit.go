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
	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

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
	summaryRep *probefw.SweepReport,
) {
	svcs, err := c.AllServices(ctx)
	if err != nil {
		summaryRep.InfraErr(fmt.Errorf("list services: %w", err))
		nftRep.CarryLedgerTo(&c.nftEmitted, "service list error", summaryRep, nil)
		return
	}

	type riskItem struct {
		svc     *corev1.Service
		comment string
	}
	var risks []riskItem
	for i := range svcs {
		svc := &svcs[i]
		if svc.DeletionTimestamp != nil || svc.Spec.Type == corev1.ServiceTypeExternalName {
			continue
		}
		if comment, exceeded := kubeProxyServiceExceedsNFTComment(svc); exceeded {
			risks = append(risks, riskItem{svc: svc, comment: comment})
		}
	}
	slices.SortFunc(risks, func(a, b riskItem) int {
		if x := cmp.Compare(a.svc.Namespace, b.svc.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.svc.Name, b.svc.Name)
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
