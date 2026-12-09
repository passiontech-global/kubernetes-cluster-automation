// hcp_capi_probes.go — KMC memory-pressure PromQL audit, escalation helper,
// and CAPI/KCP selection helpers extracted from hcp_guardian.go.
package k0smotron

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *HCPGuardianCheck) escalateIssue(ctx context.Context, now time.Time, dedupeKey, severity, reason, targetKind, targetNS, targetName, summary, hint string) {
	if c.escalateCooldown.CooledDown(dedupeKey, hcpEscalateCooldown, now) {
		return
	}
	c.escalateCooldown.Stamp(dedupeKey, now)
	heal.ResolvePolicy(ctx, c.Policy).Escalate(ctx, heal.EscalationEvent{
		SourceModule:      CheckNameHCPGuardian,
		Severity:          severity,
		GuardrailReason:   reason,
		TargetKind:        targetKind,
		TargetNamespace:   targetNS,
		TargetName:        targetName,
		EvidenceSummary:   summary,
		ManualRunbookHint: hint,
	})
}

func (c *HCPGuardianCheck) auditKMCMemoryPressure(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	podsByNS map[string][]*corev1.Pod,
	filteredKCPs []*unstructured.Unstructured,
	pausedClusters map[string]bool,
	unhealthyRep *probefw.SweepReport,
	unhealthyEmitted *state.GaugeLedger[string],
	memRatioRep *probefw.SweepReport,
	emitter *k8sevents.EventEmitter,
) {
	type kmcPodTarget struct {
		pod        *corev1.Pod
		clusterKey string
		limits     map[string]float64
	}

	targets := make(map[string]kmcPodTarget)
	for _, kcp := range filteredKCPs {
		ns := kcp.GetNamespace()
		clusterName := kcpClusterName(kcp)
		clusterKey := ns + "/" + clusterName
		for _, pod := range selectHCPPods(kcp, clusterName, podsByNS[ns]) {
			if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
				continue
			}
			podCluster := cmp.Or(pod.Labels[kube.CAPIClusterLabel], pod.Labels["cluster"], clusterName)
			if kube.HasCAPIPausedAnno(ctx, pod) || pausedClusters[ns+"/"+podCluster] {
				continue
			}
			limits := make(map[string]float64, len(pod.Spec.Containers))
			for i := range pod.Spec.Containers {
				ctr := &pod.Spec.Containers[i]
				if q, ok := ctr.Resources.Limits[corev1.ResourceMemory]; ok && q.Value() > 0 {
					limits[ctr.Name] = float64(q.Value())
				}
			}
			targets[pod.Namespace+"/"+pod.Name] = kmcPodTarget{
				pod:        pod,
				clusterKey: clusterKey,
				limits:     limits,
			}
		}
	}
	if len(targets) == 0 {
		return
	}

	nsFilter := `namespace=~"kmc-.*"`
	if len(c.targetNamespaces) > 0 {
		nsList := make([]string, 0, len(c.targetNamespaces))
		for ns := range c.targetNamespaces {
			nsList = append(nsList, regexp.QuoteMeta(ns))
		}
		slices.Sort(nsList)
		nsFilter = fmt.Sprintf(`namespace=~"%s"`, strings.Join(nsList, "|"))
	}

	usageQuery := fmt.Sprintf(`max by (namespace, pod, container) (container_memory_working_set_bytes{%s,container!="",container!="POD"})`, nsFilter)
	usageSamples, err := c.PromQuery(ctx, usageQuery)
	if err != nil {
		// Prom unavailable is non-fatal for HCP Guardian: carry held memory
		// gauges without turning healthy cluster sweeps into Infra errors.
		log.V(1).Info("k0smotron kmc pod memory metrics unavailable — carrying prior state", "error", err)
		unhealthyRep.CarryLedgerWhere(unhealthyEmitted, CheckNameHCPGuardian, func(_ string, lv []string) bool {
			return len(lv) >= 3 && lv[2] == reasonMemoryPressure
		})
		memRatioRep.CarryLedger(&c.memRatioEmitted, CheckNameHCPGuardian)
		return
	}
	if len(usageSamples) == 0 {
		return
	}

	promLimits := make(map[string]map[string]float64)
	limitQuery := fmt.Sprintf(`max by (namespace, pod, container) (kube_pod_container_resource_limits{resource="memory",%s})`, nsFilter)
	if limitSamples, lerr := c.PromQuery(ctx, limitQuery); lerr == nil {
		for _, ls := range limitSamples {
			if math.IsNaN(ls.Value) || math.IsInf(ls.Value, 0) || ls.Value <= 0 {
				continue
			}
			key := ls.Metric["namespace"] + "/" + ls.Metric["pod"]
			ctr := ls.Metric["container"]
			if ctr == "" || ls.Metric["namespace"] == "" || ls.Metric["pod"] == "" {
				continue
			}
			if promLimits[key] == nil {
				promLimits[key] = make(map[string]float64)
			}
			promLimits[key][ctr] = ls.Value
		}
	}

	type podMemMax struct {
		target    kmcPodTarget
		ratio     float64
		container string
		usedBytes float64
		limBytes  float64
	}
	maxByPod := make(map[string]podMemMax)
	for _, s := range usageSamples {
		podNS := s.Metric["namespace"]
		podName := s.Metric["pod"]
		ctr := s.Metric["container"]
		if podNS == "" || podName == "" || ctr == "" || math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < 0 {
			continue
		}
		podKey := podNS + "/" + podName
		tgt, ok := targets[podKey]
		if !ok {
			continue
		}
		lim := tgt.limits[ctr]
		if pl, ok := promLimits[podKey]; ok && pl[ctr] > 0 {
			lim = pl[ctr]
		}
		if lim <= 0 {
			continue
		}
		ratio := s.Value / lim
		if cur, exists := maxByPod[podKey]; !exists || ratio > cur.ratio {
			maxByPod[podKey] = podMemMax{
				target:    tgt,
				ratio:     ratio,
				container: ctr,
				usedBytes: s.Value,
				limBytes:  lim,
			}
		}
	}

	podKeys := make([]string, 0, len(maxByPod))
	for k := range maxByPod {
		podKeys = append(podKeys, k)
	}
	slices.Sort(podKeys)
	for _, podKey := range podKeys {
		info := maxByPod[podKey]
		pod := info.target.pod
		clusterKey := info.target.clusterKey
		memRatioRep.Set(hcpPodMemoryRatioGauge, info.ratio, clusterKey+"/"+pod.Name, []string{clusterKey, pod.Name})
		if info.ratio < hcpMemoryPressureRatio {
			continue
		}

		msg := fmt.Sprintf("kmc pod %s/%s container %s memory working_set %.1f%% of limit (%.0fMi/%.0fMi >= 80%%)",
			pod.Namespace, pod.Name, info.container, info.ratio*100, info.usedBytes/(1<<20), info.limBytes/(1<<20))
		key := clusterKey + "/" + pod.Name + "/" + reasonMemoryPressure
		unhealthyRep.Emit(hcpUnhealthyGauge, key, []string{clusterKey, pod.Name, reasonMemoryPressure}, msg)
		emitter.Emit(ctx, key, k8sevents.WarningEvent{
			Namespace: pod.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  pod.Namespace,
				Name:       pod.Name,
				UID:        pod.UID,
			},
			Reason: eventReasonUnhealthy,
			Note:   msg,
		})
		severity := "warning"
		if info.ratio >= 0.90 {
			severity = "critical"
		}
		c.escalateIssue(ctx, now, "mem/"+podKey, severity, reasonMemoryPressure,
			"Pod", pod.Namespace, pod.Name, msg,
			fmt.Sprintf("Inspect memory growth and raise container limit or reduce object churn on kmc pod %s/%s", pod.Namespace, pod.Name))
	}
}

func filterUnpausedCAPI(ctx context.Context, objs []*unstructured.Unstructured, pausedClusters map[string]bool, fallbackObjName bool) []*unstructured.Unstructured {
	out := make([]*unstructured.Unstructured, 0, len(objs))
	for _, obj := range objs {
		fallback := ""
		if fallbackObjName {
			fallback = obj.GetName()
		}
		if kube.IsCAPIObjOrClusterPaused(ctx, obj, pausedClusters, fallback) {
			continue
		}
		out = append(out, obj)
	}
	return out
}

func (c *HCPGuardianCheck) pruneClients(active map[string]bool) {
	c.clientMu.Lock()
	defer c.clientMu.Unlock()
	for k, entry := range c.clusterClient {
		if active != nil && active[k] {
			continue
		}
		if entry.client != nil {
			entry.client.CloseIdleConnections()
		}
		delete(c.clusterClient, k)
	}
}

func kcpClusterName(kcp *unstructured.Unstructured) string {
	if c := kcp.GetLabels()["cluster.x-k8s.io/cluster-name"]; c != "" {
		return c
	}
	return kcp.GetName()
}

func (c *HCPGuardianCheck) listFirstNonEmptyGVR(ctx context.Context, gvrs []schema.GroupVersionResource) ([]unstructured.Unstructured, error) {
	var (
		anyAvail bool
		firstErr error
	)
	for _, gvr := range gvrs {
		items, err := c.SafeAllUnstructured(ctx, gvr)
		if err == nil {
			anyAvail = true
			if len(items) > 0 {
				return items, nil
			}
			continue
		}
		if kube.IsCRDAbsent(err) {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		return nil, err
	}
	if anyAvail {
		return nil, nil
	}
	return nil, firstErr
}

func remoteMachineClusterName(rm *unstructured.Unstructured) string {
	if c := rm.GetLabels()["cluster.x-k8s.io/cluster-name"]; c != "" {
		return c
	}
	return rm.GetNamespace()
}

func kcpAPIPort(kcp *unstructured.Unstructured) string {
	if p, ok := k8smeta.NestedInt64(kcp.Object, "spec", "service", "apiPort"); ok && p > 0 && p <= 65535 {
		return strconv.FormatInt(p, 10)
	}
	return defaultHCPPort
}

func kcpReady(kcp *unstructured.Unstructured) bool {
	if cond, ok := k8smeta.ConditionOf(kcp.Object, "Available"); ok {
		return cond.Status == "True"
	}
	if r, ok := k8smeta.NestedBool(kcp.Object, "status", "ready"); ok && r {
		return true
	}
	if cond, ok := k8smeta.ConditionOf(kcp.Object, "Ready"); ok && cond.Status == "True" {
		return true
	}
	return false
}

func remoteMachineReady(rm *unstructured.Unstructured) bool {
	if r, ok := k8smeta.NestedBool(rm.Object, "status", "ready"); ok && r {
		return true
	}
	if p, ok := k8smeta.NestedBool(rm.Object, "status", "initialization", "provisioned"); ok && p {
		return true
	}
	if cond, ok := k8smeta.ConditionOf(rm.Object, "Ready"); ok && cond.Status == "True" {
		return true
	}
	return false
}

func selectHCPPods(kcp *unstructured.Unstructured, clusterName string, nsPods []*corev1.Pod) []*corev1.Pod {
	kcpName := kcp.GetName()
	kmcName := "kmc-" + clusterName
	var out []*corev1.Pod
	for _, pod := range nsPods {
		if pod.Labels["cnpg.io/cluster"] != "" || pod.Labels["postgresql.cnpg.io/cluster"] != "" {
			continue
		}
		capiCluster := pod.Labels["cluster.x-k8s.io/cluster-name"]
		if capiCluster != "" && capiCluster != clusterName {
			continue
		}
		k0sCluster := pod.Labels["cluster"]
		if k0sCluster != "" && k0sCluster != kcpName && k0sCluster != clusterName && k0sCluster != kmcName {
			continue
		}
		hasIdentity := capiCluster != "" || k0sCluster != ""
		matched := false
		if hasIdentity {
			if pod.Labels["app"] == "k0smotron" ||
				(capiCluster == clusterName && strings.HasPrefix(pod.Name, "kmc-")) {
				matched = true
			}
		} else if strings.HasPrefix(pod.Name, kmcName+"-") ||
			strings.HasPrefix(pod.Name, "kmc-"+kcpName+"-") {
			matched = true
		}
		if matched {
			out = append(out, pod)
		}
	}
	slices.SortFunc(out, func(a, b *corev1.Pod) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}
