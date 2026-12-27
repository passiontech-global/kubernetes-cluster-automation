// coredns_corefile_audit.go — static Corefile posture, CoreDNS pod memory/OOM,
// and Cilium ingress Policy-denied drop correlation audit for
// coredns-forward-saturation (P0-3 + W17-P1-4): inspects kube-system/coredns
// ConfigMap, kube-system CoreDNS pods, and optional Prometheus signals
// (strictly observe-only — never edits the ConfigMap or pods) for:
//  1. autopath_kubernetes: `autopath @kubernetes` causes stale-IP/NXDOMAIN
//     and memory-bloat bugs in CoreDNS.
//  2. forward_resolv_conf_missing_loop: `forward . /etc/resolv.conf` without
//     a `loop` plugin in the same server block causes infinite forwarding loops
//     when node resolv.conf points to cluster/host CoreDNS.
//  3. cache_missing_serve_stale: `cache` plugin block lacking `serve_stale`
//     (loses warm stale-answer resilience during upstream/apiserver brownouts).
//  4. cache_unbounded_denial: `cache` plugin block lacking an explicit bounded
//     `denial` cap/TTL (or setting excessive denial capacity/TTL).
//  5. coredns_memory_high / coredns_oom_killed: CoreDNS pod memory >=80% of
//     limits.memory (when Prometheus is available) or recent OOMKilled status.
//  6. cilium_ingress_policy_drop_correlation: Cilium ingress Policy-denied
//     drop increases correlating with CoreDNS timeout/error signals.
//
// Emits GaugeLedger-managed node_automation_coredns_config_risk{namespace,name,reason}
// and 6h-deduped CoreDNSCorefileRisk Warning Events.
package coredns

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	coreDNSConfigMapNS                    = "kube-system"
	coreDNSConfigMapName                  = "coredns"
	coreDNSCorefileKey                    = "Corefile"
	coreDNSCorefileEventReason            = "CoreDNSCorefileRisk"
	coreDNSNegativeCacheEventReason       = "CoreDNSNegativeCacheUnbounded"
	coreDNSLoopDetectedEventReason        = "CoreDNSLoopDetected"
	coreDNSCorefileEventCool              = 6 * time.Hour
	corefileReasonAutopath                = "autopath_kubernetes"
	corefileReasonForwardNoLoop           = "forward_resolv_conf_missing_loop"
	corefileReasonMissingServeStale       = "cache_missing_serve_stale"
	corefileReasonUnboundedDenial         = "cache_unbounded_denial"
	corefileReasonMemoryHigh              = "coredns_memory_high"
	corefileReasonOOMKilled               = "coredns_oom_killed"
	corefileReasonLoopDetected            = "coredns_loop_detected"
	corefileReasonCiliumDropCorrelation   = "cilium_ingress_policy_drop_correlation"
	coreDNSMaxSafeDenialCap               = 10000
	coreDNSMaxSafeDenialTTL               = 60 * time.Second
	coreDNSDefaultCacheTTL                = 3600 * time.Second
	coreDNSMemoryHighRatio                = 0.80
	coreDNSOOMRecentWindow                = 30 * time.Minute
	coreDNSLoopLogTailLines               = int64(100)
	coreDNSLoopLogSinceSec                = int64(900)
	coreDNSPodMemoryQuery                 = `max by (namespace, pod) (container_memory_working_set_bytes{namespace="kube-system",pod=~"coredns.*",container!="POD",container!=""})`
	coreDNSCiliumIngressPolicyDropQuery   = `sum(increase(cilium_drop_count_total{reason=~".*Policy denied.*",direction="INGRESS"}[10m]))`
	coreDNSCorrelatedErrTimeoutSignalProm = `(sum(increase(coredns_dns_responses_total{rcode=~"SERVFAIL|REFUSED"}[10m])) or vector(0)) + (sum(increase(coredns_forward_healthcheck_failures_total[10m])) or vector(0)) + (sum(increase(coredns_proxy_healthcheck_failures_total[10m])) or vector(0)) + (sum(increase(coredns_forward_max_concurrent_rejects_total[10m])) or vector(0))`
)

var coreDNSConfigRiskGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_coredns_config_risk",
	Help: "1 while kube-system/coredns carries a hazardous Corefile/memory/drop posture (autopath_kubernetes, forward_resolv_conf_missing_loop, cache_missing_serve_stale, cache_unbounded_denial, coredns_memory_high, coredns_oom_killed, coredns_loop_detected, cilium_ingress_policy_drop_correlation).",
}, []string{"namespace", "name", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(coreDNSConfigRiskGauge)
}

type corefileRisk struct {
	reason string
	note   string
}

func (p *coreDNSForwardSaturationCheck) auditCorefilePosture(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	summaryRep *probefw.SweepReport,
	corefileRep *probefw.SweepReport,
) {
	p.auditStaticCorefile(ctx, log, now, summaryRep, corefileRep)
	coreDNSPods, podsOK := p.auditCoreDNSPodOOM(ctx, log, now, summaryRep, corefileRep)
	p.auditCoreDNSPromPosture(ctx, log, now, summaryRep, corefileRep, coreDNSPods, podsOK)
}

func isStaticCorefileConfigRiskKey(key string, _ []string) bool {
	return strings.HasSuffix(key, "/"+corefileReasonAutopath) ||
		strings.HasSuffix(key, "/"+corefileReasonForwardNoLoop) ||
		strings.HasSuffix(key, "/"+corefileReasonMissingServeStale) ||
		strings.HasSuffix(key, "/"+corefileReasonUnboundedDenial)
}

func isCoreDNSOOMRiskKey(key string, _ []string) bool {
	return strings.HasSuffix(key, "/"+corefileReasonOOMKilled) ||
		strings.HasSuffix(key, "/"+corefileReasonLoopDetected)
}

func isCoreDNSPromRiskKey(key string, _ []string) bool {
	return strings.HasSuffix(key, "/"+corefileReasonMemoryHigh) ||
		strings.HasSuffix(key, "/"+corefileReasonCiliumDropCorrelation)
}

func (p *coreDNSForwardSaturationCheck) emitCorefileRiskFinding(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	summaryRep *probefw.SweepReport,
	corefileRep *probefw.SweepReport,
	ns, name, reason, note string,
	regarding corev1.ObjectReference,
) {
	key := ns + "/" + name + "/" + reason
	corefileRep.Flag(coreDNSConfigRiskGauge, key, []string{ns, name, reason})
	summaryRep.Find(fmt.Sprintf("%s/%s (%s)", ns, name, reason))
	evReason := coreDNSCorefileEventReason
	switch reason {
	case corefileReasonUnboundedDenial:
		evReason = coreDNSNegativeCacheEventReason
	case corefileReasonLoopDetected:
		evReason = coreDNSLoopDetectedEventReason
	}
	ck := probefw.SelfHealKey(CheckNameCoreDNSForwardSaturation, "corefile/"+ns+"/"+name+"/"+reason)
	probefw.EmitWarningDeduped(ctx, p.CS, log, &p.corefileEventCooldown, ck, coreDNSCorefileEventCool, now, k8sevents.WarningEvent{
		Name:              k8sevents.TruncatedEventName("coredns-corefile."+name+"."+reason, key, now),
		Namespace:         ns,
		Regarding:         regarding,
		Reason:            evReason,
		Note:              note,
		ReportingInstance: cmp.Or(p.Name, CheckNameCoreDNSForwardSaturation),
		Now:               now,
	})
	if reason == corefileReasonLoopDetected {
		heal.ResolvePolicy(ctx, p.Policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameCoreDNSForwardSaturation,
			Severity:          "critical",
			GuardrailReason:   corefileReasonLoopDetected,
			TargetKind:        regarding.Kind,
			TargetNamespace:   regarding.Namespace,
			TargetName:        regarding.Name,
			EvidenceSummary:   note,
			ManualRunbookHint: "Inspect node /etc/resolv.conf and kube-system/coredns Corefile `forward .` upstream to break the DNS forwarding loop.",
		})
	}
}

func (p *coreDNSForwardSaturationCheck) auditStaticCorefile(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	summaryRep *probefw.SweepReport,
	corefileRep *probefw.SweepReport,
) {
	cm, err := p.GetConfigMap(ctx, coreDNSConfigMapNS, coreDNSConfigMapName)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("coredns corefile audit skipped (403)", "error", err)
			corefileRep.CarryLedgerTo(&p.corefileEmitted, "coredns configmap forbidden (403)", summaryRep, isStaticCorefileConfigRiskKey)
			return
		}
		corefileRep.CarryLedgerTo(&p.corefileEmitted, "coredns configmap get error", summaryRep, isStaticCorefileConfigRiskKey)
		summaryRep.InfraErr(fmt.Errorf("get %s/%s configmap: %w", coreDNSConfigMapNS, coreDNSConfigMapName, err))
		return
	}
	if cm == nil {
		return
	}
	corefile := cm.Data[coreDNSCorefileKey]
	if strings.TrimSpace(corefile) == "" {
		return
	}
	regarding := corev1.ObjectReference{
		APIVersion: "v1",
		Kind:       "ConfigMap",
		Namespace:  coreDNSConfigMapNS,
		Name:       coreDNSConfigMapName,
		UID:        cm.UID,
	}
	for _, r := range analyzeCorefilePosture(corefile) {
		p.emitCorefileRiskFinding(ctx, log, now, summaryRep, corefileRep,
			coreDNSConfigMapNS, coreDNSConfigMapName, r.reason, r.note, regarding)
	}
}

func isCoreDNSPod(pod *corev1.Pod) bool {
	if pod == nil || pod.DeletionTimestamp != nil {
		return false
	}
	if pod.Namespace != coreDNSConfigMapNS {
		return false
	}
	return pod.Labels["k8s-app"] == "kube-dns" ||
		pod.Labels["app.kubernetes.io/name"] == "coredns" ||
		strings.HasPrefix(pod.Name, "coredns-") ||
		pod.Name == "coredns"
}

func coreDNSPodMemoryLimitBytes(pod *corev1.Pod) int64 {
	var total int64
	for i := range pod.Spec.Containers {
		if q, ok := pod.Spec.Containers[i].Resources.Limits[corev1.ResourceMemory]; ok && q.Value() > 0 {
			total += q.Value()
		}
	}
	return total
}

func containerRecentOOMKilled(statuses []corev1.ContainerStatus, now time.Time) (string, bool) {
	for i := range statuses {
		cs := &statuses[i]
		if cs.State.Terminated != nil && cs.State.Terminated.Reason == "OOMKilled" {
			return cs.Name, true
		}
		if t := cs.LastTerminationState.Terminated; t != nil && t.Reason == "OOMKilled" {
			if t.FinishedAt.IsZero() {
				return cs.Name, true
			}
			age := now.Sub(t.FinishedAt.Time)
			if age >= -time.Minute && age <= coreDNSOOMRecentWindow {
				return cs.Name, true
			}
		}
	}
	return "", false
}

func (p *coreDNSForwardSaturationCheck) auditCoreDNSPodOOM(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	summaryRep *probefw.SweepReport,
	corefileRep *probefw.SweepReport,
) (map[string]*corev1.Pod, bool) {
	pods, err := p.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("coredns pod OOM/memory audit skipped (403)", "error", err)
			corefileRep.CarryLedgerTo(&p.corefileEmitted, "coredns pod list forbidden (403)", summaryRep, isCoreDNSOOMRiskKey)
			return nil, false
		}
		corefileRep.CarryLedgerTo(&p.corefileEmitted, "coredns pod list error", summaryRep, isCoreDNSOOMRiskKey)
		summaryRep.InfraErr(fmt.Errorf("list pods for coredns audit: %w", err))
		return nil, false
	}
	byKey := make(map[string]*corev1.Pod)
	for i := range pods {
		pod := &pods[i]
		if !isCoreDNSPod(pod) {
			continue
		}
		byKey[pod.Namespace+"/"+pod.Name] = pod
		container, oom := containerRecentOOMKilled(pod.Status.ContainerStatuses, now)
		if !oom {
			container, oom = containerRecentOOMKilled(pod.Status.InitContainerStatuses, now)
		}
		if oom {
			note := fmt.Sprintf("CoreDNS pod %s/%s container %s recently terminated with OOMKilled (risk of DNS cache eviction and query stalls)",
				pod.Namespace, pod.Name, container)
			p.emitCorefileRiskFinding(ctx, log, now, summaryRep, corefileRep,
				pod.Namespace, pod.Name, corefileReasonOOMKilled, note,
				corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  pod.Namespace,
					Name:       pod.Name,
					UID:        pod.UID,
				})
		}

		if loopDetail, detected := p.detectCoreDNSFatalLoop(ctx, pod, now); detected {
			note := fmt.Sprintf("CoreDNS pod %s/%s hit FATAL plugin/loop (%s) — check node /etc/resolv.conf forwarding loop",
				pod.Namespace, pod.Name, loopDetail)
			p.emitCorefileRiskFinding(ctx, log, now, summaryRep, corefileRep,
				pod.Namespace, pod.Name, corefileReasonLoopDetected, note,
				corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  pod.Namespace,
					Name:       pod.Name,
					UID:        pod.UID,
				})
		}
	}
	return byKey, true
}

func (p *coreDNSForwardSaturationCheck) detectCoreDNSFatalLoop(ctx context.Context, pod *corev1.Pod, now time.Time) (string, bool) {
	wantPrevious := false
	wantCurrent := false
	for i := range pod.Status.ContainerStatuses {
		cs := &pod.Status.ContainerStatuses[i]
		if cs.State.Terminated != nil {
			if hasCoreDNSLoopSignature(cs.State.Terminated.Message) {
				return "termination message: plugin/loop", true
			}
			if cs.State.Terminated.ExitCode != 0 {
				wantCurrent = true
			}
		}
		if t := cs.LastTerminationState.Terminated; t != nil {
			recent := t.FinishedAt.IsZero() || (now.Sub(t.FinishedAt.Time) >= -time.Minute && now.Sub(t.FinishedAt.Time) <= coreDNSOOMRecentWindow)
			if recent && hasCoreDNSLoopSignature(t.Message) {
				return "last termination message: plugin/loop", true
			}
			if recent && t.ExitCode != 0 {
				wantPrevious = true
			}
		}
		if cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff" {
			wantPrevious = true
		}
	}
	if !wantPrevious && !wantCurrent {
		return "", false
	}
	if p.coreDNSLogFn != nil {
		text, err := p.coreDNSLogFn(ctx, pod)
		if err == nil && hasCoreDNSLoopSignature(text) {
			return "pod logs: FATAL plugin/loop", true
		}
		return "", false
	}
	if p.CS == nil {
		return "", false
	}
	readLogs := func(previous bool) bool {
		text, err := kube.ReadPodLogText(ctx, p.CS, pod, kube.PodLogOpts{
			TailLines:    coreDNSLoopLogTailLines,
			SinceSeconds: coreDNSLoopLogSinceSec,
			MaxBytes:     probefw.LogMaxBytes,
			Timeout:      probefw.LogTimeout,
			Previous:     previous,
		})
		return err == nil && hasCoreDNSLoopSignature(text)
	}
	// CoreDNS exits immediately on plugin/loop without writing a termination
	// log and sits in CrashLoopBackOff (State.Waiting), where current logs
	// return 400 or empty. Prefer Previous:true whenever CrashLoopBackOff or
	// LastTerminationState.Terminated is present, falling back to current logs
	// when State.Terminated != nil.
	if wantPrevious && readLogs(true) {
		return "pod logs: FATAL plugin/loop", true
	}
	if wantCurrent && readLogs(false) {
		return "pod logs: FATAL plugin/loop", true
	}
	return "", false
}

func hasCoreDNSLoopSignature(s string) bool {
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	return strings.Contains(lower, "plugin/loop") &&
		(strings.Contains(lower, "fatal") || strings.Contains(lower, "loop (") || strings.Contains(lower, "detected"))
}

func (p *coreDNSForwardSaturationCheck) auditCoreDNSPromPosture(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	summaryRep *probefw.SweepReport,
	corefileRep *probefw.SweepReport,
	coreDNSPods map[string]*corev1.Pod,
	podsOK bool,
) {
	sw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "coredns_mem", Query: coreDNSPodMemoryQuery, Optional: true},
			{Name: "cilium_drops", Query: coreDNSCiliumIngressPolicyDropQuery, Optional: true},
			{Name: "coredns_errs", Query: coreDNSCorrelatedErrTimeoutSignalProm, Optional: true},
		},
	})
	if sw.Unconfigured {
		return
	}
	if sw.Skipped() {
		corefileRep.CarryLedgerTo(&p.corefileEmitted, "prometheus circuit open", summaryRep, isCoreDNSPromRiskKey)
		return
	}
	if sw.Err != nil {
		corefileRep.CarryLedgerTo(&p.corefileEmitted, "prometheus unavailable", summaryRep, isCoreDNSPromRiskKey)
		return
	}

	memQ := sw.At(0)
	if memQ.Err != nil || !podsOK {
		reason := "coredns memory query failed"
		if memQ.Err != nil {
			log.V(1).Info("coredns memory audit PromQL failed", "error", memQ.Err)
		} else {
			reason = "coredns pod list unavailable"
		}
		corefileRep.CarryLedgerTo(&p.corefileEmitted, reason, summaryRep, func(k string, _ []string) bool {
			return strings.HasSuffix(k, "/"+corefileReasonMemoryHigh)
		})
	} else {
		type memHit struct {
			pod   *corev1.Pod
			bytes float64
			limit int64
			ratio float64
		}
		var hits []memHit
		for _, s := range memQ.Samples {
			ns := s.Metric["namespace"]
			podName := s.Pod()
			if ns == "" || podName == "" || math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
				continue
			}
			pod := coreDNSPods[ns+"/"+podName]
			if pod == nil {
				continue
			}
			limit := coreDNSPodMemoryLimitBytes(pod)
			if limit <= 0 {
				continue
			}
			ratio := s.Value / float64(limit)
			if ratio >= coreDNSMemoryHighRatio {
				hits = append(hits, memHit{pod: pod, bytes: s.Value, limit: limit, ratio: ratio})
			}
		}
		slices.SortFunc(hits, func(a, b memHit) int {
			return cmp.Compare(a.pod.Name, b.pod.Name)
		})
		for _, h := range hits {
			note := fmt.Sprintf("CoreDNS pod %s/%s memory working set %.0f bytes is %.1f%% (>=80%%) of limits.memory (%d bytes) — OOMKilled risk",
				h.pod.Namespace, h.pod.Name, h.bytes, h.ratio*100, h.limit)
			p.emitCorefileRiskFinding(ctx, log, now, summaryRep, corefileRep,
				h.pod.Namespace, h.pod.Name, corefileReasonMemoryHigh, note,
				corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  h.pod.Namespace,
					Name:       h.pod.Name,
					UID:        h.pod.UID,
				})
		}
	}

	dropsQ := sw.At(1)
	errsQ := sw.At(2)
	if dropsQ.Err != nil || errsQ.Err != nil {
		corefileRep.CarryLedgerTo(&p.corefileEmitted, "cilium drop correlation query failed", summaryRep, func(k string, _ []string) bool {
			return strings.HasSuffix(k, "/"+corefileReasonCiliumDropCorrelation)
		})
		return
	}
	drops := probefw.SumPromSamples(dropsQ.Samples)
	errs := probefw.SumPromSamples(errsQ.Samples)
	if !math.IsNaN(drops) && !math.IsInf(drops, 0) && drops > 0 &&
		!math.IsNaN(errs) && !math.IsInf(errs, 0) && errs > 0 {
		note := fmt.Sprintf("Cilium ingress Policy-denied drops increased (%.1f over 10m) concurrently with CoreDNS timeout/error signals (%.1f over 10m) — inspect NetworkPolicies on DNS paths",
			drops, errs)
		p.emitCorefileRiskFinding(ctx, log, now, summaryRep, corefileRep,
			coreDNSConfigMapNS, coreDNSConfigMapName, corefileReasonCiliumDropCorrelation, note,
			corev1.ObjectReference{
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Namespace:  coreDNSConfigMapNS,
				Name:       coreDNSConfigMapName,
			})
	}
}

type corefileCacheState struct {
	outerTTL       time.Duration
	hasOuterTTL    bool
	hasServeStale  bool
	hasDenial      bool
	denialDisabled bool
	denialCap      int
	denialCapOK    bool
	denialTTL      time.Duration
	denialTTLSet   bool
	denialTTLBad   bool
}

func parseCorefileSecondsOrDuration(raw string) (time.Duration, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs < 0 {
			return 0, false
		}
		return time.Duration(secs) * time.Second, true
	}
	if d, err := time.ParseDuration(raw); err == nil && d >= 0 {
		return d, true
	}
	return 0, false
}

func (c *corefileCacheState) applySubDirective(fields []string) {
	if len(fields) == 0 {
		return
	}
	switch fields[0] {
	case "serve_stale":
		c.hasServeStale = true
	case "disable":
		for _, arg := range fields[1:] {
			if arg == "denial" {
				c.denialDisabled = true
			}
		}
	case "denial":
		c.hasDenial = true
		if len(fields) >= 2 {
			if capVal, err := strconv.Atoi(fields[1]); err == nil && capVal > 0 {
				c.denialCap = capVal
				c.denialCapOK = true
			}
		}
		if len(fields) >= 3 {
			if ttl, ok := parseCorefileSecondsOrDuration(fields[2]); ok {
				c.denialTTL = ttl
				c.denialTTLSet = true
			} else {
				c.denialTTLBad = true
			}
		}
	}
}

func (c corefileCacheState) unboundedDenial() bool {
	if c.denialDisabled {
		return false
	}
	if !c.hasDenial {
		return true
	}
	if !c.denialCapOK || c.denialCap > coreDNSMaxSafeDenialCap {
		return true
	}
	if c.denialTTLBad {
		return true
	}
	if c.denialTTLSet {
		return c.denialTTL > coreDNSMaxSafeDenialTTL
	}
	effectiveTTL := coreDNSDefaultCacheTTL
	if c.hasOuterTTL {
		effectiveTTL = c.outerTTL
	}
	return effectiveTTL > coreDNSMaxSafeDenialTTL
}

func parseCacheHeader(fields []string) corefileCacheState {
	var c corefileCacheState
	if len(fields) >= 2 {
		if ttl, ok := parseCorefileSecondsOrDuration(fields[1]); ok {
			c.outerTTL = ttl
			c.hasOuterTTL = true
		}
	}
	return c
}

func analyzeCorefilePosture(corefile string) []corefileRisk {
	type blockState struct {
		hasForwardResolvConf bool
		hasLoop              bool
		caches               []corefileCacheState
	}

	var (
		hasAutopath bool
		hasTopBlock bool
		depth0Stmts [][]string
		blocks      []blockState
		cur         blockState
		inCache     bool
		curCache    corefileCacheState
		depth       int
	)

	checkDirective := func(fields []string, target *blockState) {
		if len(fields) == 0 {
			return
		}
		switch fields[0] {
		case "autopath":
			for _, arg := range fields[1:] {
				if arg == "@kubernetes" || strings.HasPrefix(arg, "@kubernetes.") {
					hasAutopath = true
					break
				}
			}
		case "forward":
			hasDot := false
			hasResolvConf := false
			for _, arg := range fields[1:] {
				if arg == "." {
					hasDot = true
				}
				if arg == "/etc/resolv.conf" {
					hasResolvConf = true
				}
			}
			if hasDot && hasResolvConf {
				target.hasForwardResolvConf = true
			}
		case "loop":
			target.hasLoop = true
		case "cache":
			target.caches = append(target.caches, parseCacheHeader(fields))
		}
	}

	for rawLine := range strings.SplitSeq(corefile, "\n") {
		line := strings.TrimSpace(stripCorefileComment(rawLine))
		if line == "" {
			continue
		}
		tokens := tokenizeCorefileLine(line)
		var stmt []string
		flushStmt := func() {
			if len(stmt) == 0 {
				return
			}
			switch depth {
			case 0:
				depth0Stmts = append(depth0Stmts, stmt)
			case 1:
				checkDirective(stmt, &cur)
			case 2:
				if inCache {
					curCache.applySubDirective(stmt)
				}
			}
			stmt = nil
		}
		for _, tok := range tokens {
			switch tok {
			case ";":
				flushStmt()
			case "{":
				switch depth {
				case 0:
					// Tokens preceding a top-level `{` are server block labels.
					stmt = nil
					hasTopBlock = true
					cur = blockState{}
					inCache = false
				case 1:
					if len(stmt) > 0 && stmt[0] == "cache" {
						curCache = parseCacheHeader(stmt)
						inCache = true
						stmt = nil
					} else {
						flushStmt()
					}
				default:
					flushStmt()
				}
				depth++
			case "}":
				flushStmt()
				if depth > 0 {
					if depth == 2 && inCache {
						cur.caches = append(cur.caches, curCache)
						inCache = false
					}
					depth--
					if depth == 0 {
						blocks = append(blocks, cur)
					}
				}
			default:
				stmt = append(stmt, tok)
			}
		}
		flushStmt()
	}
	if inCache {
		cur.caches = append(cur.caches, curCache)
	}
	if depth > 0 {
		blocks = append(blocks, cur)
	}
	if !hasTopBlock {
		var topBlock blockState
		for _, stmt := range depth0Stmts {
			checkDirective(stmt, &topBlock)
		}
		blocks = append(blocks, topBlock)
	}

	var forwardMissingLoop, missingServeStale, unboundedDenial bool
	for _, b := range blocks {
		if b.hasForwardResolvConf && !b.hasLoop {
			forwardMissingLoop = true
		}
		for _, c := range b.caches {
			if !c.hasServeStale {
				missingServeStale = true
			}
			if c.unboundedDenial() {
				unboundedDenial = true
			}
		}
	}

	var out []corefileRisk
	if hasAutopath {
		out = append(out, corefileRisk{
			reason: corefileReasonAutopath,
			note:   "kube-system/coredns Corefile enables `autopath @kubernetes`, which is a known source of stale DNS answers and CoreDNS memory bloat",
		})
	}
	if forwardMissingLoop {
		out = append(out, corefileRisk{
			reason: corefileReasonForwardNoLoop,
			note:   "kube-system/coredns Corefile uses `forward . /etc/resolv.conf` without the `loop` plugin, risking an infinite DNS forwarding loop",
		})
	}
	if missingServeStale {
		out = append(out, corefileRisk{
			reason: corefileReasonMissingServeStale,
			note:   "kube-system/coredns Corefile `cache` plugin block omits `serve_stale`, losing warm stale-answer resilience during upstream or apiserver brownouts",
		})
	}
	if unboundedDenial {
		out = append(out, corefileRisk{
			reason: corefileReasonUnboundedDenial,
			note:   "kube-system/coredns Corefile `cache` plugin block lacks a bounded `denial` cap/TTL (or uses an excessive denial capacity/TTL), risking CoreDNS memory bloat on NXDOMAIN storms",
		})
	}
	return out
}

func stripCorefileComment(line string) string {
	inQuote := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if c == '#' && !inQuote {
			return line[:i]
		}
	}
	return line
}

func tokenizeCorefileLine(line string) []string {
	// Separate '{', '}', and ';' outside quotes so single-line server blocks
	// such as `.:53 { forward . /etc/resolv.conf; loop }` parse cleanly
	// without splitting delimiters or spaces inside quoted arguments.
	var tokens []string
	inQuote := false
	escaped := false
	start := -1
	flush := func(end int) {
		if start >= 0 {
			tokens = append(tokens, line[start:end])
			start = -1
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		switch c {
		case '"':
			if start < 0 {
				start = i
			}
			inQuote = true
		case ' ', '\t', '\r', '\n', '\v', '\f':
			flush(i)
		case '{', '}', ';':
			flush(i)
			tokens = append(tokens, line[i:i+1])
		default:
			if start < 0 {
				start = i
			}
		}
	}
	flush(len(line))
	return tokens
}
