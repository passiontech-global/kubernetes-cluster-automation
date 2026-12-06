// externaldns_health_guard.go — health check "externaldns-health-guard":
// monitors external-dns instances via Prometheus metrics
// (external_dns_registry_errors_total, external_dns_source_errors_total,
// time() - external_dns_controller_last_sync_timestamp_seconds > 900) and
// bounded pod log classification (401/403 auth errors, 429 rate limits,
// TXT record ownership split-brain conflicts, vs HTTP/DNS transport wedges).
//
// Emits node_automation_externaldns_unhealthy{namespace,workload,reason} and
// cooldown-deduped Warning Events (ExternalDNSUnhealthy).
//
// Auto-bounce (NODE_AUTOMATION_EXTERNALDNS_HEAL_ENABLED, default-on, 1h cooldown):
// evicts a wedged external-dns pod via EvictPodV ONLY on transport or sync
// wedges — NEVER on auth (401/403), rate-limit (429), or TXT ownership
// conflicts where bouncing cannot fix external credentials or split-brain.
//
// SYMBOL HYGIENE: every package-private symbol uses the extDNS* prefix.
package coredns

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameExternalDNSHealthGuard is the registry check name for externaldns-health-guard.
	CheckNameExternalDNSHealthGuard = "externaldns-health-guard"

	extDNSRegistryErrQuery = `external_dns_registry_errors_total`
	extDNSSourceErrQuery   = `external_dns_source_errors_total`
	extDNSSyncStaleQuery   = `time() - external_dns_controller_last_sync_timestamp_seconds > 900`

	extDNSEventCooldown      = 30 * time.Minute
	extDNSHealCooldown       = time.Hour
	extDNSSyncSingletonAge   = 30 * time.Minute
	extDNSTransportMinStreak = 2
	extDNSEventReason        = "ExternalDNSUnhealthy"

	extDNSReasonAuthError      = "auth_error"
	extDNSReasonRateLimited    = "rate_limited"
	extDNSReasonTXTConflict    = "txt_ownership_conflict"
	extDNSReasonTransportWedge = "transport_wedge"
	extDNSReasonSyncStalled    = "sync_stalled"
	extDNSReasonRegistryErrors = "registry_errors"
	extDNSReasonSourceErrors   = "source_errors"
)

var extDNSUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_externaldns_unhealthy",
	Help: "1 while external-dns experiences auth, TXT ownership, rate-limit, registry/source errors, or a transport/sync wedge.",
}, []string{"namespace", "workload", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(extDNSUnhealthyGauge)
}

type extDNSGuardCheck struct {
	*probefw.Deps

	healEnabled bool
	readLogFn   func(context.Context, *corev1.Pod) (string, error)

	prevRegistryErrs map[string]float64
	prevSourceErrs   map[string]float64
	logWatermarks    map[string]time.Time
	transportStreaks state.StreakLedger
	syncStalledSeen  state.FirstSeenLedger
	emitted          state.GaugeLedger[string]
	eventCooldown    state.CooldownSet
}

// NewExternalDNSHealthGuard constructs the externaldns-health-guard check,
// resolving NODE_AUTOMATION_EXTERNALDNS_HEAL_ENABLED once at construction.
func NewExternalDNSHealthGuard(d *probefw.Deps) probefw.Check {
	return &extDNSGuardCheck{
		Deps:             d,
		healEnabled:      envx.Gate("NODE_AUTOMATION_EXTERNALDNS_HEAL_ENABLED", true),
		prevRegistryErrs: map[string]float64{},
		prevSourceErrs:   map[string]float64{},
	}
}

type extDNSFinding struct {
	pod        *corev1.Pod
	ns         string
	workload   string
	reason     string
	detail     string
	bounceSafe bool
}

func (c *extDNSGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, extDNSEventCooldown)

	var rep probefw.SweepReport
	pods, err := c.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			rep.CarryLedger(&c.emitted, "pod list forbidden (403)")
			return rep.Result(&c.emitted, extDNSUnhealthyGauge.DeleteLabelValues,
				"external-dns unhealthy: ", ", ")
		}
		rep.CarryLedger(&c.emitted, "pod list error")
		rep.InfraErr(fmt.Errorf("list pods: %w", err))
		return rep.Result(&c.emitted, extDNSUnhealthyGauge.DeleteLabelValues,
			"external-dns unhealthy: ", ", ")
	}

	var extPods []*corev1.Pod
	liveWatermarkKeys := map[string]bool{}
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || !extDNSIsExternalDNSPod(p) {
			continue
		}
		extPods = append(extPods, p)
		liveWatermarkKeys[string(p.UID)] = true
	}
	probefw.PruneLogScanAt(c.logWatermarks, liveWatermarkKeys)

	if len(extPods) == 0 {
		clear(c.prevRegistryErrs)
		clear(c.prevSourceErrs)
		c.transportStreaks.Clear()
		c.syncStalledSeen.Prune(func(string) bool { return false })
		return rep.Result(&c.emitted, extDNSUnhealthyGauge.DeleteLabelValues,
			"external-dns unhealthy: ", ", ")
	}

	readyByOwner := probefw.ReadyByOwner(pods)

	slices.SortFunc(extPods, func(a, b *corev1.Pod) int {
		if d := cmp.Compare(a.Namespace, b.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.Name, b.Name)
	})

	promRegInc, promSrcInc, promSyncStale, promFailed := c.queryPromSignals(ctx)
	if len(promFailed) > 0 {
		log.V(1).Info("externaldns-health-guard promql partially/fully unavailable, carrying Prom-backed gauges and running log audit")
	}

	var bounceTargets []*extDNSFinding
	liveTransportStreaks := map[string]bool{}
	liveSyncStalled := map[string]bool{}
	emittedSubjects := map[string]bool{}

	for _, pod := range extPods {
		workload := pod.Name
		if ref := metav1.GetControllerOf(pod); ref != nil && ref.Name != "" {
			workload = ref.Name
		}
		podKey := pod.Namespace + "/" + pod.Name

		logClass, logDetail := c.classifyPodLogs(ctx, pod, now)
		regInc := promRegInc[podKey] || promRegInc[pod.Namespace+"/"+workload] || promRegInc[pod.Namespace]
		srcInc := promSrcInc[podKey] || promSrcInc[pod.Namespace+"/"+workload] || promSrcInc[pod.Namespace]
		syncStale := promSyncStale[podKey] || promSyncStale[pod.Namespace+"/"+workload] || promSyncStale[pod.Namespace]

		reason := ""
		detail := ""
		bounceSafe := false

		switch logClass {
		case extDNSReasonAuthError, extDNSReasonTXTConflict, extDNSReasonRateLimited:
			reason = logClass
			detail = logDetail
			bounceSafe = false // never bounce auth/TXT/429
		case extDNSReasonTransportWedge:
			reason = extDNSReasonTransportWedge
			detail = logDetail
			liveTransportStreaks[podKey] = true
			bounceSafe = c.transportStreaks.Hit(podKey) >= extDNSTransportMinStreak
		default:
			switch {
			case syncStale:
				reason = extDNSReasonSyncStalled
				detail = "last_sync > 15m stale"
				bounceSafe = true
			case regInc:
				reason = extDNSReasonRegistryErrors
				detail = "registry_errors_total increasing"
				bounceSafe = false
			case srcInc:
				reason = extDNSReasonSourceErrors
				detail = "source_errors_total increasing"
				bounceSafe = false
			}
		}

		if reason != extDNSReasonTransportWedge {
			c.transportStreaks.Reset(podKey)
		}
		syncStalled30m := false
		if reason == extDNSReasonSyncStalled {
			liveSyncStalled[podKey] = true
			syncStalled30m = probefw.Persisted(&c.syncStalledSeen, podKey, now, extDNSSyncSingletonAge, log)
		}
		if bounceSafe {
			siblings := probefw.ReadySiblings(readyByOwner, pod)
			singletonAllowed := (reason == extDNSReasonSyncStalled && syncStalled30m) || !kube.PodReadyCond(pod)
			if siblings < 1 && !singletonAllowed {
				bounceSafe = false
			}
		}

		if reason == "" {
			continue
		}

		tupleKey := pod.Namespace + "/" + workload + "/" + reason
		emittedSubjects[pod.Namespace+"/"+workload] = true
		rep.Emit(extDNSUnhealthyGauge, tupleKey,
			[]string{pod.Namespace, workload, reason},
			fmt.Sprintf("%s/%s (%s: %s)", pod.Namespace, workload, reason, detail))

		f := &extDNSFinding{
			pod:        pod,
			ns:         pod.Namespace,
			workload:   workload,
			reason:     reason,
			detail:     detail,
			bounceSafe: bounceSafe,
		}
		c.emitWarning(ctx, log, now, f)
		if bounceSafe {
			bounceTargets = append(bounceTargets, f)
		}
	}

	if len(promFailed) > 0 {
		for k, lv := range c.emitted.Last() {
			if len(lv) >= 3 && promFailed[lv[2]] && !emittedSubjects[lv[0]+"/"+lv[1]] {
				rep.Carry(k, lv)
				rep.Find(fmt.Sprintf("%s/%s (%s - carried)", lv[0], lv[1], lv[2]))
			}
		}
	}

	c.transportStreaks.Prune(func(k string) bool { return liveTransportStreaks[k] })
	c.syncStalledSeen.Prune(func(k string) bool { return liveSyncStalled[k] || promFailed[extDNSReasonSyncStalled] })

	if c.healEnabled && len(bounceTargets) > 0 {
		for _, f := range bounceTargets {
			c.maybeBouncePod(ctx, log, now, f)
		}
	}

	return rep.Result(&c.emitted, extDNSUnhealthyGauge.DeleteLabelValues,
		"external-dns unhealthy: ", ", ")
}

func extDNSIsExternalDNSPod(p *corev1.Pod) bool {
	if p.Labels["app.kubernetes.io/name"] == "external-dns" || p.Labels["app"] == "external-dns" {
		return true
	}
	if p.Name == "external-dns" || strings.HasPrefix(p.Name, "external-dns-") {
		return true
	}
	for _, c := range p.Spec.Containers {
		if c.Name == "external-dns" {
			return true
		}
	}
	return false
}

func (c *extDNSGuardCheck) queryPromSignals(ctx context.Context) (regInc, srcInc, syncStale, failedReasons map[string]bool) {
	regInc = map[string]bool{}
	srcInc = map[string]bool{}
	syncStale = map[string]bool{}
	failedReasons = map[string]bool{}

	sw := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "registry_err", Query: extDNSRegistryErrQuery, Optional: true},
			{Name: "source_err", Query: extDNSSourceErrQuery, Optional: true},
			{Name: "sync_stale", Query: extDNSSyncStaleQuery, Optional: true},
		},
	})
	if sw.Skipped() {
		failedReasons[extDNSReasonRegistryErrors] = true
		failedReasons[extDNSReasonSourceErrors] = true
		failedReasons[extDNSReasonSyncStalled] = true
		return regInc, srcInc, syncStale, failedReasons
	}

	if r := sw.At(0); r.Err != nil {
		failedReasons[extDNSReasonRegistryErrors] = true
	} else {
		extDNSDetectCounterIncrease(r.Samples, c.prevRegistryErrs, regInc)
	}

	if r := sw.At(1); r.Err != nil {
		failedReasons[extDNSReasonSourceErrors] = true
	} else {
		extDNSDetectCounterIncrease(r.Samples, c.prevSourceErrs, srcInc)
	}

	if r := sw.At(2); r.Err != nil {
		failedReasons[extDNSReasonSyncStalled] = true
	} else {
		for _, s := range r.Samples {
			if math.IsNaN(s.Value) || s.Value <= 0 {
				continue
			}
			if k := extDNSSampleKey(s); k != "" {
				syncStale[k] = true
			}
		}
	}

	return regInc, srcInc, syncStale, failedReasons
}

func extDNSSampleKey(s promq.Sample) string {
	ns := s.Namespace()
	pod := s.Pod()
	if ns != "" && pod != "" {
		return ns + "/" + pod
	}
	return ns
}

func extDNSSortedLabelKey(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte('\x00')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(m[k])
	}
	return b.String()
}

func extDNSDetectCounterIncrease(samples []promq.Sample, prev map[string]float64, out map[string]bool) {
	seen := make(map[string]bool, len(samples))
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		k := extDNSSampleKey(s)
		if k == "" {
			continue
		}
		seriesKey := extDNSSortedLabelKey(s.Metric)
		if seriesKey == "" {
			continue
		}
		seen[seriesKey] = true
		if old, ok := prev[seriesKey]; ok && s.Value > old {
			out[k] = true
		}
		prev[seriesKey] = s.Value
	}
	for seriesKey := range prev {
		if !seen[seriesKey] {
			delete(prev, seriesKey)
		}
	}
}

func (c *extDNSGuardCheck) emitWarning(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	f *extDNSFinding,
) {
	cdKey := "extdns." + f.ns + "." + f.workload + "." + f.reason
	note := fmt.Sprintf("ExternalDNS %s/%s unhealthy (%s): %s", f.ns, f.workload, f.reason, f.detail)
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, extDNSEventCooldown, now, k8sevents.WarningEvent{
		Namespace: f.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  f.ns,
			Name:       f.pod.Name,
			UID:        f.pod.UID,
		},
		Reason:            extDNSEventReason,
		Note:              note,
		ReportingInstance: c.Name,
	})
}

func (c *extDNSGuardCheck) maybeBouncePod(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	f *extDNSFinding,
) {
	if f.pod.DeletionTimestamp != nil || f.pod.Status.Phase != corev1.PodRunning {
		return
	}
	if metav1.GetControllerOf(f.pod) == nil {
		return
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameExternalDNSHealthGuard)
	healKey := probefw.SelfHealKey(CheckNameExternalDNSHealthGuard, kube.PodControllerKey(f.pod))
	proceed, unverifiable, evicted, refused, err := c.EvictPodV(
		ctx, log, &c.Heals, healKey, extDNSHealCooldown, f.pod, now)
	if !proceed {
		if unverifiable {
			c.IncError(ctx)
		}
		return
	}
	if refused {
		log.Info("DEFER: external-dns eviction refused",
			"pod", f.ns+"/"+f.pod.Name, "reason", f.reason)
		return
	}
	if err != nil {
		c.IncError(ctx)
		log.Error(err, "external-dns pod eviction failed",
			"pod", f.ns+"/"+f.pod.Name, "reason", f.reason)
		return
	}
	if evicted {
		metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameExternalDNSHealthGuard).Inc()
		log.Info("EVICT: bounced wedged external-dns pod",
			"pod", f.ns+"/"+f.pod.Name, "reason", f.reason)
	}
}

const extDNSLogSinceSeconds = int64(900)

func (c *extDNSGuardCheck) classifyPodLogs(ctx context.Context, pod *corev1.Pod, now time.Time) (string, string) {
	if pod.Status.Phase != corev1.PodRunning {
		return "", ""
	}

	wmKey := string(pod.UID)
	prevScan, scanned := probefw.ReadLogScanAt(c.logWatermarks, wmKey)

	classified := ""
	detail := ""
	matchLine := func(rawLine string) bool {
		lineTS, msg := extDNSParseTimestampedLine(rawLine)
		if !probefw.LogLineFresh(scanned, lineTS, prevScan) {
			return false
		}
		cls, d := extDNSClassifyLine(msg)
		if cls == "" {
			return false
		}
		// Non-bounce reasons take precedence over transport wedge if both appear.
		if classified == "" || extDNSReasonPriority(cls) > extDNSReasonPriority(classified) {
			classified = cls
			detail = d
		}
		return true
	}

	var streamNewest time.Time
	var err error
	if c.readLogFn != nil {
		var text string
		text, err = c.readLogFn(ctx, pod)
		if err == nil {
			for rawLine := range strings.SplitSeq(text, "\n") {
				if lineTS, _ := extDNSParseTimestampedLine(rawLine); lineTS.After(streamNewest) {
					streamNewest = lineTS
				}
				matchLine(rawLine)
			}
		}
	} else {
		_, _, streamNewest, err = kube.ReadPodLogTailTimed(ctx, c.CS, pod, kube.PodLogOpts{
			TailLines:    probefw.DefaultTailLines,
			SinceSeconds: extDNSLogSinceSeconds,
			MaxBytes:     probefw.LogMaxBytes,
			Timeout:      probefw.LogTimeout,
			Timestamps:   true,
		}, matchLine)
	}
	if err != nil {
		return "", ""
	}

	probefw.AdvanceLogScanAt(&c.logWatermarks, wmKey, streamNewest, now)
	return classified, detail
}

func extDNSReasonPriority(reason string) int {
	switch reason {
	case extDNSReasonAuthError, extDNSReasonTXTConflict:
		return 3
	case extDNSReasonRateLimited:
		return 2
	case extDNSReasonTransportWedge:
		return 1
	default:
		return 0
	}
}

func extDNSParseTimestampedLine(line string) (time.Time, string) {
	if sp := strings.IndexByte(line, ' '); sp > 0 {
		if ts, err := time.Parse(time.RFC3339Nano, line[:sp]); err == nil {
			return ts, line[sp+1:]
		}
	}
	return time.Time{}, line
}

func extDNSClassifyLine(line string) (string, string) {
	low := strings.ToLower(line)
	switch {
	case strings.Contains(low, "txt record ownership") ||
		strings.Contains(low, "does not have txt") ||
		strings.Contains(low, "already owned by") ||
		(strings.Contains(low, "txt") && strings.Contains(low, "owner") &&
			(strings.Contains(low, "conflict") || strings.Contains(low, "mismatch") ||
				strings.Contains(low, "not owned") || strings.Contains(low, "wrong owner") ||
				strings.Contains(low, "cannot") || strings.Contains(low, "denied"))):
		return extDNSReasonTXTConflict, "TXT record ownership conflict"
	case extDNSHasHTTPStatus(low, "401") ||
		extDNSHasHTTPStatus(low, "403") ||
		strings.Contains(low, "unauthorized") ||
		strings.Contains(low, "forbidden") ||
		strings.Contains(low, "invalid token") ||
		strings.Contains(low, "authentication failed"):
		return extDNSReasonAuthError, "provider authentication/authorization error (401/403)"
	case extDNSHasHTTPStatus(low, "429") ||
		strings.Contains(low, "too many requests") ||
		strings.Contains(low, "rate limit"):
		return extDNSReasonRateLimited, "provider rate limit (429)"
	case strings.Contains(low, "i/o timeout") ||
		strings.Contains(low, "connection reset") ||
		strings.Contains(low, "tls handshake timeout") ||
		strings.Contains(low, "context deadline exceeded") ||
		strings.Contains(low, "dial tcp") ||
		strings.Contains(low, "unexpected eof"):
		return extDNSReasonTransportWedge, "HTTP/DNS transport wedge"
	default:
		return "", ""
	}
}

func extDNSHasHTTPStatus(low, code string) bool {
	for idx := 0; idx < len(low); {
		pos := strings.Index(low[idx:], code)
		if pos < 0 {
			return false
		}
		abs := idx + pos
		end := abs + len(code)
		prevOK := abs == 0 || !extDNSIsCodeBoundaryChar(low[abs-1])
		nextOK := end == len(low) || !extDNSIsCodeBoundaryChar(low[end])
		if prevOK && nextOK && extDNSHasHTTPContext(low, abs, end) {
			return true
		}
		idx = end
	}
	return false
}

func extDNSIsCodeBoundaryChar(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || b == '.'
}

func extDNSHasHTTPContext(low string, start, end int) bool {
	after := strings.TrimLeft(low[end:], " :=")
	for _, noun := range []string{"record", "change", "entr", "item", "zone", "dns", "host", "ip", "port", "ms", "sec"} {
		if strings.HasPrefix(after, noun) {
			return false
		}
	}

	prefixStart := max(0, start-32)
	prefix := low[prefixStart:start]
	for _, cue := range []string{
		"http", "status", "code", "returned", "response", "replied", "responded",
		"api error", "err:", "err=", "error:", "error=",
	} {
		if strings.Contains(prefix, cue) {
			return true
		}
	}

	suffixEnd := min(len(low), end+32)
	suffix := low[end:suffixEnd]
	for _, cue := range []string{
		"unauthorized", "forbidden", "too many requests", "rate limit",
		"ratelimit", "throttl", "access denied", "auth",
	} {
		if strings.Contains(suffix, cue) {
			return true
		}
	}
	return false
}
