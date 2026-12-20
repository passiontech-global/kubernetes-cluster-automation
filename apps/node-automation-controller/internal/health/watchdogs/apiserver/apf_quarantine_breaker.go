// apf_quarantine_breaker.go — health check "apf-quarantine-breaker"
// (W10-1, OpenAI Dec 2024 pattern): detects ServiceAccounts driving
// excessive LIST/WATCH request rates, large APIServer response byte
// throughput, or APF rejections via PromQL and optionally quarantines
// repeat offenders behind a low-share PriorityLevelConfiguration
// (selfheal-quarantine) and TTL-bounded FlowSchema.
//
// Core control-plane actors (system:*, kube-system, node-ops,
// flux-system, cilium*, linkerd*, cert-manager, plus
// NODE_AUTOMATION_APF_QUARANTINE_EXEMPT_NS) are strictly exempt, while
// non-core workloads and observability/telemetry DaemonSets (e.g.
// monitoring, observability) remain eligible for quarantine.
//
// Clean no-op when Prometheus is absent; all Kubernetes writes route
// through heal.CreateObject/PatchObject/DeleteObject.
package apiserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameAPFQuarantineBreaker is the registry check name for apf-quarantine-breaker.
	CheckNameAPFQuarantineBreaker = "apf-quarantine-breaker"

	apfQuarantinePLCName         = "selfheal-quarantine"
	apfQuarantineFSPrefix        = "selfheal-quarantine-"
	apfQuarantinePrecedence      = int32(600)
	apfQuarantinePLCShares       = int32(2)
	apfQuarantineTTL             = 30 * time.Minute
	apfQuarantineConsecutiveReq  = 2
	apfQuarantineEventCooldown   = 30 * time.Minute
	apfQuarantineMaxEventsSweep  = 20
	apfQuarantineEventReason     = "APFQuarantineBreaker"
	apfQuarantineEventNamespace  = "kube-system"
	apfQuarantineMaxPerSweep     = 5
	apfQuarantineUntilAnno       = "passiontech.dev/apf-quarantine-until"
	apfQuarantineSAAnno          = "passiontech.dev/apf-quarantine-sa"
	apfQuarantineManagedLabel    = "passiontech.dev/apf-quarantine"
	apfQuarantineManagedLabelVal = "true"

	apfQuarantineListWatchRateThreshold = 10.0             // req/s
	apfQuarantineHighListWatchThreshold = 25.0             // req/s standalone
	apfQuarantineRespBytesRateThreshold = 5 * 1024 * 1024  // 5 MiB/s paired
	apfQuarantineHighRespBytesThreshold = 20 * 1024 * 1024 // 20 MiB/s standalone
	apfQuarantineRejectedSoloThreshold  = 1.0              // req/s standalone

	// Intentionally keeps code="429" in apiserver_request_total: excluding 429s
	// would drop listWatchRate to 0 as soon as selfheal-quarantine sheds requests,
	// causing recovered := !liveStorm[key] to prematurely delete the active
	// FlowSchema before TTL expiry. Persistent 429 retry loops stay flagged until
	// TTL expiry resets the streak for a 1-sweep unquarantined observation window.
	apfQuarantineListWatchQuery = `sum by (user, service_account, namespace, client, flow_schema, priority_level) (rate(apiserver_request_total{verb=~"LIST|WATCH"}[5m]))`
	apfQuarantineRespBytesQuery = `sum by (user, service_account, namespace, client, flow_schema, priority_level) (rate(apiserver_response_sizes_sum[5m])) or sum by (user, service_account, namespace, client, flow_schema, priority_level) (rate(apiserver_response_sizes_bytes_sum[5m]))`
	apfQuarantineRejectedQuery  = `sum by (user, service_account, namespace, client, flow_schema, priority_level) (rate(apiserver_flowcontrol_rejected_requests_total{priority_level!="selfheal-quarantine",flow_schema!~"selfheal-quarantine-.*"}[5m]))`
)

var (
	apfQuarantineStormGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_apf_quarantine_storm",
		Help: "1 while a non-exempt ServiceAccount exhibits a LIST/WATCH or APF rejection storm — apf-quarantine-breaker.",
	}, []string{"namespace", "service_account"})

	apfQuarantineActiveGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_apf_quarantine_active",
		Help: "1 while a selfheal-quarantine FlowSchema is active for a ServiceAccount — apf-quarantine-breaker.",
	}, []string{"namespace", "service_account"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		apfQuarantineStormGauge,
		apfQuarantineActiveGauge,
	)
}

type apfQuarantineConfig struct {
	healEnabled               bool
	dsRolloutFastTrackEnabled bool
	exemptNS                  map[string]bool
}

func apfQuarantineConfigFromEnv() apfQuarantineConfig {
	exempt := map[string]bool{}
	for _, ns := range envx.List("NODE_AUTOMATION_APF_QUARANTINE_EXEMPT_NS") {
		ns = strings.TrimSpace(ns)
		if ns != "" {
			exempt[ns] = true
		}
	}
	return apfQuarantineConfig{
		healEnabled:               envx.Gate("NODE_AUTOMATION_APF_QUARANTINE_HEAL_ENABLED", false),
		dsRolloutFastTrackEnabled: envx.Gate(apfDSRolloutFastTrackEnv, false),
		exemptNS:                  exempt,
	}
}

type apfQuarantineBreakerCheck struct {
	*probefw.Deps
	cfg apfQuarantineConfig

	streaks            state.StreakLedger
	activeEmitted      state.GaugeLedger[string]
	dsRolloutEmitted   state.GaugeLedger[string]
	dsEscalateCooldown state.CooldownSet
	respBytesBaseline  map[string]float64
	cleanupDue         bool
}

// NewAPFQuarantineBreakerCheck constructs the apf-quarantine-breaker check,
// resolving env knobs once at construction.
func NewAPFQuarantineBreakerCheck(d *probefw.Deps) probefw.Check {
	c := &apfQuarantineBreakerCheck{
		Deps:       d,
		cfg:        apfQuarantineConfigFromEnv(),
		cleanupDue: true,
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameAPFQuarantineBreaker,
		Gauge:         apfQuarantineStormGauge,
		WhyPrefix:     "apf quarantine storm: ",
		JoinSep:       ", ",
		EventCooldown: apfQuarantineEventCooldown,
		EventMaxSweep: apfQuarantineMaxEventsSweep,
		Run:           c.run,
	})
}

type apfSAStats struct {
	namespace     string
	sa            string
	observeOnly   bool
	flowSchema    string
	priorityLevel string
	listWatchRate float64
	respBytesRate float64
	rejectedRate  float64
}

func (s *apfSAStats) key() string {
	if s.observeOnly {
		return "apf/" + s.namespace + "/" + s.sa
	}
	return s.namespace + "/" + s.sa
}

func (s *apfSAStats) isStorm() bool {
	if s.listWatchRate >= apfQuarantineHighListWatchThreshold || s.respBytesRate >= apfQuarantineHighRespBytesThreshold {
		return true
	}
	if s.listWatchRate >= apfQuarantineListWatchRateThreshold && s.respBytesRate >= apfQuarantineRespBytesRateThreshold {
		return true
	}
	if s.rejectedRate > 0 && (s.listWatchRate >= 5.0 || s.respBytesRate >= 1024*1024 || s.rejectedRate >= apfQuarantineRejectedSoloThreshold) {
		return true
	}
	return false
}

func (c *apfQuarantineBreakerCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	log := sc.Log
	now := sc.Now
	em := sc.Events

	runProm, gateErr := c.ShouldRunAPIServerPromQL(ctx)
	if !runProm {
		if errors.Is(gateErr, probefw.ErrNoPromEndpoint) {
			return c.carryForwardResult(sc, nil)
		}
		if gateErr != nil {
			log.V(1).Info("apf-quarantine-breaker skipped: prometheus unavailable", "error", gateErr)
			return c.carryForwardResult(sc, gateErr)
		}
		c.streaks.Prune(func(string) bool { return false })
		var activeRep, dsRep probefw.SweepReport
		activeRep.Close(&c.activeEmitted, apfQuarantineActiveGauge.DeleteLabelValues)
		dsRep.Close(&c.dsRolloutEmitted, apfDSRolloutAmpGauge.DeleteLabelValues)
		return sc.Finish()
	}

	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "list_watch", Query: apfQuarantineListWatchQuery},
			{Name: "resp_bytes", Query: apfQuarantineRespBytesQuery},
			{Name: "rejected", Query: apfQuarantineRejectedQuery},
		},
	})
	if !sw.OK() {
		log.V(1).Info("apf-quarantine-breaker skipped: prometheus unavailable", "error", sw.Err)
		return c.carryForwardResult(sc, sw.Err)
	}
	lwSamples := sw.At(0).Samples
	respSamples := sw.At(1).Samples
	rejSamples := sw.At(2).Samples

	stats := c.aggregateStats(lwSamples, respSamples, rejSamples)

	var activeRep probefw.SweepReport
	var stormTargets []*apfSAStats
	liveStorm := map[string]bool{}
	for _, st := range stats {
		if !st.isStorm() {
			continue
		}
		k := st.key()
		liveStorm[k] = true
		c.streaks.Hit(k)
		stormTargets = append(stormTargets, st)
	}
	c.streaks.Prune(func(k string) bool { return liveStorm[k] })

	slices.SortFunc(stormTargets, func(a, b *apfSAStats) int {
		if x := cmp.Compare(b.listWatchRate+b.rejectedRate, a.listWatchRate+a.rejectedRate); x != 0 {
			return x
		}
		return cmp.Compare(a.key(), b.key())
	})

	for _, st := range stormTargets {
		k := st.key()
		sc.Emit(k, []string{st.namespace, st.sa},
			fmt.Sprintf("%s (lw=%.1f/s,bytes=%.0fB/s,rej=%.2f/s,streak=%d)",
				k, st.listWatchRate, st.respBytesRate, st.rejectedRate, c.streaks.Count(k)))

		if !em.Capped() {
			var note string
			var evNS string
			var regarding corev1.ObjectReference
			if st.observeOnly {
				note = fmt.Sprintf("APF flow_schema=%q priority_level=%q triggered storm (list/watch=%.1f req/s, resp=%.0f B/s, rejected=%.2f req/s, streak=%d; observe-only without SA attribution)",
					st.flowSchema, st.priorityLevel, st.listWatchRate, st.respBytesRate, st.rejectedRate, c.streaks.Count(k))
				evNS = metav1.NamespaceDefault
				if st.flowSchema != "" {
					regarding = corev1.ObjectReference{
						APIVersion: "flowcontrol.apiserver.k8s.io/v1",
						Kind:       "FlowSchema",
						Name:       st.flowSchema,
					}
				} else {
					regarding = corev1.ObjectReference{
						APIVersion: "flowcontrol.apiserver.k8s.io/v1",
						Kind:       "PriorityLevelConfiguration",
						Name:       st.priorityLevel,
					}
				}
			} else {
				note = fmt.Sprintf("ServiceAccount %s/%s triggered APF quarantine storm (list/watch=%.1f req/s, resp=%.0f B/s, rejected=%.2f req/s, streak=%d)",
					st.namespace, st.sa, st.listWatchRate, st.respBytesRate, st.rejectedRate, c.streaks.Count(k))
				evNS = st.namespace
				regarding = corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "ServiceAccount",
					Namespace:  st.namespace,
					Name:       st.sa,
				}
			}
			em.Emit(ctx, "storm:"+k, k8sevents.WarningEvent{
				Namespace: evNS,
				Regarding: regarding,
				Reason:    apfQuarantineEventReason,
				Note:      note,
			})
		}
	}

	var dsRep probefw.SweepReport
	fastTrack, fastTrackTargets := c.evaluateDSRolloutAmplification(ctx, sc, stats, &dsRep)
	for _, st := range fastTrackTargets {
		liveStorm[st.key()] = true
	}

	reconcileCandidates := stormTargets
	if len(fastTrackTargets) > 0 {
		seen := make(map[string]bool, len(stormTargets))
		for _, st := range stormTargets {
			seen[st.key()] = true
		}
		for _, st := range fastTrackTargets {
			if !seen[st.key()] {
				reconcileCandidates = append(reconcileCandidates, st)
			}
		}
	}

	activeMap := c.reconcileQuarantineWithFastTrack(ctx, log, now, reconcileCandidates, liveStorm, fastTrack)
	activeKeys := slices.Sorted(maps.Keys(activeMap))
	for _, k := range activeKeys {
		sa := activeMap[k]
		activeRep.Flag(apfQuarantineActiveGauge, k, []string{sa.namespace, sa.sa})
	}

	activeRep.Close(&c.activeEmitted, apfQuarantineActiveGauge.DeleteLabelValues)
	dsRep.Close(&c.dsRolloutEmitted, apfDSRolloutAmpGauge.DeleteLabelValues)
	return sc.Finish()
}

func (c *apfQuarantineBreakerCheck) carryForwardResult(sc *probefw.SweepContext, qerr error) probefw.Result {
	var activeRep, dsRep probefw.SweepReport
	activeRep.CarryLedgerTo(&c.activeEmitted, "prometheus unavailable", &sc.Report, nil)
	activeRep.Close(&c.activeEmitted, apfQuarantineActiveGauge.DeleteLabelValues)
	dsRep.CarryLedgerTo(&c.dsRolloutEmitted, "prometheus unavailable", &sc.Report, nil)
	dsRep.Close(&c.dsRolloutEmitted, apfDSRolloutAmpGauge.DeleteLabelValues)
	if qerr != nil {
		return sc.CarryInfraFinish("prometheus unavailable", qerr)
	}
	return sc.CarryFinish("prometheus unavailable")
}

func (c *apfQuarantineBreakerCheck) aggregateStats(lwSamples, respSamples, rejSamples []promq.Sample) []*apfSAStats {
	bySA := map[string]*apfSAStats{}
	get := func(s promq.Sample) *apfSAStats {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
			return nil
		}
		ns, sa, user, ok := extractQuarantineActor(s)
		if ok {
			if c.isExempt(ns, sa, user) {
				return nil
			}
			k := ns + "/" + sa
			st := bySA[k]
			if st == nil {
				st = &apfSAStats{namespace: ns, sa: sa}
				bySA[k] = st
			}
			return st
		}
		// Stock kube-apiserver omits custom actor labels; fall back to
		// observe-only APF labels (flow_schema / priority_level) when present.
		fs := strings.TrimSpace(s.Label("flow_schema"))
		pl := strings.TrimSpace(s.Label("priority_level"))
		if fs == "" && pl == "" {
			return nil
		}
		if pl == "exempt" || fs == "exempt" || isQuarantineAPFLabel(s) {
			return nil
		}
		nsLabel := cmp.Or(pl, "apf")
		saLabel := cmp.Or(fs, pl)
		k := "apf/" + nsLabel + "/" + saLabel
		st := bySA[k]
		if st == nil {
			st = &apfSAStats{
				namespace:     nsLabel,
				sa:            saLabel,
				observeOnly:   true,
				flowSchema:    fs,
				priorityLevel: pl,
			}
			bySA[k] = st
		}
		return st
	}
	for _, s := range lwSamples {
		if st := get(s); st != nil {
			st.listWatchRate += s.Value
		}
	}
	for _, s := range respSamples {
		if st := get(s); st != nil {
			st.respBytesRate += s.Value
		}
	}
	for _, s := range rejSamples {
		if isQuarantineAPFLabel(s) {
			continue
		}
		if st := get(s); st != nil {
			st.rejectedRate += s.Value
		}
	}
	out := make([]*apfSAStats, 0, len(bySA))
	for _, st := range bySA {
		out = append(out, st)
	}
	return out
}

func isQuarantineAPFLabel(s promq.Sample) bool {
	pl := strings.TrimSpace(s.Label("priority_level"))
	fs := strings.TrimSpace(s.Label("flow_schema"))
	return pl == apfQuarantinePLCName || strings.HasPrefix(fs, apfQuarantineFSPrefix)
}

func isValidQuarantineSA(ns, sa string) bool {
	return len(validation.IsDNS1123Label(ns)) == 0 && len(validation.IsDNS1123Subdomain(sa)) == 0
}

func extractQuarantineActor(s promq.Sample) (ns, sa, user string, ok bool) {
	ns = strings.TrimSpace(s.Label("namespace"))
	sa = strings.TrimSpace(s.Label("service_account"))
	user = strings.TrimSpace(s.Label("user", "client"))
	if ns != "" && sa != "" {
		if isValidQuarantineSA(ns, sa) {
			return ns, sa, user, true
		}
		return "", "", user, false
	}
	raw := cmp.Or(user, sa)
	if raw == "" {
		return "", "", "", false
	}
	if strings.HasPrefix(raw, "system:serviceaccount:") {
		rest := strings.TrimPrefix(raw, "system:serviceaccount:")
		parts := strings.SplitN(rest, ":", 2)
		if len(parts) == 2 && isValidQuarantineSA(parts[0], parts[1]) {
			return parts[0], parts[1], raw, true
		}
		return "", "", raw, false
	}
	if strings.HasPrefix(raw, "system:") {
		return "", "", raw, false
	}
	if pns, psa, cutOK := strings.Cut(raw, "/"); cutOK && isValidQuarantineSA(pns, psa) {
		return pns, psa, raw, true
	}
	return "", "", raw, false
}

func (c *apfQuarantineBreakerCheck) isExempt(ns, sa, user string) bool {
	if strings.HasPrefix(user, "system:") && !strings.HasPrefix(user, "system:serviceaccount:") {
		return true
	}
	if strings.HasPrefix(ns, "system:") || strings.HasPrefix(sa, "system:") {
		return true
	}
	switch {
	case ns == "kube-system", ns == "kube-public", ns == "kube-node-lease", ns == "k0s-system":
		return true
	case ns == "node-ops", ns == "flux-system", ns == "cert-manager":
		return true
	case strings.HasPrefix(ns, "cilium"), strings.HasPrefix(ns, "linkerd"):
		return true
	}
	return c.cfg.exemptNS[ns]
}
