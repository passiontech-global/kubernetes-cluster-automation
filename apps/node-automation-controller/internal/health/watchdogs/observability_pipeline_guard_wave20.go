// observability_pipeline_guard_wave20.go — Wave 20 observe-only guards wired
// into observability-pipeline-guard:
//   - W20-3: Alertmanager silent alerting blackhole (config reload failure,
//     sustained cluster peer loss >=15m, alert suppression blackhole, and
//     optional read-only /api/v2/silences audit for >24h critical/wildcard
//     silences).
//   - W20-11: Garage S3 distributed ring / quorum / partition health guard
//     (strictly presence-gated on garage_cluster_healthy).
//   - W20-12: Grafana Alloy (v1.22+) & OBI telemetry pipeline health guard
//     (PromQL config/component/Loki-drop + memoized AllPods OOM/CrashLoop).
//
// Strictly observe-only: never bounces Alertmanager, Garage, Alloy, or OBI
// pods and never expires or mutates Alertmanager silences.
package watchdogs

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	// PromSweep query names for Wave 20 Phase 1 batch.
	w20QAMConfigReload     = "w20_am_config_reload"
	w20QAMFailedPeers      = "w20_am_cluster_failed_peers"
	w20QAMAlertsSuppressed = "w20_am_alerts_suppressed"
	w20QAMAlertsActive     = "w20_am_alerts_active"
	w20QGarageHealthy      = "w20_garage_healthy"
	w20QAlloyConfigLoad    = "w20_alloy_config_load"
	w20QAlloyUnhealthy     = "w20_alloy_unhealthy_components"
	w20QLokiDropped        = "w20_loki_dropped_entries"

	// PromQL queries.
	w20PromAMConfigReload     = `alertmanager_config_last_reload_successful == 0`
	w20PromAMFailedPeers      = `alertmanager_cluster_failed_peers > 0`
	w20PromAMAlertsSuppressed = `max(alertmanager_alerts{state="suppressed"})`
	w20PromAMAlertsActive     = `max(alertmanager_alerts{state="active"})`

	w20PromGarageHealthy       = `(cluster_healthy and on(instance) cluster_partitions) or garage_cluster_healthy`
	w20PromGarageNodesMismatch = `((cluster_connected_nodes < cluster_known_nodes) and on(instance) cluster_partitions) or (garage_cluster_connected_nodes < garage_cluster_known_nodes)`
	w20PromGaragePartNoQuorum  = `(cluster_partitions_quorum < cluster_partitions) or (garage_cluster_partitions_quorum < garage_cluster_partitions)`
	w20PromGarageS3ErrorSpike  = `(sum(increase(api_s3_error_counter{status_code=~"5.."}[10m]) and on(instance) cluster_partitions) > 10) or (sum(increase(garage_api_s3_error_counter{status_code=~"5.."}[10m])) > 10)`

	w20PromAlloyConfigLoad = `alloy_config_last_load_successful == 0`
	w20PromAlloyUnhealthy  = `sum(alloy_component_controller_running_components{health_type="unhealthy"}) > 0`
	w20PromLokiDropped     = `sum(increase(loki_write_dropped_entries_total[10m])) > 0`

	// Thresholds & windows.
	w20AMPeerFailedMinAge        = 15 * time.Minute
	w20AMSuppressedHighMinAge    = 15 * time.Minute
	w20AMSuppressedMajorityMin   = 5.0
	w20AMSuppressedHighCount     = 20.0
	w20AMBroadSilenceMinDuration = 24 * time.Hour
	w20GarageS3ErrorMinAge       = 10 * time.Minute
	w20GarageS3ErrorThreshold    = 10.0
	w20TelemetryOOMRecentWindow  = 30 * time.Minute

	// Metric reason labels.
	w20AMReasonConfigReload       = "config_reload_failed"
	w20AMReasonClusterFailedPeers = "cluster_failed_peers"
	w20AMReasonAlertsSuppressed   = "alerts_suppressed_blackhole"
	w20AMReasonBroadSilence       = "broad_critical_silence"

	w20GarageStoreName          = "garage"
	w20GarageReasonUnhealthy    = "cluster_unhealthy"
	w20GarageReasonNodesMissing = "nodes_disconnected"
	w20GarageReasonNoQuorum     = "partitions_no_quorum"
	w20GarageReasonS3ErrorSpike = "s3_api_error_spike"

	w20TelemetryCompAlloy      = "alloy"
	w20TelemetryCompOBI        = "obi"
	w20TelemetryReasonCfgLoad  = "config_load_failed"
	w20TelemetryReasonUnhealth = "unhealthy_components"
	w20TelemetryReasonLokiDrop = "loki_write_dropped_entries"
	w20TelemetryReasonOOM      = "pod_oom_killed"
	w20TelemetryReasonCrash    = "pod_crashloop"

	// Warning Event reasons.
	w20EventReasonAMBlackhole      = "AlertmanagerBlackhole"
	w20EventReasonObjectStore      = "ObjectStoreUnhealthy"
	w20EventReasonTelemetryDegrade = "TelemetryAgentDegraded"
)

type obsPipelineWave20State struct {
	// alertmanagerURL overrides Service auto-discovery in tests; empty in
	// production so only existing in-cluster Alertmanager Services are audited.
	alertmanagerURL string

	amEmitted        state.GaugeLedger[string]
	amPeerSeen       state.FirstSeenLedger
	amSuppressedSeen state.FirstSeenLedger
	amEvented        state.SeenSet

	garageEmitted   state.GaugeLedger[string]
	garageErrorSeen state.FirstSeenLedger
	garageEvented   state.SeenSet

	telemetryEmitted state.GaugeLedger[string]
	telemetryEvented state.SeenSet
}

func appendWave20Queries(queries []probefw.PromSweepQuery) []probefw.PromSweepQuery {
	return append(queries,
		probefw.PromSweepQuery{Name: w20QAMConfigReload, Query: w20PromAMConfigReload, Optional: true},
		probefw.PromSweepQuery{Name: w20QAMFailedPeers, Query: w20PromAMFailedPeers, Optional: true},
		probefw.PromSweepQuery{Name: w20QAMAlertsSuppressed, Query: w20PromAMAlertsSuppressed, Optional: true},
		probefw.PromSweepQuery{Name: w20QAMAlertsActive, Query: w20PromAMAlertsActive, Optional: true},
		probefw.PromSweepQuery{Name: w20QGarageHealthy, Query: w20PromGarageHealthy, Optional: true},
		probefw.PromSweepQuery{Name: w20QAlloyConfigLoad, Query: w20PromAlloyConfigLoad, Optional: true},
		probefw.PromSweepQuery{Name: w20QAlloyUnhealthy, Query: w20PromAlloyUnhealthy, Optional: true},
		probefw.PromSweepQuery{Name: w20QLokiDropped, Query: w20PromLokiDropped, Optional: true},
	)
}

func (p *observabilityPipelineCheck) reconcileWave20OnPromSkip(
	ctx context.Context, log logr.Logger, rep *probefw.SweepReport, backend promq.BackendKind, now time.Time,
) {
	// Carry held PromQL-sourced tuples without emitting InfraErr (the caller's
	// PromSweepManaged already handled unconfigured vs circuit-open posture).
	var amRep, garageRep, telRep probefw.SweepReport
	amActive, amHeld := map[string]bool{}, map[string]bool{}
	telActive, telHeld := map[string]bool{}, map[string]bool{}

	for k, lv := range p.w20.amEmitted.Last() {
		if k == w20AMReasonBroadSilence {
			continue
		}
		amRep.Carry(k, lv)
		amHeld[k] = true
		rep.Find(fmt.Sprintf("alertmanager_blackhole(%s:carried)", k))
	}
	p.auditAlertmanagerSilences(ctx, log, rep, &amRep, backend, now, amActive, amHeld)
	amRep.Close(&p.w20.amEmitted, metrics.AlertmanagerBlackhole.DeleteLabelValues)
	p.w20.amEvented.Prune(func(k string) bool { return amActive[k] || amHeld[k] })

	for k, lv := range p.w20.garageEmitted.Last() {
		garageRep.Carry(k, lv)
		rep.Find(fmt.Sprintf("object_store_unhealthy(%s:carried)", k))
	}
	garageRep.Close(&p.w20.garageEmitted, metrics.ObjectStoreUnhealthy.DeleteLabelValues)

	for k, lv := range p.w20.telemetryEmitted.Last() {
		if len(lv) >= 2 && (lv[1] == w20TelemetryReasonOOM || lv[1] == w20TelemetryReasonCrash) {
			continue
		}
		telRep.Carry(k, lv)
		telHeld[k] = true
		rep.Find(fmt.Sprintf("telemetry_agent_degraded(%s:carried)", k))
	}
	p.auditTelemetryAgentPods(ctx, log, rep, &telRep, backend, now, telActive, telHeld)
	telRep.Close(&p.w20.telemetryEmitted, metrics.TelemetryAgentDegraded.DeleteLabelValues)
	p.w20.telemetryEvented.Prune(func(k string) bool { return telActive[k] || telHeld[k] })
}

func (p *observabilityPipelineCheck) reconcileWave20(
	ctx context.Context, log logr.Logger, rep *probefw.SweepReport,
	backend promq.BackendKind, now time.Time, sw probefw.PromSweepResult,
) {
	p.reconcileAlertmanagerBlackhole(ctx, log, rep, backend, now, sw)
	p.reconcileGarageHealth(ctx, log, rep, backend, now, sw)
	p.reconcileTelemetryAgents(ctx, log, rep, backend, now, sw)
}

func (p *observabilityPipelineCheck) reconcileAlertmanagerBlackhole(
	ctx context.Context, log logr.Logger, rep *probefw.SweepReport,
	backend promq.BackendKind, now time.Time, sw probefw.PromSweepResult,
) {
	var amRep probefw.SweepReport
	active := map[string]bool{}
	held := map[string]bool{}
	peerKeep := false
	supKeep := false

	// 1. alertmanager_config_last_reload_successful == 0
	if res, ok := sw.ByName(w20QAMConfigReload); ok {
		if res.Err != nil {
			log.V(1).Info("alertmanager config reload PromQL failed — carrying held series", "error", res.Err)
			p.carryAMReason(&amRep, rep, w20AMReasonConfigReload, held)
		} else if anySampleZero(res.Samples) {
			p.flagAMBlackhole(ctx, log, rep, &amRep, backend, now, active,
				w20AMReasonConfigReload, "alertmanager_config_last_reload_successful == 0 (alerting rules/routes may be stale or broken)")
		}
	}

	// 2. alertmanager_cluster_failed_peers > 0 sustained >=15m
	if res, ok := sw.ByName(w20QAMFailedPeers); ok {
		if res.Err != nil {
			log.V(1).Info("alertmanager failed peers PromQL failed — carrying held series", "error", res.Err)
			p.carryAMReason(&amRep, rep, w20AMReasonClusterFailedPeers, held)
			peerKeep = true
		} else if maxVal, pos := maxSampleAbove(res.Samples, 0); pos {
			peerKeep = true
			if probefw.Persisted(&p.w20.amPeerSeen, w20AMReasonClusterFailedPeers, now, w20AMPeerFailedMinAge, log) {
				p.flagAMBlackhole(ctx, log, rep, &amRep, backend, now, active,
					w20AMReasonClusterFailedPeers, fmt.Sprintf("alertmanager_cluster_failed_peers=%.0f sustained >=15m (gossip mesh split-brain risk)", maxVal))
			}
		}
	}
	p.w20.amPeerSeen.Prune(func(string) bool { return peerKeep })

	// 3. alertmanager_alerts{state="suppressed"} blackhole anomaly
	supRes, hasSup := sw.ByName(w20QAMAlertsSuppressed)
	actRes, hasAct := sw.ByName(w20QAMAlertsActive)
	if hasSup && hasAct {
		if supRes.Err != nil || actRes.Err != nil {
			log.V(1).Info("alertmanager suppressed/active PromQL failed — carrying held series",
				"supErr", supRes.Err, "actErr", actRes.Err)
			p.carryAMReason(&amRep, rep, w20AMReasonAlertsSuppressed, held)
			supKeep = true
		} else if len(supRes.Samples) > 0 {
			suppressed := maxNonNegativeSample(supRes.Samples)
			activeCount := maxNonNegativeSample(actRes.Samples)
			switch {
			case suppressed > 0 && activeCount == 0:
				p.flagAMBlackhole(ctx, log, rep, &amRep, backend, now, active,
					w20AMReasonAlertsSuppressed, fmt.Sprintf("all firing alerts suppressed (suppressed=%.0f, active=0)", suppressed))
			case suppressed >= w20AMSuppressedMajorityMin && suppressed > activeCount:
				p.flagAMBlackhole(ctx, log, rep, &amRep, backend, now, active,
					w20AMReasonAlertsSuppressed, fmt.Sprintf("majority of firing alerts suppressed (suppressed=%.0f, active=%.0f)", suppressed, activeCount))
			case suppressed >= w20AMSuppressedHighCount:
				supKeep = true
				if probefw.Persisted(&p.w20.amSuppressedSeen, w20AMReasonAlertsSuppressed, now, w20AMSuppressedHighMinAge, log) {
					p.flagAMBlackhole(ctx, log, rep, &amRep, backend, now, active,
						w20AMReasonAlertsSuppressed, fmt.Sprintf("sustained high suppressed alert count (suppressed=%.0f, active=%.0f >=15m)", suppressed, activeCount))
				}
			}
		}
	}
	p.w20.amSuppressedSeen.Prune(func(string) bool { return supKeep })

	// 4. Optional read-only HTTP audit of Alertmanager /api/v2/silences.
	p.auditAlertmanagerSilences(ctx, log, rep, &amRep, backend, now, active, held)

	amRep.Close(&p.w20.amEmitted, metrics.AlertmanagerBlackhole.DeleteLabelValues)
	p.w20.amEvented.Prune(func(k string) bool { return active[k] || held[k] })
}

func carryWave20Key(ledger *state.GaugeLedger[string], rep, summaryRep *probefw.SweepReport, held map[string]bool, key, tag string) {
	if lv, ok := ledger.Last()[key]; ok {
		rep.Carry(key, lv)
		held[key] = true
		summaryRep.Find(fmt.Sprintf("%s(%s:carried)", tag, key))
	}
}

func (p *observabilityPipelineCheck) carryAMReason(amRep, summaryRep *probefw.SweepReport, reason string, held map[string]bool) {
	carryWave20Key(&p.w20.amEmitted, amRep, summaryRep, held, reason, "alertmanager_blackhole")
}

func (p *observabilityPipelineCheck) flagAMBlackhole(ctx context.Context, log logr.Logger, summaryRep, amRep *probefw.SweepReport, backend promq.BackendKind, now time.Time, active map[string]bool, reason, detail string) {
	active[reason] = true
	amRep.Flag(metrics.AlertmanagerBlackhole, reason, []string{reason})
	summaryRep.Find(fmt.Sprintf("alertmanager_blackhole[%s]: %s", reason, detail))

	if p.w20.amEvented.Has(reason) {
		return
	}
	ns, regarding := p.obsTargetRef(ctx, backend)
	if p.emitWave20Warning(ctx, log, ns, regarding,
		"alertmanager-blackhole."+reason, reason, w20EventReasonAMBlackhole,
		fmt.Sprintf("Alertmanager silent blackhole (%s): %s", reason, detail), now) == nil {
		p.w20.amEvented.Add(reason)
	}
	heal.ResolvePolicy(ctx, p.Policy).Escalate(ctx, heal.EscalationEvent{
		SourceModule:      CheckNameObservabilityPipelineGuard,
		Severity:          "error",
		GuardrailReason:   "alertmanager_blackhole_" + reason,
		TargetKind:        regarding.Kind,
		TargetNamespace:   ns,
		TargetName:        regarding.Name,
		EvidenceSummary:   fmt.Sprintf("Alertmanager blackhole (%s): %s", reason, detail),
		ManualRunbookHint: "Inspect Alertmanager config reload status, gossip cluster peers, active inhibitions, and long-lived silences via /api/v2/silences. Do not blindly restart Alertmanager.",
	})
}

type alertmanagerSilence struct {
	ID        string `json:"id"`
	StartsAt  string `json:"startsAt"`
	EndsAt    string `json:"endsAt"`
	CreatedBy string `json:"createdBy"`
	Comment   string `json:"comment"`
	Status    struct {
		State string `json:"state"`
	} `json:"status"`
	Matchers []struct {
		Name    string `json:"name"`
		Value   string `json:"value"`
		IsRegex bool   `json:"isRegex"`
		IsEqual *bool  `json:"isEqual"`
	} `json:"matchers"`
}

func (p *observabilityPipelineCheck) resolveAlertmanagerURL(ctx context.Context) (string, error) {
	if u := strings.TrimSpace(p.w20.alertmanagerURL); u != "" {
		return strings.TrimRight(u, "/"), nil
	}
	if p.CS == nil {
		return "", nil
	}
	svcs, err := p.AllServices(ctx)
	if err != nil {
		return "", err
	}
	// Prefer routable ClusterIP Alertmanager Services in standard monitoring
	// namespaces (never prefer headless alertmanager-operated over ClusterIP).
	preferred := []string{
		"prometheus-operator/kube-prometheus-stack-alertmanager",
		"victoria-metrics/vmalertmanager-victoria-metrics-k8s-stack",
		"monitoring/kube-prometheus-stack-alertmanager",
		"monitoring/alertmanager-main",
		"monitoring/alertmanager",
	}
	byKey := make(map[string]*corev1.Service, len(svcs))
	for i := range svcs {
		byKey[svcs[i].Namespace+"/"+svcs[i].Name] = &svcs[i]
	}
	for _, key := range preferred {
		if svc := byKey[key]; isRoutableAlertmanagerService(svc) {
			return alertmanagerServiceURL(svc), nil
		}
	}
	// Fallback: routable ClusterIP Alertmanager Service in monitoring namespaces.
	var candidates []*corev1.Service
	for i := range svcs {
		svc := &svcs[i]
		if !isRoutableAlertmanagerService(svc) || svc.Name == "alertmanager-operated" {
			continue
		}
		if svc.Namespace != obsPipelineEventNS && svc.Namespace != obsVMEventNS && svc.Namespace != "monitoring" {
			continue
		}
		appName := svc.Labels["app.kubernetes.io/name"]
		if appName == "alertmanager" || appName == "vmalertmanager" ||
			strings.HasPrefix(svc.Name, "vmalertmanager-") ||
			svc.Name == "alertmanager" || svc.Name == "alertmanager-main" {
			candidates = append(candidates, svc)
		}
	}
	if len(candidates) == 0 {
		return "", nil
	}
	slices.SortFunc(candidates, func(a, b *corev1.Service) int {
		if a.Namespace != b.Namespace {
			return strings.Compare(a.Namespace, b.Namespace)
		}
		return strings.Compare(a.Name, b.Name)
	})
	return alertmanagerServiceURL(candidates[0]), nil
}

func isRoutableAlertmanagerService(svc *corev1.Service) bool {
	return svc != nil && svc.Spec.Type != corev1.ServiceTypeExternalName && svc.Spec.ClusterIP != corev1.ClusterIPNone
}

func alertmanagerServiceURL(svc *corev1.Service) string {
	port := int32(9093)
	for _, sp := range svc.Spec.Ports {
		if sp.Port == 9093 || sp.Name == "http-web" || sp.Name == "web" {
			port = sp.Port
			break
		}
	}
	return fmt.Sprintf("http://%s.%s.svc:%d", svc.Name, svc.Namespace, port)
}

func (p *observabilityPipelineCheck) auditAlertmanagerSilences(
	ctx context.Context, log logr.Logger, summaryRep, amRep *probefw.SweepReport,
	backend promq.BackendKind, now time.Time, active, held map[string]bool,
) {
	baseURL, err := p.resolveAlertmanagerURL(ctx)
	if err != nil {
		log.V(1).Info("alertmanager service discovery failed — carrying held state", "error", err)
		p.carryAMReason(amRep, summaryRep, w20AMReasonBroadSilence, held)
		return
	}
	if baseURL == "" {
		return
	}
	silencesURL := baseURL + "/api/v2/silences"
	silences, err := p.fetchAlertmanagerSilences(ctx, silencesURL)
	if err != nil {
		log.V(1).Info("alertmanager /api/v2/silences audit failed — carrying held state",
			"url", silencesURL, "error", err)
		p.carryAMReason(amRep, summaryRep, w20AMReasonBroadSilence, held)
		return
	}
	var offenders []string
	for _, s := range silences {
		if !strings.EqualFold(strings.TrimSpace(s.Status.State), "active") {
			continue
		}
		startsAt, errStart := parseRingTimestampStrict(s.StartsAt)
		endsAt, errEnd := parseRingTimestampStrict(s.EndsAt)
		if errStart != nil || errEnd != nil || endsAt.Before(now) {
			continue
		}
		dur := endsAt.Sub(startsAt)
		if dur <= w20AMBroadSilenceMinDuration {
			continue
		}
		if reason := broadCriticalSilenceMatcherReason(s); reason != "" {
			id := s.ID
			if id == "" {
				id = "unknown"
			}
			offenders = append(offenders, fmt.Sprintf("%s(%s,dur=%dh)", id, reason, int(dur.Hours())))
		}
	}
	if len(offenders) > 0 {
		slices.Sort(offenders)
		p.flagAMBlackhole(ctx, log, summaryRep, amRep, backend, now, active,
			w20AMReasonBroadSilence, "active >24h critical/wildcard silences: "+strings.Join(offenders, ", "))
	}
}

func (p *observabilityPipelineCheck) fetchAlertmanagerSilences(ctx context.Context, silencesURL string) ([]alertmanagerSilence, error) {
	hc, err := p.ringHTTPClient(silencesURL)
	if err != nil {
		return nil, err
	}
	tctx, cancel := context.WithTimeout(ctx, p.checkTimeoutOrDefault())
	defer cancel()
	req, err := http.NewRequestWithContext(tctx, http.MethodGet, silencesURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		return nil, err
	}
	defer httpx.DrainAndClose(resp.Body, 4096)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("GET %s returned HTTP %d", silencesURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, obsRingMaxBodyBytes))
	if err != nil {
		return nil, err
	}
	var silences []alertmanagerSilence
	if err := json.Unmarshal(body, &silences); err != nil {
		return nil, fmt.Errorf("decode alertmanager silences json: %w", err)
	}
	return silences, nil
}

func parseRingTimestampStrict(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}

func severityMatchesCritical(val string, isRegex bool) bool {
	if !isRegex {
		// Alertmanager equality matchers are case-sensitive.
		return val == "critical"
	}
	re, err := regexp.Compile("^(?:" + val + ")$")
	return err == nil && re.MatchString("critical")
}

func isExcludeAllRegex(val string) bool {
	return val == ".*" || val == "^.*$"
}

func broadCriticalSilenceMatcherReason(s alertmanagerSilence) string {
	var (
		posCount                                     int
		hasNarrowAlertname, hasNarrowScope, nonCrit  bool
		critReason, wildcardReason, clusterWideLabel string
	)
	setFirst := func(dst *string, v string) {
		if *dst == "" {
			*dst = v
		}
	}
	for _, m := range s.Matchers {
		name, val := strings.TrimSpace(m.Name), strings.TrimSpace(m.Value)
		lowName := strings.ToLower(name)
		wildcard := m.IsRegex && isWildcardRegex(val)
		if m.IsEqual != nil && !*m.IsEqual {
			// A negated matcher excludes all critical alerts only when it is
			// severity!="critical" / severity!~matching-critical or a regex
			// matching empty as well as nonempty values (".*" / "^.*$").
			// Negated nonempty wildcards like namespace!~".+" still match
			// every alert whose label is empty or absent.
			if (lowName == "severity" && severityMatchesCritical(val, m.IsRegex)) || (m.IsRegex && isExcludeAllRegex(val)) {
				nonCrit = true
			}
			continue
		}
		posCount++
		switch lowName {
		case "alertname":
			if wildcard {
				setFirst(&wildcardReason, name+"=~"+val)
			} else if val != "" {
				hasNarrowAlertname = true
			}
		case "severity":
			switch {
			case wildcard:
				setFirst(&wildcardReason, name+"=~"+val)
				setFirst(&critReason, name+"=~"+val)
			case !m.IsRegex && strings.EqualFold(val, "critical"):
				critReason = "severity=critical"
			case m.IsRegex && severityMatchesCritical(val, true):
				critReason = "severity=~" + val
			default:
				nonCrit = true
			}
		default:
			switch {
			case wildcard:
				setFirst(&wildcardReason, name+"=~"+val)
			case isClusterWideSilenceLabel(lowName):
				setFirst(&clusterWideLabel, name+"="+val)
			case val != "":
				hasNarrowScope = true
			}
		}
	}
	if posCount == 0 || hasNarrowAlertname || hasNarrowScope || nonCrit {
		return ""
	}
	if critReason != "" {
		return critReason
	}
	if wildcardReason != "" {
		return wildcardReason
	}
	return clusterWideLabel
}

func isClusterWideSilenceLabel(lowName string) bool {
	switch lowName {
	case "cluster", "env", "environment", "region", "prometheus", "prometheus_replica", "replica", "tenant":
		return true
	}
	return false
}

func isWildcardRegex(val string) bool {
	return val == ".*" || val == ".+" || val == "^.*$" || val == "^.+$"
}

func (p *observabilityPipelineCheck) reconcileGarageHealth(
	ctx context.Context, log logr.Logger, summaryRep *probefw.SweepReport,
	backend promq.BackendKind, now time.Time, sw probefw.PromSweepResult,
) {
	var garageRep probefw.SweepReport
	active := map[string]bool{}
	held := map[string]bool{}

	healthyRes, hasHealthy := sw.ByName(w20QGarageHealthy)
	if !hasHealthy {
		return
	}
	if healthyRes.Err != nil {
		log.V(1).Info("garage_cluster_healthy PromQL failed — carrying held series", "error", healthyRes.Err)
		for k, lv := range p.w20.garageEmitted.Last() {
			garageRep.Carry(k, lv)
			held[k] = true
			summaryRep.Find(fmt.Sprintf("object_store_unhealthy(%s:carried)", k))
		}
		garageRep.Close(&p.w20.garageEmitted, metrics.ObjectStoreUnhealthy.DeleteLabelValues)
		return
	}
	// Presence-gated: completely dormant/no-op when garage_cluster_healthy is absent.
	if len(healthyRes.Samples) == 0 {
		garageRep.Close(&p.w20.garageEmitted, metrics.ObjectStoreUnhealthy.DeleteLabelValues)
		p.w20.garageErrorSeen.Prune(func(string) bool { return false })
		p.w20.garageEvented.Prune(func(string) bool { return false })
		return
	}

	if anySampleZero(healthyRes.Samples) {
		p.flagGarageUnhealthy(ctx, log, summaryRep, &garageRep, backend, now, active,
			w20GarageReasonUnhealthy, "garage_cluster_healthy == 0")
	}

	detailSw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "nodes", Query: w20PromGarageNodesMismatch, Optional: true},
			{Name: "quorum", Query: w20PromGaragePartNoQuorum, Optional: true},
			{Name: "s3_errors", Query: w20PromGarageS3ErrorSpike, Optional: true},
		},
	})

	errKeep := false
	if detailSw.Skipped() {
		for _, r := range []string{w20GarageReasonNodesMissing, w20GarageReasonNoQuorum, w20GarageReasonS3ErrorSpike} {
			p.carryGarageReason(&garageRep, summaryRep, r, held)
		}
		errKeep = true
	} else {
		nodesRes := detailSw.At(0)
		if nodesRes.Err != nil {
			p.carryGarageReason(&garageRep, summaryRep, w20GarageReasonNodesMissing, held)
		} else if len(nodesRes.Samples) > 0 {
			p.flagGarageUnhealthy(ctx, log, summaryRep, &garageRep, backend, now, active,
				w20GarageReasonNodesMissing, "garage_cluster_connected_nodes < garage_cluster_known_nodes")
		}

		quorumRes := detailSw.At(1)
		if quorumRes.Err != nil {
			p.carryGarageReason(&garageRep, summaryRep, w20GarageReasonNoQuorum, held)
		} else if len(quorumRes.Samples) > 0 {
			p.flagGarageUnhealthy(ctx, log, summaryRep, &garageRep, backend, now, active,
				w20GarageReasonNoQuorum, "cluster_partitions_quorum < cluster_partitions")
		}

		s3Res := detailSw.At(2)
		if s3Res.Err != nil {
			p.carryGarageReason(&garageRep, summaryRep, w20GarageReasonS3ErrorSpike, held)
			errKeep = true
		} else if maxVal, ok := maxSampleAbove(s3Res.Samples, w20GarageS3ErrorThreshold); ok {
			errKeep = true
			if probefw.Persisted(&p.w20.garageErrorSeen, w20GarageReasonS3ErrorSpike, now, w20GarageS3ErrorMinAge, log) {
				p.flagGarageUnhealthy(ctx, log, summaryRep, &garageRep, backend, now, active,
					w20GarageReasonS3ErrorSpike, fmt.Sprintf("sustained garage_api_s3_error_counter spike (%.0f errors/10m >=10m)", maxVal))
			}
		}
	}

	p.w20.garageErrorSeen.Prune(func(string) bool { return errKeep })
	garageRep.Close(&p.w20.garageEmitted, metrics.ObjectStoreUnhealthy.DeleteLabelValues)
	p.w20.garageEvented.Prune(func(k string) bool { return active[k] || held[k] })
}

func (p *observabilityPipelineCheck) carryGarageReason(garageRep, summaryRep *probefw.SweepReport, reason string, held map[string]bool) {
	carryWave20Key(&p.w20.garageEmitted, garageRep, summaryRep, held, w20GarageStoreName+"/"+reason, "object_store_unhealthy")
}

func (p *observabilityPipelineCheck) flagGarageUnhealthy(ctx context.Context, log logr.Logger, summaryRep, garageRep *probefw.SweepReport, backend promq.BackendKind, now time.Time, active map[string]bool, reason, detail string) {
	key := w20GarageStoreName + "/" + reason
	active[key] = true
	garageRep.Flag(metrics.ObjectStoreUnhealthy, key, []string{w20GarageStoreName, reason})
	summaryRep.Find(fmt.Sprintf("object_store_unhealthy[%s:%s]: %s", w20GarageStoreName, reason, detail))

	if p.w20.garageEvented.Has(key) {
		return
	}
	ns, regarding := p.obsTargetRef(ctx, backend)
	if p.emitWave20Warning(ctx, log, ns, regarding,
		"object-store-unhealthy.garage."+reason, key, w20EventReasonObjectStore,
		fmt.Sprintf("Garage S3 object store unhealthy (%s): %s", reason, detail), now) == nil {
		p.w20.garageEvented.Add(key)
	}
	heal.ResolvePolicy(ctx, p.Policy).Escalate(ctx, heal.EscalationEvent{
		SourceModule:      CheckNameObservabilityPipelineGuard,
		Severity:          "error",
		GuardrailReason:   "garage_object_store_" + reason,
		TargetKind:        "ObjectStore",
		TargetNamespace:   ns,
		TargetName:        w20GarageStoreName,
		EvidenceSummary:   fmt.Sprintf("Garage S3 unhealthy (%s): %s", reason, detail),
		ManualRunbookHint: "Inspect Garage cluster status (garage status / layout / partition quorum) before restarting nodes to avoid losing S3 data quorum.",
	})
}

func (p *observabilityPipelineCheck) reconcileTelemetryAgents(
	ctx context.Context, log logr.Logger, summaryRep *probefw.SweepReport,
	backend promq.BackendKind, now time.Time, sw probefw.PromSweepResult,
) {
	var telRep probefw.SweepReport
	active := map[string]bool{}
	held := map[string]bool{}

	if res, ok := sw.ByName(w20QAlloyConfigLoad); ok {
		if res.Err != nil {
			p.carryTelemetryKey(&telRep, summaryRep, w20TelemetryCompAlloy, w20TelemetryReasonCfgLoad, held)
		} else if anySampleZero(res.Samples) {
			p.flagTelemetryDegraded(ctx, log, summaryRep, &telRep, backend, now, active,
				w20TelemetryCompAlloy, w20TelemetryReasonCfgLoad, "alloy_config_last_load_successful == 0")
		}
	}

	if res, ok := sw.ByName(w20QAlloyUnhealthy); ok {
		if res.Err != nil {
			p.carryTelemetryKey(&telRep, summaryRep, w20TelemetryCompAlloy, w20TelemetryReasonUnhealth, held)
		} else if maxVal, pos := maxSampleAbove(res.Samples, 0); pos {
			p.flagTelemetryDegraded(ctx, log, summaryRep, &telRep, backend, now, active,
				w20TelemetryCompAlloy, w20TelemetryReasonUnhealth,
				fmt.Sprintf("alloy unhealthy components count=%.0f", maxVal))
		}
	}

	if res, ok := sw.ByName(w20QLokiDropped); ok {
		if res.Err != nil {
			p.carryTelemetryKey(&telRep, summaryRep, w20TelemetryCompAlloy, w20TelemetryReasonLokiDrop, held)
		} else if maxVal, pos := maxSampleAbove(res.Samples, 0); pos {
			p.flagTelemetryDegraded(ctx, log, summaryRep, &telRep, backend, now, active,
				w20TelemetryCompAlloy, w20TelemetryReasonLokiDrop,
				fmt.Sprintf("loki_write_dropped_entries_total increased by %.0f in 10m", maxVal))
		}
	}

	p.auditTelemetryAgentPods(ctx, log, summaryRep, &telRep, backend, now, active, held)

	telRep.Close(&p.w20.telemetryEmitted, metrics.TelemetryAgentDegraded.DeleteLabelValues)
	p.w20.telemetryEvented.Prune(func(k string) bool { return active[k] || held[k] })
}

func (p *observabilityPipelineCheck) auditTelemetryAgentPods(
	ctx context.Context, log logr.Logger, summaryRep, telRep *probefw.SweepReport,
	backend promq.BackendKind, now time.Time, active, held map[string]bool,
) {
	if p.CS == nil {
		return
	}
	pods, err := p.AllPods(ctx)
	if err != nil {
		log.V(1).Info("telemetry agent pod audit failed to list Pods — carrying held series", "error", err)
		for _, comp := range []string{w20TelemetryCompAlloy, w20TelemetryCompOBI} {
			p.carryTelemetryKey(telRep, summaryRep, comp, w20TelemetryReasonOOM, held)
			p.carryTelemetryKey(telRep, summaryRep, comp, w20TelemetryReasonCrash, held)
		}
		return
	}

	oomByComp := map[string][]string{}
	crashByComp := map[string][]string{}
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || pod.Status.Phase == corev1.PodSucceeded {
			continue
		}
		comp := telemetryPodComponent(pod)
		if comp == "" {
			continue
		}
		podRef := pod.Namespace + "/" + pod.Name
		var oom, crash bool
		for _, statuses := range [2][]corev1.ContainerStatus{pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses} {
			for _, cs := range statuses {
				if telemetryContainerOOM(cs, now) {
					oom = true
				}
				if cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff" {
					crash = true
				}
			}
		}
		if oom {
			oomByComp[comp] = append(oomByComp[comp], podRef)
		}
		if crash {
			crashByComp[comp] = append(crashByComp[comp], podRef)
		}
	}

	for _, comp := range []string{w20TelemetryCompAlloy, w20TelemetryCompOBI} {
		if podsList := oomByComp[comp]; len(podsList) > 0 {
			slices.Sort(podsList)
			p.flagTelemetryDegraded(ctx, log, summaryRep, telRep, backend, now, active,
				comp, w20TelemetryReasonOOM, "OOMKilled pods: "+strings.Join(podsList, ", "))
		}
		if podsList := crashByComp[comp]; len(podsList) > 0 {
			slices.Sort(podsList)
			p.flagTelemetryDegraded(ctx, log, summaryRep, telRep, backend, now, active,
				comp, w20TelemetryReasonCrash, "CrashLoopBackOff pods: "+strings.Join(podsList, ", "))
		}
	}
}

func (p *observabilityPipelineCheck) carryTelemetryKey(telRep, summaryRep *probefw.SweepReport, comp, reason string, held map[string]bool) {
	carryWave20Key(&p.w20.telemetryEmitted, telRep, summaryRep, held, comp+"/"+reason, "telemetry_agent_degraded")
}

func (p *observabilityPipelineCheck) flagTelemetryDegraded(ctx context.Context, log logr.Logger, summaryRep, telRep *probefw.SweepReport, backend promq.BackendKind, now time.Time, active map[string]bool, comp, reason, detail string) {
	key := comp + "/" + reason
	active[key] = true
	telRep.Flag(metrics.TelemetryAgentDegraded, key, []string{comp, reason})
	summaryRep.Find(fmt.Sprintf("telemetry_agent_degraded[%s:%s]: %s", comp, reason, detail))

	if p.w20.telemetryEvented.Has(key) {
		return
	}
	ns, regarding := p.obsTargetRef(ctx, backend)
	if p.emitWave20Warning(ctx, log, ns, regarding,
		"telemetry-agent-degraded."+comp+"."+reason, key, w20EventReasonTelemetryDegrade,
		fmt.Sprintf("Telemetry agent %s degraded (%s): %s", comp, reason, detail), now) == nil {
		p.w20.telemetryEvented.Add(key)
	}
	heal.ResolvePolicy(ctx, p.Policy).Escalate(ctx, heal.EscalationEvent{
		SourceModule:      CheckNameObservabilityPipelineGuard,
		Severity:          "warning",
		GuardrailReason:   "telemetry_agent_" + comp + "_" + reason,
		TargetKind:        "TelemetryAgent",
		TargetNamespace:   ns,
		TargetName:        comp,
		EvidenceSummary:   fmt.Sprintf("Telemetry agent %s degraded (%s): %s", comp, reason, detail),
		ManualRunbookHint: "Inspect Grafana Alloy / OBI component health, Loki write queue pressure, and pod memory limits. Observe-only: do not blindly bounce telemetry agents.",
	})
}

func (p *observabilityPipelineCheck) emitWave20Warning(
	ctx context.Context, log logr.Logger, ns string, regarding corev1.ObjectReference,
	namePrefix, dedupeKey, reason, note string, now time.Time,
) error {
	if p.CS == nil {
		return nil
	}
	if err := k8sevents.EmitWarningEvent(ctx, p.CS, k8sevents.WarningEvent{
		Name:              k8sevents.TruncatedEventName(namePrefix, dedupeKey, now),
		Namespace:         ns,
		Regarding:         regarding,
		Reason:            reason,
		Note:              note,
		ReportingInstance: p.Name,
		Now:               now,
	}); err != nil {
		log.Info("WARN: wave20 observability warning event create failed (RBAC?)",
			"reason", reason, "key", dedupeKey, "error", err)
		return err
	}
	return nil
}

func telemetryPodComponent(pod *corev1.Pod) string {
	app := strings.ToLower(strings.TrimSpace(pod.Labels["app.kubernetes.io/name"]))
	name := strings.ToLower(pod.Name)
	switch {
	case app == "alloy" || app == "grafana-alloy" ||
		name == "alloy" || strings.HasPrefix(name, "alloy-") || strings.Contains(name, "-alloy-"):
		return w20TelemetryCompAlloy
	case app == "obi" || app == "opentelemetry-ebpf-instrumentation" ||
		name == "obi" || strings.HasPrefix(name, "obi-") || strings.Contains(name, "-obi-"):
		return w20TelemetryCompOBI
	default:
		return ""
	}
}

func telemetryContainerOOM(cs corev1.ContainerStatus, now time.Time) bool {
	if cs.State.Terminated != nil && cs.State.Terminated.Reason == "OOMKilled" {
		return true
	}
	if cs.LastTerminationState.Terminated != nil && cs.LastTerminationState.Terminated.Reason == "OOMKilled" {
		fin := cs.LastTerminationState.Terminated.FinishedAt
		return fin.IsZero() || now.Sub(fin.Time) <= w20TelemetryOOMRecentWindow
	}
	return false
}

func anySampleZero(samples []promq.Sample) bool {
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		if s.Value == 0 {
			return true
		}
	}
	return false
}

func maxNonNegativeSample(samples []promq.Sample) float64 {
	v, _ := maxSampleAbove(samples, -math.SmallestNonzeroFloat64)
	return v
}

func maxSampleAbove(samples []promq.Sample, threshold float64) (float64, bool) {
	var best float64
	found := false
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= threshold {
			continue
		}
		if !found || s.Value > best {
			best = s.Value
			found = true
		}
	}
	return best, found
}
