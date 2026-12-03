// cilium_datapath_map_guard.go — the cilium-datapath-map-guard check:
// a cilium-agent can stay process-alive while its datapath silently
// degrades — BPF map update failures (policy/identity maps
// desyncing), endpoint regeneration failures (pods running stale
// programs), unreachable health endpoints (the agent's own
// connectivity probe failing), and drops stamped "Invalid identity"
// or "Unknown L3 target address" (stale ipcache entries dropping
// legitimate traffic — the classic post-mortem shape where the
// datapath lies while every readiness probe stays green). Each
// signature is a Prometheus query; any breached one emits
// node_automation_cilium_datapath_degraded{reason} and fails the
// check.
package cilium

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/prometheus/client_golang/prometheus"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// ciliumDatapathMapCheck is the cilium datapath-degradation watchdog.
type ciliumDatapathMapCheck struct {
	*probefw.Deps

	// emitted is the emitted-gauge ledger — a reason that stops
	// breaching gets its series deleted rather than pinning stale.
	emitted state.GaugeLedger[string]
}

// NewCiliumDatapathMapGuardCheck builds the
// cilium-datapath-map-guard check.
func NewCiliumDatapathMapGuardCheck(d *probefw.Deps) probefw.Check {
	return &ciliumDatapathMapCheck{Deps: d}
}

const CheckNameCiliumDatapathMapGuard = "cilium-datapath-map-guard"

// ciliumDatapathQueries is the degraded-signature table: each reason
// is the gauge label value, the query is a Prometheus instant query
// whose non-empty result means the signature is live (the >threshold
// comparison rides inside the query, same convention as
// cilium-bpf-map-pressure).
var ciliumDatapathQueries = []struct {
	reason string
	query  string
	desc   string
}{
	{"bpf_map_ops_fail",
		`sum(rate(cilium_bpf_map_ops_total{outcome="fail"}[5m])) > 0`,
		"BPF map operations failing"},
	{"endpoint_regeneration_fail",
		`sum(rate(cilium_endpoint_regeneration_total{outcome="fail"}[5m])) > 0`,
		"endpoint regenerations failing"},
	{"unreachable_health_endpoints",
		`sum(cilium_unreachable_health_endpoints) > 0`,
		"cilium health endpoints unreachable"},
}

var (
	// natCTReasonRe enforces word-boundary matching so unrelated
	// substrings ("select", "packet", "rejected", "sctp", "direction")
	// never trigger nat_ct_map_exhaustion.
	natCTReasonRe = regexp.MustCompile(`(?i)\b(nat|snat|ct|conntrack)\b`)

	// cilium-datapath-map-guard — 1 while a datapath-degraded
	// signature is live, by reason.
	ciliumDatapathDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cilium_datapath_degraded",
		Help: "1 while the cilium datapath shows a degraded signature, by reason.",
	}, []string{"reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		ciliumDatapathDegradedGauge)
}

// checkCiliumDatapathMap runs each signature query against
// Prometheus. A query failure is inconclusive, not clear — the
// reason's last-verdict tuple is carried forward so one scrape flap
// cannot flap a live degraded series off (the carry-forward contract
// every emitted-gauge check holds).
func (p *ciliumDatapathMapCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	var rep probefw.SweepReport
	last := p.emitted.Last()

	if !ciliumClusterPresent(ctx, p.Deps) {
		return rep.Result(&p.emitted, ciliumDatapathDegradedGauge.DeleteLabelValues,
			"cilium datapath degraded: ", ", ")
	}

	// cilium_drop_count_total serves TWO signatures — merged into
	// one wire call (same metric family): sum by (node,reason) over
	// the union reason-set, then each signature re-filters rows
	// client-side with the same matchers its old standalone query
	// carried. invalid_identity_drops totals the two exact reasons
	// cluster-wide (>1); nat_ct_map_exhaustion flags any
	// (node,reason) row whose reason matches word-bounded
	// nat/snat/ct/conntrack case-insensitively (>1) — identical
	// verdicts, half the round-trips.
	queries := make([]probefw.PromSweepQuery, 0, len(ciliumDatapathQueries)+1)
	for _, q := range ciliumDatapathQueries {
		queries = append(queries, probefw.PromSweepQuery{Name: q.reason, Query: q.query, Optional: true})
	}
	queries = append(queries, probefw.PromSweepQuery{
		Name:     "drop_count",
		Query:    `sum by (node, reason) (rate(cilium_drop_count_total{reason=~"Invalid identity|Unknown L3 target address|(?i).*\\b(nat|snat|ct|conntrack)\\b.*"}[5m]))`,
		Optional: true,
	})
	sw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
		Queries: queries,
		Limit:   4,
	})
	if sw.Skipped() {
		epErr := sw.Err
		if epErr == nil {
			epErr = errors.New("prometheus unconfigured")
		}
		for _, q := range ciliumDatapathQueries {
			rep.InfraErr(epErr)
			if lv, held := last[q.reason]; held {
				rep.Carry(q.reason, lv)
			}
		}
		for _, reason := range []string{"invalid_identity_drops", "nat_ct_map_exhaustion"} {
			rep.InfraErr(epErr)
			if lv, held := last[reason]; held {
				rep.Carry(reason, lv)
			}
		}
		p.checkPodAPIServerBlackhole(ctx, log, last, &rep)
		return rep.Result(&p.emitted, ciliumDatapathDegradedGauge.DeleteLabelValues,
			"cilium datapath degraded: ", ", ")
	}

	for i, q := range ciliumDatapathQueries {
		res := sw.At(i)
		if res.Err != nil {
			log.Info("WARN: cilium datapath query failed — signature inconclusive",
				"reason", q.reason, "error", res.Err)
			rep.InfraErr(res.Err)
			if lv, held := last[q.reason]; held {
				rep.Carry(q.reason, lv)
			}
			continue
		}
		if len(res.Samples) == 0 {
			continue
		}
		rep.Emit(ciliumDatapathDegradedGauge, q.reason,
			[]string{q.reason},
			fmt.Sprintf("%s (%s)", q.reason, q.desc))
	}

	dropRes := sw.At(len(ciliumDatapathQueries))
	dropSeries, dropErr := dropRes.Samples, dropRes.Err
	if dropErr != nil {
		for _, reason := range []string{"invalid_identity_drops", "nat_ct_map_exhaustion"} {
			log.Info("WARN: cilium datapath query failed — signature inconclusive",
				"reason", reason, "error", dropErr)
			rep.InfraErr(dropErr)
			if lv, held := last[reason]; held {
				rep.Carry(reason, lv)
			}
		}
	} else {
		identityTotal := 0.0
		natBreached := false
		for _, s := range dropSeries {
			reason := s.Label("reason")
			isIdentity := reason == "Invalid identity" ||
				reason == "Unknown L3 target address"
			isNatCT := natCTReasonRe.MatchString(reason)
			if isIdentity {
				identityTotal += s.Value
			}
			if isNatCT && s.Value > 1 {
				natBreached = true
			}
		}
		if identityTotal > 1 {
			rep.Emit(ciliumDatapathDegradedGauge, "invalid_identity_drops",
				[]string{"invalid_identity_drops"},
				"invalid_identity_drops (drops from stale ipcache identities)")
		}
		if natBreached {
			rep.Emit(ciliumDatapathDegradedGauge, "nat_ct_map_exhaustion",
				[]string{"nat_ct_map_exhaustion"},
				"nat_ct_map_exhaustion (drops from NAT/CT map exhaustion (SNAT port or conntrack table full))")
		}
	}
	p.checkPodAPIServerBlackhole(ctx, log, last, &rep)
	return rep.Result(&p.emitted, ciliumDatapathDegradedGauge.DeleteLabelValues,
		"cilium datapath degraded: ", ", ")
}
