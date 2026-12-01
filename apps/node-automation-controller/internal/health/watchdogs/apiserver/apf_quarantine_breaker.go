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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"
	corev1 "k8s.io/api/core/v1"
	flowcontrolv1 "k8s.io/api/flowcontrol/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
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

	apfQuarantineListWatchQuery = `sum by (user, service_account, namespace, client) (rate(apiserver_request_total{verb=~"LIST|WATCH"}[5m]))`
	apfQuarantineRespBytesQuery = `sum by (user, service_account, namespace, client) (rate(apiserver_response_sizes_bytes_sum[5m]))`
	apfQuarantineRejectedQuery  = `sum by (user, service_account, namespace, client, flow_schema, priority_level) (rate(apiserver_flowcontrol_rejected_requests_total[5m]))`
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
	healEnabled bool
	exemptNS    map[string]bool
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
		healEnabled: envx.Gate("NODE_AUTOMATION_APF_QUARANTINE_HEAL_ENABLED", false),
		exemptNS:    exempt,
	}
}

type apfQuarantineBreakerCheck struct {
	*probefw.Deps
	cfg apfQuarantineConfig

	streaks       state.StreakLedger
	stormEmitted  state.GaugeLedger[string]
	activeEmitted state.GaugeLedger[string]
	eventCooldown state.CooldownSet
	cleanupDue    bool
}

// NewAPFQuarantineBreakerCheck constructs the apf-quarantine-breaker check,
// resolving env knobs once at construction.
func NewAPFQuarantineBreakerCheck(d *probefw.Deps) probefw.Check {
	return &apfQuarantineBreakerCheck{
		Deps:       d,
		cfg:        apfQuarantineConfigFromEnv(),
		cleanupDue: true,
	}
}

type apfSAStats struct {
	namespace     string
	sa            string
	listWatchRate float64
	respBytesRate float64
	rejectedRate  float64
}

func (s *apfSAStats) key() string {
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

func (c *apfQuarantineBreakerCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, apfQuarantineEventCooldown)

	if _, err := c.PromEndpointCtx(ctx); err != nil {
		log.V(1).Info("apf-quarantine-breaker skipped: prometheus endpoint unavailable", "error", err)
		return c.carryForwardResult()
	}

	var (
		lwSamples, respSamples, rejSamples []promq.Sample
		lwErr, respErr, rejErr             error
	)
	eg, qctx := errgroup.WithContext(ctx)
	eg.SetLimit(3)
	eg.Go(func() error {
		lwSamples, lwErr = c.PromQuery(qctx, apfQuarantineListWatchQuery)
		return lwErr
	})
	eg.Go(func() error {
		respSamples, respErr = c.PromQuery(qctx, apfQuarantineRespBytesQuery)
		return respErr
	})
	eg.Go(func() error {
		rejSamples, rejErr = c.PromQuery(qctx, apfQuarantineRejectedQuery)
		return rejErr
	})
	_ = eg.Wait()

	if lwErr != nil || respErr != nil || rejErr != nil {
		log.V(1).Info("apf-quarantine-breaker skipped: prometheus query unavailable",
			"lwErr", lwErr, "respErr", respErr, "rejErr", rejErr)
		return c.carryForwardResult()
	}

	stats := c.aggregateStats(lwSamples, respSamples, rejSamples)

	var stormRep, activeRep probefw.SweepReport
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

	emittedEvents := 0
	for _, st := range stormTargets {
		k := st.key()
		stormRep.Emit(apfQuarantineStormGauge, k, []string{st.namespace, st.sa},
			fmt.Sprintf("%s (lw=%.1f/s,bytes=%.0fB/s,rej=%.2f/s,streak=%d)",
				k, st.listWatchRate, st.respBytesRate, st.rejectedRate, c.streaks.Count(k)))

		if emittedEvents < apfQuarantineMaxEventsSweep {
			note := fmt.Sprintf("ServiceAccount %s/%s triggered APF quarantine storm (list/watch=%.1f req/s, resp=%.0f B/s, rejected=%.2f req/s, streak=%d)",
				st.namespace, st.sa, st.listWatchRate, st.respBytesRate, st.rejectedRate, c.streaks.Count(k))
			if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "storm:"+k, apfQuarantineEventCooldown, now, kube.WarningEvent{
				Namespace: apfQuarantineEventNamespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "ServiceAccount",
					Namespace:  st.namespace,
					Name:       st.sa,
				},
				Reason:            apfQuarantineEventReason,
				Note:              note,
				ReportingInstance: cmp.Or(c.Name, CheckNameAPFQuarantineBreaker),
			}) {
				emittedEvents++
			}
		}
	}

	activeMap := c.reconcileQuarantine(ctx, log, now, stormTargets, liveStorm)
	activeKeys := slices.Sorted(maps.Keys(activeMap))
	for _, k := range activeKeys {
		sa := activeMap[k]
		activeRep.Flag(apfQuarantineActiveGauge, k, []string{sa.namespace, sa.sa})
	}

	activeRep.Close(&c.activeEmitted, apfQuarantineActiveGauge.DeleteLabelValues)
	return stormRep.Result(&c.stormEmitted, apfQuarantineStormGauge.DeleteLabelValues,
		"apf quarantine storm: ", ", ")
}

func (c *apfQuarantineBreakerCheck) carryForwardResult() probefw.Result {
	var stormRep, activeRep probefw.SweepReport
	stormRep.CarryLedger(&c.stormEmitted, "prometheus unavailable")
	activeRep.CarryLedgerTo(&c.activeEmitted, "prometheus unavailable", &stormRep, nil)
	activeRep.Close(&c.activeEmitted, apfQuarantineActiveGauge.DeleteLabelValues)
	return stormRep.Result(&c.stormEmitted, apfQuarantineStormGauge.DeleteLabelValues,
		"apf quarantine storm: ", ", ")
}

func (c *apfQuarantineBreakerCheck) aggregateStats(lwSamples, respSamples, rejSamples []promq.Sample) []*apfSAStats {
	bySA := map[string]*apfSAStats{}
	get := func(s promq.Sample) *apfSAStats {
		ns, sa, user, ok := extractQuarantineActor(s)
		if !ok || c.isExempt(ns, sa, user) {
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

type apfQuarantineActor struct {
	namespace string
	sa        string
}

func (c *apfQuarantineBreakerCheck) reconcileQuarantine(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	stormTargets []*apfSAStats,
	liveStorm map[string]bool,
) map[string]apfQuarantineActor {
	active := map[string]apfQuarantineActor{}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAPFQuarantineBreaker)

	var quarantineReady []*apfSAStats
	for _, st := range stormTargets {
		if c.streaks.Count(st.key()) >= apfQuarantineConsecutiveReq {
			quarantineReady = append(quarantineReady, st)
		}
	}

	if !c.cfg.healEnabled {
		// Heal disabled: read-only check still reports existing quarantine FlowSchemas if any.
		if c.cleanupDue || len(c.activeEmitted.Last()) > 0 {
			if fss, err := c.listQuarantineFlowSchemas(ctx); err == nil {
				c.cleanupDue = false
				for i := range fss {
					if ns, sa, ok := parseQuarantineFlowSchemaSA(&fss[i]); ok {
						active[ns+"/"+sa] = apfQuarantineActor{namespace: ns, sa: sa}
					}
				}
			}
		}
		return active
	}

	existingFSs, listErr := c.listQuarantineFlowSchemas(ctx)
	if listErr != nil {
		if !apierrors.IsForbidden(listErr) {
			metrics.IncError(c.Name)
			log.Info("WARN: list FlowSchemas failed", "error", listErr)
		}
		for k, lv := range c.activeEmitted.Last() {
			if len(lv) >= 2 {
				active[k] = apfQuarantineActor{namespace: lv[0], sa: lv[1]}
			}
		}
		return active
	}
	c.cleanupDue = false

	existingByName := map[string]*flowcontrolv1.FlowSchema{}
	for i := range existingFSs {
		fs := &existingFSs[i]
		ns, sa, ok := parseQuarantineFlowSchemaSA(fs)
		if !ok {
			continue
		}
		key := ns + "/" + sa
		expired := isQuarantineExpired(fs, now)
		recovered := !liveStorm[key]
		if expired || recovered {
			why := "recovered"
			if expired {
				why = "expired"
			}
			if c.deleteQuarantineFlowSchema(ctx, log, fs, why, now) {
				continue
			}
		}
		existingByName[fs.Name] = fs
		active[key] = apfQuarantineActor{namespace: ns, sa: sa}
	}

	if len(quarantineReady) == 0 {
		return active
	}

	gate := &apfQuarantineGate{check: c, now: now}
	defer gate.finish()

	// Ensure PriorityLevelConfiguration/selfheal-quarantine exists once before FlowSchemas.
	if !c.ensureQuarantinePLC(ctx, log, gate, now) {
		return active
	}

	applied := 0
	for _, st := range quarantineReady {
		if applied >= apfQuarantineMaxPerSweep {
			break
		}
		fsName := quarantineFlowSchemaName(st.namespace, st.sa)
		desired := desiredQuarantineFlowSchema(st.namespace, st.sa, now)
		if cur, exists := existingByName[fsName]; exists {
			if apiequality.Semantic.DeepEqual(cur.Spec, desired.Spec) {
				active[st.key()] = apfQuarantineActor{namespace: st.namespace, sa: st.sa}
				continue
			}
			if !gate.acquire(ctx, log, "flowschema/"+fsName) {
				break
			}
			updated := cur.DeepCopy()
			updated.Spec = desired.Spec
			if updated.Annotations == nil {
				updated.Annotations = map[string]string{}
			}
			updated.Annotations[apfQuarantineUntilAnno] = desired.Annotations[apfQuarantineUntilAnno]
			updated.Annotations[apfQuarantineSAAnno] = st.key()
			if updated.Labels == nil {
				updated.Labels = map[string]string{}
			}
			updated.Labels[apfQuarantineManagedLabel] = apfQuarantineManagedLabelVal

			executed, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:       c.CS,
				Obj:      updated,
				Action:   "patch-apf-quarantine-flowschema",
				Now:      now,
				FluxKind: "flowschema",
				FluxKey:  "flowschema/" + fsName,
			}, func(pctx context.Context) error {
				_, uerr := c.CS.FlowcontrolV1().FlowSchemas().Update(pctx, updated, metav1.UpdateOptions{})
				return uerr
			})
			gate.recordWriteResult(executed, err)
			if err != nil {
				c.logQuarantineWriteErr(log, "update flowschema", fsName, err)
				continue
			}
			if executed {
				applied++
				active[st.key()] = apfQuarantineActor{namespace: st.namespace, sa: st.sa}
				log.Info("ACTION: updated quarantine FlowSchema", "name", fsName, "sa", st.key())
			}
			continue
		}

		if !gate.acquire(ctx, log, "flowschema/"+fsName) {
			break
		}
		executed, err := heal.CreateObject(ctx, heal.MutationOpts{
			CS:     c.CS,
			Obj:    desired,
			Action: "create-apf-quarantine-flowschema",
			Now:    now,
		}, func(cctx context.Context) error {
			_, cerr := c.CS.FlowcontrolV1().FlowSchemas().Create(cctx, desired, metav1.CreateOptions{})
			return cerr
		})
		gate.recordWriteResult(executed, err)
		if err != nil {
			c.logQuarantineWriteErr(log, "create flowschema", fsName, err)
			continue
		}
		if executed {
			applied++
			active[st.key()] = apfQuarantineActor{namespace: st.namespace, sa: st.sa}
			log.Info("ACTION: quarantined ServiceAccount via APF FlowSchema",
				"flowschema", fsName, "sa", st.key(), "ttl", apfQuarantineTTL)
		}
	}

	return active
}

func (c *apfQuarantineBreakerCheck) listQuarantineFlowSchemas(ctx context.Context) ([]flowcontrolv1.FlowSchema, error) {
	items, err := kube.ListAll(ctx, metav1.ListOptions{
		Limit: probefw.HealthListPageSize,
	}, func(lctx context.Context, opts metav1.ListOptions) ([]flowcontrolv1.FlowSchema, string, error) {
		page, lerr := c.CS.FlowcontrolV1().FlowSchemas().List(lctx, opts)
		if lerr != nil {
			return nil, "", lerr
		}
		return page.Items, page.Continue, nil
	})
	if err != nil {
		return nil, err
	}
	var out []flowcontrolv1.FlowSchema
	for i := range items {
		fs := items[i]
		if strings.HasPrefix(fs.Name, apfQuarantineFSPrefix) ||
			fs.Labels[apfQuarantineManagedLabel] == apfQuarantineManagedLabelVal {
			out = append(out, fs)
		}
	}
	return out, nil
}

func parseQuarantineFlowSchemaSA(fs *flowcontrolv1.FlowSchema) (ns, sa string, ok bool) {
	if raw := fs.Annotations[apfQuarantineSAAnno]; raw != "" {
		if pns, psa, cut := strings.Cut(raw, "/"); cut && pns != "" && psa != "" {
			return pns, psa, true
		}
	}
	for _, r := range fs.Spec.Rules {
		for _, sub := range r.Subjects {
			if sub.Kind == flowcontrolv1.SubjectKindServiceAccount && sub.ServiceAccount != nil {
				if sub.ServiceAccount.Namespace != "" && sub.ServiceAccount.Name != "" {
					return sub.ServiceAccount.Namespace, sub.ServiceAccount.Name, true
				}
			}
		}
	}
	return "", "", false
}

func isQuarantineExpired(fs *flowcontrolv1.FlowSchema, now time.Time) bool {
	raw := strings.TrimSpace(fs.Annotations[apfQuarantineUntilAnno])
	if raw == "" {
		return false
	}
	until, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return false
	}
	return !now.Before(until)
}

func (c *apfQuarantineBreakerCheck) deleteQuarantineFlowSchema(
	ctx context.Context,
	log logr.Logger,
	fs *flowcontrolv1.FlowSchema,
	why string,
	now time.Time,
) bool {
	executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
		CS:     c.CS,
		Obj:    fs,
		Action: "delete-apf-quarantine-flowschema",
		Now:    now,
	}, func(dctx context.Context) error {
		return c.CS.FlowcontrolV1().FlowSchemas().Delete(dctx, fs.Name, kube.UIDDeleteOptions(fs.UID, metav1.DeletePropagationBackground))
	})
	if err != nil {
		if !apierrors.IsNotFound(err) {
			c.logQuarantineWriteErr(log, "delete flowschema", fs.Name, err)
			return false
		}
		return true
	}
	if executed {
		log.Info("DELETE: removed quarantine FlowSchema", "name", fs.Name, "reason", why)
	}
	return executed
}

func (c *apfQuarantineBreakerCheck) ensureQuarantinePLC(
	ctx context.Context,
	log logr.Logger,
	gate *apfQuarantineGate,
	now time.Time,
) bool {
	plcs := c.CS.FlowcontrolV1().PriorityLevelConfigurations()
	want := desiredQuarantinePLC()
	existing, err := plcs.Get(ctx, apfQuarantinePLCName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		if !gate.acquire(ctx, log, "prioritylevelconfiguration/"+apfQuarantinePLCName) {
			return false
		}
		executed, cerr := heal.CreateObject(ctx, heal.MutationOpts{
			CS:     c.CS,
			Obj:    want,
			Action: "create-apf-quarantine-plc",
			Now:    now,
		}, func(cctx context.Context) error {
			_, e := plcs.Create(cctx, want, metav1.CreateOptions{})
			return e
		})
		gate.recordWriteResult(executed, cerr)
		if cerr != nil {
			c.logQuarantineWriteErr(log, "create prioritylevelconfiguration", apfQuarantinePLCName, cerr)
			return false
		}
		if executed {
			log.Info("ACTION: created APF quarantine PriorityLevelConfiguration", "name", apfQuarantinePLCName)
		}
		return executed
	case apierrors.IsForbidden(err):
		log.Info("WARN: apf quarantine PLC read forbidden (RBAC)", "error", err)
		return false
	case err != nil:
		metrics.IncError(c.Name)
		log.Info("WARN: get PriorityLevelConfiguration failed", "name", apfQuarantinePLCName, "error", err)
		return false
	}

	if apiequality.Semantic.DeepEqual(existing.Spec, want.Spec) {
		return true
	}
	if !gate.acquire(ctx, log, "prioritylevelconfiguration/"+apfQuarantinePLCName) {
		return false
	}
	updated := existing.DeepCopy()
	updated.Spec = want.Spec
	executed, uerr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:       c.CS,
		Obj:      updated,
		Action:   "patch-apf-quarantine-plc",
		Now:      now,
		FluxKind: "prioritylevelconfiguration",
		FluxKey:  "prioritylevelconfiguration/" + apfQuarantinePLCName,
	}, func(pctx context.Context) error {
		_, e := plcs.Update(pctx, updated, metav1.UpdateOptions{})
		return e
	})
	gate.recordWriteResult(executed, uerr)
	if uerr != nil {
		c.logQuarantineWriteErr(log, "update prioritylevelconfiguration", apfQuarantinePLCName, uerr)
		return false
	}
	if executed {
		log.Info("ACTION: updated APF quarantine PriorityLevelConfiguration", "name", apfQuarantinePLCName)
	}
	return executed
}

func (c *apfQuarantineBreakerCheck) logQuarantineWriteErr(log logr.Logger, op, name string, err error) {
	if apierrors.IsForbidden(err) {
		log.Info("WARN: apf quarantine "+op+" forbidden (RBAC)", "name", name, "error", err)
		return
	}
	metrics.IncError(c.Name)
	log.Error(err, "apf quarantine "+op+" failed", "name", name)
}

func desiredQuarantinePLC() *flowcontrolv1.PriorityLevelConfiguration {
	return &flowcontrolv1.PriorityLevelConfiguration{
		ObjectMeta: metav1.ObjectMeta{
			Name: apfQuarantinePLCName,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "node-automation-controller",
				apfQuarantineManagedLabel:      apfQuarantineManagedLabelVal,
			},
		},
		Spec: flowcontrolv1.PriorityLevelConfigurationSpec{
			Type: flowcontrolv1.PriorityLevelEnablementLimited,
			Limited: &flowcontrolv1.LimitedPriorityLevelConfiguration{
				NominalConcurrencyShares: ptr.To(apfQuarantinePLCShares),
				LendablePercent:          ptr.To(int32(0)),
				LimitResponse: flowcontrolv1.LimitResponse{
					Type: flowcontrolv1.LimitResponseTypeQueue,
					Queuing: &flowcontrolv1.QueuingConfiguration{
						Queues:           8,
						HandSize:         2,
						QueueLengthLimit: 10,
					},
				},
			},
		},
	}
}

func quarantineFlowSchemaName(ns, sa string) string {
	sum := sha256.Sum256([]byte(ns + "/" + sa))
	return apfQuarantineFSPrefix + hex.EncodeToString(sum[:6])
}

func desiredQuarantineFlowSchema(ns, sa string, now time.Time) *flowcontrolv1.FlowSchema {
	return &flowcontrolv1.FlowSchema{
		ObjectMeta: metav1.ObjectMeta{
			Name: quarantineFlowSchemaName(ns, sa),
			Annotations: map[string]string{
				apfQuarantineUntilAnno: now.Add(apfQuarantineTTL).UTC().Format(time.RFC3339),
				apfQuarantineSAAnno:    ns + "/" + sa,
			},
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "node-automation-controller",
				apfQuarantineManagedLabel:      apfQuarantineManagedLabelVal,
			},
		},
		Spec: flowcontrolv1.FlowSchemaSpec{
			MatchingPrecedence: apfQuarantinePrecedence,
			PriorityLevelConfiguration: flowcontrolv1.PriorityLevelConfigurationReference{
				Name: apfQuarantinePLCName,
			},
			DistinguisherMethod: &flowcontrolv1.FlowDistinguisherMethod{
				Type: flowcontrolv1.FlowDistinguisherMethodByUserType,
			},
			Rules: []flowcontrolv1.PolicyRulesWithSubjects{{
				Subjects: []flowcontrolv1.Subject{{
					Kind: flowcontrolv1.SubjectKindServiceAccount,
					ServiceAccount: &flowcontrolv1.ServiceAccountSubject{
						Namespace: ns,
						Name:      sa,
					},
				}},
				ResourceRules: []flowcontrolv1.ResourcePolicyRule{
					{
						APIGroups:  []string{"*"},
						Resources:  []string{"*"},
						Verbs:      []string{"*"},
						Namespaces: []string{"*"},
					},
					{
						APIGroups:    []string{"*"},
						Resources:    []string{"*"},
						Verbs:        []string{"*"},
						ClusterScope: true,
					},
				},
				NonResourceRules: []flowcontrolv1.NonResourcePolicyRule{{
					NonResourceURLs: []string{"*"},
					Verbs:           []string{"*"},
				}},
			}},
		},
	}
}

type apfQuarantineGate struct {
	check   *apfQuarantineBreakerCheck
	now     time.Time
	checked bool
	granted bool
	spent   bool
}

func (g *apfQuarantineGate) acquire(ctx context.Context, log logr.Logger, target string) bool {
	if g.checked {
		return g.granted
	}
	g.checked = true
	proceed, unverifiable := g.check.HealAllowed(ctx, log, nil,
		probefw.SelfHealKey(CheckNameAPFQuarantineBreaker, target), 0, g.now)
	if unverifiable {
		metrics.IncError(g.check.Name)
		return false
	}
	g.granted = proceed
	return g.granted
}

func (g *apfQuarantineGate) recordWriteResult(executed bool, err error) {
	if executed || (err != nil && !apierrors.IsForbidden(err) && !apierrors.IsAlreadyExists(err) &&
		!apierrors.IsConflict(err) && !apierrors.IsNotFound(err)) {
		g.spent = true
	}
}

func (g *apfQuarantineGate) finish() {
	if g.granted && !g.spent {
		heal.RefundGrant(g.now)
	}
}
