// apf_selfheal_shield.go — the apf-selfheal-shield check: keeps the
// APF (API Priority and Fairness) shield for the self-healing control
// plane converged. During an apiserver overload event the self-heal
// traffic — node-host-agent latch reports, this controller's
// cordon/drain/evict sweeps, CoreDNS reloads — is exactly the traffic
// that must keep flowing, yet the stock FlowSchemas park
// kube-system ServiceAccounts under workload-* priority levels whose
// queues saturate first. This check ensures two cluster-scoped
// objects exist with the pinned spec:
//
//   - PriorityLevelConfiguration/selfheal-critical — a Limited level
//     with nominalConcurrencyShares 40 and lendablePercent 50: it
//     lends half its share to the cluster when idle and reclaims it
//     the instant an API storm hits.
//   - FlowSchema/selfheal-controllers — matchingPrecedence 550 (ahead
//     of every workload-* schema at 1000..9000 and behind the
//     cilium-apf shield at 500 — matching node-ops-apf.yaml) matching
//     the node-automation-controller, node-host-agent and coredns
//     ServiceAccounts plus NODE_AUTOMATION_APF_SHIELD_EXTRA_SAS.
//
// Drift is repaired in place (spec replace on the fetched object) and
// every write passes heal.FluxPatchGate — a Git source pinning these
// objects would otherwise ping-pong the check every sweep. A missing
// RBAC grant (403) is a WARN that PASSES with degraded=0: a cluster
// that does not grant APF read/write RBAC simply has no shield, and
// holding degraded=1 for it is a permanent false alarm — the shield
// is optional protection, not a workload, and must not page anyone.
package apiserver

import (
	"context"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	flowcontrolv1 "k8s.io/api/flowcontrol/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameAPFSelfHealShield is the kuberhealthy_check label and
	// the check's registry Name.
	CheckNameAPFSelfHealShield = "apf-selfheal-shield"

	// apfShieldPLCName / apfShieldFlowSchemaName are the pinned object
	// names — ops contract, referenced by kubectl runbooks.
	apfShieldPLCName        = "selfheal-critical"
	apfShieldFlowSchemaName = "selfheal-controllers"

	// apfShieldMatchingPrecedence sits ahead of every stock
	// workload-* FlowSchema (1000..9000) so the self-heal SAs win the
	// priority contest during an API storm. 550 — NOT 500 — is the
	// node-ops-apf.yaml value: 500 belongs to cilium-apf and stealing
	// it would fight that shield's own FlowSchema every sweep.
	apfShieldMatchingPrecedence int32 = 550

	// apfShieldControllerSA is the controller's own ServiceAccount
	// name; its namespace comes from the shield namespace knob.
	apfShieldControllerSA = "node-automation-controller"
)

// apfShieldConfig is the check's env-resolved knob set — read ONCE
// at construction (the New func runs inside Setup, never inside a
// sweep).
type apfShieldConfig struct {
	// enforce gates the create/update writes; false leaves the check
	// report-only (degraded gauge + FAIL still fire on drift).
	enforce bool
	// namespace is the namespace of the node-automation-controller
	// ServiceAccount subject (NODE_AUTOMATION_APF_SHIELD_NAMESPACE,
	// default "node-ops").
	namespace string
	// extraSAs are additional "namespace/name" ServiceAccount
	// subjects appended to the FlowSchema rule.
	extraSAs []apfShieldSA
}

// apfShieldSA is one ServiceAccount subject (namespace + name).
type apfShieldSA struct {
	namespace, name string
}

// apfSelfHealShieldCheck ensures the APF shield objects exist and
// match the pinned spec.
type apfSelfHealShieldCheck struct {
	*probefw.Deps
	cfg apfShieldConfig
}

// NewAPFSelfHealShieldCheck builds the apf-selfheal-shield check.
func NewAPFSelfHealShieldCheck(d *probefw.Deps) probefw.Check {
	c := &apfSelfHealShieldCheck{Deps: d, cfg: apfShieldConfigFromEnv()}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameAPFSelfHealShield,
		WhyPrefix: "apf shield degraded: ",
		JoinSep:   "; ",
		Run:       c.run,
	})
}

// apfShieldConfigFromEnv resolves the NODE_AUTOMATION_APF_SHIELD_*
// knobs. Malformed EXTRA_SAS entries warn and are skipped — a typo
// must not take the shield down.
func apfShieldConfigFromEnv() apfShieldConfig {
	cfg := apfShieldConfig{
		enforce:   envx.Gate("NODE_AUTOMATION_APF_SHIELD_ENFORCE", true),
		namespace: envx.Getenv("NODE_AUTOMATION_APF_SHIELD_NAMESPACE", "node-ops"),
	}
	for _, entry := range envx.List("NODE_AUTOMATION_APF_SHIELD_EXTRA_SAS") {
		ns, name, ok := strings.Cut(entry, "/")
		if !ok || ns == "" || name == "" {
			envx.Warnf("NODE_AUTOMATION_APF_SHIELD_EXTRA_SAS entry is not namespace/name — skipped",
				"value", entry)
			continue
		}
		cfg.extraSAs = append(cfg.extraSAs, apfShieldSA{namespace: ns, name: name})
	}
	return cfg
}

var (
	// node_automation_apf_shield_degraded — 1 while the
	// selfheal-critical PLC or selfheal-controllers FlowSchema is
	// missing or spec-drifted; 0 when both match the pinned spec OR
	// RBAC denies access (an ungrantable optional shield is not an
	// incident — holding 1 would page forever).
	apfShieldDegraded = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_apf_shield_degraded",
		Help: "1 while the apf-selfheal-shield PriorityLevelConfiguration/FlowSchema is missing or drifted; RBAC 403 is not degraded — apf-selfheal-shield.",
	})
)

func init() {
	ctrlmetrics.Registry.MustRegister(apfShieldDegraded)
}

// apfShieldPLCDesired is the pinned PriorityLevelConfiguration spec:
// Limited, 40 nominal shares, 50% lendable — idle capacity flows to
// the cluster, reclaimed instantly under API pressure.
func (c apfShieldConfig) plcDesired() *flowcontrolv1.PriorityLevelConfiguration {
	return &flowcontrolv1.PriorityLevelConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: apfShieldPLCName},
		Spec: flowcontrolv1.PriorityLevelConfigurationSpec{
			Type: flowcontrolv1.PriorityLevelEnablementLimited,
			Limited: &flowcontrolv1.LimitedPriorityLevelConfiguration{
				NominalConcurrencyShares: ptr.To(int32(40)),
				LendablePercent:          ptr.To(int32(50)),
				LimitResponse: flowcontrolv1.LimitResponse{
					Type: flowcontrolv1.LimitResponseTypeQueue,
					Queuing: &flowcontrolv1.QueuingConfiguration{
						Queues:           64,
						HandSize:         6,
						QueueLengthLimit: 50,
					},
				},
			},
		},
	}
}

// apfShieldFlowSchemaDesired is the pinned FlowSchema spec: precedence
// 550 ahead of workload-*, ByUser distinguisher so each shielded SA
// gets its own flow, and resource rules covering both namespaced
// (all namespaces) and cluster-scoped requests — self-heal touches
// nodes, leases and cluster-scoped config alike.
func (c apfShieldConfig) flowSchemaDesired() *flowcontrolv1.FlowSchema {
	subjects := []flowcontrolv1.Subject{
		apfShieldSubject(c.namespace, "node-ops-operator"),
		apfShieldSubject(c.namespace, apfShieldControllerSA),
		apfShieldSubject(c.namespace, "node-host-agent"),
		apfShieldSubject("kube-system", "node-host-agent"),
		apfShieldSubject("kube-system", "coredns"),
	}
	for _, sa := range c.extraSAs {
		subjects = append(subjects, apfShieldSubject(sa.namespace, sa.name))
	}
	return &flowcontrolv1.FlowSchema{
		ObjectMeta: metav1.ObjectMeta{Name: apfShieldFlowSchemaName},
		Spec: flowcontrolv1.FlowSchemaSpec{
			MatchingPrecedence: apfShieldMatchingPrecedence,
			PriorityLevelConfiguration: flowcontrolv1.PriorityLevelConfigurationReference{
				Name: apfShieldPLCName,
			},
			DistinguisherMethod: &flowcontrolv1.FlowDistinguisherMethod{
				Type: flowcontrolv1.FlowDistinguisherMethodByUserType,
			},
			Rules: []flowcontrolv1.PolicyRulesWithSubjects{{
				Subjects: subjects,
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
			}},
		},
	}
}

// apfShieldSubject builds one ServiceAccount FlowSchema subject.
func apfShieldSubject(namespace, name string) flowcontrolv1.Subject {
	return flowcontrolv1.Subject{
		Kind: flowcontrolv1.SubjectKindServiceAccount,
		ServiceAccount: &flowcontrolv1.ServiceAccountSubject{
			Namespace: namespace,
			Name:      name,
		},
	}
}

// Run reconciles both shield objects and reports convergence as
// OBSERVED at read time: an object that was missing or drifted this
// sweep counts degraded even when the heal write landed — the next
// sweep's clean read is what flips the gauge back to 0. Read/write
// errors degrade to the gauge + FAIL reason rather than Infra: the
// shield is protection, not a workload, and a briefly-unreachable
// apiserver must not take the whole sweep down with it. RBAC-403 is
// the exception — it WARNs and PASSES with degraded=0, because a
// cluster that never granted the permission is not a regression.
func (p *apfSelfHealShieldCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	log := sc.Log
	now := sc.Now
	degraded := false
	gate := &apfSweepGate{check: p, now: now}
	defer gate.finish(ctx)

	plc := p.cfg.plcDesired()
	if why, forbidden := p.reconcilePLC(ctx, log, now, gate, plc); why != "" && !forbidden {
		// RBAC-403 is deliberately NOT degraded: an ungrantable
		// optional shield is a WARN, not a cluster incident.
		degraded = true
		sc.Report.Find("prioritylevelconfiguration/" + apfShieldPLCName + ": " + why)
	}
	fs := p.cfg.flowSchemaDesired()
	if why, forbidden := p.reconcileFlowSchema(ctx, log, now, gate, fs); why != "" && !forbidden {
		degraded = true
		sc.Report.Find("flowschema/" + apfShieldFlowSchemaName + ": " + why)
	}

	if degraded {
		apfShieldDegraded.Set(1)
	} else {
		apfShieldDegraded.Set(0)
	}
	return sc.Finish()
}

// reconcilePLC ensures selfheal-critical exists with the pinned
// spec. Returns ("", false) when converged; forbidden=true marks RBAC 403
// where the check only warns — Run leaves degraded at 0 for it.
func (p *apfSelfHealShieldCheck) reconcilePLC(ctx context.Context,
	log logr.Logger, now time.Time, gate *apfSweepGate,
	want *flowcontrolv1.PriorityLevelConfiguration) (string, bool) {

	ctx = heal.WithModuleIfUnset(ctx, CheckNameAPFSelfHealShield)
	plcs := p.CS.FlowcontrolV1().PriorityLevelConfigurations()
	existing, err := plcs.Get(ctx, apfShieldPLCName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		if !p.cfg.enforce {
			return "missing (enforce off)", false
		}
		if reason := gate.acquire(ctx, log, "prioritylevelconfiguration/"+apfShieldPLCName); reason != "" {
			return "missing (" + reason + ")", false
		}
		executed, err := heal.CreateObject(ctx, heal.MutationOpts{
			CS:     p.CS,
			Obj:    want,
			Action: "create-apf-plc",
			Now:    now,
			Policy: p.Policy,
		}, func(cctx context.Context) error {
			_, cerr := plcs.Create(cctx, want, metav1.CreateOptions{})
			return cerr
		})
		if err == nil && !executed {
			return "missing (dry-run)", false
		}
		gate.recordWriteResult(err)
		if err != nil {
			return p.writeFailure(log, "create prioritylevelconfiguration", err)
		}
		log.Info("ACTION: created PriorityLevelConfiguration",
			"name", apfShieldPLCName)
		return "was missing — created", false
	case apierrors.IsForbidden(err):
		log.Info("WARN: apf shield read forbidden — grant RBAC for prioritylevelconfigurations",
			"error", err)
		return "read forbidden (RBAC)", true
	case err != nil:
		return "get failed: " + err.Error(), false
	}
	if apiequality.Semantic.DeepEqual(existing.Spec, want.Spec) {
		return "", false
	}
	if !p.cfg.enforce {
		return "spec drifted (enforce off)", false
	}
	if heal.ResolvePolicy(ctx, p.Policy).CheckDryRunAt(ctx, p.CS, existing, "update-apf-plc", now) {
		return "spec drifted (dry-run)", false
	}
	if !p.FluxPatchGate(ctx, "prioritylevelconfiguration", existing,
		"prioritylevelconfiguration/"+apfShieldPLCName, now) {
		return "spec drifted — Flux owns the object (heal-revert loop)", false
	}
	if reason := gate.acquire(ctx, log, "prioritylevelconfiguration/"+apfShieldPLCName); reason != "" {
		return "spec drifted (" + reason + ")", false
	}
	existing.Spec = want.Spec
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     p.CS,
		Obj:    existing,
		Action: "update-apf-plc",
		Now:    now,
		Policy: p.Policy,
	}, func(pctx context.Context) error {
		_, uerr := plcs.Update(pctx, existing, metav1.UpdateOptions{})
		return uerr
	})
	if err == nil && !executed {
		return "spec drifted (dry-run)", false
	}
	gate.recordWriteResult(err)
	if err != nil {
		return p.writeFailure(log, "update prioritylevelconfiguration", err)
	}
	log.Info("ACTION: repaired PriorityLevelConfiguration spec drift",
		"name", apfShieldPLCName)
	return "spec drifted — repaired", false
}

// reconcileFlowSchema ensures selfheal-controllers exists with the
// pinned spec — same converge contract as reconcilePLC.
func (p *apfSelfHealShieldCheck) reconcileFlowSchema(ctx context.Context,
	log logr.Logger, now time.Time, gate *apfSweepGate,
	want *flowcontrolv1.FlowSchema) (string, bool) {

	ctx = heal.WithModuleIfUnset(ctx, CheckNameAPFSelfHealShield)
	fss := p.CS.FlowcontrolV1().FlowSchemas()
	existing, err := fss.Get(ctx, apfShieldFlowSchemaName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		if !p.cfg.enforce {
			return "missing (enforce off)", false
		}
		if reason := gate.acquire(ctx, log, "flowschema/"+apfShieldFlowSchemaName); reason != "" {
			return "missing (" + reason + ")", false
		}
		executed, err := heal.CreateObject(ctx, heal.MutationOpts{
			CS:     p.CS,
			Obj:    want,
			Action: "create-apf-flowschema",
			Now:    now,
			Policy: p.Policy,
		}, func(cctx context.Context) error {
			_, cerr := fss.Create(cctx, want, metav1.CreateOptions{})
			return cerr
		})
		if err == nil && !executed {
			return "missing (dry-run)", false
		}
		gate.recordWriteResult(err)
		if err != nil {
			return p.writeFailure(log, "create flowschema", err)
		}
		log.Info("ACTION: created FlowSchema",
			"name", apfShieldFlowSchemaName)
		return "was missing — created", false
	case apierrors.IsForbidden(err):
		log.Info("WARN: apf shield read forbidden — grant RBAC for flowschemas",
			"error", err)
		return "read forbidden (RBAC)", true
	case err != nil:
		return "get failed: " + err.Error(), false
	}
	if apiequality.Semantic.DeepEqual(existing.Spec, want.Spec) {
		return "", false
	}
	if !p.cfg.enforce {
		return "spec drifted (enforce off)", false
	}
	if heal.ResolvePolicy(ctx, p.Policy).CheckDryRunAt(ctx, p.CS, existing, "update-apf-flowschema", now) {
		return "spec drifted (dry-run)", false
	}
	if !p.FluxPatchGate(ctx, "flowschema", existing,
		"flowschema/"+apfShieldFlowSchemaName, now) {
		return "spec drifted — Flux owns the object (heal-revert loop)", false
	}
	if reason := gate.acquire(ctx, log, "flowschema/"+apfShieldFlowSchemaName); reason != "" {
		return "spec drifted (" + reason + ")", false
	}
	existing.Spec = want.Spec
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     p.CS,
		Obj:    existing,
		Action: "update-apf-flowschema",
		Now:    now,
		Policy: p.Policy,
	}, func(pctx context.Context) error {
		_, uerr := fss.Update(pctx, existing, metav1.UpdateOptions{})
		return uerr
	})
	if err == nil && !executed {
		return "spec drifted (dry-run)", false
	}
	gate.recordWriteResult(err)
	if err != nil {
		return p.writeFailure(log, "update flowschema", err)
	}
	log.Info("ACTION: repaired FlowSchema spec drift",
		"name", apfShieldFlowSchemaName)
	return "spec drifted — repaired", false
}

// apfSweepGate shares a single per-sweep fleet budget grant across both
// reconcilePLC and reconcileFlowSchema, and refunds the grant once at
// sweep end if no write landed and every write error was RBAC-403 or a
// benign API race (AlreadyExists/Conflict/NotFound).
type apfSweepGate struct {
	check        *apfSelfHealShieldCheck
	now          time.Time
	checked      bool
	granted      bool
	spent        bool
	deniedReason string
}

func (g *apfSweepGate) acquire(ctx context.Context, log logr.Logger, target string) string {
	if g.checked {
		return g.deniedReason
	}
	g.checked = true
	proceed, unverifiable := g.check.HealAllowed(ctx, log, heal.GateOpts{Key: probefw.SelfHealKey(CheckNameAPFSelfHealShield, target), Now: g.now})
	switch {
	case unverifiable:
		g.check.IncError(ctx)
		g.deniedReason = "maintenance unverifiable"
	case !proceed:
		g.deniedReason = "maintenance active"
	default:
		g.granted = true
	}
	return g.deniedReason
}

func (g *apfSweepGate) recordWriteResult(err error) {
	if err == nil || !isRefundableAPFWriteErr(err) {
		g.spent = true
	}
}

func (g *apfSweepGate) finish(ctx context.Context) {
	if g.granted && !g.spent {
		g.check.RefundGrant(ctx, g.now)
	}
}

func isRefundableAPFWriteErr(err error) bool {
	return apierrors.IsForbidden(err) ||
		apierrors.IsAlreadyExists(err) ||
		apierrors.IsConflict(err) ||
		apierrors.IsNotFound(err)
}

// writeFailure renders a create/update error as the degraded reason:
// RBAC-403 gets forbidden=true so the cluster neither alerts FAIL nor
// holds the degraded gauge high for an ungranted optional shield.
func (p *apfSelfHealShieldCheck) writeFailure(log logr.Logger,
	op string, err error) (string, bool) {

	if apierrors.IsForbidden(err) {
		log.Info("WARN: apf shield write forbidden — grant RBAC for "+
			"prioritylevelconfigurations/flowschemas "+op, "error", err)
		return "write forbidden (RBAC)", true
	}
	return op + " failed: " + err.Error(), false
}
