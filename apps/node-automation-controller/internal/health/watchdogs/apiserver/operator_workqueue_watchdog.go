// operator_workqueue_watchdog.go — the operator-workqueue-watchdog
// check (operator-workqueue-watchdog): the lease-holding zombie detector generalized to
// third-party operators — a controller renewing its leader-election
// Lease while its target CRs sit unreconciled past the stuck
// threshold, auto-healed by a leader-pod delete once the signature
// outlives its persistence window.
package apiserver

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// operatorWorkqueueCheck is the operator-workqueue-watchdog lease-holding zombie detector
// generalized to third-party operators — a controller holding a
// renewing Lease while its target CRs stay unreconciled past the
// stuck threshold, with leader-pod-delete auto-heal.
type operatorWorkqueueCheck struct {
	*probefw.Deps

	//   - opHealed: operator → last leader-pod delete — the in-RAM
	//     half of the 1h heal cooldown (the Lease annotation is the
	//     durable half).
	opHealed state.CooldownSet

	csiZeroProg     map[string]csiZeroProgTrack
	csiObjFirstSeen state.FirstSeenLedger

	fluxProgState   map[string]*fluxProgTrack
	fluxProgEmitted state.GaugeLedger[string]
	fluxProgDryRun  bool
	apiHealthzFn    func(ctx context.Context) error

	// gwClassCtlr caches GatewayClass name → spec.controllerName for
	// ~a minute so the gateway-API ownership filter doesn't LIST the
	// class set once per stuck object (serial sweep — unguarded).
	gwClassCtlr map[string]string
	gwClassAt   time.Time
}

// NewOperatorWorkqueueCheck builds the operator-workqueue-watchdog watchdog — the ledgers
// arm lazily on first use (gwClassCtlr stays lazily populated on
// first resolve).
func NewOperatorWorkqueueCheck(d *probefw.Deps) probefw.Check {
	_, mc := newOperatorWorkqueueCheckWithSpec(d)
	return mc
}

func newOperatorWorkqueueCheckWithSpec(d *probefw.Deps) (*operatorWorkqueueCheck, *probefw.ManagedCheck) {
	c := &operatorWorkqueueCheck{
		Deps:           d,
		fluxProgDryRun: envx.Gate("OPERATOR_WATCHDOG_FLUX_PROGRESSING_DRY_RUN", false),
	}
	mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameOperatorWorkqueue,
		Gauge:         operatorWorkqueueFrozenGauge,
		Delete:        opFrozenFlipZero,
		EventCooldown: csiEventCooldown,
		WhyPrefix:     "operator lease renews but target CRs unreconciled: ",
		JoinSep:       ", ",
		Run:           c.run,
	})
	return c, mc
}

// operator-workqueue-watchdog — operator-workqueue-watchdog knobs. The signature-side
// knobs (stuck windows, reason labels) live with the table in
// operator_watchdog_targets.go; the heal cooldown lives with the
// heal path in operator_leader_heal.go.
const (
	// CheckNameOperatorWorkqueue is the check's kuberhealthy_check
	// label value — operator-workqueue-watchdog; like the KCM watchdog it is not a ported
	// HealthCheck but reports under its own check name so the
	// generic FAIL alerting path covers it.
	CheckNameOperatorWorkqueue = "operator-workqueue-watchdog"
	// operatorLeaseMaxAge bounds "still renewing": operator
	// leader-election renews every ~2s inside a ~15s duration, so a
	// renewTime older than 2m means the holder is GONE — a dead
	// operator, not a frozen one (pod-status checks cover that
	// failure class).
	operatorLeaseMaxAge = 2 * time.Minute
)

var (
	// operator-workqueue-watchdog — the stuck-operator signal: 1 while the operator renews
	// its Lease but its CRs stay unreconciled past the stuck
	// threshold. operator/reason identify the stall.
	operatorWorkqueueFrozenGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_operator_workqueue_frozen",
		Help: "1 while the operator renews its Lease but its CRs stay unreconciled past the stuck threshold.",
	}, []string{"operator", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		operatorWorkqueueFrozenGauge)
}

// checkOperatorWorkqueues detects a lease-holding zombie operator:
// the leader still renews its coordination.k8s.io Lease while its
// target CRs sit unreconciled — the C6 gray-failure shape, but for
// the third-party operators whose stuck queues the flux/gitops stack
// depends on. Quiet on miss in the same cases as the KCM watchdog:
// no Lease or a stale renewTime means the holder is gone (a dead
// operator is a different failure pod-status checks already cover).
//
// Dual mechanism per stuck operator:
//
//	a) AUTO-HEAL — past the stuck window and outside maintenance,
//	   healOperatorLeader resolves the holderIdentity to the leader
//	   pod and deletes it (1h cooldown, persisted on the Lease),
//	   forcing re-election onto a fresh replica.
//	b) ALERTING — operatorWorkqueueFrozenGauge{operator,reason}=1 stays
//	   set while the CRs remain unreconciled, so a PrometheusRule
//	   fires if healing did not unstick the queue.
func (p *operatorWorkqueueCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	log := sc.Log
	// The CR scans and the maintenance mutex both need dyn — a
	// missing client is a wiring bug, not "no signal".
	if r := p.RequireDyn("operator workqueue check"); r != nil {
		return *r
	}
	now := sc.Now
	ctx = withGatewaySweepIndex(ctx)
	// opHealed keys on operator pod controllers that can be
	// recreated under fresh names — prune expired stamps each sweep.
	p.opHealed.PruneExpired(now, operatorHealCooldown)

	rep := &sc.Report
	firstSeen := sc.Check.FirstSeen()
	emitted := sc.Check.Emitted()
	for _, op := range operatorTargets {
		// Leader-election precondition — infra failures carry the
		// held tuples forward, "no leader to judge" resets the
		// operator's in-RAM first-seen.
		lease, carry, reset := p.operatorLiveness(ctx, op, rep)
		switch {
		case carry:
			// Never evaluated — carry the held tuples forward.
			p.carryFrozen(rep, emitted, op.name)
			continue
		case reset:
			p.resetOperator(firstSeen, op.name)
			continue
		}

		scan := p.scanOperatorResources(ctx, log, op, now, rep, firstSeen)
		if scan.evalFailed {
			// An incomplete scan must not prune first-seen nor
			// clear held series or persisted stamps — carry this
			// operator's held tuples forward so the sweep-end
			// prune keeps them (they were never re-evaluated, not
			// proven resolved).
			p.carryFrozen(rep, emitted, op.name)
			continue
		}

		p.settleOperatorWindows(ctx, log, op, &scan, rep, firstSeen)

		if len(scan.reasonsFrozen) > 0 && !op.observeOnly {
			reasons := make([]string, 0, len(scan.reasonsFrozen))
			for r := range scan.reasonsFrozen {
				reasons = append(reasons, r)
			}
			slices.Sort(reasons)
			p.healOperatorLeader(ctx, log, op, lease, reasons, now)
		}
	}

	p.scanCSISidecarLeases(ctx, sc, now)

	var fluxProgRep probefw.SweepReport
	liveFluxObjs := p.scanFluxProgressingStuck(ctx, sc, &fluxProgRep)
	fluxProgRep.Close(&p.fluxProgEmitted, fluxProgPruneAction(liveFluxObjs))

	// Sweep-end gauge hygiene: every "operator/reason" tuple held at
	// 1 last sweep that no operator re-emitted this sweep flips back
	// to 0 — this covers both resolved signatures and the
	// resetOperator paths (absent/stale Lease, dead pod), while
	// evalFailed operators carried theirs forward above.
	return rep.Result(emitted, opFrozenFlipZero,
		"operator lease renews but target CRs unreconciled: ", ", ")
}

// operatorLease fetches the operator's leader-election Lease,
// trying each candidate name in op.leaseNames order — upstream
// ships more than one election id across versions, so a single
// hardcoded name would silently disable the watch on the others.
// Returns (nil, nil) when every candidate is absent; a non-NotFound
// error on any candidate is returned (errors are per-request, not
// per-name — RBAC/network failures hit all names equally).
func (p *operatorWorkqueueCheck) operatorLease(ctx context.Context, op operatorTarget) (*coordinationv1.Lease, error) {
	// Name order is preserved: the first candidate present in the
	// indexed lease census wins.
	for _, name := range op.leaseNames {
		l, err := p.Lease(ctx, op.leaseNS, name)
		if err != nil {
			return nil, fmt.Errorf("list leases for %s: %w", op.name, err)
		}
		if l != nil {
			return l, nil
		}
	}
	return nil, nil
}

// operatorPodRunning is the leaseOptional liveness fallback: at
// least one pod in the operator's pod namespace matching podSelector
// is Running — a live pod whose CRs sit unreconciled is the same
// zombie signature a renewing-lease zombie leader presents.
func (p *operatorWorkqueueCheck) operatorPodRunning(ctx context.Context, op operatorTarget) (bool, error) {
	pods, err := p.PodsMatching(ctx, targetPodNS(op), op.podSelector)
	if err != nil {
		return false, err
	}
	for i := range pods {
		if pods[i].Status.Phase == corev1.PodRunning &&
			pods[i].DeletionTimestamp == nil {
			return true, nil
		}
	}
	return false, nil
}

// opFrozenFlipZero is the emitted-ledger's prune action: an
// "operator/reason" series that stopped being emitted flips to 0
// rather than disappearing — the resolved edge stays visible.
func opFrozenFlipZero(labelValues ...string) bool {
	operatorWorkqueueFrozenGauge.WithLabelValues(labelValues...).Set(0)
	return true
}

// carryFrozen re-registers one operator's held frozen tuples on the
// sweep report so the sweep-end prune keeps them — the skip paths
// where the operator's signatures were never evaluated (lease read
// error, pod list error, incomplete CR scan) must not read as
// "resolved" and flap the series to 0.
func (p *operatorWorkqueueCheck) carryFrozen(rep *probefw.SweepReport, emitted *state.GaugeLedger[string], name string) {
	for k, lv := range emitted.Last() {
		if strings.HasPrefix(k, name+"/") {
			rep.Carry(k, lv)
		}
	}
}

// resetOperator clears one operator's in-RAM first-seen tracking —
// called when the frozen-but-leader diagnosis cannot apply
// (absent/stale Lease, dead pod) so a signature that flaps around a
// precondition edge re-arms from scratch. RAM-only by design: the
// persisted annotation on objects not evaluated this sweep
// deliberately lingers — a missing Lease disproves the leader
// diagnosis, not the CR's stuck signature, so the durable window
// resumes when evaluation restarts. The operator's held frozen
// series flip at the sweep-end prune — nothing re-emitted them.
func (p *operatorWorkqueueCheck) resetOperator(firstSeen *state.FirstSeenLedger, name string) {
	firstSeen.Prune(func(k string) bool {
		return !strings.HasPrefix(k, name+"/")
	})
}

// opCRPatch closes over the stuck CR the persisted first-seen stamp
// rides — the durable half of the stuck window lives on the object
// itself, delivered as a merge patch on its own GVR. A landed patch
// is mirrored into the LISTED copy: resource rows that share a GVR
// (BUG-C5) stamp the same key under sibling predicates, and a stale
// local read would make the second stamp re-issue from pre-patch
// state (a wasted write per sweep — the values are identical, so
// correctness doesn't depend on the mirror, only the write count).
func (p *operatorWorkqueueCheck) opCRPatch(gvr schema.GroupVersionResource,
	o *unstructured.Unstructured) func(context.Context, []byte) error {

	return func(ctx context.Context, data []byte) error {
		ctx = heal.WithModuleIfUnset(ctx, CheckNameOperatorWorkqueue)
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     p.CS,
			Obj:    o,
			Action: "stamp-operator-workqueue",
			Now:    p.Now(),
			Policy: p.Policy,
		}, func(pctx context.Context) error {
			_, perr := p.Dyn.Resource(gvr).Namespace(o.GetNamespace()).
				Patch(pctx, o.GetName(), types.MergePatchType, data,
					metav1.PatchOptions{})
			return perr
		})
		if err != nil {
			return err
		}
		if executed {
			probefw.MergeAnnoPatchLocally(ctx, o, data)
		}
		return nil
	}
}
