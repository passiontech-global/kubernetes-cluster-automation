// kyverno_updaterequest_guard.go — the kyverno-updaterequest-guard check (Wave 8):
// monitors Kyverno UpdateRequest CRs (kyverno.io/v2 with fallback to
// kyverno.io/v1beta1). A wedged kyverno-background-controller leaves
// UpdateRequests stuck Pending or Failed, silently halting generate/mutate
// policy propagation and bloating etcd with stale CRs.
//
// CRD-aware: IsCRDAbsent -> clean Pass with ledger reconciled; 403 Forbidden ->
// CarryLedger. Flags Pending/Failed UpdateRequests older than 15m via
// node_automation_kyverno_updaterequests_stuck{namespace,state} and a
// cooldown-deduped Warning Event (KyvernoUpdateRequestStuck).
//
// Remediation is default-on (NODE_AUTOMATION_KYVERNO_UR_HEAL_ENABLED, default true; opt-out with "false"):
//   - GCs Failed/Completed UpdateRequests older than 2h (UID-delete, cap 50/sweep);
//   - Bounces 1 kyverno-background-controller pod via heal.DeletePod when
//     Pending backlog remains stalled >=30m (HealAllowed + 1h cooldown +
//     TargetBreaker).
package security

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameKyvernoUpdateRequestGuard is the registry check name for kyverno-updaterequest-guard.
	CheckNameKyvernoUpdateRequestGuard = "kyverno-updaterequest-guard"

	kyvernoURStuckMinAge    = 15 * time.Minute
	kyvernoURBounceMinAge   = 30 * time.Minute
	kyvernoURGCMinAge       = 2 * time.Hour
	kyvernoURGCMaxPerSweep  = 50
	kyvernoURBounceCooldown = time.Hour
	kyvernoUREventCooldown  = time.Hour
	kyvernoURMaxEventsSweep = 20
	kyvernoUREventReason    = "KyvernoUpdateRequestStuck"

	kyvernoDefaultNamespace = "kyverno"
	kyvernoBGPodPrefix      = "kyverno-background-controller"
)

var (
	gvrKyvernoURV2 = schema.GroupVersionResource{
		Group: "kyverno.io", Version: "v2", Resource: "updaterequests",
	}
	gvrKyvernoURV1Beta1 = schema.GroupVersionResource{
		Group: "kyverno.io", Version: "v1beta1", Resource: "updaterequests",
	}
	kyvernoURGVRs = []schema.GroupVersionResource{gvrKyvernoURV2, gvrKyvernoURV1Beta1}

	kyvernoURStuckGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kyverno_updaterequests_stuck",
		Help: "Count of Kyverno UpdateRequest CRs stuck Pending or Failed past 15m — kyverno-updaterequest-guard.",
	}, []string{"namespace", "state"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(kyvernoURStuckGauge)
}

type kyvernoUpdateRequestGuardCheck struct {
	*probefw.Deps

	healEnabled bool

	firstSeen      state.FirstSeenLedger
	emitted        state.GaugeLedger[string]
	eventCooldown  state.CooldownSet
	bouncedTargets map[string]bool
}

// NewKyvernoUpdateRequestGuard constructs the kyverno-updaterequest-guard check,
// resolving env knobs once at construction.
func NewKyvernoUpdateRequestGuard(d *probefw.Deps) probefw.Check {
	return &kyvernoUpdateRequestGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate("NODE_AUTOMATION_KYVERNO_UR_HEAL_ENABLED", true),
	}
}

type kyvernoStuckBucket struct {
	ns     string
	state  string
	count  int
	maxAge time.Duration
}

type kyvernoURGCCandidate struct {
	ns   string
	name string
	uid  metav1.Object
	age  time.Duration
}

func (p *kyvernoUpdateRequestGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()
	p.eventCooldown.PruneExpired(now, kyvernoUREventCooldown)

	if r := p.RequireDyn("kyverno updaterequest guard"); r != nil {
		return *r
	}

	var rep probefw.SweepReport
	rawURs, gvr, err := p.AllUnstructuredFirst(ctx, kyvernoURGVRs)
	switch {
	case kube.IsCRDAbsent(err):
		p.firstSeen.Prune(func(string) bool { return false })
		return rep.Result(&p.emitted, kyvernoURStuckGauge.DeleteLabelValues,
			"kyverno updaterequests stuck: ", ", ")
	case apierrors.IsForbidden(err):
		log.V(1).Info("kyverno updaterequests list skipped (403)", "error", err)
		rep.CarryLedger(&p.emitted, "updaterequest list forbidden (403)")
		return rep.Result(&p.emitted, kyvernoURStuckGauge.DeleteLabelValues,
			"kyverno updaterequests stuck: ", ", ")
	case err != nil:
		rep.CarryLedger(&p.emitted, "updaterequest list error")
		rep.InfraErr(fmt.Errorf("list kyverno updaterequests: %w", err))
		return rep.Result(&p.emitted, kyvernoURStuckGauge.DeleteLabelValues,
			"kyverno updaterequests stuck: ", ", ")
	}

	buckets := map[string]*kyvernoStuckBucket{}
	seenFallback := map[string]bool{}
	var gcCandidates []kyvernoURGCCandidate
	pendingStalled30m := 0
	eventNS := ""

	for i := range rawURs {
		u := &rawURs[i]
		ns := u.GetNamespace()
		if ns == "" {
			ns = kyvernoDefaultNamespace
		}
		stateVal, _ := k8smeta.NestedString(u.Object, "status", "state")
		age := p.urAge(u, now, seenFallback)

		if p.isGCEligible(u, stateVal, age) {
			gcCandidates = append(gcCandidates, kyvernoURGCCandidate{
				ns:   u.GetNamespace(),
				name: u.GetName(),
				uid:  u,
				age:  age,
			})
		}

		canonicalState := canonicalKyvernoStuckState(stateVal)
		if canonicalState == "" {
			continue
		}
		if canonicalState == "Pending" && age >= kyvernoURBounceMinAge {
			pendingStalled30m++
		}
		if age <= kyvernoURStuckMinAge {
			continue
		}
		if eventNS == "" {
			eventNS = ns
		}
		bKey := ns + "/" + canonicalState
		b, ok := buckets[bKey]
		if !ok {
			b = &kyvernoStuckBucket{ns: ns, state: canonicalState}
			buckets[bKey] = b
		}
		b.count++
		if age > b.maxAge {
			b.maxAge = age
		}
	}

	p.firstSeen.Prune(func(k string) bool { return seenFallback[k] })

	bucketKeys := make([]string, 0, len(buckets))
	for k := range buckets {
		bucketKeys = append(bucketKeys, k)
	}
	slices.Sort(bucketKeys)
	for _, k := range bucketKeys {
		b := buckets[k]
		rep.Set(kyvernoURStuckGauge, float64(b.count), k, []string{b.ns, b.state})
		rep.Find(fmt.Sprintf("%s %s=%d (oldest=%s)",
			b.ns, b.state, b.count, b.maxAge.Truncate(time.Minute)))
	}

	obsFindings := slices.Clone(rep.Findings())
	if len(obsFindings) > 0 {
		if eventNS == "" {
			eventNS = kyvernoDefaultNamespace
		}
		p.emitKyvernoUREvent(ctx, log, eventNS, obsFindings, now)
	}

	if pendingStalled30m == 0 {
		if len(p.bouncedTargets) == 0 {
			p.RecordTargetHealthy(ctx, CheckNameKyvernoUpdateRequestGuard,
				kyvernoDefaultNamespace+"/"+kyvernoBGPodPrefix)
		} else {
			for targetKey := range p.bouncedTargets {
				p.RecordTargetHealthy(ctx, CheckNameKyvernoUpdateRequestGuard, targetKey)
			}
			clear(p.bouncedTargets)
		}
	}

	if p.healEnabled {
		p.gcStaleUpdateRequests(ctx, log, gvr, gcCandidates)
		if pendingStalled30m > 0 {
			p.bounceBackgroundController(ctx, log, now, &rep)
		}
	}

	return rep.Result(&p.emitted, kyvernoURStuckGauge.DeleteLabelValues,
		"kyverno updaterequests stuck: ", ", ")
}

func (p *kyvernoUpdateRequestGuardCheck) urAge(u *unstructured.Unstructured,
	now time.Time, seen map[string]bool) time.Duration {

	if ts := u.GetCreationTimestamp().Time; !ts.IsZero() {
		if d := now.Sub(ts); d >= 0 {
			return d
		}
		return 0
	}
	key := u.GetNamespace() + "/" + u.GetName()
	seen[key] = true
	first, tracked := p.firstSeen.Observe(key, now)
	if !tracked {
		return 0
	}
	return now.Sub(first)
}

func canonicalKyvernoStuckState(stateVal string) string {
	switch {
	case strings.EqualFold(stateVal, "Pending"):
		return "Pending"
	case strings.EqualFold(stateVal, "Failed"):
		return "Failed"
	default:
		return ""
	}
}

func (p *kyvernoUpdateRequestGuardCheck) isGCEligible(u *unstructured.Unstructured,
	stateVal string, age time.Duration) bool {

	if u.GetDeletionTimestamp() != nil || age <= kyvernoURGCMinAge {
		return false
	}
	return strings.EqualFold(stateVal, "Failed") || strings.EqualFold(stateVal, "Completed")
}

func (p *kyvernoUpdateRequestGuardCheck) gcStaleUpdateRequests(ctx context.Context,
	log logr.Logger, gvr schema.GroupVersionResource,
	candidates []kyvernoURGCCandidate) {

	if len(candidates) == 0 {
		return
	}
	slices.SortFunc(candidates, func(a, b kyvernoURGCCandidate) int {
		if c := cmp.Compare(b.age, a.age); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ns, b.ns); c != 0 {
			return c
		}
		return cmp.Compare(a.name, b.name)
	})
	if len(candidates) > kyvernoURGCMaxPerSweep {
		candidates = candidates[:kyvernoURGCMaxPerSweep]
	}

	ctx = heal.WithModuleIfUnset(ctx, CheckNameKyvernoUpdateRequestGuard)
	now := p.Now()
	deleted := 0
	for _, c := range candidates {
		executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:     p.CS,
			Obj:    c.uid,
			Action: "gc-kyverno-updaterequest",
			Now:    now,
			Policy: p.Policy,
		}, func(dctx context.Context) error {
			return p.Dyn.Resource(gvr).Namespace(c.ns).Delete(dctx, c.name,
				kube.UIDDeleteOptions(c.uid.GetUID(), ""))
		})
		switch {
		case apierrors.IsNotFound(err) || apierrors.IsConflict(err):
			continue
		case apierrors.IsForbidden(err):
			log.Info("WARN: kyverno updaterequest GC delete forbidden (RBAC)",
				"updaterequest", c.ns+"/"+c.name)
			if deleted > 0 {
				p.InvalidateUnstructuredGVR(ctx, gvr)
				log.Info("ACTION: GC'd stale Failed/Completed Kyverno UpdateRequests",
					"deleted", deleted)
			}
			return
		case err != nil:
			p.IncError(ctx)
			log.Error(err, "kyverno updaterequest GC delete failed",
				"updaterequest", c.ns+"/"+c.name)
			continue
		}
		if !executed {
			continue
		}
		deleted++
	}

	if deleted > 0 {
		p.InvalidateUnstructuredGVR(ctx, gvr)
		log.Info("ACTION: GC'd stale Failed/Completed Kyverno UpdateRequests",
			"deleted", deleted)
	}
}

func (p *kyvernoUpdateRequestGuardCheck) bounceBackgroundController(ctx context.Context,
	log logr.Logger, now time.Time, rep *probefw.SweepReport) {

	pods, err := p.AllPods(ctx)
	if err != nil {
		p.IncError(ctx)
		log.Info("WARN: list pods failed — kyverno-background-controller bounce deferred",
			"error", err)
		return
	}

	target := oldestRunningPodMatching(pods, kyvernoDefaultNamespace, kyvernoBGPodPrefix)
	if target == nil {
		target = oldestRunningPodMatching(pods, "", kyvernoBGPodPrefix)
	}
	if target == nil {
		log.Info("kyverno-updaterequest-guard: no Running kyverno-background-controller pod found")
		return
	}

	targetKey := target.Namespace + "/" + kyvernoBGPodPrefix
	healKey := probefw.SelfHealKey(CheckNameKyvernoUpdateRequestGuard, targetKey)
	proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Heals: &p.Heals, Key: healKey, Cooldown: kyvernoURBounceCooldown, Now: now})
	switch {
	case unverifiable:
		p.IncError(ctx)
		return
	case !proceed:
		return
	}

	if allowed, reason := p.TryAcquireTarget(ctx, CheckNameKyvernoUpdateRequestGuard, targetKey, now); !allowed {
		p.RefundGrant(ctx, now)
		log.Info("DEFER: kyverno-background-controller target circuit open",
			"target", targetKey, "reason", reason)
		return
	}
	deleted, delErr := heal.DeletePod(ctx, p.CS, &p.Heals, healKey, target, now)
	if delErr != nil {
		if apierrors.IsNotFound(delErr) || apierrors.IsForbidden(delErr) || apierrors.IsConflict(delErr) {
			p.RefundTarget(ctx, CheckNameKyvernoUpdateRequestGuard, targetKey, now)
			p.RefundGrant(ctx, now)
			return
		}
		p.IncError(ctx)
		log.Error(delErr, "kyverno-background-controller pod delete failed",
			"pod", target.Namespace+"/"+target.Name)
		return
	}
	if !deleted {
		p.RefundTarget(ctx, CheckNameKyvernoUpdateRequestGuard, targetKey, now)
		p.RefundGrant(ctx, now)
		return
	}
	p.Census.MarkPodDeleted(target.UID)
	if p.bouncedTargets == nil {
		p.bouncedTargets = map[string]bool{}
	}
	p.bouncedTargets[targetKey] = true
	metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameKyvernoUpdateRequestGuard).Inc()
	rep.Find("healed: bounced " + target.Namespace + "/" + target.Name)
	log.Info("ACTION: bounced kyverno-background-controller to unstick UpdateRequest backlog",
		"pod", target.Namespace+"/"+target.Name)
}

func (p *kyvernoUpdateRequestGuardCheck) emitKyvernoUREvent(ctx context.Context,
	log logr.Logger, ns string, findings []string, now time.Time) {

	ck := probefw.SelfHealKey(CheckNameKyvernoUpdateRequestGuard, "event/"+ns)
	em := k8sevents.NewEventEmitter(p.CS, log, &p.eventCooldown, kyvernoUREventCooldown, kyvernoURMaxEventsSweep, cmp.Or(p.Name, CheckNameKyvernoUpdateRequestGuard), now)
	em.OnError = func() { p.IncError(ctx) }
	em.Emit(ctx, ck, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("kyverno-updaterequest-stuck", ns, now),
		Namespace: metav1.NamespaceDefault,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Namespace",
			Name:       ns,
		},
		Reason: kyvernoUREventReason,
		Note:   "kyverno UpdateRequests stuck: " + strings.Join(findings, ", "),
	})
}

func oldestRunningPodMatching(pods []corev1.Pod, ns, prefix string) *corev1.Pod {
	wantPrefix := prefix + "-"
	return heal.OldestRunningPodFunc(pods, func(pod *corev1.Pod) bool {
		return metav1.GetControllerOf(pod) != nil &&
			(ns == "" || pod.Namespace == ns) && strings.HasPrefix(pod.Name, wantPrefix)
	})
}
