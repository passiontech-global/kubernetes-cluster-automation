// sa_token_cert_lifecycle_guard.go — health check "sa-token-cert-lifecycle-guard" (12A.5):
// presence-gated guard detecting bound ServiceAccount token & PodCertificateRequest
// lifecycle traps:
//  1. PodCertificateRequest (certificates.k8s.io/v1beta1, v1alpha1 — K8s 1.34+)
//     stuck Pending >10m or Denied (clean no-op when CRD is absent on K8s <1.34).
//  2. Bound SA token 401 traps via PromQL when Prometheus is configured
//     (PromEndpointCtx): apiserver 401 rate >0.5/s per SA sustained >=15m.
//
// Emits node_automation_sa_token_cert_issue{namespace,name,reason} and
// cooldown-deduped Warning Events (PodCertificateRequestStuck, SAToken401Trap).
//
// Opt-in remediation (NODE_AUTOMATION_SA_TOKEN_BOUNCE_ENABLED, default false, or
// pod annotation passiontech.dev/auto-bounce-on-401: "true"): evicts 1 oldest
// eligible controller-owned (non-Job, non-system, non-DB-quorum) Running pod
// using an affected SA via heal.EvictPodNotFound (PDB-respecting, full
// dry-run, budget, cooldown, TargetBreaker, maintenance).
package security

import (
	"cmp"
	"context"
	"errors"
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
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameSATokenCertLifecycleGuard is the registry check name for sa-token-cert-lifecycle-guard.
	CheckNameSATokenCertLifecycleGuard = "sa-token-cert-lifecycle-guard"

	saTokenCertBounceEnv          = "NODE_AUTOMATION_SA_TOKEN_BOUNCE_ENABLED"
	saTokenCertAnnoAutoBounce     = "passiontech.dev/auto-bounce-on-401"
	saTokenCertPCRPendingMinAge   = 10 * time.Minute
	saTokenCert401MinAge          = 15 * time.Minute
	saTokenCert401RateThreshold   = 0.5
	saTokenCertEventCooldown      = 30 * time.Minute
	saTokenCertBounceCooldown     = 30 * time.Minute
	saTokenCertMaxEventsSweep     = 20
	saTokenCertEventReasonPCR     = "PodCertificateRequestStuck"
	saTokenCertEventReason401     = "SAToken401Trap"
	saTokenCertReasonPCRPending   = "pcr_pending_stuck"
	saTokenCertReasonPCRDenied    = "pcr_denied"
	saTokenCertReason401Trap      = "sa_token_401_trap"
	saTokenCert401PromQueryString = `sum by (user) (rate(apiserver_request_total{code="401",user=~"system:serviceaccount:.*"}[5m])) > 0.5`
)

var saTokenCertPCRGVRs = []schema.GroupVersionResource{
	{Group: "certificates.k8s.io", Version: "v1beta1", Resource: "podcertificaterequests"},
	{Group: "certificates.k8s.io", Version: "v1alpha1", Resource: "podcertificaterequests"},
}

var saTokenCertIssueGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_sa_token_cert_issue",
	Help: "1 while a PodCertificateRequest is stuck/denied or a ServiceAccount sustains a 401 token trap.",
}, []string{"namespace", "name", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(saTokenCertIssueGauge)
}

type saTokenCertFinding struct {
	ns         string
	name       string
	reason     string
	detail     string
	eventTitle string
	regarding  corev1.ObjectReference
}

type saTokenCertGuardCheck struct {
	bounceEnabled bool
	firstSeen     state.FirstSeenLedger
	oidcProbe     oidcProbeState
}

// NewSATokenCertLifecycleGuardCheck constructs the sa-token-cert-lifecycle-guard check,
// resolving NODE_AUTOMATION_SA_TOKEN_BOUNCE_ENABLED and
// NODE_AUTOMATION_OIDC_ISSUER_URLS once at construction.
func NewSATokenCertLifecycleGuardCheck(d *probefw.Deps) probefw.Check {
	c := &saTokenCertGuardCheck{
		bounceEnabled: envx.Gate(saTokenCertBounceEnv, false),
		oidcProbe: oidcProbeState{
			rawIssuers: envx.LookupString(envOIDCIssuerURLs, ""),
			cadence: probefw.HeavyCadence{
				Interval:   probefw.HeavyScanInterval,
				StaggerKey: "oidc-discovery-jwks-probe",
			},
		},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameSATokenCertLifecycleGuard,
		Gauge:         saTokenCertIssueGauge,
		WhyPrefix:     "sa token/cert lifecycle issues: ",
		EventCooldown: saTokenCertEventCooldown,
		EventMaxSweep: saTokenCertMaxEventsSweep,
		Run:           c.run,
	})
}

func (c *saTokenCertGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	log := sc.Log
	now := sc.Now

	var findings []saTokenCertFinding
	liveFirstSeen := map[string]bool{}

	pcrOK := true
	if sc.Deps.Dyn != nil {
		pcrFindings, pcrForbidden, pcrErr := c.scanPodCertificateRequests(ctx, sc.Deps, log, now, liveFirstSeen)
		if pcrErr != nil || pcrForbidden {
			pcrOK = false
			why := "podcertificaterequest scan error"
			if pcrForbidden {
				why = "podcertificaterequest list forbidden (403)"
			}
			sc.CarryLedgerWhere(why, func(_ string, lv []string) bool {
				return len(lv) > 2 && (lv[2] == saTokenCertReasonPCRPending || lv[2] == saTokenCertReasonPCRDenied)
			})
			if pcrErr != nil {
				sc.Report.InfraErr(pcrErr)
			}
		} else {
			findings = append(findings, pcrFindings...)
		}
	}

	var promOK bool
	var affectedSAs []types.NamespacedName
	runSA401, gateErr := sc.Deps.ShouldRunAPIServerPromQL(ctx)
	switch {
	case !runSA401 && errors.Is(gateErr, probefw.ErrNoPromEndpoint):
		sc.CarryLedgerWhere("prometheus unconfigured", func(_ string, lv []string) bool {
			return len(lv) > 2 && lv[2] == saTokenCertReason401Trap
		})
		log.V(1).Info("sa-token-cert-lifecycle-guard: prometheus endpoint not configured — skipping 401 query")
	case !runSA401 && gateErr != nil:
		sc.CarryLedgerWhere("prometheus unavailable", func(_ string, lv []string) bool {
			return len(lv) > 2 && lv[2] == saTokenCertReason401Trap
		})
		sc.Report.InfraErr(gateErr)
		log.V(1).Info("sa-token-cert-lifecycle-guard: prometheus query unavailable", "error", gateErr)
	case !runSA401:
		promOK = true
		log.V(1).Info("sa-token-cert-lifecycle-guard: hosted control plane without apiserver metrics — skipping 401 query")
	default:
		sw := sc.PromSweepManaged(ctx, probefw.PromSweepOpts{
			Queries: []probefw.PromSweepQuery{{Name: "sa_401", Query: saTokenCert401PromQueryString}},
			CarryPred: func(_ string, lv []string) bool {
				return len(lv) > 2 && lv[2] == saTokenCertReason401Trap
			},
			UnconfiguredReason: "prometheus unconfigured",
			QueryErrorReason:   "prometheus unavailable",
		})
		promOK = sw.OK()
		if promOK {
			var saFindings []saTokenCertFinding
			saFindings, affectedSAs = c.scanSA401Traps(log, now, sw.At(0).Samples, liveFirstSeen)
			findings = append(findings, saFindings...)
		} else if sw.Unconfigured {
			log.V(1).Info("sa-token-cert-lifecycle-guard: prometheus endpoint not configured — skipping 401 query")
		} else {
			log.V(1).Info("sa-token-cert-lifecycle-guard: prometheus query unavailable", "error", sw.Err)
		}
	}

	c.firstSeen.Prune(func(k string) bool {
		if liveFirstSeen[k] {
			return true
		}
		if !pcrOK && strings.HasPrefix(k, "pcr/") {
			return true
		}
		if !promOK && strings.HasPrefix(k, "sa401/") {
			return true
		}
		return false
	})

	slices.SortFunc(findings, func(a, b saTokenCertFinding) int {
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.name, b.name); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})

	for _, f := range findings {
		tupleKey := f.ns + "/" + f.name + "/" + f.reason
		sc.Emit(tupleKey, []string{f.ns, f.name, f.reason}, f.detail)
		if !sc.Events.Capped() {
			c.emitWarning(ctx, sc.Events, f)
		}
	}

	if len(affectedSAs) > 0 {
		c.maybeBounceAffectedPod(ctx, sc.Deps, log, now, affectedSAs)
	}

	c.oidcProbe.runDue(ctx, sc)

	return sc.Finish()
}

func (c *saTokenCertGuardCheck) scanPodCertificateRequests(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	liveFirstSeen map[string]bool,
) ([]saTokenCertFinding, bool, error) {
	items, gvr, err := kube.ListFirstGVR(ctx, saTokenCertPCRGVRs, d.SafeAllUnstructured)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return nil, false, nil
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("PodCertificateRequest list skipped (403)", "error", err)
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("list podcertificaterequests: %w", err)
	}

	var out []saTokenCertFinding
	for i := range items {
		obj := &items[i]
		if obj.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := obj.GetNamespace(), obj.GetName()
		status := saTokenCertEvalPCR(obj)
		if status.issued {
			continue
		}

		ref := corev1.ObjectReference{
			APIVersion: gvr.GroupVersion().String(),
			Kind:       "PodCertificateRequest",
			Namespace:  ns,
			Name:       name,
			UID:        obj.GetUID(),
		}
		if status.denied {
			out = append(out, saTokenCertFinding{
				ns:         ns,
				name:       name,
				reason:     saTokenCertReasonPCRDenied,
				detail:     fmt.Sprintf("PodCertificateRequest %s/%s denied (%s)", ns, name, cmp.Or(status.msg, "Denied")),
				eventTitle: saTokenCertEventReasonPCR,
				regarding:  ref,
			})
			continue
		}

		fsKey := "pcr/" + ns + "/" + name
		if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, obj.GetCreationTimestamp().Time, now, saTokenCertPCRPendingMinAge, liveFirstSeen, log) {
			continue
		}
		out = append(out, saTokenCertFinding{
			ns:         ns,
			name:       name,
			reason:     saTokenCertReasonPCRPending,
			detail:     fmt.Sprintf("PodCertificateRequest %s/%s pending >=%s", ns, name, saTokenCertPCRPendingMinAge),
			eventTitle: saTokenCertEventReasonPCR,
			regarding:  ref,
		})
	}
	return out, false, nil
}

type saTokenCertPCRStatus struct {
	issued bool
	denied bool
	msg    string
}

func saTokenCertEvalPCR(obj *unstructured.Unstructured) saTokenCertPCRStatus {
	var st saTokenCertPCRStatus
	k8smeta.ForEachCondition(obj.Object, func(c k8smeta.Condition) bool {
		switch {
		case c.Type == "Issued" && c.Status == "True":
			st.issued = true
		case (c.Type == "Denied" || c.Type == "Failed") && c.Status == "True":
			st.denied = true
			st.msg = cmp.Or(c.Reason, c.Message, c.Type)
		case c.Type == "Issued" && c.Status == "False" &&
			(strings.Contains(strings.ToLower(c.Reason), "denied") || strings.Contains(strings.ToLower(c.Reason), "failed")):
			st.denied = true
			st.msg = cmp.Or(c.Reason, c.Message)
		}
		return true
	}, "status", "conditions")
	return st
}

func (c *saTokenCertGuardCheck) scanSA401Traps(
	log logr.Logger,
	now time.Time,
	samples []promq.Sample,
	liveFirstSeen map[string]bool,
) ([]saTokenCertFinding, []types.NamespacedName) {
	var out []saTokenCertFinding
	var affected []types.NamespacedName
	seenSA := map[types.NamespacedName]bool{}

	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= saTokenCert401RateThreshold {
			continue
		}
		user := strings.TrimSpace(s.Label("user", "client"))
		ns, sa, ok := saTokenCertParseSAUser(user)
		if !ok {
			continue
		}
		nn := types.NamespacedName{Namespace: ns, Name: sa}
		if seenSA[nn] {
			continue
		}
		seenSA[nn] = true

		fsKey := "sa401/" + ns + "/" + sa
		liveFirstSeen[fsKey] = true
		if !probefw.Persisted(&c.firstSeen, fsKey, now, saTokenCert401MinAge, log) {
			continue
		}

		affected = append(affected, nn)
		out = append(out, saTokenCertFinding{
			ns:         ns,
			name:       sa,
			reason:     saTokenCertReason401Trap,
			detail:     fmt.Sprintf("ServiceAccount %s/%s 401 rate=%.2f/s >=%s", ns, sa, s.Value, saTokenCert401MinAge),
			eventTitle: saTokenCertEventReason401,
			regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "ServiceAccount",
				Namespace:  ns,
				Name:       sa,
			},
		})
	}
	return out, affected
}

func saTokenCertParseSAUser(user string) (ns, sa string, ok bool) {
	const prefix = "system:serviceaccount:"
	if !strings.HasPrefix(user, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(user, prefix)
	ns, sa, found := strings.Cut(rest, ":")
	if !found || ns == "" || sa == "" {
		return "", "", false
	}
	return ns, sa, true
}

func (c *saTokenCertGuardCheck) emitWarning(
	ctx context.Context,
	em *k8sevents.EventEmitter,
	f saTokenCertFinding,
) bool {
	cdKey := "satokencert." + f.ns + "." + f.name + "." + f.reason
	return em.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: f.ns,
		Regarding: f.regarding,
		Reason:    f.eventTitle,
		Note:      f.detail,
	})
}

func (c *saTokenCertGuardCheck) maybeBounceAffectedPod(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	affected []types.NamespacedName,
) {
	pods, err := d.AllPods(ctx)
	if err != nil {
		log.Info("WARN: list pods failed — sa-token-401 bounce deferred", "error", err)
		return
	}

	affectedSet := make(map[types.NamespacedName]bool, len(affected))
	for _, sa := range affected {
		affectedSet[sa] = true
	}

	var candidates []*corev1.Pod
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning {
			continue
		}
		if probefw.IsProtectedSystemNamespace(p.Namespace) ||
			probefw.IsK0smotronHostedCPNamespace(p.Namespace) ||
			probefw.IsDBQuorumWorkload(p.Labels) {
			continue
		}
		ctrl := metav1.GetControllerOf(p)
		if ctrl == nil || ctrl.Kind == "Job" {
			continue
		}
		saName := cmp.Or(p.Spec.ServiceAccountName, "default")
		if !affectedSet[types.NamespacedName{Namespace: p.Namespace, Name: saName}] {
			continue
		}
		optAnno := strings.TrimSpace(kube.EffectiveAnno(ctx, p, saTokenCertAnnoAutoBounce))
		if strings.EqualFold(optAnno, "false") {
			continue
		}
		if !c.bounceEnabled && !strings.EqualFold(optAnno, "true") {
			continue
		}
		candidates = append(candidates, p)
	}
	if len(candidates) == 0 {
		return
	}

	// Oldest Running eligible pod first.
	slices.SortFunc(candidates, func(a, b *corev1.Pod) int {
		if !a.CreationTimestamp.Time.Equal(b.CreationTimestamp.Time) {
			if a.CreationTimestamp.Before(&b.CreationTimestamp) {
				return -1
			}
			return 1
		}
		if x := cmp.Compare(a.Namespace, b.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.Name, b.Name)
	})

	for _, pod := range candidates {
		targetKey := kube.PodControllerKey(pod)
		selfHealKey := probefw.SelfHealKey(CheckNameSATokenCertLifecycleGuard, targetKey)
		outcome := d.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
			Check:            CheckNameSATokenCertLifecycleGuard,
			HealKey:          selfHealKey,
			TargetKey:        targetKey,
			Pod:              pod,
			Cooldown:         saTokenCertBounceCooldown,
			Now:              now,
			UseTargetBreaker: true,
		})
		switch outcome {
		case probefw.EvictUnverifiable, probefw.EvictDryRun:
			return
		case probefw.EvictSelfHealDisabled:
			continue
		case probefw.EvictTargetCircuitOpen:
			log.Info("DEFER: sa-token-401 pod bounce target circuit open",
				"pod", pod.Namespace+"/"+pod.Name, "target", targetKey)
		case probefw.EvictNotFound:
			log.V(1).Info("DEFER: sa-token-401 pod vanished before eviction", "pod", pod.Namespace+"/"+pod.Name)
		case probefw.EvictDeferred, probefw.EvictForbidden:
			log.Info("DEFER: sa-token-401 pod eviction refused (dry-run/PDB/hold/quorum)",
				"pod", pod.Namespace+"/"+pod.Name)
		case probefw.EvictApplied:
			log.Info("EVICT: bounced pod after sustained SA 401 trap",
				"pod", pod.Namespace+"/"+pod.Name, "sa", pod.Namespace+"/"+cmp.Or(pod.Spec.ServiceAccountName, "default"))
			return
		}
	}
}
