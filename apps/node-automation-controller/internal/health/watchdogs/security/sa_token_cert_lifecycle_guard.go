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
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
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
	*probefw.Deps

	bounceEnabled bool
	firstSeen     state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewSATokenCertLifecycleGuardCheck constructs the sa-token-cert-lifecycle-guard check,
// resolving NODE_AUTOMATION_SA_TOKEN_BOUNCE_ENABLED once at construction.
func NewSATokenCertLifecycleGuardCheck(d *probefw.Deps) probefw.Check {
	return &saTokenCertGuardCheck{
		Deps:          d,
		bounceEnabled: envx.Gate(saTokenCertBounceEnv, false),
	}
}

func (c *saTokenCertGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, saTokenCertEventCooldown)

	var rep probefw.SweepReport
	var findings []saTokenCertFinding
	liveFirstSeen := map[string]bool{}

	pcrOK := true
	if c.Dyn != nil {
		var pcrErr error
		var pcrFindings []saTokenCertFinding
		pcrFindings, pcrErr = c.scanPodCertificateRequests(ctx, log, now, liveFirstSeen)
		if pcrErr != nil {
			pcrOK = false
			rep.CarryLedgerWhere(&c.emitted, "podcertificaterequest scan error", func(_ string, lv []string) bool {
				return len(lv) > 2 && (lv[2] == saTokenCertReasonPCRPending || lv[2] == saTokenCertReasonPCRDenied)
			})
			rep.InfraErr(pcrErr)
		} else {
			findings = append(findings, pcrFindings...)
		}
	}

	promOK := true
	var affectedSAs []types.NamespacedName
	if _, epErr := c.PromEndpointCtx(ctx); epErr != nil {
		promOK = false
		log.V(1).Info("sa-token-cert-lifecycle-guard: prometheus endpoint not configured — skipping 401 query", "error", epErr)
		rep.CarryLedgerWhere(&c.emitted, "prometheus unconfigured", func(_ string, lv []string) bool {
			return len(lv) > 2 && lv[2] == saTokenCertReason401Trap
		})
	} else {
		var saFindings []saTokenCertFinding
		var promErr error
		saFindings, affectedSAs, promErr = c.scanSA401Traps(ctx, log, now, liveFirstSeen)
		if promErr != nil {
			promOK = false
			log.V(1).Info("sa-token-cert-lifecycle-guard: prometheus query unavailable", "error", promErr)
			rep.CarryLedgerWhere(&c.emitted, "prometheus unavailable", func(_ string, lv []string) bool {
				return len(lv) > 2 && lv[2] == saTokenCertReason401Trap
			})
			rep.InfraErr(promErr)
		} else {
			findings = append(findings, saFindings...)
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

	eventsSent := 0
	for _, f := range findings {
		tupleKey := f.ns + "/" + f.name + "/" + f.reason
		rep.Emit(saTokenCertIssueGauge, tupleKey, []string{f.ns, f.name, f.reason}, f.detail)
		if eventsSent < saTokenCertMaxEventsSweep && c.emitWarning(ctx, log, now, f) {
			eventsSent++
		}
	}

	if len(affectedSAs) > 0 {
		c.maybeBounceAffectedPod(ctx, log, now, affectedSAs)
	}

	return rep.Result(&c.emitted, saTokenCertIssueGauge.DeleteLabelValues,
		"sa token/cert lifecycle issues: ", ", ")
}

func (c *saTokenCertGuardCheck) safeAllUnstructured(ctx context.Context, gvr schema.GroupVersionResource) (items []unstructured.Unstructured, err error) {
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprint(r)
			if strings.Contains(msg, "register") || strings.Contains(msg, "not found") {
				items = nil
				err = apierrors.NewNotFound(schema.GroupResource{Group: gvr.Group, Resource: gvr.Resource}, "")
				return
			}
			panic(r)
		}
	}()
	return c.AllUnstructured(ctx, gvr)
}

func (c *saTokenCertGuardCheck) scanPodCertificateRequests(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	liveFirstSeen map[string]bool,
) ([]saTokenCertFinding, error) {
	items, gvr, err := kube.ListFirstGVR(ctx, saTokenCertPCRGVRs, c.safeAllUnstructured)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return nil, nil
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("PodCertificateRequest list skipped (403)", "error", err)
			return nil, nil
		}
		return nil, fmt.Errorf("list podcertificaterequests: %w", err)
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
	return out, nil
}

type saTokenCertPCRStatus struct {
	issued bool
	denied bool
	msg    string
}

func saTokenCertEvalPCR(obj *unstructured.Unstructured) saTokenCertPCRStatus {
	conds, found, _ := unstructured.NestedSlice(obj.Object, "status", "conditions")
	if !found {
		return saTokenCertPCRStatus{}
	}
	var st saTokenCertPCRStatus
	for _, raw := range conds {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		ctype, _ := m["type"].(string)
		cstatus, _ := m["status"].(string)
		creason, _ := m["reason"].(string)
		cmsg, _ := m["message"].(string)
		switch {
		case ctype == "Issued" && cstatus == "True":
			st.issued = true
		case (ctype == "Denied" || ctype == "Failed") && cstatus == "True":
			st.denied = true
			st.msg = cmp.Or(creason, cmsg, ctype)
		case ctype == "Issued" && cstatus == "False" &&
			(strings.Contains(strings.ToLower(creason), "denied") || strings.Contains(strings.ToLower(creason), "failed")):
			st.denied = true
			st.msg = cmp.Or(creason, cmsg)
		}
	}
	return st
}

func (c *saTokenCertGuardCheck) scanSA401Traps(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	liveFirstSeen map[string]bool,
) ([]saTokenCertFinding, []types.NamespacedName, error) {
	samples, err := c.PromQuery(ctx, saTokenCert401PromQueryString)
	if err != nil {
		return nil, nil, fmt.Errorf("promql sa 401 trap: %w", err)
	}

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
	return out, affected, nil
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
	log logr.Logger,
	now time.Time,
	f saTokenCertFinding,
) bool {
	cdKey := "satokencert." + f.ns + "." + f.name + "." + f.reason
	return probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, saTokenCertEventCooldown, now, kube.WarningEvent{
		Namespace:         f.ns,
		Regarding:         f.regarding,
		Reason:            f.eventTitle,
		Note:              f.detail,
		ReportingInstance: cmp.Or(c.Name, CheckNameSATokenCertLifecycleGuard),
	})
}

func (c *saTokenCertGuardCheck) maybeBounceAffectedPod(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	affected []types.NamespacedName,
) {
	pods, err := c.AllPods(ctx)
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
		if probefw.IsProtectedSystemNamespace(p.Namespace) || probefw.IsDBQuorumWorkload(p.Labels) {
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

	ctx = heal.WithModuleIfUnset(ctx, CheckNameSATokenCertLifecycleGuard)
	for _, pod := range candidates {
		targetKey := kube.PodControllerKey(pod)
		selfHealKey := probefw.SelfHealKey(CheckNameSATokenCertLifecycleGuard, targetKey)
		proceed, unverifiable := c.HealAllowed(ctx, log, &c.Heals, selfHealKey, saTokenCertBounceCooldown, now)
		if unverifiable {
			metrics.IncError(c.Name)
			return
		}
		if !proceed {
			continue
		}
		if allowed, reason := heal.TryAcquireTarget(CheckNameSATokenCertLifecycleGuard, targetKey, now); !allowed {
			heal.RefundGrant(now)
			log.Info("DEFER: sa-token-401 pod bounce target circuit open",
				"pod", pod.Namespace+"/"+pod.Name, "target", targetKey, "reason", reason)
			continue
		}
		evicted, refused, notFound, err := heal.EvictPodNotFound(ctx, c.CS, &c.Heals, selfHealKey, pod, now)
		switch {
		case err != nil:
			if apierrors.IsForbidden(err) || apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
				kube.ReleaseWorkloadDisruption(ctx, pod)
				heal.RefundTarget(CheckNameSATokenCertLifecycleGuard, targetKey, now)
				heal.RefundGrant(now)
				log.V(1).Info("DEFER: sa-token-401 pod eviction refused by apiserver",
					"pod", pod.Namespace+"/"+pod.Name, "error", err)
				continue
			}
			metrics.IncError(c.Name)
			log.Error(err, "sa-token-401 pod eviction failed", "pod", pod.Namespace+"/"+pod.Name)
		case refused:
			heal.RefundTarget(CheckNameSATokenCertLifecycleGuard, targetKey, now)
			heal.RefundGrant(now)
			if notFound {
				log.V(1).Info("DEFER: sa-token-401 pod vanished before eviction", "pod", pod.Namespace+"/"+pod.Name)
			} else {
				log.Info("DEFER: sa-token-401 pod eviction refused (dry-run/PDB/hold/quorum)",
					"pod", pod.Namespace+"/"+pod.Name)
			}
			if heal.IsDryRunContext(ctx) || heal.ObjectSelfHealMode(ctx, pod) != "" {
				return
			}
		case evicted:
			metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameSATokenCertLifecycleGuard).Inc()
			log.Info("EVICT: bounced pod after sustained SA 401 trap",
				"pod", pod.Namespace+"/"+pod.Name, "sa", pod.Namespace+"/"+cmp.Or(pod.Spec.ServiceAccountName, "default"))
			return
		}
	}
}
