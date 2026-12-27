// verdict.go — the fencing-evidence ladder for one suspect node:
// confirmedDead (medik8s remediation CR, or Ready=Unknown>30m plus a
// dead kubelet probe) and the remediation-CR plumbing that backs it.
// Pure extraction from dead_node_sweeper.go — the safety story lives
// in doc.go.
package deadnodesweeper

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// deadNodeUnknownAge: Ready=Unknown must persist this long before
// verdict path (b) is even considered — covers monitor-grace (40s),
// lease retry storms and short network partitions.
// remediationCRMaxAge caps how old a Succeeded remediation CR may be
// before it reads as stale leftovers from a previous outage.
const (
	deadNodeUnknownAge  = 30 * time.Minute
	remediationCRMaxAge = 90 * time.Minute
)

// medik8s remediation CRs — a fencer naming a node is the strongest
// death certificate available in-cluster.
var (
	selfNodeRemediationGVR    = k8smeta.GVRSelfNodeRemediation
	fenceAgentsRemediationGVR = k8smeta.GVRFenceAgentsRemediation
)

// probeErrDeadEvidence classifies a KubeletHealthz probe error against
// the ambient sweep context. The probe rides the apiserver's
// node-proxy tunnel, so err != nil hides very different stories — and
// only one of them is about the kubelet:
//
//   - INCONCLUSIVE (false): everything that says the PATH or the
//     controller itself failed rather than the kubelet — the sweep
//     context already done (ctx.Err() != nil: shutdown/cycle
//     deadline, the probe result reflects the shutdown), RBAC 401/403
//     or rate-limit 429 (the APISERVER answered — the kubelet question
//     was never delivered), a controller↔apiserver transport failure
//     (dial refused/reset/unreachable, EOF mid-response: the kubelet
//     sits BEHIND the apiserver's konnectivity hop and cannot cause
//     these), a proxy 5xx that does not name the kubelet hop, or any
//     unparseable response. None of these certify the kubelet dead,
//     so the caller fails closed instead of fencing.
//
//   - DEAD evidence (true): the apiserver answered AND named the
//     kubelet hop as the failure — a proxy 500/502/503/504 whose
//     response text carries the node-proxy's unreachable-kubelet
//     markers ("error trying to reach service", "connection refused",
//     "no route to host", "i/o timeout"), or a per-request timeout
//     (context.DeadlineExceeded while ctx is still alive: the probe's
//     own 8s budget expired with nothing answering through the
//     tunnel). Ready=Unknown>30m plus evidence of this class is a
//     usable death certificate — subject to the sweep's healthy-node
//     canary check (confirmedDead) that rules out a global
//     konnectivity proxy outage.
func probeErrDeadEvidence(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	// The sweep context is already done — a shutdown/cancellation
	// error says nothing about the kubelet endpoint.
	if ctx.Err() != nil {
		return false
	}
	// RBAC (401/403) and rate-limit (429): the apiserver answered —
	// the kubelet question was never delivered.
	if apierrors.IsUnauthorized(err) || apierrors.IsForbidden(err) ||
		apierrors.IsTooManyRequests(err) {
		return false
	}
	// Per-request timeout: kubeletHealthz bounds each fetch with a
	// request-scoped .Timeout, so its expiry surfaces as
	// DeadlineExceeded while the ambient ctx is still alive — nothing
	// answered the tunnel hop. The ctx guard above already separated
	// this shape from a sweep cancellation (Canceled, or
	// DeadlineExceeded with ctx.Err() != nil).
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	return proxyUnreachableKubelet(err)
}

// kubeletUnreachableMarkers are the body texts the apiserver's
// node-proxy handler emits when the proxy could not deliver the probe
// to the kubelet endpoint. A proxy 5xx carrying one of these names the
// kubelet hop itself as the failure — the one shape where a 5xx is
// kubelet evidence rather than a controller-side path failure.
var kubeletUnreachableMarkers = []string{
	"error trying to reach service",
	"connection refused",
	"no route to host",
	"i/o timeout",
}

// proxyUnreachableKubelet reports whether err is an apiserver proxy
// 500/502/503/504 whose response text names the kubelet hop. The raw
// marker text can sit in the Status message (client-go's generic
// >=500 response shape) or only in the UnexpectedServerResponse cause
// (503/504 rewrite the message), so both are searched.
func proxyUnreachableKubelet(err error) bool {
	var se *apierrors.StatusError
	if !errors.As(err, &se) {
		return false
	}
	st := se.Status()
	switch st.Code {
	case 500, 502, 503, 504:
	default:
		return false
	}
	parts := []string{st.Message}
	if st.Details != nil {
		for _, c := range st.Details.Causes {
			parts = append(parts, c.Message)
		}
	}
	text := strings.Join(parts, " ")
	for _, m := range kubeletUnreachableMarkers {
		if strings.Contains(text, m) {
			return true
		}
	}
	return false
}

// confirmedDead is the safety gate — dead only with independent
// fencing evidence: (a) a medik8s remediation CR (viaSNR=true), or
// (b) Ready=Unknown>30m + kubelet probe evidence of death (viaSNR=
// false — no fencer has certified the death, so the caller owes the
// node the stateful split-brain gate before tainting). A probe ERROR
// is only death evidence when probeErrDeadEvidence classifies it so
// AND at least one sweep canary (healthy Ready=True worker node name;
// empty when none exists) certifies the proxy path still answers: a
// global konnectivity proxy outage produces the identical per-node
// failure, and must never fence. Any other probe error is inconclusive
// — the node is skipped this sweep, at Info not Error. reason carries
// the evidence for the caller's logs; a dead=false result leaves it empty.
func (s *deadNodeSweeper) confirmedDead(ctx context.Context, n *corev1.Node,
	rem *remediationCache, nodeNames map[string]bool, canaries ...string) (dead, viaSNR bool, reason string, err error) {
	return s.confirmedDeadWithProbes(ctx, n, rem, nodeNames, nil, canaries...)
}

func (s *deadNodeSweeper) confirmedDeadWithProbes(ctx context.Context, n *corev1.Node,
	rem *remediationCache, nodeNames map[string]bool, memo probeMemo, canaries ...string) (dead, viaSNR bool, reason string, err error) {
	log := logf.FromContext(ctx)

	if skip, _ := s.checkClockWarpLeaseRegression(ctx, n, s.now.Now(), memo); skip {
		return false, false, "", nil
	}

	// Path (a): a fencer CR exists for the node.
	fenced, err := s.hasRemediationCR(ctx, n, rem, nodeNames)
	if err != nil {
		return false, false, "", err
	}
	if fenced {
		log.Info("fencing evidence: medik8s remediation CR", "node", n.Name)
		return true, true, "medik8s remediation CR", nil
	}

	// Path (b): Ready=Unknown held for >30m (the node controller
	// stopped getting heartbeats long ago) AND the kubelet does not
	// answer /healthz through the apiserver proxy.
	c := kube.NodeCondition(n, corev1.NodeReady)
	if c == nil || c.Status != corev1.ConditionUnknown {
		return false, false, "", nil // NotReady/False alone is not a death certificate
	}
	if c.LastTransitionTime.IsZero() ||
		s.now.Now().Sub(c.LastTransitionTime.Time) <= deadNodeUnknownAge {
		return false, false, "", nil
	}
	// Heuristic branch (b) must defer during active maintenance targeting
	// this node (or cluster-wide, e.g. autopilot Plan / kured drain / fresh
	// cordon); confirmed medik8s SNR/FAR CRs in Path (a) already ran above.
	scope, scopeErr := s.verdict.Scope(ctx, s.cs, s.dyn, s.now.Now())
	if scopeErr != nil {
		return false, false, "", fmt.Errorf("maintenance verdict: %w", scopeErr)
	}
	if scope.ClusterWide || scope.Nodes[n.Name] {
		log.Info("DEFER: active maintenance holds node — skipping heuristic fencing",
			"node", n.Name, "why", scope.Why)
		return false, false, "", nil
	}
	ok, err := s.probeWithMemo(ctx, memo, n.Name)
	if err != nil {
		// The apiserver's tunnel demonstrably failed while asking
		// THIS kubelet to answer — but only a canary that still gets
		// answers on the same path distinguishes a dead kubelet from
		// a globally broken konnectivity proxy (or a cluster-wide
		// Unknown wave, which has no Ready worker canary at all).
		if probeErrDeadEvidence(ctx, err) && s.canaryCertifiesWithMemo(ctx, memo, canaries...) {
			log.Info("fencing evidence: Ready=Unknown>30m + kubelet probe errored (kubelet unreachable through proxy)",
				"node", n.Name, "err", err)
			return true, false, "Ready=Unknown>30m + kubelet probe failed", nil
		}
		// Anything else certifies nothing about the kubelet: the
		// proxy PATH failed (RBAC, rate limit, markerless 5xx,
		// controller↔apiserver transport, shutdown) or the canary
		// could not certify it — exactly the shape where the kubelet
		// may be perfectly alive and posting status. Fail closed:
		// skip the node this sweep, at Info not Error (a
		// deliberately withheld verdict, not a fault).
		log.Info("probe error inconclusive — kubelet not certified dead, node skipped this sweep",
			"node", n.Name, "err", err)
		return false, false, "", nil
	}
	if !ok {
		if !s.canaryCertifiesWithMemo(ctx, memo, canaries...) {
			log.Info("kubelet /healthz unhealthy without Ready canary certification — node skipped this sweep",
				"node", n.Name)
			return false, false, "", nil
		}
		log.Info("fencing evidence: Ready=Unknown>30m + kubelet probe failed", "node", n.Name)
		return true, false, "Ready=Unknown>30m + kubelet probe failed", nil
	}
	return false, false, "", nil
}

// canaryCertifies runs the healthy-node canary probe across candidate
// Ready worker nodes: a transport-level verdict for the suspect is
// trustworthy only when the same proxy path just answered for a worker
// node that is Ready. Up to two candidates are tried so one transiently
// flaky worker cannot mask a genuinely dead node, while a global
// konnectivity proxy outage fails all of them — or yields no Ready
// worker canary at all — leaving the verdict inconclusive.
func (s *deadNodeSweeper) canaryCertifies(ctx context.Context, canaries ...string) bool {
	return s.canaryCertifiesWithMemo(ctx, nil, canaries...)
}

func (s *deadNodeSweeper) canaryCertifiesWithMemo(ctx context.Context, memo probeMemo, canaries ...string) bool {
	for _, canary := range canaries {
		if canary == "" || ctx.Err() != nil {
			continue
		}
		if ok, err := s.probeWithMemo(ctx, memo, canary); err == nil && ok {
			return true
		}
	}
	return false
}

// healthyCanaryNames picks up to limit Ready=True non-control-plane
// worker nodes in census order. Control-plane nodes are excluded because
// on k0s clusters they report Ready without running a kubelet, so
// probing /proxy/healthz on a CP node always fails and would silently
// disable branch-(b) fencing whenever a CP node precedes workers in the
// node list.
func healthyCanaryNames(nodes []corev1.Node, limit int) []string {
	if limit <= 0 {
		return nil
	}
	var out []string
	for i := range nodes {
		if kube.IsControlPlane(&nodes[i]) || kube.IsVirtualNode(&nodes[i]) || !kube.NodeReady(&nodes[i]) {
			continue
		}
		out = append(out, nodes[i].Name)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// healthyCanaryName picks the sweep's primary canary: the first
// Ready=True non-control-plane worker node in census order, or "" when
// no Ready worker exists.
func healthyCanaryName(nodes []corev1.Node) string {
	if c := healthyCanaryNames(nodes, 1); len(c) > 0 {
		return c[0]
	}
	return ""
}

// remediationNodeNameAnno is the annotation medik8s NHC (>= v0.6)
// stamps on remediation CRs it names "<nodeName>-<templateName>"
// (escalatingRemediations / multi-template setups) — the CR name no
// longer equals the node name, so the annotation carries the
// fencing target (medik8s-nhc-cr-names).
const remediationNodeNameAnno = "remediation.medik8s.io/node-name"

// remediationCache memoizes the once-per-sweep remediation CR
// listing.
type remediationCache = state.SweepMemo[[]unstructured.Unstructured]

// remediationItems returns both CRDs' objects, listing at most once
// per cache instance. A missing CRD is "no evidence" for that GVR —
// other list failures are real and sticky for the sweep.
func (s *deadNodeSweeper) remediationItems(ctx context.Context,
	rem *remediationCache) ([]unstructured.Unstructured, error) {
	// A missing dynamic client is a wiring bug, not "no fencing
	// evidence" — unverifiable fails closed like every other check
	// (same contract as descheduler-storm-gate's dyn guard).
	if s.dyn == nil {
		return nil, errors.New("no dynamic client — remediation CR check unverifiable")
	}
	return rem.GetCtx(ctx, func(ctx context.Context) ([]unstructured.Unstructured, error) {
		var items []unstructured.Unstructured
		for _, gvr := range []schema.GroupVersionResource{
			selfNodeRemediationGVR, fenceAgentsRemediationGVR,
		} {
			page, err := kube.ListAll(ctx,
				metav1.ListOptions{Limit: kube.DefaultListPageSize},
				kube.DynamicPage(s.dyn.Resource(gvr).Namespace(metav1.NamespaceAll)))
			if err != nil {
				if kube.IsCRDAbsent(err) {
					continue // CRD not installed on this cluster
				}
				return nil, fmt.Errorf("list %s: %w", gvr.Resource, err)
			}
			items = append(items, page...)
		}
		return items, nil
	})
}

// hasRemediationCR reports whether any medik8s remediation object
// targets the node AND has recently fenced it: the
// remediation.medik8s.io/node-name annotation (AUTHORITATIVE when
// present — a CR stamped for another node is never evidence here),
// CR name == node name (the 1:1 shape both CRDs historically use), or
// an NHC-owned "<nodeName>-" name prefix (the template-suffixed shape
// NHC v0.6+ emits). Requiring NodeHealthCheck ownership on unannotated
// prefix matches prevents an orphaned CR of a deleted longer-named
// node (e.g. "worker-1-gpu") from fencing "worker-1".
//
// P1 fix: CR EXISTENCE is not fencing. A SelfNodeRemediation or
// FenceAgentsRemediation is created when the drain STARTS and only
// certifies the node once its status conditions report success —
// treating mere existence as fenced skipped the stateful-holder
// split-brain gate at the 15m mark while medik8s was still mid-
// drain on a node that could come back and corrupt RWO/RWOP volumes.
// A matched CR without a Succeeded condition (still running, failed,
// or conditions not yet reconciled) is NOT evidence; the caller
// falls through to the probe path and owes the stateful gate.
//
// Age & outage-window correlation (H30): when timestamps are present,
// Succeeded CRs older than remediationCRMaxAge (90m) or predating the
// node's current NotReady transition by >5m are rejected as stale
// leftovers from a previous outage.
func (s *deadNodeSweeper) hasRemediationCR(ctx context.Context, n *corev1.Node,
	rem *remediationCache, nodeNames map[string]bool) (bool, error) {
	items, err := s.remediationItems(ctx, rem)
	if err != nil {
		return false, err
	}
	nodeName := n.Name
	var notReadySince time.Time
	if c := kube.NodeCondition(n, corev1.NodeReady); c != nil && c.Status != corev1.ConditionTrue {
		notReadySince = c.LastTransitionTime.Time
	}
	now := s.now.Now()
	for i := range items {
		cr := &items[i]
		if cr.GetDeletionTimestamp() != nil {
			continue // being deleted — stale evidence, not a live fence
		}
		crName := cr.GetName()
		matched := false
		if anno := cr.GetAnnotations()[remediationNodeNameAnno]; anno != "" {
			// The annotation is the fencing target — when it is
			// present it decides alone: no name or prefix match can
			// override it (a "worker-1-gpu-<tpl>" CR annotated for
			// worker-1-gpu must not fence worker-1).
			matched = anno == nodeName
		} else if crName == nodeName {
			matched = true
		} else if strings.HasPrefix(crName, nodeName+"-") &&
			hasNHCOwnerRef(cr) &&
			!ownedByLongerNode(crName, nodeName, nodeNames) {
			matched = true
		}
		if !matched {
			continue
		}
		succeeded, succeededTS := remediationCRSucceededAt(cr)
		if !succeeded {
			continue
		}
		refTS := succeededTS
		if refTS.IsZero() {
			refTS = cr.GetCreationTimestamp().Time
		}
		if !refTS.IsZero() {
			if now.Sub(refTS) > remediationCRMaxAge {
				continue // stale CR from a past incident
			}
			if !notReadySince.IsZero() && refTS.Before(notReadySince.Add(-5*time.Minute)) {
				continue // predates the current NotReady episode
			}
		}
		return true, nil
	}
	return false, nil
}

func hasNHCOwnerRef(cr *unstructured.Unstructured) bool {
	for _, ref := range cr.GetOwnerReferences() {
		if ref.Kind == "NodeHealthCheck" {
			return true
		}
	}
	return false
}

// remediationCRSucceeded reports whether the remediation CR's status
// conditions certify the fence/drain COMPLETED.
func remediationCRSucceeded(cr *unstructured.Unstructured) bool {
	ok, _ := remediationCRSucceededAt(cr)
	return ok
}

// remediationCRSucceededAt reports whether the remediation CR's status
// conditions certify the fence/drain COMPLETED and returns the Succeeded
// condition's LastTransitionTime when present.
func remediationCRSucceededAt(cr *unstructured.Unstructured) (bool, time.Time) {
	exactKnown := false
	exactSucceeded := false
	var exactTS time.Time
	suffixTrue := false
	var suffixTS time.Time
	k8smeta.ForEachCondition(cr.Object, func(c k8smeta.Condition) bool {
		if c.Type == "Succeeded" {
			exactKnown = true
			exactSucceeded = c.Status == "True"
			exactTS = c.LastTransitionTime
			return false
		}
		if strings.HasSuffix(c.Type, "Succeeded") && c.Status == "True" {
			suffixTrue = true
			if suffixTS.IsZero() || c.LastTransitionTime.After(suffixTS) {
				suffixTS = c.LastTransitionTime
			}
		}
		return true
	}, "status", "conditions")
	if exactKnown {
		return exactSucceeded, exactTS
	}
	if cr.GetAnnotations()["remediation.medik8s.io/nhc-timed-out"] != "" {
		return false, time.Time{}
	}
	return suffixTrue, suffixTS
}

// ownedByLongerNode reports whether crName is actually named after a
// DIFFERENT known node with a longer name — the "worker-1-gpu" vs
// "worker-1" prefix-collision guard: a bare HasPrefix match would
// let a CR that belongs to worker-1-gpu fence worker-1.
func ownedByLongerNode(crName, nodeName string, nodeNames map[string]bool) bool {
	for other := range nodeNames {
		if len(other) <= len(nodeName) {
			continue // only a strictly-longer name can steal the prefix
		}
		if crName == other || strings.HasPrefix(crName, other+"-") {
			return true
		}
	}
	return false
}

// probe is a single kube.KubeletHealthz attempt — a body starting
// with "ok" is healthy. No retries: the 30m Unknown window already
// absorbed transient wobble.
func (s *deadNodeSweeper) probe(ctx context.Context, nodeName string) (bool, error) {
	body, err := kube.KubeletHealthz(ctx, s.cs, nodeName)
	if err != nil {
		return false, err
	}
	return strings.HasPrefix(strings.TrimSpace(string(body)), "ok"), nil
}
