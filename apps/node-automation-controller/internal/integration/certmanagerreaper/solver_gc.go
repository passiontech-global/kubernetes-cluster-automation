// solver_gc.go — duty 3 of certmanager-reaper: orphan cm-acme-http-solver-*
// garbage collection (#13b).
//
// Lists Pods, Services, and Ingresses carrying acme.cert-manager.io/http01-solver=true
// across all namespaces (RV="0"), verifies against the per-namespace Challenge
// list that the parent Challenge is either absent or has been finished (>1h in
// valid/invalid/expired/errored), and UID-deletes up to 20 orphans per sweep.
// Fails closed per namespace when the Challenge list cannot be read.
package certmanagerreaper

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/reap"
)

const (
	acmeSolverLabelKey             = "acme.cert-manager.io/http01-solver"
	acmeSolverLabelSelector        = acmeSolverLabelKey + "=true"
	acmeSolverChallengeNameKey     = "acme.cert-manager.io/challenge-name"
	acmeSolverChallengeFinishedAge = time.Hour
	acmeSolverMinAge               = 10 * time.Minute
	acmeSolverGCCap                = 20
)

type confirmErr struct{ err error }

func (e confirmErr) Error() string { return e.err.Error() }
func (e confirmErr) Unwrap() error { return e.err }

type solverCandidate struct {
	kind    string
	ns      string
	name    string
	uid     types.UID
	created time.Time
	reason  string
	owners  []metav1.OwnerReference
	labels  map[string]string
	annos   map[string]string
	obj     metav1.Object
}

type nsChallengeState struct {
	err       error
	byName    map[string]*unstructured.Unstructured
	hasActive bool
}

type challengeGetResult struct {
	obj      *unstructured.Unstructured
	err      error
	reported bool
}

func (r *certManagerReaper) sweepOrphanACMESolvers(ctx context.Context, now time.Time) {
	if r.cs == nil || r.dyn == nil {
		return
	}
	log := logf.FromContext(ctx)
	opts := metav1.ListOptions{
		LabelSelector:   acmeSolverLabelSelector,
		ResourceVersion: "0",
		Limit:           kube.DefaultListPageSize,
	}

	var raw []solverCandidate
	if err := kube.ListPodsOrCensus(ctx, r.census, r.cs, opts, func(page []corev1.Pod) error {
		for i := range page {
			p := &page[i]
			if p.DeletionTimestamp != nil || p.Labels[acmeSolverLabelKey] != "true" {
				continue
			}
			raw = append(raw, solverCandidate{
				kind: "Pod", ns: p.Namespace, name: p.Name, uid: p.UID,
				created: p.CreationTimestamp.Time,
				owners:  p.OwnerReferences, labels: p.Labels, annos: p.Annotations, obj: p,
			})
		}
		return nil
	}); err != nil {
		r.recordSolverListErr(log, "Pod", err)
	}

	if err := kube.ListServicesOrCensus(ctx, r.census, r.cs, opts, func(page []corev1.Service) error {
		for i := range page {
			s := &page[i]
			if s.DeletionTimestamp != nil || s.Labels[acmeSolverLabelKey] != "true" {
				continue
			}
			raw = append(raw, solverCandidate{
				kind: "Service", ns: s.Namespace, name: s.Name, uid: s.UID,
				created: s.CreationTimestamp.Time,
				owners:  s.OwnerReferences, labels: s.Labels, annos: s.Annotations, obj: s,
			})
		}
		return nil
	}); err != nil {
		r.recordSolverListErr(log, "Service", err)
	}

	if err := kube.ListEach(ctx, opts, kube.Ingresses(r.cs, metav1.NamespaceAll), func(page []networkingv1.Ingress) error {
		for i := range page {
			ing := &page[i]
			if ing.DeletionTimestamp != nil {
				continue
			}
			raw = append(raw, solverCandidate{
				kind: "Ingress", ns: ing.Namespace, name: ing.Name, uid: ing.UID,
				created: ing.CreationTimestamp.Time,
				owners:  ing.OwnerReferences, labels: ing.Labels, annos: ing.Annotations, obj: ing,
			})
		}
		return nil
	}); err != nil {
		r.recordSolverListErr(log, "Ingress", err)
	}

	if len(raw) == 0 {
		return
	}

	states := make(map[string]nsChallengeState)
	var orphans []solverCandidate
	for _, c := range raw {
		if !c.created.IsZero() && now.Sub(c.created) < acmeSolverMinAge {
			continue // brand-new solver — avoid racing fresh Challenge creation (H14)
		}
		st, ok := states[c.ns]
		if !ok {
			st = r.loadNSChallenges(ctx, c.ns, now)
			if st.err != nil {
				if apierrors.IsForbidden(st.err) {
					log.V(1).Info("SKIP ACME solver namespace: Challenge list forbidden (403)", "namespace", c.ns)
				} else if ctx.Err() == nil && !errors.Is(st.err, context.Canceled) {
					metrics.IncError(r.queue)
					log.Error(st.err, "list ACME challenges failed — skipping namespace", "namespace", c.ns)
				}
			}
			states[c.ns] = st
		}
		if st.err != nil {
			continue // fail closed on Challenge list failure
		}
		if reason, isOrphan := classifySolverOrphan(c, st, now); isOrphan {
			c.reason = reason
			orphans = append(orphans, c)
		}
	}
	if len(orphans) == 0 {
		return
	}

	sort.Slice(orphans, func(i, j int) bool {
		if orphans[i].kind != orphans[j].kind {
			return orphans[i].kind < orphans[j].kind
		}
		if orphans[i].ns != orphans[j].ns {
			return orphans[i].ns < orphans[j].ns
		}
		return orphans[i].name < orphans[j].name
	})

	confirmErrHandler := reap.ConfirmErrorHandler("acme-challenge", func() { metrics.IncError(r.queue) })
	deleteErrHandler := reap.DeleteErrorHandler("acme-solver",
		func(t solverCandidate) string { return t.kind + " " + t.ns + "/" + t.name },
		func() { metrics.IncError(r.queue) })

	confirmChallenges := map[string]nsChallengeState{}
	challengeGets := map[string]*challengeGetResult{}
	deleted, failed, capped := reap.Sweep(ctx, log, orphans, reap.Options[solverCandidate]{
		Cap: acmeSolverGCCap,
		Confirm: func(ctx context.Context, t solverCandidate) (bool, error) {
			return r.confirmSolverOrphanMemo(ctx, t, now, confirmChallenges, challengeGets)
		},
		LogTarget: func(log logr.Logger, t solverCandidate) {
			log.Info("DELETE: orphan ACME http01 solver",
				"kind", t.kind, "target", t.ns+"/"+t.name, "reason", t.reason)
		},
		Delete: func(ctx context.Context, t solverCandidate) error {
			if err := r.deleteSolverResource(ctx, t, now); err != nil {
				return err
			}
			metrics.ACMESolversCollectedTotal.WithLabelValues(t.kind).Inc()
			return nil
		},
		OnError: func(log logr.Logger, t solverCandidate, err error) {
			if ctx.Err() != nil || errors.Is(err, context.Canceled) {
				return
			}
			var ce confirmErr
			if errors.As(err, &ce) {
				confirmErrHandler(log, t.kind+" "+t.ns+"/"+t.name, ce.err)
				return
			}
			deleteErrHandler(log, t, err)
		},
	})
	if capped {
		log.Info("SKIP rest: ACME solver GC cap reached", "cap", acmeSolverGCCap)
	}
	if deleted > 0 || failed > 0 {
		log.Info("orphan ACME solver GC done", "deleted", deleted, "failed", failed)
	}
}

func (r *certManagerReaper) recordSolverListErr(log logr.Logger, kind string, err error) {
	if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
		log.Info("SKIP ACME solver list: RBAC forbidden or API absent", "kind", kind, "err", err.Error())
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	metrics.IncError(r.queue)
	log.Error(err, "list ACME solver resources failed", "kind", kind)
}

// loadNSChallenges lists live Challenges in ns directly (bypassing r.challengeCache)
// AFTER solver resources were listed so a Challenge created after reapCert/reapStuckCR
// is never missed (H14).
func (r *certManagerReaper) loadNSChallenges(ctx context.Context, ns string, now time.Time) nsChallengeState {
	list, err := kube.ListAllUnstructured(ctx,
		r.dyn.Resource(challengeGVR).Namespace(ns),
		metav1.ListOptions{Limit: kube.DefaultListPageSize})
	if err != nil {
		return nsChallengeState{err: err}
	}
	byName := make(map[string]*unstructured.Unstructured, len(list.Items))
	hasActive := false
	for i := range list.Items {
		ch := &list.Items[i]
		byName[ch.GetName()] = ch
		if !challengeFinishedPast(ch, now, acmeSolverChallengeFinishedAge) {
			hasActive = true
		}
	}
	return nsChallengeState{byName: byName, hasActive: hasActive}
}

func (r *certManagerReaper) confirmSolverOrphanMemo(
	ctx context.Context,
	c solverCandidate,
	now time.Time,
	memo map[string]nsChallengeState,
	getMemo map[string]*challengeGetResult,
) (bool, error) {
	log := logf.FromContext(ctx)
	getChallenge := func(ns, name string) (*unstructured.Unstructured, error, bool) {
		k := ns + "/" + name
		if getMemo != nil {
			if res, ok := getMemo[k]; ok {
				alreadyReported := res.reported
				if res.err != nil {
					res.reported = true
				}
				return res.obj, res.err, alreadyReported
			}
		}
		ch, err := r.dyn.Resource(challengeGVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
		if getMemo != nil {
			getMemo[k] = &challengeGetResult{obj: ch, err: err, reported: err != nil}
		}
		return ch, err, false
	}

	for _, ref := range c.owners {
		if ref.Kind != "Challenge" {
			continue
		}
		ch, err, reported := getChallenge(c.ns, ref.Name)
		if err != nil {
			if apierrors.IsNotFound(err) {
				return true, nil
			}
			if apierrors.IsForbidden(err) {
				if !reported {
					log.V(1).Info("SKIP ACME solver confirm: Challenge get forbidden (403)", "challenge", c.ns+"/"+ref.Name)
				}
				return false, nil
			}
			if reported {
				return false, nil
			}
			return false, confirmErr{err: err}
		}
		if ref.UID != "" && ch.GetUID() != "" && ref.UID != ch.GetUID() {
			return true, nil
		}
		return challengeFinishedPast(ch, now, acmeSolverChallengeFinishedAge), nil
	}
	if name := solverLinkedChallengeName(c); name != "" {
		ch, err, reported := getChallenge(c.ns, name)
		if err != nil {
			if apierrors.IsNotFound(err) {
				return true, nil
			}
			if apierrors.IsForbidden(err) {
				if !reported {
					log.V(1).Info("SKIP ACME solver confirm: Challenge get forbidden (403)", "challenge", c.ns+"/"+name)
				}
				return false, nil
			}
			if reported {
				return false, nil
			}
			return false, confirmErr{err: err}
		}
		return challengeFinishedPast(ch, now, acmeSolverChallengeFinishedAge), nil
	}
	var st nsChallengeState
	if memo != nil {
		var ok bool
		if st, ok = memo[c.ns]; !ok {
			st = r.loadNSChallenges(ctx, c.ns, now)
			memo[c.ns] = st
		}
	} else {
		st = r.loadNSChallenges(ctx, c.ns, now)
	}
	if st.err != nil {
		if apierrors.IsForbidden(st.err) {
			log.V(1).Info("SKIP ACME solver confirm: Challenge list forbidden (403)", "namespace", c.ns)
			return false, nil
		}
		return false, confirmErr{err: st.err}
	}
	return !st.hasActive, nil
}

func classifySolverOrphan(c solverCandidate, st nsChallengeState, now time.Time) (string, bool) {
	for _, ref := range c.owners {
		if ref.Kind != "Challenge" {
			continue
		}
		ch, ok := st.byName[ref.Name]
		if !ok {
			return "parent Challenge absent", true
		}
		if ref.UID != "" && ch.GetUID() != "" && ref.UID != ch.GetUID() {
			return "parent Challenge UID mismatch", true
		}
		if challengeFinishedPast(ch, now, acmeSolverChallengeFinishedAge) {
			return "parent Challenge finished >1h", true
		}
		return "", false
	}

	if name := solverLinkedChallengeName(c); name != "" {
		ch, ok := st.byName[name]
		if !ok {
			return "linked Challenge absent", true
		}
		if challengeFinishedPast(ch, now, acmeSolverChallengeFinishedAge) {
			return "linked Challenge finished >1h", true
		}
		return "", false
	}

	if st.hasActive {
		return "", false
	}
	return "no linked Challenge and no active Challenge in namespace", true
}

func solverLinkedChallengeName(c solverCandidate) string {
	if n := c.labels[acmeSolverChallengeNameKey]; n != "" {
		return n
	}
	return c.annos[acmeSolverChallengeNameKey]
}

func challengeFinishedPast(ch *unstructured.Unstructured, now time.Time, minAge time.Duration) bool {
	state, _ := k8smeta.NestedString(ch.Object, "status", "state")
	switch state {
	case "valid", "invalid", "expired", "errored":
	default:
		return false
	}
	since := k8smeta.NestedStatusTimeOrCreated(ch, "lastTransitionTime")
	if since.IsZero() {
		return false
	}
	return now.Sub(since) > minAge
}

func (r *certManagerReaper) deleteSolverResource(ctx context.Context, t solverCandidate, now time.Time) error {
	opts := kube.UIDDeleteOptions(t.uid, metav1.DeletePropagationBackground)
	return reap.DeleteObjectAdapter(ctx, heal.MutationOpts{
		CS:     r.cs,
		Obj:    t.obj,
		Action: "delete-orphan-acme-solver",
		Now:    now,
	}, func(ctx context.Context) error {
		switch t.kind {
		case "Pod":
			if err := r.cs.CoreV1().Pods(t.ns).Delete(ctx, t.name, opts); err != nil {
				return err
			}
			r.census.MarkPodDeleted(t.uid)
			return nil
		case "Service":
			if err := r.cs.CoreV1().Services(t.ns).Delete(ctx, t.name, opts); err != nil {
				return err
			}
			r.census.InvalidateServices()
			return nil
		case "Ingress":
			return r.cs.NetworkingV1().Ingresses(t.ns).Delete(ctx, t.name, opts)
		default:
			return nil
		}
	})
}
