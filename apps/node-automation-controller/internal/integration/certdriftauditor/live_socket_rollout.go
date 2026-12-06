// live_socket_rollout.go — guarded workload rollout restarts for Check 5
// (live_socket_audit.go): enforces system-namespace and DB-quorum exemptions,
// persisted/in-RAM cooldown, maintenance mutex + heal budget, FluxPatchGate,
// and sweep-overlay workload reservation before patching the pod template.
package certdriftauditor

import (
	"context"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

var liveDriftDBQuorumLabels = kube.DBQuorumLabels

var liveDriftSystemNamespaces = map[string]bool{
	"kube-system":      true,
	"kube-public":      true,
	"kube-node-lease":  true,
	"flux-system":      true,
	"node-ops":         true,
	"cert-manager":     true,
	"linkerd":          true,
	"linkerd-cni":      true,
	"external-secrets": true,
	// Operators/platform tenants whose TLS workloads are shared
	// infrastructure: an automatic rollout there has a wide blast
	// radius, so drift is still reported but the restart is skipped.
	"k0s-system":        true,
	"gatekeeper-system": true,
	"metallb-system":    true,
	"tigera-operator":   true,
}

func (a *certDriftAuditor) maybeRolloutWorkload(ctx context.Context, log interface {
	Info(string, ...any)
	Error(error, string, ...any)
}, t *liveProbeTarget, rolled map[string]bool, now time.Time) {
	ns := t.svc.Namespace
	if liveDriftSystemNamespaces[ns] {
		return
	}
	kind, name, ok := a.resolveOwnerWorkload(ctx, t.pod)
	if !ok {
		return
	}
	wKey := ns + "/" + kind + "/" + name
	if rolled[wKey] {
		return
	}

	var obj metav1.Object
	var tplLabels map[string]string

	switch kind {
	case "Deployment":
		dep, err := a.cs.AppsV1().Deployments(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			metrics.IncError(a.queue)
			return
		}
		if kube.EffectiveAnnos(ctx, dep)[kube.AnnoCertDriftReloadOptOut] == "true" {
			return
		}
		obj = dep
		tplLabels = dep.Spec.Template.Labels
	case "DaemonSet":
		ds, err := a.cs.AppsV1().DaemonSets(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			metrics.IncError(a.queue)
			return
		}
		if kube.EffectiveAnnos(ctx, ds)[kube.AnnoCertDriftReloadOptOut] == "true" {
			return
		}
		obj = ds
		tplLabels = ds.Spec.Template.Labels
	case "StatefulSet":
		sts, err := a.cs.AppsV1().StatefulSets(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			metrics.IncError(a.queue)
			return
		}
		if kube.EffectiveAnnos(ctx, sts)[kube.AnnoCertDriftReloadOptIn] != "true" {
			return
		}
		obj = sts
		tplLabels = sts.Spec.Template.Labels
	default:
		return
	}

	if kube.HasDBQuorumLabel(tplLabels) {
		return
	}

	lgr := logf.FromContext(ctx)
	proceed, unverifiable := heal.Allowed(ctx, lgr, heal.GateOpts{Obj: obj, AnnoKey: kube.AnnoLastCertDriftRollout, Verdict: a.verdict, CS: a.cs, Dyn: a.dyn, Heals: &a.liveDriftRolloutHeals, Key: wKey, Cooldown: liveDriftRolloutCooldown, Now: now})
	if !proceed {
		if unverifiable {
			metrics.IncError(a.queue)
		}
		return
	}
	res := heal.WorkloadPatchAndStamp(ctx, heal.WorkloadPatchOpts{
		CS:            a.cs,
		Obj:           obj,
		Kind:          kind,
		Action:        "restart-live-tls-drift-workload",
		Now:           now,
		WorkloadKey:   wKey,
		FluxGateKey:   "live-socket-audit:" + wKey,
		BudgetGranted: true,
		PatchFn: func(c context.Context) error {
			switch kind {
			case "Deployment":
				_, perr := a.cs.AppsV1().Deployments(ns).Patch(c, name, types.StrategicMergePatchType, kube.RestartTemplatePatch(now), metav1.PatchOptions{})
				return perr
			case "DaemonSet":
				_, perr := a.cs.AppsV1().DaemonSets(ns).Patch(c, name, types.StrategicMergePatchType, kube.RestartTemplatePatch(now), metav1.PatchOptions{})
				return perr
			case "StatefulSet":
				_, perr := a.cs.AppsV1().StatefulSets(ns).Patch(c, name, types.StrategicMergePatchType, kube.RestartTemplatePatch(now), metav1.PatchOptions{})
				return perr
			default:
				return nil
			}
		},
		Heals:     &a.liveDriftRolloutHeals,
		HealKey:   wKey,
		StampAnno: kube.AnnoLastCertDriftRollout,
		StampFn: func(c context.Context, data []byte) error {
			_, serr := heal.PatchObject(c, heal.MutationOpts{
				CS:     a.cs,
				Obj:    obj,
				Action: "stamp-annotation",
				Now:    now,
			}, func(c context.Context) error {
				switch kind {
				case "Deployment":
					_, perr := a.cs.AppsV1().Deployments(ns).Patch(c, name, types.StrategicMergePatchType, data, metav1.PatchOptions{})
					return perr
				case "DaemonSet":
					_, perr := a.cs.AppsV1().DaemonSets(ns).Patch(c, name, types.StrategicMergePatchType, data, metav1.PatchOptions{})
					return perr
				case "StatefulSet":
					_, perr := a.cs.AppsV1().StatefulSets(ns).Patch(c, name, types.StrategicMergePatchType, data, metav1.PatchOptions{})
					return perr
				default:
					return nil
				}
			})
			return serr
		},
	})
	if res.Err != nil {
		if apierrors.IsNotFound(res.Err) {
			log.Info("skip tls live-socket drift rollout: workload vanished mid-patch — grant refunded",
				"workload", wKey, "secret", t.secret.name)
			return
		}
		metrics.IncError(a.queue)
		log.Error(res.Err, "tls live-socket drift rollout failed", "workload", wKey, "secret", t.secret.name)
		return
	}
	if !res.Patched {
		return
	}
	rolled[wKey] = true
	log.Info("ACTION: restarted workload due to stale live TLS certificate near expiry",
		"workload", wKey, "service", t.svc.Namespace+"/"+t.svc.Name, "secret", t.secret.name)
	if res.StampErr != nil {
		metrics.IncError(a.queue)
		log.Error(res.StampErr, "tls live-socket drift persisted cooldown stamp failed", "workload", wKey)
	}
}

func (a *certDriftAuditor) resolveOwnerWorkload(ctx context.Context, pod *corev1.Pod) (kind, name string, ok bool) {
	for i := range pod.OwnerReferences {
		ref := &pod.OwnerReferences[i]
		if ref.Controller == nil || !*ref.Controller {
			continue
		}
		switch ref.Kind {
		case "DaemonSet", "StatefulSet":
			return ref.Kind, ref.Name, true
		case "ReplicaSet":
			rs, err := a.cs.AppsV1().ReplicaSets(pod.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
			if err != nil {
				return "", "", false
			}
			for j := range rs.OwnerReferences {
				r := &rs.OwnerReferences[j]
				if r.Controller != nil && *r.Controller && r.Kind == "Deployment" {
					return "Deployment", r.Name, true
				}
			}
		}
	}
	return "", "", false
}
