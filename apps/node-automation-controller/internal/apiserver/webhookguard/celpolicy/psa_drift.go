// psa_drift.go — Pod Security Admission (PSA) label drift audit (#4).
//
// Audits active Namespaces carrying pod-security.kubernetes.io/enforce
// (baseline or restricted) against currently Running Pods in those namespaces
// for violations (privileged: true, hostNetwork/hostPID/hostIPC: true, and
// runAsNonRoot / runAsUser=0 conflicts on restricted) that would silently
// block ReplicaSet pod recreation on rollout or eviction.
//
// Emits GaugeLedger-managed node_automation_psa_drift_violations{namespace,level}
// and 1h-rate-limited Warning Events (PSALabelDriftDetected) on the Namespace.
package celpolicy

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	psaEnforceLabel   = "pod-security.kubernetes.io/enforce"
	psaLevelBaseline  = "baseline"
	psaLevelRestrict  = "restricted"
	psaEventCooldown  = time.Hour
	psaMaxSamplePods  = 3
	psaListScopeLimit = 3
)

type psaViolationSummary struct {
	count   int
	samples []string
	reasons map[string]bool
}

func (s *Sweeper) sweepPSADrift(ctx context.Context, snap *guardstate.Snapshot) error {
	if snap == nil || snap.G == nil || snap.G.CS == nil {
		return nil
	}
	g := snap.G
	log := logf.FromContext(ctx)
	now := g.Now.Now()
	s.psaDriftEmitted.Begin()
	s.psaEventCooldown.PruneExpired(now, 2*psaEventCooldown)

	enforced, enforcedNames, ok := enforcedPSANamespaces(snap)
	if !ok {
		s.carryPSADriftAll()
		return nil
	}
	if len(enforcedNames) == 0 {
		s.psaDriftEmitted.Prune(metrics.PSADriftViolations.DeleteLabelValues)
		return nil
	}

	summaries := map[string]*psaViolationSummary{}
	recordPod := func(pod *corev1.Pod, level string) {
		if pod.Status.Phase != corev1.PodRunning || pod.DeletionTimestamp != nil {
			return
		}
		reasons := psaPodViolations(pod, level)
		if len(reasons) == 0 {
			return
		}
		sum := summaries[pod.Namespace]
		if sum == nil {
			sum = &psaViolationSummary{reasons: map[string]bool{}}
			summaries[pod.Namespace] = sum
		}
		sum.count++
		if len(sum.samples) < psaMaxSamplePods {
			sum.samples = append(sum.samples, pod.Name)
		}
		for _, r := range reasons {
			sum.reasons[r] = true
		}
	}

	opts := metav1.ListOptions{
		FieldSelector: "status.phase=Running",
		Limit:         guardstate.ListPageSize,
	}

	var listErr error
	switch {
	case g.Census != nil:
		pods, err := g.Census.Pods(ctx, g.CS)
		if err != nil {
			clear(summaries)
			s.carryPSADriftAll()
			if !apierrors.IsForbidden(err) {
				listErr = fmt.Errorf("list running pods for PSA drift audit: %w", err)
			}
		} else {
			for i := range pods {
				ns := enforced[pods[i].Namespace]
				if ns == nil {
					continue
				}
				recordPod(&pods[i], ns.Labels[psaEnforceLabel])
			}
		}
	case len(enforcedNames) <= psaListScopeLimit:
		for _, nsName := range enforcedNames {
			lvl := enforced[nsName].Labels[psaEnforceLabel]
			err := kube.ListEach(ctx, opts, kube.Pods(g.CS, nsName), func(items []corev1.Pod) error {
				for i := range items {
					recordPod(&items[i], lvl)
				}
				return nil
			})
			if err != nil {
				delete(summaries, nsName)
				s.carryPSADriftNamespace(nsName)
				if !apierrors.IsForbidden(err) && !apierrors.IsNotFound(err) && listErr == nil {
					listErr = fmt.Errorf("list running pods in PSA namespace %s: %w", nsName, err)
				}
			}
		}
	default:
		err := kube.ListEach(ctx, opts, kube.Pods(g.CS, metav1.NamespaceAll), func(items []corev1.Pod) error {
			for i := range items {
				ns := enforced[items[i].Namespace]
				if ns == nil {
					continue
				}
				recordPod(&items[i], ns.Labels[psaEnforceLabel])
			}
			return nil
		})
		if err != nil {
			clear(summaries)
			s.carryPSADriftAll()
			if !apierrors.IsForbidden(err) {
				listErr = fmt.Errorf("list running pods for PSA drift audit: %w", err)
			}
		}
	}

	for _, nsName := range enforcedNames {
		sum := summaries[nsName]
		if sum == nil || sum.count == 0 {
			continue
		}
		ns := enforced[nsName]
		lvl := ns.Labels[psaEnforceLabel]
		s.psaDriftEmitted.Set(metrics.PSADriftViolations, float64(sum.count), nsName+"/"+lvl, nsName, lvl)

		cdKey := "psadrift/" + nsName + "/" + lvl
		if s.psaEventCooldown.CooledDown(cdKey, psaEventCooldown, now) {
			continue
		}
		reasonList := make([]string, 0, len(sum.reasons))
		for r := range sum.reasons {
			reasonList = append(reasonList, r)
		}
		slices.Sort(reasonList)
		note := fmt.Sprintf("Namespace %q enforces Pod Security %q, but %d running pod(s) violate it (%s; e.g. %s) — new pods will be rejected on rollout",
			nsName, lvl, sum.count, strings.Join(reasonList, ", "), strings.Join(sum.samples, ", "))
		if err := k8sevents.EmitWarningEvent(ctx, g.CS, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("psa-label-drift."+nsName, cdKey, now),
			Namespace: nsName,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Namespace",
				Namespace:  nsName,
				Name:       nsName,
				UID:        ns.UID,
			},
			Reason:            "PSALabelDriftDetected",
			Note:              note,
			ReportingInstance: g.Queue,
			Now:               now,
		}); err != nil {
			log.V(1).Info("PSA label drift Warning Event emit failed", "namespace", nsName, "error", err)
			continue
		}
		s.psaEventCooldown.Stamp(cdKey, now)
		log.Info("EVENT: PSALabelDriftDetected", "namespace", nsName, "level", lvl, "violations", sum.count)
	}

	s.psaDriftEmitted.Prune(metrics.PSADriftViolations.DeleteLabelValues)
	return listErr
}

func enforcedPSANamespaces(snap *guardstate.Snapshot) (map[string]*corev1.Namespace, []string, bool) {
	if snap.NSErr != nil || snap.NS == nil {
		return nil, nil, false
	}
	enforced := map[string]*corev1.Namespace{}
	var names []string
	for i := range snap.NS.Items {
		ns := &snap.NS.Items[i]
		if ns.DeletionTimestamp != nil || ns.Status.Phase == corev1.NamespaceTerminating {
			continue
		}
		lvl := ns.Labels[psaEnforceLabel]
		if lvl != psaLevelBaseline && lvl != psaLevelRestrict {
			continue
		}
		enforced[ns.Name] = ns
		names = append(names, ns.Name)
	}
	slices.Sort(names)
	return enforced, names, true
}

func (s *Sweeper) carryPSADriftAll() {
	for k, lv := range s.psaDriftEmitted.Last() {
		s.psaDriftEmitted.Emit(k, lv...)
	}
}

func (s *Sweeper) carryPSADriftNamespace(ns string) {
	for k, lv := range s.psaDriftEmitted.Last() {
		if len(lv) >= 1 && lv[0] == ns {
			s.psaDriftEmitted.Emit(k, lv...)
		}
	}
}

func psaPodViolations(pod *corev1.Pod, level string) []string {
	var reasons []string
	if pod.Spec.HostNetwork || pod.Spec.HostPID || pod.Spec.HostIPC {
		reasons = append(reasons, "host_namespace")
	}

	privileged := false
	runAsNonRootConflict := false

	podNonRoot := false
	if pod.Spec.SecurityContext != nil {
		if pod.Spec.SecurityContext.RunAsNonRoot != nil {
			if !*pod.Spec.SecurityContext.RunAsNonRoot {
				runAsNonRootConflict = true
			} else {
				podNonRoot = true
			}
		}
		if pod.Spec.SecurityContext.RunAsUser != nil && *pod.Spec.SecurityContext.RunAsUser == 0 {
			runAsNonRootConflict = true
		}
	}

	checkSC := func(sc *corev1.SecurityContext) {
		if sc != nil && sc.Privileged != nil && *sc.Privileged {
			privileged = true
		}
		if level != psaLevelRestrict {
			return
		}
		if sc != nil && sc.RunAsUser != nil && *sc.RunAsUser == 0 {
			runAsNonRootConflict = true
		}
		effectiveNonRoot := podNonRoot
		if sc != nil && sc.RunAsNonRoot != nil {
			effectiveNonRoot = *sc.RunAsNonRoot
		}
		if !effectiveNonRoot {
			runAsNonRootConflict = true
		}
	}

	for i := range pod.Spec.InitContainers {
		checkSC(pod.Spec.InitContainers[i].SecurityContext)
	}
	for i := range pod.Spec.Containers {
		checkSC(pod.Spec.Containers[i].SecurityContext)
	}
	for i := range pod.Spec.EphemeralContainers {
		checkSC(pod.Spec.EphemeralContainers[i].SecurityContext)
	}

	if privileged {
		reasons = append(reasons, "privileged")
	}
	if level == psaLevelRestrict && runAsNonRootConflict {
		reasons = append(reasons, "run_as_non_root")
	}
	return reasons
}
