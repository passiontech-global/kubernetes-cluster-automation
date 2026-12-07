// daemonset_rollout_wedge_hostport.go — hostPort + maxSurge > 0 port-collision
// deadlock detector for daemonset-rollout-wedge.
package rollout

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func dsHasHostPortMaxSurge(ds *appsv1.DaemonSet) bool {
	if !dsIsRollingUpdate(ds) {
		return false
	}
	if ds.Status.UpdatedNumberScheduled >= ds.Status.DesiredNumberScheduled &&
		ds.Status.NumberReady >= ds.Status.DesiredNumberScheduled {
		return false
	}
	ru := ds.Spec.UpdateStrategy.RollingUpdate
	if ru == nil || ru.MaxSurge == nil {
		return false
	}
	surge, err := intstr.GetScaledValueFromIntOrPercent(
		ru.MaxSurge, int(ds.Status.DesiredNumberScheduled), true)
	if err != nil || surge <= 0 {
		return false
	}
	return dsHasHostPort(ds)
}

func dsHasHostPort(ds *appsv1.DaemonSet) bool {
	for _, c := range ds.Spec.Template.Spec.Containers {
		for _, pt := range c.Ports {
			if pt.HostPort > 0 {
				return true
			}
		}
	}
	for _, c := range ds.Spec.Template.Spec.InitContainers {
		for _, pt := range c.Ports {
			if pt.HostPort > 0 {
				return true
			}
		}
	}
	return false
}

func (p *dsRolloutWedgeCheck) scanHostPortMaxSurgeDeadlocks(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	dsList []appsv1.DaemonSet,
	podsByDS map[string][]*corev1.Pod,
	hostPortRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	type dsCand struct {
		ds      *appsv1.DaemonSet
		pending []*corev1.Pod
	}
	var cands []dsCand
	for i := range dsList {
		ds := &dsList[i]
		if !dsHasHostPortMaxSurge(ds) {
			continue
		}
		key := ds.Namespace + "/" + ds.Name
		var pend []*corev1.Pod
		for _, pod := range podsByDS[key] {
			if pod.DeletionTimestamp == nil && pod.Status.Phase == corev1.PodPending {
				pend = append(pend, pod)
			}
		}
		if len(pend) > 0 {
			cands = append(cands, dsCand{ds: ds, pending: pend})
		}
	}
	if len(cands) == 0 {
		p.hostPortSeen.Prune(func(string) bool { return false })
		return
	}

	events, err := p.AllEvents(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("list events for hostport deadlock skipped (403)", "error", err)
		} else {
			summaryRep.InfraErr(fmt.Errorf("list events for hostport deadlock: %w", err))
		}
		for k, lv := range p.hostPortEmitted.Last() {
			hostPortRep.Carry(k, lv)
		}
		return
	}
	eventsByPod := map[string][]*corev1.Event{}
	for i := range events {
		ev := &events[i]
		if ev.InvolvedObject.Kind != "Pod" {
			continue
		}
		ns := ev.InvolvedObject.Namespace
		if ns == "" {
			ns = ev.Namespace
		}
		pk := ns + "/" + ev.InvolvedObject.Name
		eventsByPod[pk] = append(eventsByPod[pk], ev)
	}

	seen := map[string]bool{}
	em := k8sevents.NewEventEmitter(p.CS, log, &p.hostPortEvents,
		hostPortDeadlockEventCooldown, 20, p.Name, now)
	for _, cand := range cands {
		ds := cand.ds
		key := ds.Namespace + "/" + ds.Name
		matched := false
		preAged := false
		for _, pod := range cand.pending {
			pk := pod.Namespace + "/" + pod.Name
			for _, ev := range eventsByPod[pk] {
				if !strings.Contains(strings.ToLower(ev.Message), "didn't have free ports") {
					continue
				}
				matched = true
				evAgeAt := ev.FirstTimestamp.Time
				if evAgeAt.IsZero() {
					evAgeAt = k8sevents.EventTime(ev)
				}
				if !pod.CreationTimestamp.IsZero() &&
					now.Sub(pod.CreationTimestamp.Time) >= hostPortDeadlockMinAge &&
					!evAgeAt.IsZero() && now.Sub(evAgeAt) >= hostPortDeadlockMinAge {
					preAged = true
					break
				}
			}
			if preAged {
				break
			}
		}
		if !matched {
			continue
		}
		first, tracked := p.hostPortSeen.Observe(key, now)
		seen[key] = true
		if !preAged && (!tracked || now.Sub(first) < hostPortDeadlockMinAge) {
			continue
		}
		hostPortRep.Flag(dsRolloutDeadlockGauge, key,
			[]string{ds.Namespace, ds.Name, dsReasonHostPortMaxSurge})
		summaryRep.Find("daemonset " + key + " " + dsReasonHostPortMaxSurge)
		em.Emit(ctx, key, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("ds-hostport-deadlock."+ds.Name, key, now),
			Namespace: ds.Namespace,
			Reason:    "DaemonSetHostPortDeadlock",
			Note: fmt.Sprintf(
				"DaemonSet %s/%s RollingUpdate has hostPort>0 and maxSurge>0 with Pending pods blocked on free ports >=%s; set maxSurge=0",
				ds.Namespace, ds.Name, hostPortDeadlockMinAge),
			Regarding: corev1.ObjectReference{
				APIVersion: "apps/v1",
				Kind:       "DaemonSet",
				Namespace:  ds.Namespace,
				Name:       ds.Name,
				UID:        ds.UID,
			},
			ReportingInstance: p.Name,
		})
	}
	p.hostPortSeen.Prune(func(k string) bool { return seen[k] })
}
