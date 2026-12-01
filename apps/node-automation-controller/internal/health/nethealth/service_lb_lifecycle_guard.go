// service_lb_lifecycle_guard.go — health check "service-lb-lifecycle-guard":
// detect-only guard identifying stuck LoadBalancer Services and Ingresses:
//  1. Service(type=LoadBalancer) or Ingress with DeletionTimestamp != nil aged
//     >= 15m inside a NON-terminating Namespace ("terminating_stuck").
//  2. Service(type=LoadBalancer) without DeletionTimestamp and empty
//     status.loadBalancer.ingress aged >= 10m ("pending_lb_ingress").
//
// Emits node_automation_service_lb_lifecycle_stuck{namespace,kind,name,reason}
// and cooldown-deduped Warning Events (ServiceLBLifecycleStuck).
package nethealth

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameServiceLBLifecycleGuard is the registry check name for service-lb-lifecycle-guard.
	CheckNameServiceLBLifecycleGuard = "service-lb-lifecycle-guard"

	svcLBTerminatingMinAge = 15 * time.Minute
	svcLBPendingMinAge     = 10 * time.Minute
	svcLBEventCooldown     = 30 * time.Minute
	svcLBMaxEventsPerSweep = 20
	svcLBEventReason       = "ServiceLBLifecycleStuck"
	svcLBVIPConflictReason = "ServiceLBVIPConflict"
	svcLBPoolWarnReason    = "ServiceLBIPPoolWarning"
	svcLBPoolCritReason    = "ServiceLBIPPoolCritical"

	svcLBReasonTerminatingStuck = "terminating_stuck"
	svcLBReasonPendingIngress   = "pending_lb_ingress"

	svcLBPoolWarnPct = 80.0
	svcLBPoolFailPct = 90.0
)

var (
	ciliumLBPoolV2GVR = schema.GroupVersionResource{
		Group: "cilium.io", Version: "v2", Resource: "ciliumloadbalancerippools",
	}
	ciliumLBPoolV2Alpha1GVR = schema.GroupVersionResource{
		Group: "cilium.io", Version: "v2alpha1", Resource: "ciliumloadbalancerippools",
	}
	metallbIPPoolGVR = schema.GroupVersionResource{
		Group: "metallb.io", Version: "v1beta1", Resource: "ipaddresspools",
	}

	serviceLBLifecycleStuckGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_service_lb_lifecycle_stuck",
		Help: "1 while a LoadBalancer Service or Ingress is stuck terminating >=15m in a non-terminating namespace or a LoadBalancer Service lacks ingress >=10m.",
	}, []string{"namespace", "kind", "name", "reason"})

	serviceLBIPPoolWarningGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_lb_ippool_warning",
		Help: "1 while a Cilium or MetalLB LoadBalancer IPPool reaches >=80% occupancy.",
	}, []string{"kind", "namespace", "name"})

	serviceLBIPPoolExhaustedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_lb_ippool_exhausted",
		Help: "1 while a Cilium or MetalLB LoadBalancer IPPool reaches >=90% occupancy.",
	}, []string{"kind", "namespace", "name"})

	serviceLBVIPConflictGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_service_lb_vip_conflict",
		Help: "1 while multiple non-sharing LoadBalancer Services claim the same static spec.loadBalancerIP.",
	}, []string{"ip"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		serviceLBLifecycleStuckGauge,
		serviceLBIPPoolWarningGauge,
		serviceLBIPPoolExhaustedGauge,
		serviceLBVIPConflictGauge,
	)
}

type serviceLBLifecycleGuardCheck struct {
	*probefw.Deps

	firstSeen       state.FirstSeenLedger
	emitted         state.GaugeLedger[string]
	poolWarnEmitted state.GaugeLedger[string]
	poolFailEmitted state.GaugeLedger[string]
	vipEmitted      state.GaugeLedger[string]
	eventCooldown   state.CooldownSet
}

// NewServiceLBLifecycleGuardCheck constructs the service-lb-lifecycle-guard check.
func NewServiceLBLifecycleGuardCheck(d *probefw.Deps) probefw.Check {
	return &serviceLBLifecycleGuardCheck{Deps: d}
}

type serviceLBFinding struct {
	apiVersion string
	kind       string
	ns         string
	name       string
	uid        types.UID
	reason     string
	detail     string
}

func (c *serviceLBLifecycleGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, svcLBEventCooldown)

	svcs, err := c.AllServices(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list services: %w", err)}
	}
	nss, err := c.AllNamespaces(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list namespaces: %w", err)}
	}

	terminatingNS := make(map[string]bool)
	for i := range nss {
		ns := &nss[i]
		if ns.DeletionTimestamp != nil || ns.Status.Phase == corev1.NamespaceTerminating {
			terminatingNS[ns.Name] = true
		}
	}

	var rep, poolWarnRep, poolFailRep, vipRep, summaryRep probefw.SweepReport
	var findings []serviceLBFinding
	liveFirstSeen := map[string]bool{}
	staticVIPs := map[string][]*corev1.Service{}
	allocatedIPSet := map[netip.Addr]bool{}

	for i := range svcs {
		svc := &svcs[i]
		if svc.Spec.Type != corev1.ServiceTypeLoadBalancer {
			continue
		}
		if svc.DeletionTimestamp == nil {
			if ip := strings.TrimSpace(svc.Spec.LoadBalancerIP); ip != "" && !svcAllowsSharedVIP(svc) {
				staticVIPs[ip] = append(staticVIPs[ip], svc)
			}
			for _, ing := range svc.Status.LoadBalancer.Ingress {
				if addr, err := netip.ParseAddr(strings.TrimSpace(ing.IP)); err == nil {
					allocatedIPSet[addr] = true
				}
			}
		}
		if svc.DeletionTimestamp != nil {
			if !terminatingNS[svc.Namespace] && kube.AgeAtLeast(svc.DeletionTimestamp.Time, now, svcLBTerminatingMinAge) {
				findings = append(findings, serviceLBFinding{
					apiVersion: "v1",
					kind:       "Service",
					ns:         svc.Namespace,
					name:       svc.Name,
					uid:        svc.UID,
					reason:     svcLBReasonTerminatingStuck,
					detail:     fmt.Sprintf("LoadBalancer Service %s/%s stuck terminating >=%s", svc.Namespace, svc.Name, svcLBTerminatingMinAge),
				})
			}
			continue
		}
		if len(svc.Status.LoadBalancer.Ingress) == 0 {
			persisted := false
			if !svc.CreationTimestamp.IsZero() {
				persisted = kube.AgeAtLeast(svc.CreationTimestamp.Time, now, svcLBPendingMinAge)
			} else {
				fsKey := "svc/" + svc.Namespace + "/" + svc.Name + "/" + string(svc.UID)
				liveFirstSeen[fsKey] = true
				persisted = probefw.Persisted(&c.firstSeen, fsKey, now, svcLBPendingMinAge, log)
			}
			if persisted {
				findings = append(findings, serviceLBFinding{
					apiVersion: "v1",
					kind:       "Service",
					ns:         svc.Namespace,
					name:       svc.Name,
					uid:        svc.UID,
					reason:     svcLBReasonPendingIngress,
					detail:     fmt.Sprintf("LoadBalancer Service %s/%s has empty status.loadBalancer.ingress >=%s", svc.Namespace, svc.Name, svcLBPendingMinAge),
				})
			}
		}
	}

	ings, ingErr := c.AllIngresses(ctx)
	switch {
	case ingErr == nil:
		for i := range ings {
			ing := &ings[i]
			if ing.DeletionTimestamp == nil || terminatingNS[ing.Namespace] {
				continue
			}
			if kube.AgeAtLeast(ing.DeletionTimestamp.Time, now, svcLBTerminatingMinAge) {
				findings = append(findings, serviceLBFinding{
					apiVersion: "networking.k8s.io/v1",
					kind:       "Ingress",
					ns:         ing.Namespace,
					name:       ing.Name,
					uid:        ing.UID,
					reason:     svcLBReasonTerminatingStuck,
					detail:     fmt.Sprintf("Ingress %s/%s stuck terminating >=%s", ing.Namespace, ing.Name, svcLBTerminatingMinAge),
				})
			}
		}
	case apierrors.IsForbidden(ingErr) || kube.IsCRDAbsent(ingErr):
		log.V(1).Info("Ingress list skipped", "error", ingErr)
	default:
		return probefw.Result{Infra: fmt.Errorf("list ingresses: %w", ingErr)}
	}

	c.firstSeen.Prune(func(k string) bool { return liveFirstSeen[k] })

	slices.SortFunc(findings, func(a, b serviceLBFinding) int {
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.kind, b.kind); x != 0 {
			return x
		}
		if x := cmp.Compare(a.name, b.name); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})

	for _, f := range findings {
		tupleKey := f.ns + "/" + f.kind + "/" + f.name + "/" + f.reason
		rep.Flag(serviceLBLifecycleStuckGauge, tupleKey,
			[]string{f.ns, f.kind, f.name, f.reason})
		summaryRep.Find(fmt.Sprintf("%s/%s/%s (%s)", f.ns, f.kind, f.name, f.reason))
	}

	c.emitEvents(ctx, log, now, findings)

	c.auditVIPConflicts(ctx, log, now, staticVIPs, &vipRep, &summaryRep)
	c.auditLBIPPools(ctx, log, now, allocatedIPSet, &poolWarnRep, &poolFailRep, &summaryRep)

	rep.Close(&c.emitted, serviceLBLifecycleStuckGauge.DeleteLabelValues)
	poolWarnRep.Close(&c.poolWarnEmitted, serviceLBIPPoolWarningGauge.DeleteLabelValues)
	poolFailRep.Close(&c.poolFailEmitted, serviceLBIPPoolExhaustedGauge.DeleteLabelValues)
	vipRep.Close(&c.vipEmitted, serviceLBVIPConflictGauge.DeleteLabelValues)
	return summaryRep.Verdict("service/ingress lb lifecycle stuck: ", ", ")
}

func (c *serviceLBLifecycleGuardCheck) emitEvents(ctx context.Context, log logr.Logger, now time.Time, findings []serviceLBFinding) {
	emitted := 0
	for _, f := range findings {
		if emitted >= svcLBMaxEventsPerSweep {
			log.Info("SKIP rest: service-lb-lifecycle-guard event cap reached",
				"cap", svcLBMaxEventsPerSweep)
			break
		}
		cooldownKey := "svclb." + f.ns + "." + f.kind + "." + f.name + "." + f.reason
		if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cooldownKey, svcLBEventCooldown, now, kube.WarningEvent{
			Namespace: f.ns,
			Regarding: corev1.ObjectReference{
				APIVersion: f.apiVersion,
				Kind:       f.kind,
				Namespace:  f.ns,
				Name:       f.name,
				UID:        f.uid,
			},
			Reason:            svcLBEventReason,
			Note:              f.detail,
			ReportingInstance: cmp.Or(c.Name, CheckNameServiceLBLifecycleGuard),
		}) {
			emitted++
		}
	}
}

func svcAllowsSharedVIP(svc *corev1.Service) bool {
	if svc.Annotations == nil {
		return false
	}
	return svc.Annotations["lbipam.cilium.io/sharing-key"] != "" ||
		svc.Annotations["metallb.universe.tf/allow-shared-ip"] != ""
}

func (c *serviceLBLifecycleGuardCheck) auditVIPConflicts(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	staticVIPs map[string][]*corev1.Service,
	vipRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	var conflictIPs []string
	for ip, list := range staticVIPs {
		if len(list) >= 2 {
			conflictIPs = append(conflictIPs, ip)
		}
	}
	slices.Sort(conflictIPs)
	for _, ip := range conflictIPs {
		list := staticVIPs[ip]
		slices.SortFunc(list, func(a, b *corev1.Service) int {
			if d := cmp.Compare(a.Namespace, b.Namespace); d != 0 {
				return d
			}
			return cmp.Compare(a.Name, b.Name)
		})
		names := make([]string, len(list))
		for i, s := range list {
			names[i] = s.Namespace + "/" + s.Name
		}
		vipRep.Flag(serviceLBVIPConflictGauge, ip, []string{ip})
		summaryRep.Find(fmt.Sprintf("vip_conflict/%s (%s)", ip, strings.Join(names, ",")))
		lead := list[0]
		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "vip-conflict/"+ip,
			svcLBEventCooldown, now, kube.WarningEvent{
				Name:      kube.TruncatedEventName("lb-vip-conflict."+lead.Name, ip, now),
				Namespace: lead.Namespace,
				Reason:    svcLBVIPConflictReason,
				Note: fmt.Sprintf("LoadBalancer static spec.loadBalancerIP %s claimed by multiple Services: %s",
					ip, strings.Join(names, ", ")),
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Service",
					Namespace:  lead.Namespace,
					Name:       lead.Name,
					UID:        lead.UID,
				},
				ReportingInstance: cmp.Or(c.Name, CheckNameServiceLBLifecycleGuard),
			})
	}
}

// safeAllUnstructured wraps c.AllUnstructured so fake dynamic clients that panic
// on unregistered GVRs map cleanly to NotFound (kube.IsCRDAbsent).
func (c *serviceLBLifecycleGuardCheck) safeAllUnstructured(ctx context.Context, gvr schema.GroupVersionResource) (items []unstructured.Unstructured, err error) {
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
