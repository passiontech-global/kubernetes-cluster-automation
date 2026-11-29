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
	"math"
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

type lbAddrSpan struct {
	prefix    netip.Prefix
	hasPrefix bool
	start     netip.Addr
	end       netip.Addr
}

func (s lbAddrSpan) contains(a netip.Addr) bool {
	if s.hasPrefix {
		return s.prefix.Contains(a)
	}
	return a.BitLen() == s.start.BitLen() && !a.Less(s.start) && !s.end.Less(a)
}

func (s lbAddrSpan) capacity() uint64 {
	if s.hasPrefix {
		hostBits := s.prefix.Addr().BitLen() - s.prefix.Bits()
		if hostBits >= 62 {
			return math.MaxUint64 / 2
		}
		return uint64(1) << hostBits
	}
	if s.start.BitLen() != s.end.BitLen() || s.end.Less(s.start) {
		return 0
	}
	if s.start.Is4() {
		a, b := s.start.As4(), s.end.As4()
		va := uint64(a[0])<<24 | uint64(a[1])<<16 | uint64(a[2])<<8 | uint64(a[3])
		vb := uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
		return vb - va + 1
	}
	// IPv6 range diff (cap high differences safely).
	a, b := s.start.As16(), s.end.As16()
	for i := 0; i < 8; i++ {
		if a[i] != b[i] {
			return math.MaxUint64 / 2
		}
	}
	var loA, loB uint64
	for i := 8; i < 16; i++ {
		loA = (loA << 8) | uint64(a[i])
		loB = (loB << 8) | uint64(b[i])
	}
	if loB < loA {
		return 0
	}
	if loB-loA == math.MaxUint64 {
		return math.MaxUint64
	}
	return loB - loA + 1
}

type parsedLBPool struct {
	kind  string
	ns    string
	name  string
	uid   types.UID
	spans []lbAddrSpan
}

func (c *serviceLBLifecycleGuardCheck) auditLBIPPools(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	allocatedIPSet map[netip.Addr]bool,
	poolWarnRep *probefw.SweepReport,
	poolFailRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	if c.Dyn == nil {
		return
	}

	var pools []parsedLBPool
	ciliumObjs, err := c.safeAllUnstructured(ctx, ciliumLBPoolV2GVR)
	if kube.IsCRDAbsent(err) {
		ciliumObjs, err = c.safeAllUnstructured(ctx, ciliumLBPoolV2Alpha1GVR)
	}
	switch {
	case kube.IsCRDAbsent(err):
	case apierrors.IsForbidden(err):
		log.V(1).Info("CiliumLoadBalancerIPPool list skipped (403)", "error", err)
		poolFailRep.CarryLedgerTo(&c.poolFailEmitted, "cilium lb ippool list forbidden (403)", summaryRep,
			func(_ string, lv []string) bool { return len(lv) >= 1 && lv[0] == "CiliumLoadBalancerIPPool" })
	case err != nil:
		summaryRep.InfraErr(fmt.Errorf("list cilium lb ippools: %w", err))
		poolFailRep.CarryLedgerTo(&c.poolFailEmitted, "cilium lb ippool list error", summaryRep,
			func(_ string, lv []string) bool { return len(lv) >= 1 && lv[0] == "CiliumLoadBalancerIPPool" })
	default:
		for i := range ciliumObjs {
			if pool, ok := parseCiliumLBPool(&ciliumObjs[i]); ok {
				pools = append(pools, pool)
			}
		}
	}

	metallbObjs, err := c.safeAllUnstructured(ctx, metallbIPPoolGVR)
	switch {
	case kube.IsCRDAbsent(err):
	case apierrors.IsForbidden(err):
		log.V(1).Info("MetalLB IPAddressPool list skipped (403)", "error", err)
		poolFailRep.CarryLedgerTo(&c.poolFailEmitted, "metallb ippool list forbidden (403)", summaryRep,
			func(_ string, lv []string) bool { return len(lv) >= 1 && lv[0] == "IPAddressPool" })
	case err != nil:
		summaryRep.InfraErr(fmt.Errorf("list metallb ipaddresspools: %w", err))
		poolFailRep.CarryLedgerTo(&c.poolFailEmitted, "metallb ippool list error", summaryRep,
			func(_ string, lv []string) bool { return len(lv) >= 1 && lv[0] == "IPAddressPool" })
	default:
		for i := range metallbObjs {
			if pool, ok := parseMetalLBPool(&metallbObjs[i]); ok {
				pools = append(pools, pool)
			}
		}
	}

	for _, pool := range pools {
		var capacity uint64
		for _, sp := range pool.spans {
			capPart := sp.capacity()
			if capacity > math.MaxUint64-capPart {
				capacity = math.MaxUint64
			} else {
				capacity += capPart
			}
		}
		if capacity == 0 {
			continue
		}
		var used uint64
		for addr := range allocatedIPSet {
			for _, sp := range pool.spans {
				if sp.contains(addr) {
					used++
					break
				}
			}
		}
		pct := (float64(used) * 100.0) / float64(capacity)
		key := pool.kind + "/" + pool.ns + "/" + pool.name
		evNS := cmp.Or(pool.ns, "kube-system")
		apiVer := "metallb.io/v1beta1"
		if pool.kind == "CiliumLoadBalancerIPPool" {
			apiVer = "cilium.io/v2"
		}
		switch {
		case pct >= svcLBPoolFailPct:
			poolFailRep.Flag(serviceLBIPPoolExhaustedGauge, key, []string{pool.kind, pool.ns, pool.name})
			summaryRep.Find(fmt.Sprintf("%s/%s (ippool=%.0f%% %d/%d)", pool.kind, pool.name, pct, used, capacity))
			probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "lb-ippool-crit/"+key,
				svcLBEventCooldown, now, kube.WarningEvent{
					Name:      kube.TruncatedEventName("lb-pool-crit."+pool.name, key, now),
					Namespace: evNS,
					Reason:    svcLBPoolCritReason,
					Note: fmt.Sprintf("%s %s at %.1f%% capacity (%d/%d IPs allocated >=90%%)",
						pool.kind, pool.name, pct, used, capacity),
					Regarding: corev1.ObjectReference{
						APIVersion: apiVer,
						Kind:       pool.kind,
						Namespace:  pool.ns,
						Name:       pool.name,
						UID:        pool.uid,
					},
					ReportingInstance: cmp.Or(c.Name, CheckNameServiceLBLifecycleGuard),
				})
		case pct >= svcLBPoolWarnPct:
			poolWarnRep.Flag(serviceLBIPPoolWarningGauge, key, []string{pool.kind, pool.ns, pool.name})
			log.Info("WARN: LB IPPool occupancy >=80%", "kind", pool.kind, "pool", pool.name,
				"used", used, "capacity", capacity, "pct", fmt.Sprintf("%.1f%%", pct))
			probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "lb-ippool-warn/"+key,
				svcLBEventCooldown, now, kube.WarningEvent{
					Name:      kube.TruncatedEventName("lb-pool-warn."+pool.name, key, now),
					Namespace: evNS,
					Reason:    svcLBPoolWarnReason,
					Note: fmt.Sprintf("%s %s at %.1f%% capacity (%d/%d IPs allocated >=80%%)",
						pool.kind, pool.name, pct, used, capacity),
					Regarding: corev1.ObjectReference{
						APIVersion: apiVer,
						Kind:       pool.kind,
						Namespace:  pool.ns,
						Name:       pool.name,
						UID:        pool.uid,
					},
					ReportingInstance: cmp.Or(c.Name, CheckNameServiceLBLifecycleGuard),
				})
		}
	}
}

func parseCiliumLBPool(obj *unstructured.Unstructured) (parsedLBPool, bool) {
	if disabled, _ := kube.NestedBool(obj.Object, "spec", "disabled"); disabled {
		return parsedLBPool{}, false
	}
	blocks, ok := kube.NestedSlice(obj.Object, "spec", "blocks")
	if !ok || len(blocks) == 0 {
		return parsedLBPool{}, false
	}
	var spans []lbAddrSpan
	for _, raw := range blocks {
		bm, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if cidr, _ := kube.NestedString(bm, "cidr"); cidr != "" {
			if p, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err == nil {
				spans = append(spans, lbAddrSpan{prefix: p, hasPrefix: true})
			}
			continue
		}
		startS, _ := kube.NestedString(bm, "start")
		stopS, _ := kube.NestedString(bm, "stop")
		if startS != "" && stopS != "" {
			if a, errA := netip.ParseAddr(strings.TrimSpace(startS)); errA == nil {
				if b, errB := netip.ParseAddr(strings.TrimSpace(stopS)); errB == nil {
					spans = append(spans, lbAddrSpan{start: a, end: b})
				}
			}
		}
	}
	if len(spans) == 0 {
		return parsedLBPool{}, false
	}
	return parsedLBPool{
		kind:  "CiliumLoadBalancerIPPool",
		ns:    obj.GetNamespace(),
		name:  obj.GetName(),
		uid:   obj.GetUID(),
		spans: spans,
	}, true
}

func parseMetalLBPool(obj *unstructured.Unstructured) (parsedLBPool, bool) {
	addrs, ok := kube.NestedStringSlice(obj.Object, "spec", "addresses")
	if !ok || len(addrs) == 0 {
		return parsedLBPool{}, false
	}
	var spans []lbAddrSpan
	for _, entry := range addrs {
		entry = strings.TrimSpace(entry)
		if startS, stopS, hasDash := strings.Cut(entry, "-"); hasDash {
			if a, errA := netip.ParseAddr(strings.TrimSpace(startS)); errA == nil {
				if b, errB := netip.ParseAddr(strings.TrimSpace(stopS)); errB == nil {
					spans = append(spans, lbAddrSpan{start: a, end: b})
				}
			}
			continue
		}
		if p, err := netip.ParsePrefix(entry); err == nil {
			spans = append(spans, lbAddrSpan{prefix: p, hasPrefix: true})
		} else if a, err := netip.ParseAddr(entry); err == nil {
			spans = append(spans, lbAddrSpan{start: a, end: a})
		}
	}
	if len(spans) == 0 {
		return parsedLBPool{}, false
	}
	return parsedLBPool{
		kind:  "IPAddressPool",
		ns:    obj.GetNamespace(),
		name:  obj.GetName(),
		uid:   obj.GetUID(),
		spans: spans,
	}, true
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
