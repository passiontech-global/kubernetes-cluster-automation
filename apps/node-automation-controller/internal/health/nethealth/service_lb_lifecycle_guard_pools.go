// service_lb_lifecycle_guard_pools.go — Cilium/MetalLB LB IPPool address-span
// parsing and exhaustion auditing split from service_lb_lifecycle_guard.go.
package nethealth

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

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

	carryPoolKind := func(kind, reason string) {
		pred := func(_ string, lv []string) bool { return len(lv) >= 1 && lv[0] == kind }
		poolWarnRep.CarryLedgerTo(&c.poolWarnEmitted, reason, nil, pred)
		poolFailRep.CarryLedgerTo(&c.poolFailEmitted, reason, summaryRep, pred)
	}

	var pools []parsedLBPool
	ciliumObjs, err := c.SafeAllUnstructured(ctx, ciliumLBPoolV2GVR)
	if kube.IsCRDAbsent(err) {
		ciliumObjs, err = c.SafeAllUnstructured(ctx, ciliumLBPoolV2Alpha1GVR)
	}
	switch {
	case kube.IsCRDAbsent(err):
	case apierrors.IsForbidden(err):
		log.V(1).Info("CiliumLoadBalancerIPPool list skipped (403)", "error", err)
		carryPoolKind("CiliumLoadBalancerIPPool", "cilium lb ippool list forbidden (403)")
	case err != nil:
		summaryRep.InfraErr(fmt.Errorf("list cilium lb ippools: %w", err))
		carryPoolKind("CiliumLoadBalancerIPPool", "cilium lb ippool list error")
	default:
		for i := range ciliumObjs {
			if pool, ok := parseCiliumLBPool(&ciliumObjs[i]); ok {
				pools = append(pools, pool)
			}
		}
	}

	metallbObjs, err := c.SafeAllUnstructured(ctx, metallbIPPoolGVR)
	switch {
	case kube.IsCRDAbsent(err):
	case apierrors.IsForbidden(err):
		log.V(1).Info("MetalLB IPAddressPool list skipped (403)", "error", err)
		carryPoolKind("IPAddressPool", "metallb ippool list forbidden (403)")
	case err != nil:
		summaryRep.InfraErr(fmt.Errorf("list metallb ipaddresspools: %w", err))
		carryPoolKind("IPAddressPool", "metallb ippool list error")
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
