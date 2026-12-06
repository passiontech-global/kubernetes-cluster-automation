// nxdomain_probe.go — G8 active NXDOMAIN staleness probe and staggered
// 1-pod bounce for live ClusterIP Services returning NXDOMAIN despite
// having >= 1 Ready EndpointSlice addresses.
//
// Safety invariants:
//   - Only probes ClusterIP Services (non-headless, non-terminating) with >=1
//     Ready EndpointSlice addresses.
//   - Double-checks live Service + EndpointSlices right after NXDOMAIN so
//     recently deleted or drained services never false-trip.
//   - Requires >= 2 Ready CoreDNS pods (and Deployment ReadyReplicas >= 2 when
//     present) before bouncing; evicts at most 1 pod per sweep.
//   - Uses heal.EvictPodNotFound (PDB-safe Eviction + UIDDeleteOptions +
//     dry-run + L1 yield), heal.Gate (d.Maintenance + PartitionGuard + budget),
//     per-pod & stagger cooldowns, and TargetBreaker.
package corednswatchdog

import (
	"context"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	corednsMinReadyForNXDOMAINBounce = 2
	corednsNXDOMAINStaggerCooldown   = 5 * time.Minute
	defaultClusterDomain             = "cluster.local"
)

func (w *coreDNSWatchdog) effClusterDomain() string {
	if w.clusterDomain != "" {
		return w.clusterDomain
	}
	return defaultClusterDomain
}

type liveClusterIPTarget struct {
	ns   string
	name string
	fqdn string
}

func (w *coreDNSWatchdog) sweepNXDOMAINStale(
	ctx context.Context,
	podIP map[string]string,
	podUID map[string]types.UID,
	podNode map[string]string,
	podMap map[string]*corev1.Pod,
) error {
	log := logf.FromContext(ctx)
	if w.nxdomainProbeDisabled || w.cs == nil || len(podIP) == 0 {
		return nil
	}

	target, ok := w.pickLiveReadyClusterIPTarget(ctx)
	if !ok {
		return nil
	}

	var names []string
	for name, ip := range podIP {
		if ip != "" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	if len(names) == 0 {
		return nil
	}

	type nxRes struct {
		nxdomain bool
		err      error
	}
	results := make([]nxRes, len(names))
	boundedForEach(names, func(i int) {
		results[i].nxdomain, results[i].err = w.checkPodNXDOMAIN(ctx, podIP[names[i]], target.fqdn)
	})

	var nxdomainPods []string
	okCount := 0
	for i, name := range names {
		if results[i].err != nil {
			continue
		}
		okCount++
		if results[i].nxdomain {
			nxdomainPods = append(nxdomainPods, name)
		}
	}
	pol := heal.ResolvePolicy(ctx, nil)
	targetKey := "nxdomain/" + corednsNS + "/coredns"

	if len(nxdomainPods) == 0 {
		if okCount > 0 {
			pol.RecordTargetHealthy(w.queue, targetKey)
		}
		return nil
	}

	// Double-check Service + EndpointSlices live immediately so a recently
	// deleted or drained Service cannot trigger a false NXDOMAIN bounce.
	confirmedLive, confirmErr := w.confirmLiveReadyClusterIPTarget(ctx, target.ns, target.name)
	if confirmErr != nil {
		log.Info("SKIP nxdomain bounce: live endpoint re-check failed — fail closed",
			"service", target.ns+"/"+target.name, "error", confirmErr)
		return nil
	}
	if !confirmedLive {
		log.Info("SKIP nxdomain bounce: service disappeared or lost ready endpoints on double-check",
			"service", target.ns+"/"+target.name, "fqdn", target.fqdn)
		return nil
	}

	// Require >= 2 Ready CoreDNS pods before bouncing one replica.
	if len(podIP) < corednsMinReadyForNXDOMAINBounce {
		log.Info("SKIP nxdomain bounce: fewer than 2 Ready CoreDNS pods — refusing single-replica disruption",
			"readyPods", len(podIP), "fqdn", target.fqdn, "nxdomainPods", nxdomainPods)
		return nil
	}
	deploy, depErr := w.cs.AppsV1().Deployments(corednsNS).Get(ctx, "coredns", metav1.GetOptions{})
	if depErr == nil && deploy != nil && deploy.Status.ReadyReplicas < corednsMinReadyForNXDOMAINBounce {
		log.Info("SKIP nxdomain bounce: deploy/coredns ReadyReplicas < 2",
			"readyReplicas", deploy.Status.ReadyReplicas, "fqdn", target.fqdn)
		return nil
	} else if depErr != nil && !apierrors.IsNotFound(depErr) {
		return fmt.Errorf("get deployment %s/coredns: %w", corednsNS, depErr)
	}

	gateNow := w.nowTime()
	if deploy != nil {
		if last, ok := kube.ParseAnnoTime(deploy.Annotations[corednsTSAnno]); ok && !last.IsZero() &&
			gateNow.Sub(last) < corednsCooldownS*time.Second {
			log.Info("SKIP nxdomain bounce: coredns deployment cooldown active",
				"cooldown", corednsCooldownS*time.Second)
			return nil
		}
	}
	if w.nxdomainHeals.CooledDown("nxdomain-stagger", corednsNXDOMAINStaggerCooldown, gateNow) {
		log.Info("SKIP nxdomain bounce: staggered nxdomain cooldown active",
			"cooldown", corednsNXDOMAINStaggerCooldown)
		return nil
	}

	// Select at most 1 non-cooled pod (staggered 1-pod bounce).
	var candidateName string
	var candidateCoolKey string
	for _, name := range nxdomainPods {
		ck := string(podUID[name])
		if ck == "" {
			ck = name
		}
		if w.podHeals.CooledDown(ck, corednsCooldownS*time.Second, gateNow) {
			continue
		}
		candidateName = name
		candidateCoolKey = ck
		break
	}
	if candidateName == "" {
		return nil
	}

	if allowed, reason := pol.TryAcquireTarget(w.queue, targetKey, gateNow); !allowed {
		log.Info("DEFER nxdomain bounce: target circuit breaker open",
			"target", targetKey, "pod", candidateName, "reason", reason)
		return nil
	}

	proceed, unverifiable := heal.Gate(ctx, log, w.verdict, w.cs, w.dyn, "coredns-nxdomain", gateNow)
	if unverifiable {
		pol.RefundTarget(w.queue, targetKey, gateNow)
		metrics.IncError(w.queue)
		return nil
	}
	if !proceed {
		pol.RefundTarget(w.queue, targetKey, gateNow)
		return nil
	}

	pod := podMap[candidateName]
	if pod == nil {
		pod = &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: candidateName, Namespace: corednsNS, UID: podUID[candidateName],
			},
			Spec: corev1.PodSpec{NodeName: podNode[candidateName]},
		}
	}
	evicted, refused, notFound, err := heal.EvictPodNotFound(ctx, w.cs, nil, "", pod, gateNow)
	switch {
	case notFound, refused, err == nil && !evicted:
		pol.RefundTarget(w.queue, targetKey, gateNow)
		pol.RefundGrant(gateNow)
		return nil
	case err != nil:
		pol.RefundTarget(w.queue, targetKey, gateNow)
		return fmt.Errorf("evict nxdomain-stale coredns pod %s/%s: %w", corednsNS, candidateName, err)
	}

	w.podHeals.Stamp(candidateCoolKey, gateNow)
	w.nxdomainHeals.Stamp("nxdomain-stagger", gateNow)
	log.Info("ACTION: bounced CoreDNS pod after confirmed live-service NXDOMAIN",
		"pod", corednsNS+"/"+candidateName, "fqdn", target.fqdn, "service", target.ns+"/"+target.name)
	return nil
}

func (w *coreDNSWatchdog) checkPodNXDOMAIN(ctx context.Context, podIP, fqdn string) (bool, error) {
	if w.dnsNXDOMAINFn != nil {
		return w.dnsNXDOMAINFn(ctx, podIP, fqdn)
	}
	if w.dnsExchangeFn != nil {
		_, err := w.dnsProbe(ctx, podIP, fqdn)
		if isNXDOMAINErr(err) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		return false, nil
	}
	if w.dnsFn != nil {
		_, err := w.dnsFn(ctx, podIP, fqdn)
		if isNXDOMAINErr(err) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		return false, nil
	}
	return w.dnsWireCheckNXDOMAIN(ctx, podIP, fqdn)
}

func (w *coreDNSWatchdog) pickLiveReadyClusterIPTarget(ctx context.Context) (liveClusterIPTarget, bool) {
	var svcItems []corev1.Service
	var err error
	if w.census != nil {
		svcItems, err = w.census.Services(ctx, w.cs)
	} else {
		svcItems, err = kube.ListAll(ctx,
			metav1.ListOptions{ResourceVersion: "0"},
			kube.Services(w.cs, metav1.NamespaceAll))
	}
	if err != nil || len(svcItems) == 0 {
		return liveClusterIPTarget{}, false
	}

	type svcEntry struct {
		ns, name string
		created  time.Time
	}
	var cands []svcEntry
	for i := range svcItems {
		s := &svcItems[i]
		if s.DeletionTimestamp != nil || s.Spec.ClusterIP == "" || s.Spec.ClusterIP == corev1.ClusterIPNone {
			continue
		}
		cands = append(cands, svcEntry{ns: s.Namespace, name: s.Name, created: s.CreationTimestamp.Time})
	}
	if len(cands) == 0 {
		return liveClusterIPTarget{}, false
	}
	slices.SortFunc(cands, func(a, b svcEntry) int {
		if d := -a.created.Compare(b.created); d != 0 {
			return d
		}
		if a.ns != b.ns {
			if a.ns < b.ns {
				return -1
			}
			return 1
		}
		if a.name < b.name {
			return -1
		}
		if a.name > b.name {
			return 1
		}
		return 0
	})

	var censusSlices []discoveryv1.EndpointSlice
	if w.census != nil {
		censusSlices, _ = w.census.EndpointSlices(ctx, w.cs)
	}
	domain := w.effClusterDomain()
	for _, c := range cands {
		var eps []discoveryv1.EndpointSlice
		if w.census != nil {
			for si := range censusSlices {
				es := &censusSlices[si]
				if es.Namespace == c.ns && es.Labels[discoveryv1.LabelServiceName] == c.name {
					eps = append(eps, *es)
				}
			}
		} else {
			eps, _ = kube.ListAll(ctx,
				metav1.ListOptions{
					ResourceVersion: "0",
					LabelSelector:   discoveryv1.LabelServiceName + "=" + c.name,
				},
				kube.EndpointSlices(w.cs, c.ns))
		}
		if endpointSlicesHaveReadyAddr(eps) {
			return liveClusterIPTarget{
				ns:   c.ns,
				name: c.name,
				fqdn: fmt.Sprintf("%s.%s.svc.%s", c.name, c.ns, domain),
			}, true
		}
	}
	return liveClusterIPTarget{}, false
}

func (w *coreDNSWatchdog) confirmLiveReadyClusterIPTarget(ctx context.Context, ns, name string) (bool, error) {
	svc, err := w.cs.CoreV1().Services(ns).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if svc.DeletionTimestamp != nil || svc.Spec.ClusterIP == "" || svc.Spec.ClusterIP == corev1.ClusterIPNone {
		return false, nil
	}
	eps, err := kube.ListAll(ctx,
		metav1.ListOptions{LabelSelector: discoveryv1.LabelServiceName + "=" + name},
		kube.EndpointSlices(w.cs, ns))
	if err != nil {
		return false, err
	}
	return endpointSlicesHaveReadyAddr(eps), nil
}

func endpointSlicesHaveReadyAddr(eps []discoveryv1.EndpointSlice) bool {
	for i := range eps {
		if eps[i].DeletionTimestamp != nil {
			continue
		}
		for j := range eps[i].Endpoints {
			ep := &eps[i].Endpoints[j]
			if len(ep.Addresses) == 0 {
				continue
			}
			if ep.Conditions.Ready == nil || *ep.Conditions.Ready {
				return true
			}
		}
	}
	return false
}
