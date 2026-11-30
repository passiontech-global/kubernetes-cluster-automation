// service_endpoints_hygiene_guard.go — health check "service-endpoints-hygiene-guard":
// observe-only guard auditing two Service/Endpoints hygiene hazards:
//
//	(a) core/v1 Endpoints carrying annotation endpoints.kubernetes.io/over-capacity
//	    or > 800 total addresses across subsets;
//	(b) StatefulSets (replicas >= 2) whose spec.serviceName Headless Service
//	    (ClusterIP == "None") has spec.publishNotReadyAddresses == false,
//	    marking Critical severity when >= 50% of the StatefulSet's pods are NotReady.
//
// Emits node_automation_service_endpoints_over_capacity{namespace,name} and
// node_automation_headless_service_missing_publish_not_ready{namespace,statefulset,service,severity},
// plus cooldown-deduped Warning Events (EndpointsOverCapacity and
// HeadlessServiceMissingPublishNotReady). Carries held gauge tuples across 403
// or transient infra errors via CarryLedgerTo.
package nethealth

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameServiceEndpointsHygieneGuard is the registry check name for service-endpoints-hygiene-guard.
	CheckNameServiceEndpointsHygieneGuard = "service-endpoints-hygiene-guard"

	endpointsMaxAddresses      = 800
	endpointsOverCapacityAnno  = "endpoints.kubernetes.io/over-capacity"
	stsMinReplicasForHeadless  = int32(2)
	svcEndpointsEventCooldown  = 30 * time.Minute
	svcEndpointsMaxEventsSweep = 20
	svcEndpointsEventOverCap   = "EndpointsOverCapacity"
	svcEndpointsEventHeadless  = "HeadlessServiceMissingPublishNotReady"
	headlessSeverityWarning    = "warning"
	headlessSeverityCritical   = "critical"
)

var (
	endpointsOverCapacityGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_service_endpoints_over_capacity",
		Help: "1 while a core/v1 Endpoints object carries endpoints.kubernetes.io/over-capacity or exceeds 800 total addresses.",
	}, []string{"namespace", "name"})

	headlessPublishNotReadyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_headless_service_missing_publish_not_ready",
		Help: "1 while a StatefulSet (>=2 replicas) references a headless Service with publishNotReadyAddresses=false.",
	}, []string{"namespace", "statefulset", "service", "severity"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		endpointsOverCapacityGauge,
		headlessPublishNotReadyGauge,
	)
}

type serviceEndpointsHygieneGuardCheck struct {
	*probefw.Deps

	epEmitted     state.GaugeLedger[string]
	stsEmitted    state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewServiceEndpointsHygieneGuard constructs the service-endpoints-hygiene-guard check.
func NewServiceEndpointsHygieneGuard(d *probefw.Deps) probefw.Check {
	return &serviceEndpointsHygieneGuardCheck{Deps: d}
}

type endpointsOverCapFinding struct {
	ns         string
	name       string
	uid        types.UID
	overCapVal string
	totalAddrs int
}

type headlessPublishFinding struct {
	ns       string
	stsName  string
	stsUID   types.UID
	svcName  string
	severity string
	notReady int
	total    int
}

func (c *serviceEndpointsHygieneGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, svcEndpointsEventCooldown)

	var epRep, stsRep, summaryRep probefw.SweepReport

	epFindings := c.scanEndpointsOverCapacity(ctx, log, &epRep, &summaryRep)
	stsFindings := c.scanStatefulSetHeadlessServices(ctx, log, &stsRep, &summaryRep)

	c.emitHygieneEvents(ctx, log, now, epFindings, stsFindings)

	epRep.Close(&c.epEmitted, endpointsOverCapacityGauge.DeleteLabelValues)
	stsRep.Close(&c.stsEmitted, headlessPublishNotReadyGauge.DeleteLabelValues)
	return summaryRep.Verdict("service/endpoints hygiene issues: ", ", ")
}

func (c *serviceEndpointsHygieneGuardCheck) scanEndpointsOverCapacity(
	ctx context.Context,
	log logr.Logger,
	epRep, summaryRep *probefw.SweepReport,
) []endpointsOverCapFinding {
	//nolint:staticcheck // SA1019: check explicitly audits core/v1 Endpoints over-capacity annotation and address truncation.
	eps, err := kube.ListAll(ctx, metav1.ListOptions{
		Limit:           probefw.HealthListPageSize,
		ResourceVersion: "0",
	}, kube.Endpoints(c.CS, metav1.NamespaceAll))
	if err != nil {
		switch {
		case apierrors.IsForbidden(err):
			log.V(1).Info("Endpoints list skipped (403)", "error", err)
			epRep.CarryLedgerTo(&c.epEmitted, "endpoints list forbidden (403)", summaryRep, nil)
		case kube.IsCRDAbsent(err):
			log.V(1).Info("Endpoints list skipped (resource absent)", "error", err)
			epRep.CarryLedgerTo(&c.epEmitted, "endpoints resource absent", summaryRep, nil)
		default:
			summaryRep.InfraErr(fmt.Errorf("list endpoints: %w", err))
			epRep.CarryLedgerTo(&c.epEmitted, "endpoints list error", summaryRep, nil)
		}
		return nil
	}

	var findings []endpointsOverCapFinding
	for i := range eps {
		ep := &eps[i]
		if ep.DeletionTimestamp != nil {
			continue
		}
		overCapVal := ep.Annotations[endpointsOverCapacityAnno]
		totalAddrs := 0
		for _, sub := range ep.Subsets {
			totalAddrs += len(sub.Addresses) + len(sub.NotReadyAddresses)
		}
		if overCapVal == "" && totalAddrs <= endpointsMaxAddresses {
			continue
		}
		findings = append(findings, endpointsOverCapFinding{
			ns:         ep.Namespace,
			name:       ep.Name,
			uid:        ep.UID,
			overCapVal: overCapVal,
			totalAddrs: totalAddrs,
		})
	}

	slices.SortFunc(findings, func(a, b endpointsOverCapFinding) int {
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		return cmp.Compare(a.name, b.name)
	})

	for _, f := range findings {
		key := f.ns + "/" + f.name
		epRep.Flag(endpointsOverCapacityGauge, key, []string{f.ns, f.name})
		summaryRep.Find(fmt.Sprintf("endpoints:%s(addrs=%d,over_capacity=%q)",
			key, f.totalAddrs, f.overCapVal))
	}
	return findings
}

func (c *serviceEndpointsHygieneGuardCheck) scanStatefulSetHeadlessServices(
	ctx context.Context,
	log logr.Logger,
	stsRep, summaryRep *probefw.SweepReport,
) []headlessPublishFinding {
	stss, stsErr := c.AllStatefulSets(ctx)
	if stsErr != nil {
		if apierrors.IsForbidden(stsErr) {
			log.V(1).Info("StatefulSet list skipped (403)", "error", stsErr)
			stsRep.CarryLedgerTo(&c.stsEmitted, "statefulsets list forbidden (403)", summaryRep, nil)
		} else {
			summaryRep.InfraErr(fmt.Errorf("list statefulsets: %w", stsErr))
			stsRep.CarryLedgerTo(&c.stsEmitted, "statefulsets list error", summaryRep, nil)
		}
		return nil
	}
	svcs, svcErr := c.AllServices(ctx)
	if svcErr != nil {
		if apierrors.IsForbidden(svcErr) {
			log.V(1).Info("Service list skipped (403)", "error", svcErr)
			stsRep.CarryLedgerTo(&c.stsEmitted, "services list forbidden (403)", summaryRep, nil)
		} else {
			summaryRep.InfraErr(fmt.Errorf("list services: %w", svcErr))
			stsRep.CarryLedgerTo(&c.stsEmitted, "services list error", summaryRep, nil)
		}
		return nil
	}
	pods, podsErr := c.AllPods(ctx)
	if podsErr != nil {
		if !apierrors.IsForbidden(podsErr) {
			summaryRep.InfraErr(fmt.Errorf("list pods: %w", podsErr))
		}
		pods = nil
	}

	svcByKey := make(map[string]*corev1.Service, len(svcs))
	for i := range svcs {
		if svcs[i].DeletionTimestamp == nil {
			svcByKey[svcs[i].Namespace+"/"+svcs[i].Name] = &svcs[i]
		}
	}

	stsPods := map[string][]*corev1.Pod{}
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || kube.IsPodDeleted(ctx, p.UID) || p.Status.Phase == corev1.PodSucceeded {
			continue
		}
		if ctrl := metav1.GetControllerOf(p); ctrl != nil && ctrl.Kind == "StatefulSet" && ctrl.Name != "" {
			k := p.Namespace + "/" + ctrl.Name
			stsPods[k] = append(stsPods[k], p)
		}
	}

	var findings []headlessPublishFinding
	for i := range stss {
		sts := &stss[i]
		if sts.DeletionTimestamp != nil || sts.Spec.ServiceName == "" {
			continue
		}
		replicas := ptr.Deref(sts.Spec.Replicas, 1)
		if replicas < stsMinReplicasForHeadless {
			continue
		}
		svc := svcByKey[sts.Namespace+"/"+sts.Spec.ServiceName]
		if svc == nil || svc.Spec.ClusterIP != corev1.ClusterIPNone || svc.Spec.PublishNotReadyAddresses {
			continue
		}

		notReady, total := countSTSNotReadyPods(sts, stsPods[sts.Namespace+"/"+sts.Name], podsErr == nil)
		severity := headlessSeverityWarning
		if total > 0 && notReady*2 >= total {
			severity = headlessSeverityCritical
		}

		findings = append(findings, headlessPublishFinding{
			ns:       sts.Namespace,
			stsName:  sts.Name,
			stsUID:   sts.UID,
			svcName:  svc.Name,
			severity: severity,
			notReady: notReady,
			total:    total,
		})
	}

	slices.SortFunc(findings, func(a, b headlessPublishFinding) int {
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		return cmp.Compare(a.stsName, b.stsName)
	})

	for _, f := range findings {
		key := f.ns + "/" + f.stsName + "/" + f.svcName + "/" + f.severity
		stsRep.Flag(headlessPublishNotReadyGauge, key, []string{f.ns, f.stsName, f.svcName, f.severity})
		summaryRep.Find(fmt.Sprintf("headless_svc:%s/%s->%s(severity=%s,not_ready=%d/%d)",
			f.ns, f.stsName, f.svcName, f.severity, f.notReady, f.total))
	}
	return findings
}

func countSTSNotReadyPods(sts *appsv1.StatefulSet, owned []*corev1.Pod, podsKnown bool) (notReady, total int) {
	if podsKnown && len(owned) > 0 {
		total = len(owned)
		for _, p := range owned {
			if !kube.PodReadyCond(p) {
				notReady++
			}
		}
		return notReady, total
	}
	if sts.Status.Replicas > 0 {
		total = int(sts.Status.Replicas)
		ready := max(int(sts.Status.ReadyReplicas), 0)
		if ready > total {
			ready = total
		}
		return total - ready, total
	}
	return 0, 0
}

func (c *serviceEndpointsHygieneGuardCheck) emitHygieneEvents(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	epFindings []endpointsOverCapFinding,
	stsFindings []headlessPublishFinding,
) {
	emitted := 0
	for _, f := range epFindings {
		if emitted >= svcEndpointsMaxEventsSweep {
			log.Info("SKIP rest: service-endpoints-hygiene-guard event cap reached",
				"cap", svcEndpointsMaxEventsSweep)
			return
		}
		cooldownKey := "epcap." + f.ns + "." + f.name
		note := fmt.Sprintf(
			"Endpoints %s/%s has %d total addresses (threshold=%d, %s=%q) — EndpointSlice migration/sharding needed",
			f.ns, f.name, f.totalAddrs, endpointsMaxAddresses, endpointsOverCapacityAnno, f.overCapVal)
		if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cooldownKey, svcEndpointsEventCooldown, now, kube.WarningEvent{
			Namespace: f.ns,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Endpoints",
				Namespace:  f.ns,
				Name:       f.name,
				UID:        f.uid,
			},
			Reason:            svcEndpointsEventOverCap,
			Note:              note,
			ReportingInstance: cmp.Or(c.Name, CheckNameServiceEndpointsHygieneGuard),
		}) {
			emitted++
		}
	}

	for _, f := range stsFindings {
		if emitted >= svcEndpointsMaxEventsSweep {
			log.Info("SKIP rest: service-endpoints-hygiene-guard event cap reached",
				"cap", svcEndpointsMaxEventsSweep)
			return
		}
		cooldownKey := "headless." + f.ns + "." + f.stsName + "." + f.svcName + "." + f.severity
		sevLabel := "Warning"
		if f.severity == headlessSeverityCritical {
			sevLabel = "Critical"
		}
		note := fmt.Sprintf(
			"[%s] StatefulSet %s/%s references headless Service %s with publishNotReadyAddresses=false (notReady=%d/%d pods)",
			sevLabel, f.ns, f.stsName, f.svcName, f.notReady, f.total)
		if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cooldownKey, svcEndpointsEventCooldown, now, kube.WarningEvent{
			Namespace: f.ns,
			Regarding: corev1.ObjectReference{
				APIVersion: "apps/v1",
				Kind:       "StatefulSet",
				Namespace:  f.ns,
				Name:       f.stsName,
				UID:        f.stsUID,
			},
			Reason:            svcEndpointsEventHeadless,
			Note:              note,
			ReportingInstance: cmp.Or(c.Name, CheckNameServiceEndpointsHygieneGuard),
		}) {
			emitted++
		}
	}
}
