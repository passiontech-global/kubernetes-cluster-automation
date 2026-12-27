// stateful_quorum_gate.go — P07 Unified Stateful Quorum & Replication Pre-Flight Gate
// (check ID: "stateful-quorum-maintenance-gate", default-ON).
//
// Aggregates degraded or actively rebuilding status across etcd, CNPG, Percona
// (PXC/PG/PSMDB), Scylla, RabbitMQ, NATS, Rook-Ceph, and Longhorn using the
// already-memoized SweepSnapshot (presence-gated via AllCRDs so absent engines
// cost zero extra API calls). Publishes:
//   - node_automation_stateful_drain_safe{engine,namespace,cluster} (1=safe, 0=unsafe)
//   - node_automation_cluster_stateful_drain_safe (1=safe, 0=unsafe)
//   - heal.SetStatefulDrainSafe(...) for P13 Reboot Orchestrator
//   - Best-effort advisory ConfigMap node-ops/stateful-quorum-gate (403-safe)
//
// Safety rails:
//   - 10m continuous-quorum stability hysteresis before flipping unsafe -> safe
//   - 24h stale-veto escalation via heal.Escalate
//   - Opt-out / critical selector via passiontech.dev/stateful-quorum-gate
package datastore

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameStatefulQuorumGate is the registry check ID for P07.
	CheckNameStatefulQuorumGate = "stateful-quorum-maintenance-gate"

	envStatefulQuorumCriticalOnly = "NODE_AUTOMATION_STATEFUL_QUORUM_CRITICAL_ONLY"

	statefulQuorumHysteresis   = 10 * time.Minute
	statefulQuorumStaleVetoAge = 24 * time.Hour

	statefulQuorumConfigMapNS   = "node-ops"
	statefulQuorumConfigMapName = "stateful-quorum-gate"

	labelStatefulQuorum = "stateful-quorum-gate"

	statefulQuorumEventCooldown = 30 * time.Minute
	statefulQuorumEventReason   = "StatefulQuorumDegradedDuringUpgrade"
)

var statefulQuorumGVRCephCluster = schema.GroupVersionResource{
	Group:    "ceph.rook.io",
	Version:  "v1",
	Resource: "cephclusters",
}

var (
	statefulDrainSafeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_stateful_drain_safe",
		Help: "1 while a stateful cluster has full quorum/replication headroom for node drains, 0 while degraded or rebuilding.",
	}, []string{"engine", "namespace", "cluster"})

	clusterStatefulDrainSafeGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_cluster_stateful_drain_safe",
		Help: "1 while all critical stateful clusters are drain-safe (after 10m stability hysteresis), 0 otherwise.",
	})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		statefulDrainSafeGauge,
		clusterStatefulDrainSafeGauge,
	)
}

type statefulQuorumState struct {
	criticalOnly bool

	initialized       bool
	clusterSafe       bool
	unsafeSince       time.Time
	cleanSince        time.Time
	lastUnsafeReasons []string
}

type statefulClusterStatus struct {
	engine    string
	namespace string
	cluster   string
	safe      bool
	reason    string
}

// NewStatefulQuorumGate constructs the P07 stateful-quorum-maintenance-gate check
// backed by probefw.NewManagedCheck.
func NewStatefulQuorumGate(d *probefw.Deps) probefw.Check {
	st := &statefulQuorumState{
		criticalOnly: envx.Gate(envStatefulQuorumCriticalOnly, false),
		clusterSafe:  true,
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameStatefulQuorumGate,
		Gauge:         statefulDrainSafeGauge,
		WhyPrefix:     "stateful quorum unsafe: ",
		JoinSep:       ", ",
		EventCooldown: statefulQuorumEventCooldown,
		EventMaxSweep: 5,
		Run: func(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
			return st.run(ctx, sc)
		},
	})
}

func (st *statefulQuorumState) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	now := sc.Now
	ctx = heal.WithModuleIfUnset(ctx, sc.Check.SpecName())

	nodes, err := sc.Deps.AllNodes(ctx)
	if err != nil {
		return st.failClosedOnCoreErr(ctx, sc, "node list error", "list_nodes", fmt.Errorf("list nodes: %w", err), now)
	}
	pods, err := sc.Deps.AllPods(ctx)
	if err != nil {
		return st.failClosedOnCoreErr(ctx, sc, "pod list error", "list_pods", fmt.Errorf("list pods: %w", err), now)
	}
	stss, err := sc.Deps.AllStatefulSets(ctx)
	if err != nil {
		return st.failClosedOnCoreErr(ctx, sc, "statefulset list error", "list_statefulsets", fmt.Errorf("list statefulsets: %w", err), now)
	}

	nsLabels, nsAnnos, nsErr := loadNamespacePolicies(ctx, sc.Deps)
	if nsErr != nil && st.criticalOnly {
		return st.failClosedOnCoreErr(ctx, sc, "namespace list error", "list_namespaces", fmt.Errorf("list namespaces: %w", nsErr), now)
	}
	installedCRDs, crdKnown, crdErr := loadInstalledCRDs(ctx, sc.Deps)
	if crdErr != nil {
		return st.failClosedOnCoreErr(ctx, sc, "crd list error", "list_crds", fmt.Errorf("list crds: %w", crdErr), now)
	}

	policyFilter := func(ns string, labels, annos map[string]string) bool {
		return st.shouldIncludeCluster(ns, labels, annos, nsLabels[ns], nsAnnos[ns])
	}

	var statuses []statefulClusterStatus
	var scanErrors []error

	// 1. etcd on control-plane nodes.
	statuses = append(statuses, evalEtcdQuorum(nodes, policyFilter)...)

	// 2. CRD-backed stateful engines (presence-gated via AllCRDs when known).
	if sc.Deps.Dyn != nil {
		hasCRD := func(gvr schema.GroupVersionResource) bool {
			if !crdKnown {
				return true
			}
			return installedCRDs[gvr.Group+"/"+gvr.Resource]
		}

		// CNPG clusters + optional active basebackup detection.
		if hasCRD(k8smeta.GVRCNPGCluster) {
			s, lerr := evalCNPGQuorum(ctx, sc.Deps, hasCRD, policyFilter)
			if lerr != nil {
				scanErrors = append(scanErrors, lerr)
			}
			statuses = append(statuses, s...)
		}

		// Percona PXC / PG / PSMDB.
		for _, gvr := range k8smeta.PerconaClusterGVRs {
			if !hasCRD(gvr) {
				continue
			}
			s, lerr := evalPerconaQuorum(ctx, sc.Deps, gvr, policyFilter)
			if lerr != nil {
				scanErrors = append(scanErrors, lerr)
			}
			statuses = append(statuses, s...)
		}

		// ScyllaDB clusters.
		if hasCRD(k8smeta.GVRScyllaCluster) {
			s, lerr := evalScyllaQuorum(ctx, sc.Deps, policyFilter)
			if lerr != nil {
				scanErrors = append(scanErrors, lerr)
			}
			statuses = append(statuses, s...)
		}

		// RabbitMQ clusters + StatefulSets.
		var rabbitCRClusters map[string]bool
		if hasCRD(k8smeta.GVRRabbitMQCluster) {
			s, seen, lerr := evalRabbitMQCRs(ctx, sc.Deps, stss, policyFilter)
			if lerr != nil {
				scanErrors = append(scanErrors, lerr)
			}
			statuses = append(statuses, s...)
			rabbitCRClusters = seen
		}
		statuses = append(statuses, evalRabbitMQStatefulSets(stss, rabbitCRClusters, policyFilter)...)

		// Rook-Ceph CephClusters.
		if hasCRD(statefulQuorumGVRCephCluster) {
			s, lerr := evalCephClusterQuorum(ctx, sc.Deps, policyFilter)
			if lerr != nil {
				scanErrors = append(scanErrors, lerr)
			}
			statuses = append(statuses, s...)
		}

		// Longhorn Volumes & instance-manager / rebuild saturation.
		if hasCRD(k8smeta.GVRLonghornVolume) {
			s, lerr := evalLonghornVolumeQuorum(ctx, sc.Deps, pods, now, policyFilter)
			if lerr != nil {
				scanErrors = append(scanErrors, lerr)
			}
			statuses = append(statuses, s...)
		}
	} else {
		statuses = append(statuses, evalRabbitMQStatefulSets(stss, nil, policyFilter)...)
	}

	// 3. NATS JetStream StatefulSets & Pods.
	statuses = append(statuses, evalNATSQuorum(stss, pods, policyFilter)...)

	for _, serr := range scanErrors {
		sc.Report.InfraErr(serr)
	}

	// Deterministic sort by (engine, namespace, cluster).
	slices.SortFunc(statuses, func(a, b statefulClusterStatus) int {
		if d := cmp.Compare(a.engine, b.engine); d != 0 {
			return d
		}
		if d := cmp.Compare(a.namespace, b.namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.cluster, b.cluster)
	})

	var unsafeReasons []string
	for _, s := range statuses {
		key := s.engine + "/" + s.namespace + "/" + s.cluster
		if s.safe {
			sc.Set(1, key, s.engine, s.namespace, s.cluster)
			continue
		}
		sc.Set(0, key, s.engine, s.namespace, s.cluster)
		detail := fmt.Sprintf("%s:%s/%s(%s)", s.engine, s.namespace, s.cluster, s.reason)
		sc.Report.Find(detail)
		unsafeReasons = append(unsafeReasons, detail)
	}

	// Fail closed whenever any engine scan failed so drains are never permitted
	// while stateful quorum state is unverifiable.
	if len(scanErrors) > 0 {
		for _, serr := range scanErrors {
			r := "scan_unverifiable: " + serr.Error()
			unsafeReasons = append(unsafeReasons, r)
			sc.Report.Find(r)
		}
		if st.initialized && !st.clusterSafe {
			for _, r := range st.lastUnsafeReasons {
				if !strings.HasPrefix(r, "scan_unverifiable:") && !slices.Contains(unsafeReasons, r) {
					unsafeReasons = append(unsafeReasons, r)
					sc.Report.Find(r)
				}
			}
		}
	}

	effectiveSafe, effectiveReasons := st.updateHysteresis(ctx, sc, unsafeReasons, now)
	if effectiveSafe {
		clusterStatefulDrainSafeGauge.Set(1)
	} else {
		clusterStatefulDrainSafeGauge.Set(0)
	}

	// Publish verdict to heal.StatefulQuorumGate (DefaultPolicy or injected test Policy).
	heal.SetStatefulDrainSafe(ctx, sc.Deps.Policy, effectiveSafe, effectiveReasons, now)

	// Warn if an active k0s Autopilot Plan is running while stateful quorum is degraded.
	if !effectiveSafe && sc.Deps.Dyn != nil && (!crdKnown || installedCRDs[k8smeta.AutopilotPlanGVR.Group+"/"+k8smeta.AutopilotPlanGVR.Resource]) {
		warnActiveAutopilotDuringDegradedQuorum(ctx, sc, effectiveReasons, now)
	}

	// Best-effort advisory ConfigMap update (never fails check on 403 Forbidden).
	updateAdvisoryQuorumConfigMap(ctx, sc, effectiveSafe, effectiveReasons, len(statuses), now)

	return sc.Finish()
}

func (st *statefulQuorumState) failClosedOnCoreErr(
	ctx context.Context,
	sc *probefw.SweepContext,
	carryMsg, reason string,
	err error,
	now time.Time,
) probefw.Result {
	reasons := []string{"scan_unverifiable: " + reason + ": " + err.Error()}
	if st.initialized && !st.clusterSafe {
		for _, r := range st.lastUnsafeReasons {
			if !strings.HasPrefix(r, "scan_unverifiable:") && !slices.Contains(reasons, r) {
				reasons = append(reasons, r)
			}
		}
	}
	st.initialized = true
	st.clusterSafe = false
	if st.unsafeSince.IsZero() {
		st.unsafeSince = now
	}
	st.cleanSince = time.Time{}
	st.lastUnsafeReasons = slices.Clone(reasons)

	clusterStatefulDrainSafeGauge.Set(0)
	heal.SetStatefulDrainSafe(ctx, sc.Deps.Policy, false, reasons, now)
	updateAdvisoryQuorumConfigMap(ctx, sc, false, reasons, len(sc.Check.Emitted().Last()), now)
	return sc.CarryInfraFinish(carryMsg, err)
}

func (st *statefulQuorumState) updateHysteresis(
	ctx context.Context,
	sc *probefw.SweepContext,
	unsafeReasons []string,
	now time.Time,
) (bool, []string) {
	if len(unsafeReasons) > 0 {
		st.initialized = true
		st.clusterSafe = false
		if st.unsafeSince.IsZero() {
			st.unsafeSince = now
		}
		st.cleanSince = time.Time{}
		st.lastUnsafeReasons = slices.Clone(unsafeReasons)

		if now.Sub(st.unsafeSince) >= statefulQuorumStaleVetoAge {
			escalateStaleStatefulVeto(ctx, sc, unsafeReasons, now.Sub(st.unsafeSince))
		}
		return false, slices.Clone(unsafeReasons)
	}

	if !st.initialized || st.clusterSafe {
		st.initialized = true
		st.clusterSafe = true
		st.unsafeSince = time.Time{}
		st.cleanSince = time.Time{}
		st.lastUnsafeReasons = nil
		return true, nil
	}

	// Currently unsafe with 0 active degraded engines: enforce 10m continuous-quorum
	// hysteresis before flipping unsafe -> safe.
	if st.cleanSince.IsZero() {
		st.cleanSince = now
	}
	cleanFor := now.Sub(st.cleanSince)
	if cleanFor >= statefulQuorumHysteresis {
		st.clusterSafe = true
		st.unsafeSince = time.Time{}
		st.cleanSince = time.Time{}
		st.lastUnsafeReasons = nil
		return true, nil
	}

	if now.Sub(st.unsafeSince) >= statefulQuorumStaleVetoAge {
		escalateStaleStatefulVeto(ctx, sc, st.lastUnsafeReasons, now.Sub(st.unsafeSince))
	}

	stabReason := fmt.Sprintf("quorum_stabilizing(%s/%s)", cleanFor.Round(time.Second), statefulQuorumHysteresis)
	sc.Report.Find(stabReason)
	reasons := []string{stabReason}
	return false, reasons
}

func escalateStaleStatefulVeto(ctx context.Context, sc *probefw.SweepContext, reasons []string, age time.Duration) {
	summary := strings.Join(reasons, ", ")
	if len(summary) > 512 {
		summary = summary[:509] + "..."
	}
	heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
		SourceModule:      sc.Check.SpecName(),
		Severity:          "critical",
		GuardrailReason:   "stateful_quorum_veto_stale",
		TargetKind:        "Cluster",
		TargetName:        statefulQuorumConfigMapName,
		EvidenceSummary:   fmt.Sprintf("stateful drain veto active continuously for %s (>= %s): %s", age.Round(time.Minute), statefulQuorumStaleVetoAge, summary),
		ManualRunbookHint: fmt.Sprintf("Recover degraded stateful clusters or annotate non-critical clusters/namespaces with %s=ignore", kube.AnnoStatefulQuorumGate),
	})
}

func (st *statefulQuorumState) shouldIncludeCluster(
	_ string,
	objLabels, objAnnos, nsLabels, nsAnnos map[string]string,
) bool {
	if isQuorumOptOut(objAnnos) || isQuorumOptOut(objLabels) ||
		isQuorumOptOut(nsAnnos) || isQuorumOptOut(nsLabels) {
		return false
	}
	if !st.criticalOnly {
		return true
	}
	return isQuorumCritical(objAnnos) || isQuorumCritical(objLabels) ||
		isQuorumCritical(nsAnnos) || isQuorumCritical(nsLabels)
}

func isQuorumOptOut(m map[string]string) bool {
	for _, k := range []string{kube.AnnoStatefulQuorumGate, labelStatefulQuorum} {
		switch strings.ToLower(strings.TrimSpace(m[k])) {
		case "ignore", "exempt", "false", "disabled", "skip":
			return true
		}
	}
	return false
}

func isQuorumCritical(m map[string]string) bool {
	for _, k := range []string{kube.AnnoStatefulQuorumGate, labelStatefulQuorum} {
		if strings.EqualFold(strings.TrimSpace(m[k]), "critical") {
			return true
		}
	}
	return false
}

func loadNamespacePolicies(ctx context.Context, d *probefw.Deps) (labelsByNS, annosByNS map[string]map[string]string, err error) {
	labelsByNS = map[string]map[string]string{}
	annosByNS = map[string]map[string]string{}
	if d.CS == nil {
		return labelsByNS, annosByNS, nil
	}
	nss, err := d.AllNamespaces(ctx)
	if err != nil {
		return labelsByNS, annosByNS, err
	}
	for i := range nss {
		labelsByNS[nss[i].Name] = nss[i].Labels
		annosByNS[nss[i].Name] = nss[i].Annotations
	}
	return labelsByNS, annosByNS, nil
}

func loadInstalledCRDs(ctx context.Context, d *probefw.Deps) (map[string]bool, bool, error) {
	if d.Dyn == nil && (d.NodeReader == nil || !kube.CRDInformerEnabled()) {
		return nil, false, nil
	}
	crds, err := d.AllCRDs(ctx)
	if err != nil {
		// Fail closed on 403 Forbidden (and any non-CRDAbsent error) so RBAC
		// denial can never silently turn stateful drain safety green.
		if kube.IsCRDAbsent(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	installed := make(map[string]bool, len(crds))
	for i := range crds {
		crd := &crds[i]
		if crd.DeletionTimestamp != nil {
			continue
		}
		installed[crd.Spec.Group+"/"+crd.Spec.Names.Plural] = true
	}
	return installed, true, nil
}

func listEngineCRs(ctx context.Context, d *probefw.Deps, gvr schema.GroupVersionResource) ([]unstructured.Unstructured, error) {
	items, err := d.SafeAllUnstructured(ctx, gvr)
	if err != nil {
		// Fail closed on 403 Forbidden for an installed CRD so unverifiable
		// stateful quorum never permits node drains.
		if kube.IsCRDAbsent(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("list %s: %w", gvr.Resource, err)
	}
	return items, nil
}
