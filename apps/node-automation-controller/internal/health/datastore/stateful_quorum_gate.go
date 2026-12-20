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
	json "encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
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

	nsLabels, nsAnnos := loadNamespacePolicies(ctx, sc.Deps)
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
				if !slices.Contains(unsafeReasons, r) {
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
			if !slices.Contains(reasons, r) {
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

func loadNamespacePolicies(ctx context.Context, d *probefw.Deps) (labelsByNS, annosByNS map[string]map[string]string) {
	labelsByNS = map[string]map[string]string{}
	annosByNS = map[string]map[string]string{}
	if d.CS == nil {
		return labelsByNS, annosByNS
	}
	nss, err := d.AllNamespaces(ctx)
	if err != nil {
		return labelsByNS, annosByNS
	}
	for i := range nss {
		labelsByNS[nss[i].Name] = nss[i].Labels
		annosByNS[nss[i].Name] = nss[i].Annotations
	}
	return labelsByNS, annosByNS
}

func loadInstalledCRDs(ctx context.Context, d *probefw.Deps) (map[string]bool, bool, error) {
	if d.Dyn == nil && (d.NodeReader == nil || !kube.CRDInformerEnabled()) {
		return nil, false, nil
	}
	crds, err := d.AllCRDs(ctx)
	if err != nil {
		if kube.IsCRDAbsent(err) || apierrors.IsForbidden(err) {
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
		if kube.IsCRDAbsent(err) || apierrors.IsForbidden(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("list %s: %w", gvr.Resource, err)
	}
	return items, nil
}

func evalEtcdQuorum(
	nodes []corev1.Node,
	include func(ns string, labels, annos map[string]string) bool,
) []statefulClusterStatus {
	var out []statefulClusterStatus
	for i := range nodes {
		n := &nodes[i]
		if !kube.IsControlPlane(n) || kube.IsVirtualNode(n) {
			continue
		}
		if !include("kube-system", n.Labels, n.Annotations) {
			continue
		}
		var nodeReasons []string
		if !kube.NodeReady(n) {
			nodeReasons = append(nodeReasons, "cp_node_not_ready")
		}
		cond := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.EtcdQuorumDegraded))
		if cond != nil && cond.Status == corev1.ConditionTrue {
			nodeReasons = append(nodeReasons, "EtcdQuorumDegraded")
		}
		safe := len(nodeReasons) == 0
		reason := strings.Join(nodeReasons, "+")
		out = append(out, statefulClusterStatus{
			engine:    "etcd",
			namespace: "kube-system",
			cluster:   n.Name,
			safe:      safe,
			reason:    reason,
		})
	}
	return out
}

func evalCNPGQuorum(
	ctx context.Context,
	d *probefw.Deps,
	hasCRD func(schema.GroupVersionResource) bool,
	include func(ns string, labels, annos map[string]string) bool,
) ([]statefulClusterStatus, error) {
	clusters, err := listEngineCRs(ctx, d, k8smeta.GVRCNPGCluster)
	if err != nil {
		return nil, err
	}
	if len(clusters) == 0 {
		return nil, nil
	}

	activeBackupByCluster := map[string]string{}
	var backupErr error
	if hasCRD(k8smeta.GVRCNPGBackup) {
		backups, berr := listEngineCRs(ctx, d, k8smeta.GVRCNPGBackup)
		if berr != nil {
			backupErr = berr
		} else {
			for i := range backups {
				b := &backups[i]
				if b.GetDeletionTimestamp() != nil {
					continue
				}
				bPhase, _ := k8smeta.NestedString(b.Object, "status", "phase")
				switch strings.ToLower(strings.TrimSpace(bPhase)) {
				case "running", "started", "pending":
					cName, _ := k8smeta.NestedString(b.Object, "spec", "cluster", "name")
					if cName != "" {
						activeBackupByCluster[b.GetNamespace()+"/"+cName] = b.GetName()
					}
				}
			}
		}
	}

	var out []statefulClusterStatus
	for i := range clusters {
		cr := &clusters[i]
		if cr.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := cr.GetNamespace(), cr.GetName()
		annos := kube.EffectiveAnnos(ctx, cr)
		var reps *int32
		if n, ok := k8smeta.NestedNumber(cr.Object, "spec", "instances"); ok {
			r := int32(n)
			reps = &r
		}
		if kube.IsIntentionallyDownscaled(annos, reps) {
			continue
		}
		if !include(ns, cr.GetLabels(), annos) {
			continue
		}

		var reasons []string
		instances, iok := k8smeta.NestedNumber(cr.Object, "status", "instances")
		ready, rok := k8smeta.NestedNumber(cr.Object, "status", "readyInstances")
		if iok && instances > 0 {
			if !rok {
				ready = 0
			}
			if ready < instances {
				reasons = append(reasons, fmt.Sprintf("under_replicated(%d/%d)", ready, instances))
			}
		}
		phase, _ := k8smeta.NestedString(cr.Object, "status", "phase")
		phaseNorm := strings.ToLower(strings.TrimSpace(phase))
		if phaseNorm != "" && phaseNorm != "cluster in healthy state" && phaseNorm != "healthy" {
			reasons = append(reasons, "phase="+phase)
		}
		if c, ok := k8smeta.ConditionOf(cr.Object, "Ready"); ok && strings.EqualFold(c.Status, "False") {
			reasons = append(reasons, "Ready=False")
		}
		curBackup, _ := k8smeta.NestedString(cr.Object, "status", "currentBackup")
		if curBackup != "" || strings.Contains(phaseNorm, "basebackup") || activeBackupByCluster[ns+"/"+name] != "" {
			reasons = append(reasons, "active_basebackup")
		}

		out = append(out, statefulClusterStatus{
			engine:    "cnpg",
			namespace: ns,
			cluster:   name,
			safe:      len(reasons) == 0,
			reason:    strings.Join(reasons, "+"),
		})
	}
	return out, backupErr
}

var perconaEngineNames = map[schema.GroupVersionResource]string{
	k8smeta.GVRPerconaXtraDBCluster: "percona-pxc",
	k8smeta.GVRPerconaPGCluster:     "percona-pg",
	k8smeta.GVRPerconaServerMongoDB: "percona-psmdb",
}

func evalPerconaQuorum(
	ctx context.Context,
	d *probefw.Deps,
	gvr schema.GroupVersionResource,
	include func(ns string, labels, annos map[string]string) bool,
) ([]statefulClusterStatus, error) {
	items, err := listEngineCRs(ctx, d, gvr)
	if err != nil {
		return nil, err
	}
	engine := perconaEngineNames[gvr]
	var out []statefulClusterStatus
	for i := range items {
		cr := &items[i]
		if cr.GetDeletionTimestamp() != nil {
			continue
		}
		if paused, ok := k8smeta.NestedBool(cr.Object, "spec", "pause"); ok && paused {
			continue
		}
		ns, name := cr.GetNamespace(), cr.GetName()
		annos := kube.EffectiveAnnos(ctx, cr)
		if !include(ns, cr.GetLabels(), annos) {
			continue
		}

		var reasons []string
		stateVal, _ := k8smeta.NestedString(cr.Object, "status", "state")
		if stateVal == "" {
			stateVal, _ = k8smeta.NestedString(cr.Object, "status", "status")
		}
		if stateVal != "" && !strings.EqualFold(strings.TrimSpace(stateVal), "ready") {
			reasons = append(reasons, "state="+stateVal)
		}
		if ready, size, ok := perconaReadyCounts(cr); ok && size > 0 && ready < size {
			reasons = append(reasons, fmt.Sprintf("under_replicated(%d/%d)", ready, size))
		}
		if c, ok := k8smeta.ConditionOf(cr.Object, "Ready"); ok && strings.EqualFold(c.Status, "False") {
			reasons = append(reasons, "Ready=False")
		}
		if c, ok := k8smeta.ConditionOf(cr.Object, "Error"); ok && strings.EqualFold(c.Status, "True") {
			reasons = append(reasons, "Error=True")
		}

		out = append(out, statefulClusterStatus{
			engine:    engine,
			namespace: ns,
			cluster:   name,
			safe:      len(reasons) == 0,
			reason:    strings.Join(reasons, "+"),
		})
	}
	return out, nil
}

func perconaReadyCounts(cr *unstructured.Unstructured) (ready, size int64, ok bool) {
	if s, sok := k8smeta.NestedNumber(cr.Object, "status", "size"); sok && s > 0 {
		r, rok := k8smeta.NestedNumber(cr.Object, "status", "ready")
		if !rok {
			r = 0
		}
		return r, s, true
	}
	if s, sok := k8smeta.NestedNumber(cr.Object, "status", "postgres", "size"); sok && s > 0 {
		r, rok := k8smeta.NestedNumber(cr.Object, "status", "postgres", "ready")
		if !rok {
			r = 0
		}
		return r, s, true
	}
	return 0, 0, false
}

func evalScyllaQuorum(
	ctx context.Context,
	d *probefw.Deps,
	include func(ns string, labels, annos map[string]string) bool,
) ([]statefulClusterStatus, error) {
	items, err := listEngineCRs(ctx, d, k8smeta.GVRScyllaCluster)
	if err != nil {
		return nil, err
	}
	var out []statefulClusterStatus
	for i := range items {
		cr := &items[i]
		if cr.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := cr.GetNamespace(), cr.GetName()
		annos := kube.EffectiveAnnos(ctx, cr)
		if !include(ns, cr.GetLabels(), annos) {
			continue
		}

		var reasons []string
		if c, ok := k8smeta.ConditionOf(cr.Object, "Degraded"); ok && strings.EqualFold(c.Status, "True") {
			reasons = append(reasons, "Degraded=True")
		}
		if c, ok := k8smeta.ConditionOf(cr.Object, "Available"); ok && strings.EqualFold(c.Status, "False") {
			reasons = append(reasons, "Available=False")
		}
		if c, ok := k8smeta.ConditionOf(cr.Object, "Progressing"); ok && strings.EqualFold(c.Status, "True") {
			reasons = append(reasons, "Progressing=True")
		}
		if racksRaw, ok := k8smeta.NestedMap(cr.Object, "status", "racks"); ok {
			for _, rackName := range slices.Sorted(maps.Keys(racksRaw)) {
				m, mok := racksRaw[rackName].(map[string]any)
				if !mok {
					continue
				}
				members, mok := k8smeta.NestedNumber(m, "members")
				ready, rok := k8smeta.NestedNumber(m, "readyMembers")
				if mok && members > 0 {
					if !rok {
						ready = 0
					}
					if ready < members {
						reasons = append(reasons, fmt.Sprintf("rack_%s(%d/%d)", rackName, ready, members))
					}
				}
				if replacing, ok := k8smeta.NestedNumber(m, "replacingMembers"); ok && replacing > 0 {
					reasons = append(reasons, fmt.Sprintf("rack_%s_replacing(%d)", rackName, replacing))
				}
			}
		} else if racksSlice, ok := k8smeta.NestedSlice(cr.Object, "status", "racks"); ok {
			for _, raw := range racksSlice {
				m, mok := raw.(map[string]any)
				if !mok {
					continue
				}
				rackName, _ := k8smeta.NestedString(m, "name")
				rLabel := cmp.Or(rackName, "rack")
				members, mok := k8smeta.NestedNumber(m, "members")
				ready, rok := k8smeta.NestedNumber(m, "readyMembers")
				if mok && members > 0 {
					if !rok {
						ready = 0
					}
					if ready < members {
						reasons = append(reasons, fmt.Sprintf("rack_%s(%d/%d)", rLabel, ready, members))
					}
				}
				if replacing, ok := k8smeta.NestedNumber(m, "replacingMembers"); ok && replacing > 0 {
					reasons = append(reasons, fmt.Sprintf("rack_%s_replacing(%d)", rLabel, replacing))
				}
			}
		}

		out = append(out, statefulClusterStatus{
			engine:    "scylla",
			namespace: ns,
			cluster:   name,
			safe:      len(reasons) == 0,
			reason:    strings.Join(reasons, "+"),
		})
	}
	return out, nil
}

func evalRabbitMQCRs(
	ctx context.Context,
	d *probefw.Deps,
	stss []appsv1.StatefulSet,
	include func(ns string, labels, annos map[string]string) bool,
) ([]statefulClusterStatus, map[string]bool, error) {
	items, err := listEngineCRs(ctx, d, k8smeta.GVRRabbitMQCluster)
	if err != nil {
		return nil, nil, err
	}
	stsByKey := make(map[string]*appsv1.StatefulSet, len(stss))
	for i := range stss {
		stsByKey[stss[i].Namespace+"/"+stss[i].Name] = &stss[i]
	}

	seen := map[string]bool{}
	var out []statefulClusterStatus
	for i := range items {
		cr := &items[i]
		if cr.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := cr.GetNamespace(), cr.GetName()
		annos := kube.EffectiveAnnos(ctx, cr)
		var reps *int32
		if n, ok := k8smeta.NestedNumber(cr.Object, "spec", "replicas"); ok {
			r := int32(n)
			reps = &r
		}
		if kube.IsIntentionallyDownscaled(annos, reps) {
			seen[ns+"/"+name] = true
			continue
		}
		if !include(ns, cr.GetLabels(), annos) {
			seen[ns+"/"+name] = true
			continue
		}
		seen[ns+"/"+name] = true

		var reasons []string
		for _, condType := range []string{"ClusterAvailable", "AllReplicasReady", "ReconcileSuccess"} {
			if c, ok := k8smeta.ConditionOf(cr.Object, condType); ok && strings.EqualFold(c.Status, "False") {
				reasons = append(reasons, condType+"=False")
			}
		}
		if sts := stsByKey[ns+"/"+name+"-server"]; sts != nil && sts.Spec.Replicas != nil && *sts.Spec.Replicas > 0 {
			if sts.Status.ReadyReplicas < *sts.Spec.Replicas {
				reasons = append(reasons, fmt.Sprintf("under_replicated(%d/%d)", sts.Status.ReadyReplicas, *sts.Spec.Replicas))
			}
		}
		out = append(out, statefulClusterStatus{
			engine:    "rabbitmq",
			namespace: ns,
			cluster:   name,
			safe:      len(reasons) == 0,
			reason:    strings.Join(reasons, "+"),
		})
	}
	return out, seen, nil
}

func evalRabbitMQStatefulSets(
	stss []appsv1.StatefulSet,
	seenCRs map[string]bool,
	include func(ns string, labels, annos map[string]string) bool,
) []statefulClusterStatus {
	var out []statefulClusterStatus
	for i := range stss {
		sts := &stss[i]
		if sts.DeletionTimestamp != nil || !isRabbitMQSTS(sts) {
			continue
		}
		clusterName := cmp.Or(sts.Labels["app.kubernetes.io/name"], strings.TrimSuffix(sts.Name, "-server"))
		if seenCRs[sts.Namespace+"/"+clusterName] {
			continue
		}
		if kube.IsIntentionallyDownscaled(sts.Annotations, sts.Spec.Replicas) {
			continue
		}
		if !include(sts.Namespace, sts.Labels, sts.Annotations) {
			continue
		}
		desired := int32(1)
		if sts.Spec.Replicas != nil {
			desired = *sts.Spec.Replicas
		}
		if desired == 0 {
			continue
		}
		safe := sts.Status.ReadyReplicas >= desired
		reason := ""
		if !safe {
			reason = fmt.Sprintf("under_replicated(%d/%d)", sts.Status.ReadyReplicas, desired)
		}
		out = append(out, statefulClusterStatus{
			engine:    "rabbitmq",
			namespace: sts.Namespace,
			cluster:   clusterName,
			safe:      safe,
			reason:    reason,
		})
	}
	return out
}

func isRabbitMQSTS(sts *appsv1.StatefulSet) bool {
	return sts.Labels["app.kubernetes.io/part-of"] == "rabbitmq" ||
		sts.Labels["app.kubernetes.io/component"] == "rabbitmq" ||
		sts.Labels["app.kubernetes.io/name"] == "rabbitmq"
}

func evalNATSQuorum(
	stss []appsv1.StatefulSet,
	pods []corev1.Pod,
	include func(ns string, labels, annos map[string]string) bool,
) []statefulClusterStatus {
	stsSet := map[string]*appsv1.StatefulSet{}
	unreadyPodBySTS := map[string]bool{}
	for i := range stss {
		sts := &stss[i]
		if sts.DeletionTimestamp != nil || !isNATSSTS(sts) {
			continue
		}
		stsSet[sts.Namespace+"/"+sts.Name] = sts
	}
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || !isNATSPod(p) {
			continue
		}
		if ctrl := metav1.GetControllerOf(p); ctrl != nil && ctrl.Kind == "StatefulSet" {
			key := p.Namespace + "/" + ctrl.Name
			if sts := stsSet[key]; sts != nil && !probefw.PodRunningReady(p) {
				unreadyPodBySTS[key] = true
			}
		}
	}

	var out []statefulClusterStatus
	for key, sts := range stsSet {
		if kube.IsIntentionallyDownscaled(sts.Annotations, sts.Spec.Replicas) {
			continue
		}
		if !include(sts.Namespace, sts.Labels, sts.Annotations) {
			continue
		}
		desired := int32(1)
		if sts.Spec.Replicas != nil {
			desired = *sts.Spec.Replicas
		}
		if desired == 0 {
			continue
		}
		var reasons []string
		if sts.Status.ReadyReplicas < desired {
			reasons = append(reasons, fmt.Sprintf("under_replicated(%d/%d)", sts.Status.ReadyReplicas, desired))
		} else if unreadyPodBySTS[key] {
			reasons = append(reasons, "member_pod_unready")
		}
		out = append(out, statefulClusterStatus{
			engine:    "nats",
			namespace: sts.Namespace,
			cluster:   sts.Name,
			safe:      len(reasons) == 0,
			reason:    strings.Join(reasons, "+"),
		})
	}
	return out
}

func isNATSSTS(sts *appsv1.StatefulSet) bool {
	return sts.Labels["app.kubernetes.io/name"] == "nats" ||
		sts.Labels["app.kubernetes.io/part-of"] == "nats"
}

func isNATSPod(p *corev1.Pod) bool {
	return p.Labels["app.kubernetes.io/name"] == "nats" ||
		p.Labels["app.kubernetes.io/part-of"] == "nats" ||
		p.Labels["nats_cluster"] != ""
}

func evalCephClusterQuorum(
	ctx context.Context,
	d *probefw.Deps,
	include func(ns string, labels, annos map[string]string) bool,
) ([]statefulClusterStatus, error) {
	items, err := listEngineCRs(ctx, d, statefulQuorumGVRCephCluster)
	if err != nil {
		return nil, err
	}
	var out []statefulClusterStatus
	var promSatReasons map[string][]string
	knownClusters := map[string]bool{}
	nsCount := map[string]int{}
	for i := range items {
		cr := &items[i]
		if cr.GetDeletionTimestamp() != nil {
			continue
		}
		knownClusters[cr.GetNamespace()+"/"+cr.GetName()] = true
		nsCount[cr.GetNamespace()]++
	}
	if len(knownClusters) > 0 {
		promSatReasons = evalCephPromSaturation(ctx, d, knownClusters)
	}
	for i := range items {
		cr := &items[i]
		if cr.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := cr.GetNamespace(), cr.GetName()
		annos := kube.EffectiveAnnos(ctx, cr)
		if !include(ns, cr.GetLabels(), annos) {
			continue
		}

		var reasons []string
		health, _ := k8smeta.NestedString(cr.Object, "status", "ceph", "health")
		upperHealth := strings.ToUpper(strings.TrimSpace(health))
		switch upperHealth {
		case "HEALTH_ERR":
			reasons = append(reasons, "HEALTH_ERR")
		case "HEALTH_WARN":
			if cephHasDegradedDetails(cr.Object) {
				reasons = append(reasons, "HEALTH_WARN_degraded")
			}
		}
		phase, _ := k8smeta.NestedString(cr.Object, "status", "phase")
		if phase != "" && !strings.EqualFold(phase, "Ready") {
			reasons = append(reasons, "phase="+phase)
		}
		if c, ok := k8smeta.ConditionOf(cr.Object, "Ready"); ok && strings.EqualFold(c.Status, "False") {
			reasons = append(reasons, "Ready=False")
		}
		if c, ok := k8smeta.ConditionOf(cr.Object, "Progressing"); ok && strings.EqualFold(c.Status, "True") {
			reasons = append(reasons, "Progressing=True")
		}
		reasons = append(reasons, promSatReasons[ns+"/"+name]...)
		if nsCount[ns] == 1 {
			reasons = append(reasons, promSatReasons[ns+"/*"]...)
		}
		if len(knownClusters) == 1 {
			reasons = append(reasons, promSatReasons["*/*"]...)
		}

		out = append(out, statefulClusterStatus{
			engine:    "rook-ceph",
			namespace: ns,
			cluster:   name,
			safe:      len(reasons) == 0,
			reason:    strings.Join(reasons, "+"),
		})
	}
	return out, nil
}

func evalCephPromSaturation(ctx context.Context, d *probefw.Deps, knownClusters map[string]bool) map[string][]string {
	sw := probefw.PromSweep(ctx, d, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "ceph_detail", Query: `ceph_health_detail{name=~"MON_CLOCK_SKEW|OSD_SLOW_OPS|PG_AUTOSCALER.*|BLUESTORE_.*"} > 0`, Optional: true},
			{Name: "ceph_osd_flap", Query: `changes(ceph_osd_up[15m]) >= 3`, Optional: true},
			{Name: "ceph_osd_latency", Query: `(rate(ceph_osd_op_r_latency_sum[5m]) / (rate(ceph_osd_op_r_latency_count[5m]) > 0)) > 0.1`, Optional: true},
		},
	})
	if sw.Skipped() {
		return nil
	}
	out := map[string][]string{}
	add := func(ns, cephCluster, rawCluster, reason string) {
		// Prefer explicit Ceph cluster labels over bare `cluster` (which
		// Prometheus/VictoriaMetrics commonly stamps with the K8s cluster name,
		// breaking ns/cluster lookups against the CephCluster CR name).
		cluster := cephCluster
		if cluster == "" && rawCluster != "" && ns != "" && knownClusters[ns+"/"+rawCluster] {
			cluster = rawCluster
		}
		key := "*/*"
		switch {
		case ns != "" && cluster != "":
			key = ns + "/" + cluster
		case ns != "":
			key = ns + "/*"
		}
		if !slices.Contains(out[key], reason) {
			out[key] = append(out[key], reason)
		}
	}
	if res := sw.At(0); res.Err == nil {
		for _, s := range res.Samples {
			if s.Value > 0 {
				add(s.Namespace(), s.Label("ceph_cluster", "rook_cluster"), s.Label("cluster"), "ceph_detail="+cmp.Or(s.Label("name"), "saturated"))
			}
		}
	}
	if res := sw.At(1); res.Err == nil {
		for _, s := range res.Samples {
			if s.Value >= 3 {
				add(s.Namespace(), s.Label("ceph_cluster", "rook_cluster"), s.Label("cluster"), "osd_flapping")
			}
		}
	}
	if res := sw.At(2); res.Err == nil {
		for _, s := range res.Samples {
			if s.Value > 0.1 {
				add(s.Namespace(), s.Label("ceph_cluster", "rook_cluster"), s.Label("cluster"), "osd_read_latency_high")
			}
		}
	}
	return out
}

func cephHasDegradedDetails(obj map[string]any) bool {
	details, ok := k8smeta.NestedMap(obj, "status", "ceph", "details")
	if !ok {
		return false
	}
	for code := range details {
		u := strings.ToUpper(code)
		if strings.Contains(u, "DEGRADED") ||
			strings.Contains(u, "RECOVER") ||
			strings.Contains(u, "BACKFILL") ||
			strings.Contains(u, "PG_AVAILABILITY") ||
			strings.Contains(u, "PG_NOT_") ||
			strings.HasPrefix(u, "OSD_DOWN") ||
			strings.HasPrefix(u, "OSD_OUT") ||
			strings.HasPrefix(u, "OSD_SLOW_OPS") ||
			strings.HasPrefix(u, "OSD_NEARFULL") ||
			strings.HasPrefix(u, "OSD_FULL") ||
			strings.HasPrefix(u, "MON_DOWN") ||
			u == "MON_CLOCK_SKEW" ||
			strings.HasPrefix(u, "PG_AUTOSCALER") ||
			strings.HasPrefix(u, "BLUESTORE_") ||
			strings.HasPrefix(u, "MDS_") {
			return true
		}
	}
	return false
}

func evalLonghornVolumeQuorum(
	ctx context.Context,
	d *probefw.Deps,
	pods []corev1.Pod,
	now time.Time,
	include func(ns string, labels, annos map[string]string) bool,
) ([]statefulClusterStatus, error) {
	items, err := listEngineCRs(ctx, d, k8smeta.GVRLonghornVolume)
	if err != nil {
		return nil, err
	}
	var out []statefulClusterStatus
	for i := range items {
		v := &items[i]
		if v.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := v.GetNamespace(), v.GetName()
		annos := kube.EffectiveAnnos(ctx, v)
		if !include(ns, v.GetLabels(), annos) {
			continue
		}
		robustness, _ := k8smeta.NestedString(v.Object, "status", "robustness")
		rLower := strings.ToLower(strings.TrimSpace(robustness))
		safe := rLower != "degraded" && rLower != "faulted"
		reason := ""
		if !safe {
			reason = "robustness=" + rLower
		}
		out = append(out, statefulClusterStatus{
			engine:    "longhorn",
			namespace: ns,
			cluster:   name,
			safe:      safe,
			reason:    reason,
		})
	}
	// Wave 19 #8: Longhorn instance-manager recent OOMKilled drain veto.
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		if p.Namespace != "longhorn-system" && p.Labels["longhorn.io/component"] != "instance-manager" {
			continue
		}
		if !strings.HasPrefix(p.Name, "instance-manager-") && p.Labels["longhorn.io/component"] != "instance-manager" {
			continue
		}
		if !include(p.Namespace, p.Labels, p.Annotations) {
			continue
		}
		if longhornPodRecentOOM(p, now, 30*time.Minute) {
			out = append(out, statefulClusterStatus{
				engine:    "longhorn",
				namespace: p.Namespace,
				cluster:   p.Name,
				safe:      false,
				reason:    "instance_manager_oom",
			})
		}
	}
	return out, nil
}

func longhornPodRecentOOM(p *corev1.Pod, now time.Time, window time.Duration) bool {
	for _, cs := range p.Status.ContainerStatuses {
		if cs.State.Terminated != nil && cs.State.Terminated.Reason == "OOMKilled" {
			t := cs.State.Terminated.FinishedAt.Time
			if t.IsZero() || now.Sub(t) <= window {
				return true
			}
		}
		if cs.LastTerminationState.Terminated != nil && cs.LastTerminationState.Terminated.Reason == "OOMKilled" {
			t := cs.LastTerminationState.Terminated.FinishedAt.Time
			if t.IsZero() || now.Sub(t) <= window {
				return true
			}
		}
	}
	return false
}

func warnActiveAutopilotDuringDegradedQuorum(
	ctx context.Context,
	sc *probefw.SweepContext,
	reasons []string,
	now time.Time,
) {
	plans, err := listEngineCRs(ctx, sc.Deps, k8smeta.AutopilotPlanGVR)
	if err != nil || len(plans) == 0 {
		return
	}
	for i := range plans {
		pl := &plans[i]
		stateVal, _ := k8smeta.NestedString(pl.Object, "status", "state")
		if stateVal == "Schedulable" || stateVal == "Completed" {
			continue
		}
		note := fmt.Sprintf("k0s Autopilot Plan %s active (%s) while stateful quorum is unsafe: %s",
			pl.GetName(), stateVal, strings.Join(reasons, ", "))
		sc.Log.Info("WARN: active k0s Autopilot Plan during degraded stateful quorum",
			"plan", pl.GetName(), "state", stateVal, "reasons", reasons)
		if sc.Events != nil && sc.Deps.CS != nil {
			sc.Events.Emit(ctx, "autopilot-quorum/"+pl.GetName(), k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("stateful-quorum-autopilot-"+pl.GetName(), pl.GetName(), now),
				Namespace: metav1.NamespaceDefault,
				Reason:    statefulQuorumEventReason,
				Note:      note,
				Regarding: corev1.ObjectReference{
					APIVersion: k8smeta.AutopilotPlanGVR.GroupVersion().String(),
					Kind:       "Plan",
					Name:       pl.GetName(),
					UID:        pl.GetUID(),
				},
				ReportingInstance: sc.Check.CheckName(),
			})
		}
	}
}

func updateAdvisoryQuorumConfigMap(
	ctx context.Context,
	sc *probefw.SweepContext,
	safe bool,
	reasons []string,
	clusterCount int,
	now time.Time,
) {
	if sc.Deps.CS == nil {
		return
	}
	safeStr := "true"
	if !safe {
		safeStr = "false"
	}
	reasonsStr := strings.Join(reasons, "\n")
	desiredData := map[string]string{
		"safe":         safeStr,
		"reasons":      reasonsStr,
		"clusterCount": strconv.Itoa(clusterCount),
		"updatedAt":    now.UTC().Format(time.RFC3339),
	}

	existing, err := sc.Deps.CS.CoreV1().ConfigMaps(statefulQuorumConfigMapNS).Get(
		ctx, statefulQuorumConfigMapName, metav1.GetOptions{})
	if err != nil {
		switch {
		case apierrors.IsForbidden(err):
			sc.Log.Info("WARN: advisory ConfigMap read forbidden (403) — keeping metric verdict",
				"configmap", statefulQuorumConfigMapNS+"/"+statefulQuorumConfigMapName, "error", err)
			return
		case apierrors.IsNotFound(err):
			cm := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: statefulQuorumConfigMapNS,
					Name:      statefulQuorumConfigMapName,
				},
				Data: desiredData,
			}
			_, cerr := heal.CreateObject(ctx, heal.MutationOpts{
				CS:     sc.Deps.CS,
				Obj:    cm,
				Action: "create-stateful-quorum-configmap",
				Now:    now,
				Policy: sc.Deps.Policy,
			}, func(cctx context.Context) error {
				_, e := sc.Deps.CS.CoreV1().ConfigMaps(statefulQuorumConfigMapNS).Create(cctx, cm, metav1.CreateOptions{})
				return e
			})
			if cerr != nil {
				logAdvisoryConfigMapErr(sc.Log, "create", cerr)
			}
			return
		default:
			logAdvisoryConfigMapErr(sc.Log, "get", err)
			return
		}
	}

	if existing.Data["safe"] == safeStr &&
		existing.Data["reasons"] == reasonsStr &&
		existing.Data["clusterCount"] == desiredData["clusterCount"] {
		return
	}

	patchPayload, perr := json.Marshal(map[string]any{
		"data": desiredData,
	})
	if perr != nil {
		return
	}
	_, merr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     sc.Deps.CS,
		Obj:    existing,
		Action: "patch-stateful-quorum-configmap",
		Now:    now,
		Policy: sc.Deps.Policy,
	}, func(pctx context.Context) error {
		_, e := sc.Deps.CS.CoreV1().ConfigMaps(statefulQuorumConfigMapNS).Patch(
			pctx, statefulQuorumConfigMapName, types.MergePatchType, patchPayload, metav1.PatchOptions{})
		return e
	})
	if merr != nil {
		logAdvisoryConfigMapErr(sc.Log, "patch", merr)
	}
}

func logAdvisoryConfigMapErr(log logr.Logger, op string, err error) {
	if apierrors.IsForbidden(err) {
		log.Info("WARN: advisory ConfigMap "+op+" forbidden (403) — keeping metric verdict",
			"configmap", statefulQuorumConfigMapNS+"/"+statefulQuorumConfigMapName, "error", err)
		return
	}
	log.Info("WARN: advisory ConfigMap "+op+" failed (best-effort) — keeping metric verdict",
		"configmap", statefulQuorumConfigMapNS+"/"+statefulQuorumConfigMapName, "error", err)
}
