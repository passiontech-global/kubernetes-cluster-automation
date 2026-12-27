// multicluster_mesh_trust_guard.go — health check "multicluster-mesh-trust-guard"
// (W10-13): monitors Cilium ClusterMesh remote-cluster sync & TLS certificate
// expiry (<14d) in kube-system, plus observe-only trust-manager Bundles and
// SPIRE ClusterSPIFFEID / server attestation health.
//
// Emits:
//   - node_automation_clustermesh_degraded{cluster,reason}
//   - node_automation_mesh_trust_bundle_unhealthy{kind,name,reason}
//
// plus cooldown-deduped Warning Events (ClusterMeshDegraded,
// MeshTrustBundleUnhealthy).
//
// Default-ON safe heal (NODE_AUTOMATION_CLUSTERMESH_HEAL_ENABLED, default true):
// when ClusterMesh remote sync is degraded >= 2 sweeps (and sustained >= 10m)
// and a controller-owned clustermesh-apiserver or kvstoremesh pod exists on a
// Ready node, bounces the oldest such pod (max 1/sweep, 30m cooldown,
// maintenance mutex, target circuit breaker, dry-run via DeletePodHeal).
//
// Clean no-op when ClusterMesh, trust-manager, and SPIRE are absent.
//
// SYMBOL HYGIENE: package-private symbols use the mcTrust* prefix.
package routing

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameMultiClusterMeshTrustGuard is the registry check name for
	// multicluster-mesh-trust-guard.
	CheckNameMultiClusterMeshTrustGuard = "multicluster-mesh-trust-guard"

	mcTrustHealEnv = "NODE_AUTOMATION_CLUSTERMESH_HEAL_ENABLED"

	mcTrustSustainMinAge     = 10 * time.Minute
	mcTrustCertExpiryWindow  = 14 * 24 * time.Hour
	mcTrustHealCooldown      = 30 * time.Minute
	mcTrustEventCooldown     = 30 * time.Minute
	mcTrustSustainedHealHits = 2
	mcTrustMaxEvents         = 20

	mcTrustEventClusterMesh = "ClusterMeshDegraded"
	mcTrustEventBundle      = "MeshTrustBundleUnhealthy"

	mcTrustReasonRemoteDisconnected = "remote_cluster_disconnected"
	mcTrustReasonTLSCertExpiring    = "tls_cert_expiring"
	mcTrustReasonBundleNotSynced    = "bundle_not_synced"
	mcTrustReasonSPIFFEIDUnhealthy  = "spiffeid_unhealthy"
	mcTrustReasonSPIREAttestFail    = "spire_attestation_failures"
	mcTrustReasonSPIREServerDown    = "spire_server_unhealthy"

	mcTrustCiliumRemoteQuery    = `cilium_clustermesh_remote_clusters`
	mcTrustSPIREAttestFailQuery = `increase(spire_server_node_attestor_attest_failures_total[10m]) > 0`
	mcTrustSPIREServerDownQuery = `up{job=~".*spire-server.*"} == 0`
)

var (
	mcTrustGVRTrustBundle = schema.GroupVersionResource{
		Group:    "trust.cert-manager.io",
		Version:  "v1alpha1",
		Resource: "bundles",
	}
	mcTrustGVRClusterSPIFFEID = schema.GroupVersionResource{
		Group:    "spire.spiffe.io",
		Version:  "v1alpha1",
		Resource: "clusterspiffeids",
	}

	mcTrustClusterMeshDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_clustermesh_degraded",
		Help: "1 while a Cilium ClusterMesh remote cluster connection is degraded or a ClusterMesh TLS Secret expires within 14 days.",
	}, []string{"cluster", "reason"})

	mcTrustBundleUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_mesh_trust_bundle_unhealthy",
		Help: "1 while a trust-manager Bundle, SPIRE ClusterSPIFFEID, or SPIRE server is unhealthy.",
	}, []string{"kind", "name", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		mcTrustClusterMeshDegradedGauge,
		mcTrustBundleUnhealthyGauge,
	)
}

type multiClusterMeshTrustGuardCheck struct {
	*probefw.Deps

	healEnabled bool

	remoteFirstSeen   state.FirstSeenLedger
	trustFirstSeen    state.FirstSeenLedger
	remoteSyncStreaks state.StreakLedger
	meshEmitted       state.GaugeLedger[string]
	trustEmitted      state.GaugeLedger[string]
	eventCooldown     state.CooldownSet
	x509Cache         probefw.X509Cache
}

// NewMultiClusterMeshTrustGuardCheck constructs the multicluster-mesh-trust-guard
// check backed by probefw.NewManagedCheck, resolving
// NODE_AUTOMATION_CLUSTERMESH_HEAL_ENABLED (default true) once at construction.
func NewMultiClusterMeshTrustGuardCheck(d *probefw.Deps) probefw.Check {
	c := &multiClusterMeshTrustGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate(mcTrustHealEnv, true),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameMultiClusterMeshTrustGuard,
		WhyPrefix: "multicluster mesh/trust degraded: ",
		Run:       c.run,
	})
}

func (c *multiClusterMeshTrustGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	c.Deps = sc.Deps
	ctx = heal.WithModuleIfUnset(ctx, CheckNameMultiClusterMeshTrustGuard)
	log := logf.FromContext(ctx)
	now := c.Now()
	em := k8sevents.NewEventEmitter(c.CS, log, &c.eventCooldown, mcTrustEventCooldown, mcTrustMaxEvents, cmp.Or(c.Name, CheckNameMultiClusterMeshTrustGuard), now)

	var meshRep, trustRep probefw.SweepReport
	liveRemoteFS := map[string]bool{}
	liveTrustFS := map[string]bool{}

	pods, podsErr := c.AllPods(ctx)
	if podsErr != nil {
		meshRep.CarryLedgerTo(&c.meshEmitted, "pod list error", &sc.Report, nil)
		trustRep.CarryLedgerTo(&c.trustEmitted, "pod list error", &sc.Report, nil)
		meshRep.Close(&c.meshEmitted, mcTrustClusterMeshDegradedGauge.DeleteLabelValues)
		trustRep.Close(&c.trustEmitted, mcTrustBundleUnhealthyGauge.DeleteLabelValues)
		sc.Report.InfraErr(fmt.Errorf("list pods: %w", podsErr))
		return sc.Finish()
	}

	var meshPods []*corev1.Pod
	var spirePodsExist bool
	for i := range pods {
		p := &pods[i]
		if mcTrustIsClusterMeshPod(p) {
			meshPods = append(meshPods, p)
		}
		if mcTrustIsSPIREPod(p) {
			spirePodsExist = true
		}
	}

	// Scan kube-system clustermesh-apiserver-* TLS secrets (<14d expiry) and
	// trust-manager/SPIRE CRDs BEFORE firing any PromQL queries so clusters
	// without ClusterMesh or SPIRE pay zero PromQL calls.
	meshSecretsPresent := c.scanClusterMeshSecrets(ctx, log, now, &meshRep, &sc.Report, em)
	bundleScanFailed := c.scanTrustBundles(ctx, log, now, liveTrustFS, &trustRep, &sc.Report, em)
	spireCRDPresent, spiffeScanFailed := c.scanClusterSPIFFEIDs(ctx, log, now, liveTrustFS, &trustRep, &sc.Report, em)

	hasClusterMesh := len(meshPods) > 0 || meshSecretsPresent
	hasSPIRE := spirePodsExist || spireCRDPresent

	// Run PromQL queries only for detected stacks (ClusterMesh and/or SPIRE).
	var (
		remoteSamples     []promq.Sample
		spireAttestSample []promq.Sample
		spireUpSample     []promq.Sample
		remoteErr         error
		spireAttestErr    error
		spireUpErr        error
	)
	promConfigured := true
	if hasClusterMesh || hasSPIRE {
		var queries []probefw.PromSweepQuery
		if hasClusterMesh {
			queries = append(queries, probefw.PromSweepQuery{Name: "remote", Query: mcTrustCiliumRemoteQuery, Optional: true})
		}
		if hasSPIRE {
			queries = append(queries,
				probefw.PromSweepQuery{Name: "spire_attest", Query: mcTrustSPIREAttestFailQuery, Optional: true},
				probefw.PromSweepQuery{Name: "spire_up", Query: mcTrustSPIREServerDownQuery, Optional: true},
			)
		}
		sw := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{Queries: queries})
		switch {
		case sw.CircuitOpen:
			remoteErr, spireAttestErr, spireUpErr = sw.Err, sw.Err, sw.Err
		case sw.Unconfigured:
			promConfigured = false
			remoteErr, spireAttestErr, spireUpErr = sw.Err, sw.Err, sw.Err
		default:
			if r, ok := sw.ByName("remote"); ok {
				remoteSamples, remoteErr = r.Samples, r.Err
			}
			if r, ok := sw.ByName("spire_attest"); ok {
				spireAttestSample, spireAttestErr = r.Samples, r.Err
			}
			if r, ok := sw.ByName("spire_up"); ok {
				spireUpSample, spireUpErr = r.Samples, r.Err
			}
		}
	}

	remoteSyncDegraded := c.evaluateClusterMeshRemote(
		ctx, log, now, hasClusterMesh, promConfigured,
		remoteSamples, remoteErr, liveRemoteFS, &meshRep, &sc.Report, em,
	)
	if promConfigured && remoteErr == nil {
		c.remoteFirstSeen.Prune(func(k string) bool { return liveRemoteFS[k] })
	}

	if c.healEnabled && remoteSyncDegraded && c.remoteSyncStreaks.Count("remote") >= mcTrustSustainedHealHits && len(meshPods) > 0 {
		c.maybeBounceClusterMeshPod(ctx, log, now, meshPods)
	} else if promConfigured && remoteErr == nil && c.remoteSyncStreaks.Count("remote") == 0 && len(meshPods) > 0 {
		for _, p := range meshPods {
			c.RecordTargetHealthy(ctx, CheckNameMultiClusterMeshTrustGuard, kube.PodControllerKey(p))
		}
	}

	c.evaluateSPIREProm(
		ctx, log, now, hasSPIRE, promConfigured,
		spireAttestSample, spireAttestErr, spireUpSample, spireUpErr,
		&trustRep, &sc.Report, em,
	)
	c.trustFirstSeen.Prune(func(k string) bool {
		if bundleScanFailed && strings.HasPrefix(k, "Bundle/") {
			return true
		}
		if spiffeScanFailed && strings.HasPrefix(k, "ClusterSPIFFEID/") {
			return true
		}
		return liveTrustFS[k]
	})

	meshRep.Close(&c.meshEmitted, mcTrustClusterMeshDegradedGauge.DeleteLabelValues)
	trustRep.Close(&c.trustEmitted, mcTrustBundleUnhealthyGauge.DeleteLabelValues)
	return sc.Finish()
}

func mcTrustIsClusterMeshPod(p *corev1.Pod) bool {
	if p.Namespace != "kube-system" && p.Namespace != "cilium" {
		return false
	}
	if p.Labels["k8s-app"] == "clustermesh-apiserver" ||
		p.Labels["app.kubernetes.io/name"] == "clustermesh-apiserver" ||
		p.Labels["app.kubernetes.io/name"] == "kvstoremesh" {
		return true
	}
	return strings.HasPrefix(p.Name, "clustermesh-apiserver") ||
		strings.HasPrefix(p.Name, "kvstoremesh")
}

func mcTrustIsSPIREPod(p *corev1.Pod) bool {
	if p.Labels["app.kubernetes.io/name"] == "spire-server" ||
		p.Labels["app"] == "spire-server" ||
		p.Labels["app.kubernetes.io/name"] == "spire-agent" ||
		p.Labels["app"] == "spire-agent" {
		return true
	}
	return strings.HasPrefix(p.Name, "spire-server-") || strings.HasPrefix(p.Name, "spire-agent-")
}

func (c *multiClusterMeshTrustGuardCheck) scanClusterMeshSecrets(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	meshRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	em *k8sevents.EventEmitter,
) bool {
	metaList, err := c.AllSecretMeta(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("WARN: clustermesh secret meta scan skipped (403)", "error", err)
			meshRep.CarryLedgerTo(&c.meshEmitted, "secret list forbidden (403)", summaryRep, func(_ string, lv []string) bool {
				return len(lv) >= 2 && lv[1] == mcTrustReasonTLSCertExpiring
			})
			return false
		}
		summaryRep.InfraErr(fmt.Errorf("list secret metadata: %w", err))
		meshRep.CarryLedgerTo(&c.meshEmitted, "secret list error", summaryRep, func(_ string, lv []string) bool {
			return len(lv) >= 2 && lv[1] == mcTrustReasonTLSCertExpiring
		})
		return false
	}

	var matchedMeta []metav1.PartialObjectMetadata
	for i := range metaList {
		m := &metaList[i]
		if m.DeletionTimestamp != nil || (m.Namespace != "kube-system" && m.Namespace != "cilium") {
			continue
		}
		if strings.HasPrefix(m.Name, "clustermesh-apiserver-") {
			matchedMeta = append(matchedMeta, *m)
		}
	}
	if len(matchedMeta) == 0 {
		c.x509Cache.Prune(func(string) bool { return false })
		return false
	}

	slices.SortFunc(matchedMeta, func(a, b metav1.PartialObjectMetadata) int {
		return cmp.Compare(a.Name, b.Name)
	})

	var matched []*corev1.Secret
	allReadOK := true
	for i := range matchedMeta {
		s, gerr := c.GetSecret(ctx, matchedMeta[i].Namespace, matchedMeta[i].Name)
		if gerr != nil {
			if apierrors.IsNotFound(gerr) {
				continue
			}
			allReadOK = false
			if apierrors.IsForbidden(gerr) {
				log.V(1).Info("WARN: clustermesh secret get skipped (403)", "secret", matchedMeta[i].Namespace+"/"+matchedMeta[i].Name, "error", gerr)
				meshRep.CarryLedgerTo(&c.meshEmitted, "secret get forbidden (403)", summaryRep, func(_ string, lv []string) bool {
					return len(lv) >= 2 && lv[1] == mcTrustReasonTLSCertExpiring
				})
				continue
			}
			summaryRep.InfraErr(fmt.Errorf("get clustermesh secret %s/%s: %w", matchedMeta[i].Namespace, matchedMeta[i].Name, gerr))
			meshRep.CarryLedgerTo(&c.meshEmitted, "secret get error", summaryRep, func(_ string, lv []string) bool {
				return len(lv) >= 2 && lv[1] == mcTrustReasonTLSCertExpiring
			})
			continue
		}
		if s == nil || s.DeletionTimestamp != nil {
			continue
		}
		matched = append(matched, s)
	}
	if len(matched) == 0 {
		if allReadOK {
			c.x509Cache.Prune(func(string) bool { return false })
		}
		return true
	}

	liveCertKeys := map[string]bool{}
	for _, s := range matched {
		soonest, ok := c.mcTrustEarliestSecretCertNotAfter(s, liveCertKeys)
		if !ok {
			continue
		}
		remaining := soonest.Sub(now)
		if remaining >= mcTrustCertExpiryWindow {
			continue
		}
		tupleKey := "secret/" + s.Name + "/" + mcTrustReasonTLSCertExpiring
		meshRep.Flag(mcTrustClusterMeshDegradedGauge, tupleKey, []string{s.Name, mcTrustReasonTLSCertExpiring})
		summaryRep.Find(fmt.Sprintf("clustermesh secret %s/%s cert expiring (%s)",
			s.Namespace, s.Name, soonest.UTC().Format(time.RFC3339)))

		if !em.Capped() {
			cdKey := "mctrust.secret." + s.Namespace + "." + s.Name
			note := fmt.Sprintf("Cilium ClusterMesh TLS Secret %s/%s expires at %s (<%dd)",
				s.Namespace, s.Name, soonest.UTC().Format(time.RFC3339), int(mcTrustCertExpiryWindow/(24*time.Hour)))
			em.Emit(ctx, cdKey, k8sevents.WarningEvent{
				Namespace: s.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Secret",
					Namespace:  s.Namespace,
					Name:       s.Name,
					UID:        s.UID,
				},
				Reason: mcTrustEventClusterMesh,
				Note:   note,
			})
		}
	}
	if allReadOK {
		c.x509Cache.Prune(func(k string) bool { return liveCertKeys[k] })
	}
	return true
}

func (c *multiClusterMeshTrustGuardCheck) mcTrustEarliestSecretCertNotAfter(s *corev1.Secret, liveKeys map[string]bool) (time.Time, bool) {
	var earliest time.Time
	has := false
	for _, key := range []string{"tls.crt", "ca.crt"} {
		pemBytes := s.Data[key]
		if len(pemBytes) == 0 {
			continue
		}
		cacheKey := s.Namespace + "/" + s.Name + "/" + key
		if liveKeys != nil {
			liveKeys[cacheKey] = true
		}
		if t, ok := c.x509Cache.EarliestNotAfter(cacheKey, s, pemBytes); ok {
			if !has || t.Before(earliest) {
				earliest = t
				has = true
			}
		}
	}
	if has {
		return earliest, true
	}
	// Check any remaining *.crt keys deterministically.
	keys := make([]string, 0, len(s.Data))
	for k := range s.Data {
		if k != "tls.crt" && k != "ca.crt" && strings.HasSuffix(k, ".crt") {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		cacheKey := s.Namespace + "/" + s.Name + "/" + k
		if liveKeys != nil {
			liveKeys[cacheKey] = true
		}
		if t, ok := c.x509Cache.EarliestNotAfter(cacheKey, s, s.Data[k]); ok {
			if !has || t.Before(earliest) {
				earliest = t
				has = true
			}
		}
	}
	return earliest, has
}

func (c *multiClusterMeshTrustGuardCheck) evaluateClusterMeshRemote(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	hasClusterMesh bool,
	promConfigured bool,
	samples []promq.Sample,
	promErr error,
	liveRemoteFS map[string]bool,
	meshRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	em *k8sevents.EventEmitter,
) bool {
	if !promConfigured || promErr != nil {
		if !hasClusterMesh || !promConfigured {
			// Clean no-op when ClusterMesh or Prometheus is absent.
			log.V(1).Info("multicluster-mesh-trust-guard clustermesh PromQL skipped", "error", promErr)
			meshRep.CarryLedgerTo(&c.meshEmitted, "promql unavailable", summaryRep, func(_ string, lv []string) bool {
				return len(lv) >= 2 && lv[1] == mcTrustReasonRemoteDisconnected
			})
			return false
		}
		summaryRep.InfraErr(fmt.Errorf("promql %s: %w", mcTrustCiliumRemoteQuery, promErr))
		meshRep.CarryLedgerTo(&c.meshEmitted, "promql error", summaryRep, func(_ string, lv []string) bool {
			return len(lv) >= 2 && lv[1] == mcTrustReasonRemoteDisconnected
		})
		return false
	}

	if !hasClusterMesh {
		// Clean no-op when ClusterMesh is not deployed (no clustermesh-apiserver/
		// kvstoremesh pods or TLS secrets) — non-ClusterMesh cilium-agents still
		// emit cilium_clustermesh_remote_clusters=0 with VMAgent's cluster label.
		c.remoteSyncStreaks.Reset("remote")
		return false
	}

	disconnectedClusters := map[string]bool{}
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		// Never fall back to Prometheus/VMAgent's external "cluster" label here:
		// non-ClusterMesh cilium-agent series carry cluster="<self>" and value 0.
		clusterLabel := s.Label("target_cluster", "remote_cluster", "destination_cluster", "source_cluster")
		if !mcTrustSampleIsDisconnected(s, clusterLabel, hasClusterMesh) {
			continue
		}
		clusterName := cmp.Or(clusterLabel, "clustermesh")
		disconnectedClusters[clusterName] = true
	}

	if len(disconnectedClusters) == 0 {
		c.remoteSyncStreaks.Reset("remote")
		return false
	}

	c.remoteSyncStreaks.Hit("remote")
	clusters := make([]string, 0, len(disconnectedClusters))
	for name := range disconnectedClusters {
		clusters = append(clusters, name)
	}
	slices.Sort(clusters)

	anySustained := false
	for _, clusterName := range clusters {
		fsKey := "remote/" + clusterName
		liveRemoteFS[fsKey] = true
		if !probefw.Persisted(&c.remoteFirstSeen, fsKey, now, mcTrustSustainMinAge, log) {
			continue
		}
		anySustained = true
		tupleKey := "remote/" + clusterName + "/" + mcTrustReasonRemoteDisconnected
		meshRep.Flag(mcTrustClusterMeshDegradedGauge, tupleKey, []string{clusterName, mcTrustReasonRemoteDisconnected})
		summaryRep.Find(fmt.Sprintf("clustermesh remote cluster %s disconnected >=%s", clusterName, mcTrustSustainMinAge))

		if !em.Capped() {
			cdKey := "mctrust.remote." + clusterName
			note := fmt.Sprintf("Cilium ClusterMesh remote cluster %s disconnected for >=%s", clusterName, mcTrustSustainMinAge)
			em.Emit(ctx, cdKey, k8sevents.WarningEvent{
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       "kube-system",
				},
				Reason: mcTrustEventClusterMesh,
				Note:   note,
			})
		}
	}
	return anySustained
}

func mcTrustSampleIsDisconnected(s promq.Sample, clusterLabel string, hasClusterMesh bool) bool {
	status := strings.ToLower(strings.TrimSpace(s.Label("status", "state", "connected", "ready")))
	switch status {
	case "disconnected", "not_connected", "not-connected", "unhealthy", "down", "false", "0":
		return s.Value > 0 || status == "false" || status == "0"
	case "connected", "ready", "true", "1":
		return s.Value <= 0
	default:
		if clusterLabel == "" {
			// Avoid false positives when a Cilium agent emits bare 0 without a
			// target/remote cluster label (e.g. even with VMAgent's cluster label).
			return false
		}
		return s.Value <= 0
	}
}
