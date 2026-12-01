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
package nethealth

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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
}

// NewMultiClusterMeshTrustGuardCheck constructs the multicluster-mesh-trust-guard
// check, resolving NODE_AUTOMATION_CLUSTERMESH_HEAL_ENABLED (default true) once
// at construction.
func NewMultiClusterMeshTrustGuardCheck(d *probefw.Deps) probefw.Check {
	return &multiClusterMeshTrustGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate(mcTrustHealEnv, true),
	}
}

func (c *multiClusterMeshTrustGuardCheck) Run(ctx context.Context) probefw.Result {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameMultiClusterMeshTrustGuard)
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, mcTrustEventCooldown)

	var meshRep, trustRep, summaryRep probefw.SweepReport
	eventsEmitted := 0
	liveRemoteFS := map[string]bool{}
	liveTrustFS := map[string]bool{}

	pods, podsErr := c.AllPods(ctx)
	if podsErr != nil {
		meshRep.CarryLedgerTo(&c.meshEmitted, "pod list error", &summaryRep, nil)
		trustRep.CarryLedgerTo(&c.trustEmitted, "pod list error", &summaryRep, nil)
		meshRep.Close(&c.meshEmitted, mcTrustClusterMeshDegradedGauge.DeleteLabelValues)
		trustRep.Close(&c.trustEmitted, mcTrustBundleUnhealthyGauge.DeleteLabelValues)
		summaryRep.InfraErr(fmt.Errorf("list pods: %w", podsErr))
		return summaryRep.Verdict("multicluster mesh/trust degraded: ", ", ")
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

	// Scan kube-system clustermesh-apiserver-* TLS secrets (<14d expiry).
	meshSecretsPresent := c.scanClusterMeshSecrets(ctx, log, now, &meshRep, &summaryRep, &eventsEmitted)

	// Run PromQL queries for ClusterMesh remote clusters and SPIRE health.
	var (
		remoteSamples     []promq.Sample
		spireAttestSample []promq.Sample
		spireUpSample     []promq.Sample
		remoteErr         error
		spireAttestErr    error
		spireUpErr        error
	)
	promConfigured := true
	if _, epErr := c.PromEndpointCtx(ctx); epErr != nil {
		promConfigured = false
		remoteErr = epErr
		spireAttestErr = epErr
		spireUpErr = epErr
	} else {
		var eg errgroup.Group
		eg.SetLimit(3)
		eg.Go(func() error {
			remoteSamples, remoteErr = c.PromQuery(ctx, mcTrustCiliumRemoteQuery)
			return nil
		})
		eg.Go(func() error {
			spireAttestSample, spireAttestErr = c.PromQuery(ctx, mcTrustSPIREAttestFailQuery)
			return nil
		})
		eg.Go(func() error {
			spireUpSample, spireUpErr = c.PromQuery(ctx, mcTrustSPIREServerDownQuery)
			return nil
		})
		_ = eg.Wait()
	}

	hasClusterMesh := len(meshPods) > 0 || meshSecretsPresent
	remoteSyncDegraded := c.evaluateClusterMeshRemote(
		ctx, log, now, hasClusterMesh, promConfigured,
		remoteSamples, remoteErr, liveRemoteFS, &meshRep, &summaryRep, &eventsEmitted,
	)
	if remoteErr == nil {
		c.remoteFirstSeen.Prune(func(k string) bool { return liveRemoteFS[k] })
	}

	if c.healEnabled && remoteSyncDegraded && c.remoteSyncStreaks.Count("remote") >= mcTrustSustainedHealHits && len(meshPods) > 0 {
		c.maybeBounceClusterMeshPod(ctx, log, now, meshPods)
	} else if remoteErr == nil && c.remoteSyncStreaks.Count("remote") == 0 && len(meshPods) > 0 {
		for _, p := range meshPods {
			heal.RecordTargetHealthy(CheckNameMultiClusterMeshTrustGuard, kube.PodControllerKey(p))
		}
	}

	// Observe-only: trust-manager Bundles & SPIRE ClusterSPIFFEID + PromQL.
	bundleScanFailed := c.scanTrustBundles(ctx, log, now, liveTrustFS, &trustRep, &summaryRep, &eventsEmitted)
	spireCRDPresent, spiffeScanFailed := c.scanClusterSPIFFEIDs(ctx, log, now, liveTrustFS, &trustRep, &summaryRep, &eventsEmitted)
	c.evaluateSPIREProm(
		ctx, log, now, spirePodsExist || spireCRDPresent, promConfigured,
		spireAttestSample, spireAttestErr, spireUpSample, spireUpErr,
		&trustRep, &summaryRep, &eventsEmitted,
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
	return summaryRep.Verdict("multicluster mesh/trust degraded: ", ", ")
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
	eventsEmitted *int,
) bool {
	secrets, err := kube.ListAll(ctx, metav1.ListOptions{Limit: probefw.HealthListPageSize}, kube.Secrets(c.CS, "kube-system"))
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("WARN: clustermesh secret scan skipped (403)", "error", err)
			meshRep.CarryLedgerTo(&c.meshEmitted, "secret list forbidden (403)", summaryRep, func(_ string, lv []string) bool {
				return len(lv) >= 2 && lv[1] == mcTrustReasonTLSCertExpiring
			})
			return false
		}
		summaryRep.InfraErr(fmt.Errorf("list secrets: %w", err))
		meshRep.CarryLedgerTo(&c.meshEmitted, "secret list error", summaryRep, func(_ string, lv []string) bool {
			return len(lv) >= 2 && lv[1] == mcTrustReasonTLSCertExpiring
		})
		return false
	}

	var matched []*corev1.Secret
	for i := range secrets {
		s := &secrets[i]
		if s.DeletionTimestamp != nil || s.Namespace != "kube-system" {
			continue
		}
		if strings.HasPrefix(s.Name, "clustermesh-apiserver-") {
			matched = append(matched, s)
		}
	}
	if len(matched) == 0 {
		return false
	}

	slices.SortFunc(matched, func(a, b *corev1.Secret) int {
		return cmp.Compare(a.Name, b.Name)
	})

	for _, s := range matched {
		soonest, ok := mcTrustEarliestSecretCertNotAfter(s)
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

		if *eventsEmitted < mcTrustMaxEvents {
			cdKey := "mctrust.secret." + s.Namespace + "." + s.Name
			note := fmt.Sprintf("Cilium ClusterMesh TLS Secret %s/%s expires at %s (<%dd)",
				s.Namespace, s.Name, soonest.UTC().Format(time.RFC3339), int(mcTrustCertExpiryWindow/(24*time.Hour)))
			if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, mcTrustEventCooldown, now, kube.WarningEvent{
				Namespace: s.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Secret",
					Namespace:  s.Namespace,
					Name:       s.Name,
					UID:        s.UID,
				},
				Reason:            mcTrustEventClusterMesh,
				Note:              note,
				ReportingInstance: cmp.Or(c.Name, CheckNameMultiClusterMeshTrustGuard),
			}) {
				*eventsEmitted++
			}
		}
	}
	return true
}

func mcTrustEarliestSecretCertNotAfter(s *corev1.Secret) (time.Time, bool) {
	var earliest time.Time
	has := false
	for _, key := range []string{"tls.crt", "ca.crt"} {
		pemBytes := s.Data[key]
		if len(pemBytes) == 0 {
			continue
		}
		if t, ok := mcTrustEarliestPEMNotAfter(pemBytes); ok {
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
		if t, ok := mcTrustEarliestPEMNotAfter(s.Data[k]); ok {
			if !has || t.Before(earliest) {
				earliest = t
				has = true
			}
		}
	}
	return earliest, has
}

func mcTrustEarliestPEMNotAfter(pemData []byte) (time.Time, bool) {
	var earliest time.Time
	has := false
	rest := pemData
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		if !has || cert.NotAfter.Before(earliest) {
			earliest = cert.NotAfter
			has = true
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
	eventsEmitted *int,
) bool {
	if promErr != nil {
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

	disconnectedClusters := map[string]bool{}
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		clusterLabel := s.Label("target_cluster", "remote_cluster", "cluster", "destination_cluster", "source_cluster")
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

		if *eventsEmitted < mcTrustMaxEvents {
			cdKey := "mctrust.remote." + clusterName
			note := fmt.Sprintf("Cilium ClusterMesh remote cluster %s disconnected for >=%s", clusterName, mcTrustSustainMinAge)
			if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, mcTrustEventCooldown, now, kube.WarningEvent{
				Namespace: "kube-system",
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       "kube-system",
				},
				Reason:            mcTrustEventClusterMesh,
				Note:              note,
				ReportingInstance: cmp.Or(c.Name, CheckNameMultiClusterMeshTrustGuard),
			}) {
				*eventsEmitted++
			}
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
		if clusterLabel == "" && !hasClusterMesh {
			// Avoid false positives when a non-ClusterMesh Cilium agent emits bare 0.
			return false
		}
		return s.Value <= 0
	}
}

func (c *multiClusterMeshTrustGuardCheck) maybeBounceClusterMeshPod(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	meshPods []*corev1.Pod,
) {
	nodes, err := c.AllNodes(ctx)
	if err != nil {
		log.Info("WARN: list nodes failed — clustermesh pod bounce skipped", "error", err)
		return
	}
	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}

	var candidates []*corev1.Pod
	for _, p := range meshPods {
		if p.DeletionTimestamp != nil {
			continue
		}
		if metav1.GetControllerOf(p) == nil {
			log.V(1).Info("skip clustermesh bounce: unowned pod", "pod", p.Namespace+"/"+p.Name)
			continue
		}
		if p.Spec.NodeName == "" {
			continue
		}
		n := nodeByName[p.Spec.NodeName]
		if n == nil || !kube.NodeReady(n) {
			log.V(1).Info("skip clustermesh bounce: pod not on Ready node",
				"pod", p.Namespace+"/"+p.Name, "node", p.Spec.NodeName)
			continue
		}
		candidates = append(candidates, p)
	}
	if len(candidates) == 0 {
		return
	}

	// Oldest controller-owned pod first.
	slices.SortFunc(candidates, func(a, b *corev1.Pod) int {
		if c := a.CreationTimestamp.Time.Compare(b.CreationTimestamp.Time); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})

	for _, pod := range candidates {
		targetKey := kube.PodControllerKey(pod)
		selfHealKey := probefw.SelfHealKey(CheckNameMultiClusterMeshTrustGuard, targetKey)
		if c.Heals.CooledDown(selfHealKey, mcTrustHealCooldown, now) {
			continue
		}
		if allowed, reason := heal.TryAcquireTarget(CheckNameMultiClusterMeshTrustGuard, targetKey, now); !allowed {
			log.Info("DEFER: clustermesh bounce target circuit open",
				"pod", pod.Namespace+"/"+pod.Name, "target", targetKey, "reason", reason)
			continue
		}

		deleted := c.DeletePodHeal(ctx, log, CheckNameMultiClusterMeshTrustGuard, targetKey, pod, mcTrustHealCooldown, now)
		if !deleted {
			heal.RefundTarget(CheckNameMultiClusterMeshTrustGuard, targetKey, now)
			if heal.IsDryRunContext(ctx) {
				return
			}
			continue
		}
		return
	}
}

func (c *multiClusterMeshTrustGuardCheck) safeAllUnstructured(ctx context.Context, gvr schema.GroupVersionResource) (items []unstructured.Unstructured, err error) {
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

func (c *multiClusterMeshTrustGuardCheck) scanTrustBundles(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	liveTrustFS map[string]bool,
	trustRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	eventsEmitted *int,
) bool {
	if c.Dyn == nil {
		return false
	}
	bundles, err := c.safeAllUnstructured(ctx, mcTrustGVRTrustBundle)
	switch {
	case kube.IsCRDAbsent(err):
		return false
	case apierrors.IsForbidden(err):
		log.V(1).Info("WARN: trust-manager Bundle list skipped (403)", "error", err)
		trustRep.CarryLedgerTo(&c.trustEmitted, "bundle list forbidden (403)", summaryRep, func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "Bundle"
		})
		return true
	case err != nil:
		summaryRep.InfraErr(fmt.Errorf("list trust bundles: %w", err))
		trustRep.CarryLedgerTo(&c.trustEmitted, "bundle list error", summaryRep, func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "Bundle"
		})
		return true
	}

	slices.SortFunc(bundles, func(a, b unstructured.Unstructured) int {
		return cmp.Compare(a.GetName(), b.GetName())
	})

	for i := range bundles {
		b := &bundles[i]
		if b.GetDeletionTimestamp() != nil {
			continue
		}
		cond, found := kube.FindConditionAt(b.Object, "Synced", "status", "conditions")
		if !found || cond.Status != "False" {
			continue
		}
		fsKey := "Bundle/" + b.GetName()
		if !probefw.ConditionAgeOrPersisted(&c.trustFirstSeen, fsKey, cond.LastTransitionTime, now, mcTrustSustainMinAge, liveTrustFS, log) {
			continue
		}
		tupleKey := "Bundle/" + b.GetName() + "/" + mcTrustReasonBundleNotSynced
		trustRep.Flag(mcTrustBundleUnhealthyGauge, tupleKey, []string{"Bundle", b.GetName(), mcTrustReasonBundleNotSynced})
		summaryRep.Find(fmt.Sprintf("trust Bundle/%s Synced=False >=%s (%s)", b.GetName(), mcTrustSustainMinAge, cond.Reason))

		if *eventsEmitted < mcTrustMaxEvents {
			cdKey := "mctrust.bundle." + b.GetName()
			note := fmt.Sprintf("trust-manager Bundle %s Synced=False for >=%s (reason=%s: %s)",
				b.GetName(), mcTrustSustainMinAge, cond.Reason, cond.Message)
			if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, mcTrustEventCooldown, now, kube.WarningEvent{
				Namespace: "default",
				Regarding: corev1.ObjectReference{
					APIVersion: mcTrustGVRTrustBundle.GroupVersion().String(),
					Kind:       "Bundle",
					Name:       b.GetName(),
					UID:        b.GetUID(),
				},
				Reason:            mcTrustEventBundle,
				Note:              note,
				ReportingInstance: cmp.Or(c.Name, CheckNameMultiClusterMeshTrustGuard),
			}) {
				*eventsEmitted++
			}
		}
	}
	return false
}

func (c *multiClusterMeshTrustGuardCheck) scanClusterSPIFFEIDs(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	liveTrustFS map[string]bool,
	trustRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	eventsEmitted *int,
) (crdPresent, scanFailed bool) {
	if c.Dyn == nil {
		return false, false
	}
	ids, err := c.safeAllUnstructured(ctx, mcTrustGVRClusterSPIFFEID)
	switch {
	case kube.IsCRDAbsent(err):
		return false, false
	case apierrors.IsForbidden(err):
		log.V(1).Info("WARN: ClusterSPIFFEID list skipped (403)", "error", err)
		trustRep.CarryLedgerTo(&c.trustEmitted, "clusterspiffeid list forbidden (403)", summaryRep, func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "ClusterSPIFFEID"
		})
		return true, true
	case err != nil:
		summaryRep.InfraErr(fmt.Errorf("list clusterspiffeids: %w", err))
		trustRep.CarryLedgerTo(&c.trustEmitted, "clusterspiffeid list error", summaryRep, func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "ClusterSPIFFEID"
		})
		return true, true
	}

	slices.SortFunc(ids, func(a, b unstructured.Unstructured) int {
		return cmp.Compare(a.GetName(), b.GetName())
	})

	for i := range ids {
		sp := &ids[i]
		if sp.GetDeletionTimestamp() != nil {
			continue
		}
		unhealthy, since, detail := mcTrustClusterSPIFFEIDUnhealthy(sp)
		if !unhealthy {
			continue
		}
		fsKey := "ClusterSPIFFEID/" + sp.GetName()
		if !probefw.ConditionAgeOrPersisted(&c.trustFirstSeen, fsKey, since, now, mcTrustSustainMinAge, liveTrustFS, log) {
			continue
		}
		tupleKey := "ClusterSPIFFEID/" + sp.GetName() + "/" + mcTrustReasonSPIFFEIDUnhealthy
		trustRep.Flag(mcTrustBundleUnhealthyGauge, tupleKey, []string{"ClusterSPIFFEID", sp.GetName(), mcTrustReasonSPIFFEIDUnhealthy})
		summaryRep.Find(fmt.Sprintf("ClusterSPIFFEID/%s unhealthy (%s)", sp.GetName(), detail))

		if *eventsEmitted < mcTrustMaxEvents {
			cdKey := "mctrust.spiffeid." + sp.GetName()
			note := fmt.Sprintf("SPIRE ClusterSPIFFEID %s unhealthy for >=%s (%s)", sp.GetName(), mcTrustSustainMinAge, detail)
			if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, mcTrustEventCooldown, now, kube.WarningEvent{
				Namespace: "default",
				Regarding: corev1.ObjectReference{
					APIVersion: mcTrustGVRClusterSPIFFEID.GroupVersion().String(),
					Kind:       "ClusterSPIFFEID",
					Name:       sp.GetName(),
					UID:        sp.GetUID(),
				},
				Reason:            mcTrustEventBundle,
				Note:              note,
				ReportingInstance: cmp.Or(c.Name, CheckNameMultiClusterMeshTrustGuard),
			}) {
				*eventsEmitted++
			}
		}
	}
	return true, false
}

func mcTrustClusterSPIFFEIDUnhealthy(sp *unstructured.Unstructured) (bool, time.Time, string) {
	for _, condType := range []string{"Ready", "Synced", "Valid"} {
		cond, found := kube.FindConditionAt(sp.Object, condType, "status", "conditions")
		if found && cond.Status == "False" {
			return true, cond.LastTransitionTime, fmt.Sprintf("%s=False:%s", condType, cmp.Or(cond.Reason, cond.Message))
		}
	}
	if failures, ok := kube.NestedNumber(sp.Object, "status", "stats", "entryFailures"); ok && failures > 0 {
		return true, time.Time{}, fmt.Sprintf("entryFailures=%d", failures)
	}
	return false, time.Time{}, ""
}

func (c *multiClusterMeshTrustGuardCheck) evaluateSPIREProm(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	spirePresent bool,
	promConfigured bool,
	attestSamples []promq.Sample,
	attestErr error,
	upSamples []promq.Sample,
	upErr error,
	trustRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	eventsEmitted *int,
) {
	type spireQuery struct {
		samples []promq.Sample
		err     error
		reason  string
		match   func(promq.Sample) bool
		detail  func(string, float64) string
	}
	queries := []spireQuery{
		{
			samples: attestSamples,
			err:     attestErr,
			reason:  mcTrustReasonSPIREAttestFail,
			match:   func(s promq.Sample) bool { return s.Value > 0 },
			detail: func(name string, v float64) string {
				return fmt.Sprintf("SPIRE %s attestation failures (%.0f in 10m)", name, v)
			},
		},
		{
			samples: upSamples,
			err:     upErr,
			reason:  mcTrustReasonSPIREServerDown,
			match:   func(s promq.Sample) bool { return s.Value == 0 },
			detail: func(name string, _ float64) string {
				return fmt.Sprintf("SPIRE server %s unhealthy (up=0)", name)
			},
		},
	}

	for _, q := range queries {
		if q.err != nil {
			if !spirePresent || !promConfigured {
				continue
			}
			summaryRep.InfraErr(fmt.Errorf("promql %s: %w", q.reason, q.err))
			trustRep.CarryLedgerTo(&c.trustEmitted, "promql error", summaryRep, func(_ string, lv []string) bool {
				return len(lv) >= 3 && lv[0] == "SPIRE" && lv[2] == q.reason
			})
			continue
		}

		matched := map[string]float64{}
		for _, s := range q.samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || !q.match(s) {
				continue
			}
			target := cmp.Or(s.Label("namespace", "job", "cluster", "instance"), "spire-server")
			if prev, ok := matched[target]; !ok || s.Value > prev {
				matched[target] = s.Value
			}
		}
		if len(matched) == 0 {
			continue
		}
		names := make([]string, 0, len(matched))
		for n := range matched {
			names = append(names, n)
		}
		slices.Sort(names)

		for _, name := range names {
			tupleKey := "SPIRE/" + name + "/" + q.reason
			trustRep.Flag(mcTrustBundleUnhealthyGauge, tupleKey, []string{"SPIRE", name, q.reason})
			msg := q.detail(name, matched[name])
			summaryRep.Find(msg)

			if *eventsEmitted < mcTrustMaxEvents {
				cdKey := "mctrust.spire." + name + "." + q.reason
				if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, mcTrustEventCooldown, now, kube.WarningEvent{
					Namespace: "default",
					Regarding: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Namespace",
						Name:       "spire",
					},
					Reason:            mcTrustEventBundle,
					Note:              msg,
					ReportingInstance: cmp.Or(c.Name, CheckNameMultiClusterMeshTrustGuard),
				}) {
					*eventsEmitted++
				}
			}
		}
	}
}
