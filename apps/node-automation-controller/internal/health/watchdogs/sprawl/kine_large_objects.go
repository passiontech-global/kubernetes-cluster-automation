// kine_large_objects.go — the kine large-object audit of the
// api-object-sprawl-report-gc check: a cluster-wide ConfigMap/Secret
// census plus the CRD-backed kinds (CRDs, OLM CSVs, Argo
// Applications, Flux HelmCharts) guarding the kine datastore row
// size.
package sprawl

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// kineLargeObjectThreshold is the Kine row-size guard:
// the serialized object size past which a ConfigMap/Secret is a
// large-object risk for the datastore (512 KiB — the same bound
// the host agent's kine-storage top-10 census logs). A
// multi-hundred-KiB row dominates compaction time and the
// apiserver's watch-cache serialization budget no matter which
// Kine backend backs it.
const (
	kineLargeObjectThreshold     = 524288
	kineLargeHelmAndCRDThreshold = 1048576 // 1 MiB for sh.helm.release.v1.* Secrets and individual CRDs
	helmReleaseSecretType        = corev1.SecretType("helm.sh/release.v1")
	helmReleaseSecretPrefix      = "sh.helm.release.v1."

	// G5 OpenAPI/CRD pre-OOM budget thresholds (alert ON everywhere, never delete CRDs).
	EnvKineCRDCountThreshold       = "NODE_AUTOMATION_KINE_CRD_COUNT_THRESHOLD"
	EnvKineCRDTotalBytesThreshold  = "NODE_AUTOMATION_KINE_CRD_TOTAL_BYTES_THRESHOLD"
	EnvKineOpenAPIV3BytesThreshold = "NODE_AUTOMATION_KINE_OPENAPI_V3_BYTES_THRESHOLD"
	kineCRDCountDefault            = 150
	kineCRDTotalBytesDefault       = 16 << 20 // 16 MiB aggregate CRD size
	kineOpenAPIV3BytesDefault      = 4 << 20  // 4 MiB /openapi/v3 index
	kineOpenAPIV3ProbeTimeout      = 10 * time.Second
	kineOpenAPIV3LatencyThreshold  = 5 * time.Second
	kineCRDTopNGroups              = 5
	kineTier2RSSRatioThreshold     = 0.75
	kineCRDBudgetEscalateCooldown  = time.Hour
	kineCRDBudgetEventCooldown     = 30 * time.Minute
	kineCRDBudgetEventReason       = "KineCRDOpenAPIBudgetExceeded"
)

// Serialized size of each ConfigMap/Secret past the Kine
// large-object guard — the bloat census for the
// datastore row itself, whatever backs kine (SQLite or
// PostgreSQL).
var (
	kineLargeObjectBytesGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kine_large_object_bytes",
		Help: "Serialized bytes of objects above the 512 KiB Kine large-object guard.",
	}, []string{"kind", "namespace", "name"})

	kineCRDCountGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_kine_crd_count",
		Help: "Aggregate CustomResourceDefinition count tracked for Kine/OpenAPI memory budget.",
	})

	kineCRDTotalBytesGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_kine_crd_total_bytes",
		Help: "Aggregate serialized CustomResourceDefinition size across the cluster in bytes.",
	})

	kineCRDGroupBytesGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kine_crd_group_bytes",
		Help: "Serialized CustomResourceDefinition bytes aggregated by top CRD API groups.",
	}, []string{"group"})

	kineOpenAPIV3BytesGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_kine_openapi_v3_index_bytes",
		Help: "Response byte size of /openapi/v3 index when readable (0 when unavailable).",
	})

	kineOpenAPIV3LatencyMsGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_kine_openapi_v3_latency_ms",
		Help: "Latency in milliseconds to fetch /openapi/v3 index when readable.",
	})

	kineCRDBudgetAlertGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kine_crd_openapi_budget_exceeded",
		Help: "1 while aggregate CRD/OpenAPI budget or correlated kube-apiserver RSS exceeds safe limits.",
	}, []string{"tier"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		kineLargeObjectBytesGauge,
		kineCRDCountGauge,
		kineCRDTotalBytesGauge,
		kineCRDGroupBytesGauge,
		kineOpenAPIV3BytesGauge,
		kineOpenAPIV3LatencyMsGauge,
		kineCRDBudgetAlertGauge,
	)
}

// auditKineLargeObjects pages ConfigMaps and Secrets
// cluster-wide and flags every object whose serialized size exceeds
// kineLargeObjectThreshold — the large-object census for the kine
// datastore row itself, whatever backs it (SQLite or PostgreSQL). The
// gauge carries the byte size on kineRep (the kine gauge's OWN
// scope — its "kind/ns/name" tuples never mix with the counts
// report's "resource/ns" tuples); each hit is also a sweep finding on
// objects so the check fails while the bloat is live.
func (p *apiObjectSprawlReportGCCheck) auditKineLargeObjects(ctx context.Context,
	objects, kineRep, crdGroupRep, crdBudgetRep *probefw.SweepReport) error {

	// Hits buffer until EVERY read source has succeeded: a partial
	// census must never publish — a ConfigMap page that measured
	// fine followed by a failed Secret list would otherwise leave
	// half the gauge tuples and findings live on an Infra-aborted
	// sweep. Flush happens once, after the last source returns.
	var hits []kineLargeHit
	var crdCensus kineCRDCensus

	// Stream pages instead of materializing the whole census — a
	// cluster-wide ConfigMap+Secret list is the biggest read this
	// check makes, and only objects near the size guard ever earn
	// an exact json.Marshal (approxObjectSize gates it).
	err := kube.ListEach(ctx,
		metav1.ListOptions{Limit: probefw.HealthListPageSize, ResourceVersion: "0"},
		kube.ConfigMaps(p.CS, metav1.NamespaceAll),
		func(items []corev1.ConfigMap) error {
			for i := range items {
				cm := &items[i]
				if approxObjectSize(cm,
					strMapLen(cm.Data)+bytesMapLen(cm.BinaryData)) < kineMarshalFloor {
					continue
				}
				p.recordKineLargeObject(ctx, &hits, "configmap",
					cm.Namespace, cm.Name, cm)
			}
			return nil
		})
	if err != nil {
		return fmt.Errorf("list configmaps: %w", err)
	}
	err = kube.ListEach(ctx,
		metav1.ListOptions{Limit: probefw.HealthListPageSize, ResourceVersion: "0"},
		kube.Secrets(p.CS, metav1.NamespaceAll),
		func(items []corev1.Secret) error {
			for i := range items {
				s := &items[i]
				floor := kineMarshalFloor
				if isHelmReleaseSecret(s) {
					floor = int(kineLargeHelmAndCRDThreshold / 2)
				}
				if approxObjectSize(s, bytesMapLen(s.Data)+
					strMapLen(s.StringData)) < floor {
					continue
				}
				p.recordKineLargeObject(ctx, &hits, "secret",
					s.Namespace, s.Name, s)
			}
			return nil
		})
	if err != nil {
		return fmt.Errorf("list secrets: %w", err)
	}

	// CRD-backed kinds — the same row-size guard over the object
	// shapes that historically produced the giant kine rows the
	// host-side census keeps finding: CRD OpenAPI schemas, OLM CSV
	// install descriptors, Argo Application specs and Flux
	// HelmCharts. The small lists earn an exact measure per item. An
	// absent CRD/API resource skips quietly
	// (IsNotFound/IsNoMatchError); any other read failure is infra —
	// the caller bails before the ledger Close so live series are
	// never pruned on a flap.
	for _, rk := range kineLargeObjectCRDGVRs {
		if rk.gvr == k8smeta.GVRCustomResourceDefinition {
			// CRDs are NOT re-listed as full objects here anymore:
			// the manager's informer cache strips their OpenAPI
			// schemas on the way in and records each object's full
			// serialized size into kube.CRDSizeIndex before the
			// strip — the census reads (name, RV) → size from that
			// side table via a metadata-only name+RV list, so the
			// cycle pays kilobytes where the legacy full-object
			// pages pushed tens of MB through the apiserver/Kine
			// path. A table miss (informer lag on a just-created
			// CRD, or an unwired cache in tests) measures that one
			// object live — the identical legacy measure, so the
			// gauge bytes never change for unchanged objects.
			if p.Dyn == nil {
				return fmt.Errorf("list %s: no dynamic client", rk.gvr.Resource)
			}
			var err error
			crdCensus, err = p.auditKineCRDSize(ctx, &hits)
			if err != nil {
				return err
			}
			continue
		}
		items, err := p.AllUnstructured(ctx, rk.gvr)
		switch {
		case kube.IsCRDAbsent(err):
			continue // CRD/API absent on this cluster — skip silently
		case err != nil:
			return fmt.Errorf("list %s: %w", rk.gvr.Resource, err)
		}
		for i := range items {
			obj := &items[i]
			p.recordKineLargeObject(ctx, &hits, rk.kind,
				obj.GetNamespace(), obj.GetName(), obj)
		}
	}

	// All three read sources returned — publish the buffered hits:
	// gauge tuples on kineRep (the kine gauge's own scope) plus a
	// finding per hit on the shared verdict.
	for _, h := range hits {
		kineRep.Set(kineLargeObjectBytesGauge, float64(h.size),
			h.kind+"/"+h.ns+"/"+h.name,
			[]string{h.kind, h.ns, h.name})
		objects.Find(fmt.Sprintf("%s %s/%s carries %d bytes (Kine row guard %d)",
			h.kind, h.ns, h.name, h.size, h.threshold))
	}

	// G5 Tier 1 & Tier 2: aggregate CRD OpenAPI budget (works on all clusters
	// including hosted-k0smotron) + optional kube-apiserver RSS correlation.
	p.evaluateKineCRDOpenAPIBudget(ctx, crdCensus, objects, kineRep, crdGroupRep, crdBudgetRep)
	return nil
}

type kineCRDGroupTotal struct {
	group string
	bytes int64
}

type kineCRDCensus struct {
	count      int
	totalBytes int64
	groupBytes map[string]int64
	forbidden  bool
}

func (p *apiObjectSprawlReportGCCheck) evaluateKineCRDOpenAPIBudget(
	ctx context.Context,
	census kineCRDCensus,
	objects, kineRep, crdGroupRep, crdBudgetRep *probefw.SweepReport,
) {
	if census.forbidden {
		// Preserve active CRD large-object gauges, informational CRD group-bytes
		// gauges, and held budget alerts across CRD 403 Forbidden.
		kineRep.CarryLedgerTo(&p.emittedLargeObjects, "customresourcedefinitions list forbidden (403)", objects,
			func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == "customresourcedefinition"
			})
		for k, lv := range p.emittedCRDGroupBytes.Last() {
			crdGroupRep.Carry(k, lv)
		}
		crdBudgetRep.CarryLedgerTo(&p.emittedCRDBudget, "customresourcedefinitions list forbidden (403)", objects, nil)
		return
	}
	kineCRDCountGauge.Set(float64(census.count))
	kineCRDTotalBytesGauge.Set(float64(census.totalBytes))

	groups := make([]kineCRDGroupTotal, 0, len(census.groupBytes))
	for g, b := range census.groupBytes {
		groups = append(groups, kineCRDGroupTotal{group: g, bytes: b})
	}
	slices.SortFunc(groups, func(a, b kineCRDGroupTotal) int {
		if d := cmp.Compare(b.bytes, a.bytes); d != 0 {
			return d
		}
		return cmp.Compare(a.group, b.group)
	})
	if len(groups) > kineCRDTopNGroups {
		groups = groups[:kineCRDTopNGroups]
	}
	var topSummary []string
	for _, g := range groups {
		crdGroupRep.Set(kineCRDGroupBytesGauge, float64(g.bytes), g.group, []string{g.group})
		topSummary = append(topSummary, fmt.Sprintf("%s=%dB", g.group, g.bytes))
	}

	openAPI := p.probeOpenAPIV3Budget(ctx)
	if openAPI.hasBytes {
		kineOpenAPIV3BytesGauge.Set(float64(openAPI.bytes))
	}
	if openAPI.hasLatency {
		kineOpenAPIV3LatencyMsGauge.Set(float64(openAPI.latency.Milliseconds()))
	}

	countThresh := p.crdCountThreshold
	if countThresh <= 0 {
		countThresh = kineCRDCountDefault
	}
	bytesThresh := p.crdTotalBytesThreshold
	if bytesThresh <= 0 {
		bytesThresh = kineCRDTotalBytesDefault
	}
	openAPIThresh := p.openAPIV3BytesThreshold
	if openAPIThresh <= 0 {
		openAPIThresh = kineOpenAPIV3BytesDefault
	}

	now := p.Now()
	p.kineBudgetEscalateCooldown.PruneExpired(now, kineCRDBudgetEscalateCooldown)
	p.kineBudgetEventCooldown.PruneExpired(now, kineCRDBudgetEventCooldown)
	log := logf.FromContext(ctx)

	tier1Exceeded := census.count >= countThresh ||
		census.totalBytes >= bytesThresh ||
		(openAPI.hasBytes && openAPI.bytes >= openAPIThresh) ||
		(openAPI.hasLatency && openAPI.latency >= kineOpenAPIV3LatencyThreshold)
	if tier1Exceeded {
		topText := strings.Join(topSummary, ", ")
		detail := fmt.Sprintf("kine crd/openapi budget exceeded: count=%d (limit %d) total_bytes=%d (limit %d) openapi_v3_bytes=%d openapi_v3_latency_ms=%d top_groups=[%s]",
			census.count, countThresh, census.totalBytes, bytesThresh, openAPI.bytes, openAPI.latency.Milliseconds(), topText)
		crdBudgetRep.Flag(kineCRDBudgetAlertGauge, "tier1_crd_budget", []string{"tier1_crd_budget"})
		objects.Find(detail)

		probefw.EmitWarningDeduped(ctx, p.CS, log, &p.kineBudgetEventCooldown,
			"tier1-crd-budget", kineCRDBudgetEventCooldown, now, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("kine-crd-budget", "tier1", now),
				Namespace: metav1.NamespaceDefault,
				Reason:    kineCRDBudgetEventReason,
				Note:      detail,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       "kube-system",
				},
				ReportingInstance: p.Name,
			})
		if !p.kineBudgetEscalateCooldown.CooledDown("tier1_crd_budget", kineCRDBudgetEscalateCooldown, now) {
			p.kineBudgetEscalateCooldown.Stamp("tier1_crd_budget", now)
			heal.ResolvePolicy(ctx, p.Policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameAPIObjectSprawlReportGC,
				Severity:          "warning",
				GuardrailReason:   "kine_crd_openapi_budget_exceeded",
				TargetKind:        "Cluster",
				TargetName:        "crd-openapi-budget",
				EvidenceSummary:   detail,
				ManualRunbookHint: "Prune unused CRDs or slim large OpenAPI validation schemas (CRDs are never auto-deleted); top CRD groups: " + topText,
			})
		}
	}

	// Tier 2 (optional): correlate with kube-apiserver RSS > 75%.
	// Check endpoint presence first (avoids unnecessary discovery in Prom-less tests),
	// then IsHostedControlPlane() so hosted child clusters issue 0 Prom queries;
	// standalone k0s/non-hosted clusters query cAdvisor / k0scontroller RSS directly
	// without requiring apiserver_request_total.
	isTier2BudgetKey := func(k string, _ []string) bool { return k == "tier2_apiserver_rss" }
	if _, err := p.PromEndpointCtx(ctx); err != nil {
		crdBudgetRep.CarryLedgerTo(&p.emittedCRDBudget, "prometheus unavailable", objects, isTier2BudgetKey)
		return
	}
	if p.ClusterTopology(ctx).IsHostedControlPlane() {
		return
	}

	tier2 := p.evaluateTier2APIServerRSS(ctx)
	if tier2.carryReason != "" {
		crdBudgetRep.CarryLedgerTo(&p.emittedCRDBudget, tier2.carryReason, objects, isTier2BudgetKey)
		return
	}
	if tier2.ratio <= kineTier2RSSRatioThreshold {
		return
	}

	topText := strings.Join(topSummary, ", ")
	tier2Detail := fmt.Sprintf("kube-apiserver RSS %.1f%% (>75%%) on %s correlated with %d CRDs (%d bytes, top_groups=[%s])",
		tier2.ratio*100, tier2.targetLabel, census.count, census.totalBytes, topText)
	crdBudgetRep.Flag(kineCRDBudgetAlertGauge, "tier2_apiserver_rss", []string{"tier2_apiserver_rss"})
	objects.Find(tier2Detail)
	if !p.kineBudgetEscalateCooldown.CooledDown("tier2_apiserver_rss", kineCRDBudgetEscalateCooldown, now) {
		p.kineBudgetEscalateCooldown.Stamp("tier2_apiserver_rss", now)
		heal.ResolvePolicy(ctx, p.Policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameAPIObjectSprawlReportGC,
			Severity:          "critical",
			GuardrailReason:   "kine_apiserver_rss_crd_correlation",
			TargetKind:        tier2.targetKind,
			TargetNamespace:   tier2.targetNamespace,
			TargetName:        tier2.targetName,
			EvidenceSummary:   tier2Detail,
			ManualRunbookHint: "Inspect kube-apiserver memory growth vs CRD OpenAPI schema size and top CRD groups: " + topText,
		})
	}
}

type tier2RSSResult struct {
	ratio           float64
	targetLabel     string
	targetKind      string
	targetNamespace string
	targetName      string
	carryReason     string
}

func (p *apiObjectSprawlReportGCCheck) evaluateTier2APIServerRSS(ctx context.Context) tier2RSSResult {
	rssSamples, rssErr := p.PromQuery(ctx, `max by (pod) (container_memory_rss{namespace="kube-system",pod=~"kube-apiserver.*",container!="POD",container!=""})`)
	if rssErr != nil {
		return tier2RSSResult{carryReason: "kube-apiserver rss query error"}
	}
	if len(rssSamples) > 0 {
		limitByPod := make(map[string]float64)
		limSamples, limErr := p.PromQuery(ctx, `max by (pod) (kube_pod_container_resource_limits{resource="memory",namespace="kube-system",pod=~"kube-apiserver.*"})`)
		if limErr == nil {
			for _, s := range limSamples {
				if pod := s.Pod(); pod != "" && !math.IsNaN(s.Value) && !math.IsInf(s.Value, 0) && s.Value > 0 {
					limitByPod[pod] = s.Value
				}
			}
		}
		var podErr error
		if len(limitByPod) == 0 && p.CS != nil {
			var pods []corev1.Pod
			pods, podErr = p.AllPods(ctx)
			if podErr == nil {
				for i := range pods {
					pod := &pods[i]
					if pod.Namespace != "kube-system" || !strings.HasPrefix(pod.Name, "kube-apiserver") {
						continue
					}
					var totalLim int64
					for j := range pod.Spec.Containers {
						if q, ok := pod.Spec.Containers[j].Resources.Limits[corev1.ResourceMemory]; ok && q.Value() > 0 {
							totalLim += q.Value()
						}
					}
					if totalLim > 0 {
						limitByPod[pod.Name] = float64(totalLim)
					}
				}
			}
		}
		worstRatio := 0.0
		worstPod := ""
		matchedAny := false
		for _, s := range rssSamples {
			pod := s.Pod()
			lim := limitByPod[pod]
			if pod == "" || lim <= 0 || math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < 0 {
				continue
			}
			matchedAny = true
			if ratio := s.Value / lim; ratio > worstRatio {
				worstRatio = ratio
				worstPod = pod
			}
		}
		if !matchedAny && (limErr != nil || podErr != nil) {
			return tier2RSSResult{carryReason: "kube-apiserver memory limit query error"}
		}
		return tier2RSSResult{
			ratio:           worstRatio,
			targetLabel:     worstPod,
			targetKind:      "Pod",
			targetNamespace: "kube-system",
			targetName:      worstPod,
		}
	}

	// Standalone k0s and k0smotron management clusters run kube-apiserver as a
	// k0scontroller host child process rather than a kube-system pod, so fall
	// back to node_host_agent_k0scontroller_children_rss_bytes{child="kube-apiserver"}
	// correlated against host node_memory_MemTotal_bytes (or Node capacity).
	k0sSamples, k0sErr := p.PromQuery(ctx, `max by (node) (node_host_agent_k0scontroller_children_rss_bytes{child="kube-apiserver"})`)
	if k0sErr != nil {
		return tier2RSSResult{carryReason: "k0s kube-apiserver rss query error"}
	}
	if len(k0sSamples) == 0 {
		return tier2RSSResult{}
	}

	memSamples, memErr := p.PromQuery(ctx, "node_memory_MemTotal_bytes")
	memTotalByNode := make(map[string]float64)
	memTotalByHost := make(map[string]float64)
	var unlabeledMemTotal float64
	var unlabeledMemCount int
	if memErr == nil {
		for _, s := range memSamples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
				continue
			}
			if node := strings.TrimSpace(s.Node()); node != "" {
				if prev := memTotalByNode[node]; s.Value > prev {
					memTotalByNode[node] = s.Value
				}
				continue
			}
			if inst := strings.TrimSpace(s.Label("instance")); inst != "" {
				host := splitHostOrRaw(inst)
				if prev := memTotalByHost[host]; s.Value > prev {
					memTotalByHost[host] = s.Value
				}
				continue
			}
			unlabeledMemTotal = s.Value
			unlabeledMemCount++
		}
	}
	if p.CS != nil {
		if nodes, nErr := p.AllNodes(ctx); nErr == nil {
			for i := range nodes {
				n := &nodes[i]
				if memTotalByNode[n.Name] == 0 {
					if v := memTotalByHost[n.Name]; v > 0 {
						memTotalByNode[n.Name] = v
					} else {
						for _, addr := range n.Status.Addresses {
							if v := memTotalByHost[addr.Address]; v > 0 {
								memTotalByNode[n.Name] = v
								break
							}
						}
					}
				}
				if memTotalByNode[n.Name] == 0 {
					if capMem := n.Status.Capacity.Memory(); capMem != nil && capMem.Value() > 0 {
						memTotalByNode[n.Name] = float64(capMem.Value())
					}
				}
			}
		}
	}

	worstRatio := 0.0
	worstNode := ""
	matchedAny := false
	for _, s := range k0sSamples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < 0 {
			continue
		}
		node := strings.TrimSpace(s.Node())
		if node == "" {
			if inst := strings.TrimSpace(s.Label("instance")); inst != "" {
				node = splitHostOrRaw(inst)
			}
		}
		memTotal := memTotalByNode[node]
		if memTotal <= 0 && node != "" {
			memTotal = memTotalByHost[node]
		}
		if memTotal <= 0 && len(k0sSamples) == 1 {
			if unlabeledMemCount == 1 {
				memTotal = unlabeledMemTotal
			} else if len(memTotalByNode) == 0 && len(memTotalByHost) == 1 {
				for _, v := range memTotalByHost {
					memTotal = v
				}
			}
		}
		if memTotal <= 0 {
			continue
		}
		matchedAny = true
		if ratio := s.Value / memTotal; ratio > worstRatio {
			worstRatio = ratio
			worstNode = cmp.Or(node, "k0scontroller")
		}
	}
	if !matchedAny && memErr != nil {
		return tier2RSSResult{carryReason: "node memtotal query error"}
	}
	if worstNode == "" {
		return tier2RSSResult{}
	}
	return tier2RSSResult{
		ratio:       worstRatio,
		targetLabel: "k0scontroller/" + worstNode,
		targetKind:  "Node",
		targetName:  worstNode,
	}
}

func splitHostOrRaw(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil && host != "" {
		return host
	}
	return addr
}

type openAPIV3ProbeOutcome struct {
	bytes      int64
	latency    time.Duration
	hasBytes   bool
	hasLatency bool
}

func isOpenAPIV3UnavailableErr(err error) bool {
	if apierrors.IsForbidden(err) || apierrors.IsNotFound(err) {
		return true
	}
	var se *apierrors.StatusError
	if errors.As(err, &se) && (se.ErrStatus.Code == 403 || se.ErrStatus.Code == 404) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "403") || strings.Contains(msg, "404")
}

func (p *apiObjectSprawlReportGCCheck) probeOpenAPIV3Budget(ctx context.Context) openAPIV3ProbeOutcome {
	if p.openAPIV3ProbeFn != nil {
		b, lat, err := p.openAPIV3ProbeFn(ctx)
		if err == nil {
			return openAPIV3ProbeOutcome{bytes: b, latency: lat, hasBytes: true, hasLatency: true}
		}
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return openAPIV3ProbeOutcome{
				latency:    cmp.Or(lat, kineOpenAPIV3ProbeTimeout),
				hasLatency: true,
			}
		}
		if isOpenAPIV3UnavailableErr(err) {
			return openAPIV3ProbeOutcome{hasBytes: true, hasLatency: true}
		}
		return openAPIV3ProbeOutcome{}
	}
	if p.CS == nil || p.CS.Discovery() == nil {
		return openAPIV3ProbeOutcome{}
	}
	rc := p.CS.Discovery().RESTClient()
	if rc == nil {
		return openAPIV3ProbeOutcome{}
	}
	timeout := cmp.Or(p.openAPIV3ProbeTimeout, kineOpenAPIV3ProbeTimeout)
	t0 := time.Now()
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, err := rc.Get().AbsPath("/openapi/v3").DoRaw(probeCtx)
	if err == nil {
		return openAPIV3ProbeOutcome{
			bytes:      int64(len(raw)),
			latency:    time.Since(t0),
			hasBytes:   true,
			hasLatency: true,
		}
	}
	if (errors.Is(err, context.DeadlineExceeded) || probeCtx.Err() == context.DeadlineExceeded) && ctx.Err() == nil {
		return openAPIV3ProbeOutcome{
			latency:    max(time.Since(t0), timeout),
			hasLatency: true,
		}
	}
	if isOpenAPIV3UnavailableErr(err) {
		// Fail graceful on 403 Forbidden / 404 NotFound / unsupported endpoint.
		return openAPIV3ProbeOutcome{hasBytes: true, hasLatency: true}
	}
	// Transient 5xx / network error: avoid zeroing previously recorded gauges.
	return openAPIV3ProbeOutcome{}
}

func crdGroupFromName(name string) string {
	if _, group, ok := strings.Cut(name, "."); ok && group != "" {
		return group
	}
	return "core"
}

// kineLargeObjectCRDGVRs is the dynamic-client half of the census —
// the kinds whose serialized size lands in kine rows but which have
// no typed client in this module. kind is the gauge label value,
// lowercase like the "configmap"/"secret" labels.
var kineLargeObjectCRDGVRs = []struct {
	gvr  schema.GroupVersionResource
	kind string
}{
	{k8smeta.GVRCustomResourceDefinition, "customresourcedefinition"},
	{k8smeta.GVROLMClusterServiceVersion, "clusterserviceversion"},
	{k8smeta.GVRArgoCDApplication, "application"},
	{k8smeta.GVRFluxHelmChart, "helmchart"},
}

// auditKineCRDSize measures the cluster's CRDs against the Kine
// row-size guard WITHOUT re-reading full CRD objects: the census
// lists only name+resourceVersion (metadata-only through
// ListPartialOrFallback — the same partial-meta read path every
// metadata census uses, with the typed/dynamic fallbacks keeping the
// fake-clientset tests working) and reads each object's full
// serialized size from the informer-fed kube.CRDSizeIndex — the
// number the manager's CRD cache transform recorded BEFORE stripping
// the OpenAPI schema, byte-identical to the live json.Marshal measure
// this census used to pay per CRD per cycle. A table miss measures
// that one object live via a single dyn GET. Error semantics are the
// legacy ones: NotFound/NoMatch on the list means the CRD API is
// absent (skip silently), any other list failure aborts the census.
func (p *apiObjectSprawlReportGCCheck) auditKineCRDSize(ctx context.Context,
	hits *[]kineLargeHit) (kineCRDCensus, error) {

	census := kineCRDCensus{groupBytes: make(map[string]int64)}
	poms, err := k8smeta.ListPartialOrFallback(ctx, p.Meta, p.CS, p.Dyn,
		k8smeta.GVRCustomResourceDefinition, metav1.NamespaceAll,
		metav1.ListOptions{Limit: 25, ResourceVersion: "0"})
	switch {
	case apierrors.IsForbidden(err):
		census.forbidden = true
		return census, nil
	case kube.IsCRDAbsent(err):
		return census, nil // CRD API absent on this cluster — skip silently
	case err != nil:
		return census, fmt.Errorf("list %s: %w",
			k8smeta.GVRCustomResourceDefinition.Resource, err)
	}
	crdSize := p.CRDSize
	if crdSize == nil {
		crdSize = kube.CRDSizeIndex
	}
	for i := range poms {
		pom := &poms[i]
		size, ok := crdSize.Lookup(pom.Name, pom.ResourceVersion)
		if !ok {
			// The informer has not stamped this (name, RV) yet —
			// measure live rather than under-report a fresh CRD.
			size = p.liveKineCRDSize(ctx, pom.Name)
			if size <= 0 {
				continue // gone or unreadable — same verdict as a list miss
			}
		}
		census.count++
		census.totalBytes += size
		census.groupBytes[crdGroupFromName(pom.Name)] += size
		if size <= kineLargeHelmAndCRDThreshold {
			continue
		}
		// CRDs are cluster-scoped — the namespace label is the empty
		// string, matching the legacy unstructured GetNamespace().
		*hits = append(*hits, kineLargeHit{
			kind: "customresourcedefinition", ns: pom.Namespace,
			name: pom.Name, size: size, threshold: kineLargeHelmAndCRDThreshold})
	}
	return census, nil
}

// liveKineCRDSize is the miss-path measure — the legacy dyn GET plus
// JSONSize for one CRD the side table does not cover yet. A NotFound
// (the CRD vanished between the metadata list and this read) and an
// unreadable/unalmeasureable object both return 0: the object is
// skipped this cycle and the informer stamps it for the next one.
func (p *apiObjectSprawlReportGCCheck) liveKineCRDSize(ctx context.Context,
	name string) int64 {

	obj, err := p.Dyn.Resource(k8smeta.GVRCustomResourceDefinition).
		Get(ctx, name, metav1.GetOptions{})
	switch {
	case kube.IsCRDAbsent(err):
		return 0
	case err != nil:
		logf.FromContext(ctx).Info("kine census: CRD size fallback read "+
			"failed — skipped (the informer table covers it next cycle)",
			"crd", name, "error", err)
		return 0
	}
	size, err := kube.JSONSize(obj)
	if err != nil {
		logf.FromContext(ctx).Error(err, "measure object for kine size audit",
			"kind", "customresourcedefinition", "object", name)
		return 0
	}
	return size
}

// kineMarshalFloor is the approx-size below which an object cannot
// reach kineLargeObjectThreshold even after JSON framing overhead —
// only objects at or above it earn an exact json.Marshal, so the
// census never allocates a full serialized copy of every small
// ConfigMap/Secret on the cluster.
const kineMarshalFloor = kineLargeObjectThreshold / 2

func bytesMapLen(m map[string][]byte) int {
	n := 0
	for _, v := range m {
		n += len(v)
	}
	return n
}

func strMapLen(m map[string]string) int {
	n := 0
	for k, v := range m {
		n += len(k) + len(v)
	}
	return n
}

// approxObjectSize estimates an object's serialized footprint from
// its payload fields — the caller-supplied Data/BinaryData byte
// total plus annotation and managedFields bulk — without paying a
// marshal per object. It deliberately over-counts framing (key
// bytes, per-entry slack) so a false negative is impossible: an
// object skipped here cannot marshal past the threshold.
func approxObjectSize(obj metav1.Object, payload int) int {
	size := payload
	for k, v := range obj.GetAnnotations() {
		size += len(k) + len(v)
	}
	for _, mf := range obj.GetManagedFields() {
		// GetRawBytes (not the deprecated .Raw direct access) — may
		// alias the underlying slice, which is fine: only the length
		// is read.
		size += len(mf.FieldsV1.GetRawBytes()) + 160
	}
	return size
}

// kineLargeHit is one over-threshold object buffered by
// recordKineLargeObject — published only after every census source
// succeeds (see auditKineLargeObjects).
type kineLargeHit struct {
	kind, ns, name string
	size           int64
	threshold      int64
}

func isHelmReleaseSecret(s *corev1.Secret) bool {
	if s == nil {
		return false
	}
	return s.Type == helmReleaseSecretType || strings.HasPrefix(s.Name, helmReleaseSecretPrefix)
}

func kineObjectThresholdFor(kind string, obj any) int64 {
	if kind == "customresourcedefinition" {
		return kineLargeHelmAndCRDThreshold
	}
	if s, ok := obj.(*corev1.Secret); ok && isHelmReleaseSecret(s) {
		return kineLargeHelmAndCRDThreshold
	}
	return kineLargeObjectThreshold
}

// recordKineLargeObject measures obj's serialized size — the bytes the
// datastore row actually stores, so Data/BinaryData payloads AND
// metadata (a runaway last-applied-configuration annotation counts —
// it historically duplicated whole manifests) — and past the
// threshold appends the hit to hits for the caller's end-of-audit
// flush (the gauge tuple lands on kineRep's own scope, the finding
// on the shared verdict). The size counts through kube.JSONSize: a
// full json.Marshal would allocate a multi-MB []byte per CRD schema
// just to read its length. A marshal failure is unmeasurable, not
// large: logged and skipped.
func (p *apiObjectSprawlReportGCCheck) recordKineLargeObject(ctx context.Context,
	hits *[]kineLargeHit, kind, ns, name string, obj any) {

	size, err := kube.JSONSize(obj)
	if err != nil {
		logf.FromContext(ctx).Error(err, "measure object for kine size audit",
			"kind", kind, "object", ns+"/"+name)
		return
	}
	threshold := kineObjectThresholdFor(kind, obj)
	if size <= threshold {
		return
	}
	*hits = append(*hits, kineLargeHit{kind, ns, name, size, threshold})
}
