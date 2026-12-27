// kine_large_objects.go — the kine large-object audit of the
// api-object-sprawl-report-gc check: a cluster-wide ConfigMap/Secret
// census plus the CRD-backed kinds (CRDs, OLM CSVs, Argo
// Applications, Flux HelmCharts) guarding the kine datastore row
// size.
package sprawl

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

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
	crdCensusOK := false
	log := logf.FromContext(ctx)
	carryKind := func(kind string) {
		for k, lv := range p.emittedLargeObjects.Last() {
			if len(lv) > 0 && lv[0] == kind {
				kineRep.Carry(k, lv)
			}
		}
	}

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
		if apierrors.IsForbidden(err) {
			log.V(1).Info("skip: configmap large-object audit forbidden (403)", "error", err)
			carryKind("configmap")
		} else {
			return fmt.Errorf("list configmaps: %w", err)
		}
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
		if apierrors.IsForbidden(err) {
			log.V(1).Info("skip: secret large-object audit forbidden (403)", "error", err)
			carryKind("secret")
		} else {
			return fmt.Errorf("list secrets: %w", err)
		}
	}

	// CRD-backed kinds — the same row-size guard over the object
	// shapes that historically produced the giant kine rows the
	// host-side census keeps finding: CRD OpenAPI schemas, OLM CSV
	// install descriptors, Argo Application specs and Flux
	// HelmCharts. The small lists earn an exact measure per item. An
	// absent CRD/API resource skips quietly
	// (IsNotFound/IsNoMatchError); 403 Forbidden skips that kind cleanly
	// without aborting CRD/Node/Lease/ledger closes; any other read
	// failure is infra.
	for _, rk := range kineLargeObjectCRDGVRs {
		if rk.gvr == k8smeta.GVRCustomResourceDefinition {
			if p.Dyn == nil {
				return fmt.Errorf("list %s: no dynamic client", rk.gvr.Resource)
			}
			var cerr error
			crdCensus, cerr = p.auditKineCRDSize(ctx, &hits)
			if cerr != nil {
				if apierrors.IsForbidden(cerr) {
					log.V(1).Info("skip: CRD large-object audit forbidden (403)", "error", cerr)
					carryKind(rk.kind)
					for k, lv := range p.emittedCRDGroupBytes.Last() {
						crdGroupRep.Carry(k, lv)
					}
					for k, lv := range p.emittedCRDBudget.Last() {
						crdBudgetRep.Carry(k, lv)
					}
					continue
				}
				return cerr
			}
			crdCensusOK = true
			continue
		}
		items, err := p.AllUnstructured(ctx, rk.gvr)
		switch {
		case kube.IsCRDAbsent(err):
			continue // CRD/API absent on this cluster — skip silently
		case apierrors.IsForbidden(err):
			log.V(1).Info("skip: large-object CRD audit forbidden (403)", "resource", rk.gvr.Resource, "error", err)
			carryKind(rk.kind)
			continue
		case err != nil:
			return fmt.Errorf("list %s: %w", rk.gvr.Resource, err)
		}
		for i := range items {
			obj := &items[i]
			p.recordKineLargeObject(ctx, &hits, rk.kind,
				obj.GetNamespace(), obj.GetName(), obj)
		}
	}

	// Publish buffered hits: gauge tuples on kineRep plus findings on objects.
	for _, h := range hits {
		kineRep.Set(kineLargeObjectBytesGauge, float64(h.size),
			h.kind+"/"+h.ns+"/"+h.name,
			[]string{h.kind, h.ns, h.name})
		objects.Find(fmt.Sprintf("%s %s/%s carries %d bytes (Kine row guard %d)",
			h.kind, h.ns, h.name, h.size, h.threshold))
	}

	// G5 Tier 1 & Tier 2: aggregate CRD OpenAPI budget (works on all clusters
	// including hosted-k0smotron) + optional kube-apiserver RSS correlation.
	if crdCensusOK {
		p.evaluateKineCRDOpenAPIBudget(ctx, crdCensus, objects, kineRep, crdGroupRep, crdBudgetRep)
	}
	return nil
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
