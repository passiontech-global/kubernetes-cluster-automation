// datastore_wedge_guard.go — health check "datastore-wedge-guard":
// audits three stateful datastore wedge conditions (clean no-op when services,
// CRDs, or metrics are absent):
//  1. Elasticsearch / OpenSearch sticky index.blocks.read_only_allow_delete=true
//     even after PVCs recover >=20% free space (via PromQL) for >=2 sweeps;
//     opt-in NODE_AUTOMATION_ES_UNBLOCK_ENABLED=true sends
//     PUT /_all/_settings {"index.blocks.read_only_allow_delete":null} behind
//     30m cooldown, maintenance mutex, and heal.CheckDryRunAt.
//  2. Kafka / Strimzi UnderReplicatedPartitions > 0 sustained >=15m while
//     brokers are Ready.
//  3. Valkey / Redis Cluster wedged MIGRATING/IMPORTING slots or PFAIL/FAIL
//     cluster state via PromQL.
//
// Emits node_automation_datastore_wedge{datastore,namespace,target,reason} and
// cooldown-deduped Warning Events (DatastoreESReadOnlyBlock,
// DatastoreKafkaURPSustained, DatastoreValkeyClusterWedged).
//
// SYMBOL HYGIENE: every package-private symbol uses the dsWedge* prefix.
package datastore

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	// CheckNameDatastoreWedgeGuard is the registry check name for datastore-wedge-guard.
	CheckNameDatastoreWedgeGuard = "datastore-wedge-guard"

	dsWedgePVCFreeRatioQuery  = `kubelet_volume_stats_available_bytes / kubelet_volume_stats_capacity_bytes`
	dsWedgeKafkaURPQuery      = `kafka_server_replicamanager_underreplicatedpartitions > 0`
	dsWedgeValkeyFailQuery    = `redis_cluster_slots_pfail > 0 or redis_cluster_slots_fail > 0 or valkey_cluster_slots_pfail > 0 or valkey_cluster_slots_fail > 0`
	dsWedgeValkeyMigrateQuery = `redis_cluster_slots_state{state=~"migrating|importing"} > 0 or valkey_cluster_slots_state{state=~"migrating|importing"} > 0`

	dsWedgeESMinFreeRatio     = 0.20
	dsWedgeESMinSweeps        = 2
	dsWedgeESUnblockCool      = 30 * time.Minute
	dsWedgeKafkaURPMinAge     = 15 * time.Minute
	dsWedgeEventCooldown      = 30 * time.Minute
	dsWedgeHTTPMaxBodyBytes   = 2 << 20
	dsWedgeDrainBytes         = 4096
	dsWedgeDefaultHTTPTimeout = 10 * time.Second

	dsWedgeEventESReadOnly   = "DatastoreESReadOnlyBlock"
	dsWedgeEventKafkaURP     = "DatastoreKafkaURPSustained"
	dsWedgeEventValkeyWedged = "DatastoreValkeyClusterWedged"
)

var dsWedgeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_datastore_wedge",
	Help: "1 while an Elasticsearch/OpenSearch, Kafka/Strimzi, or Valkey/Redis datastore exhibits a wedged state.",
}, []string{"datastore", "namespace", "target", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(dsWedgeGauge)
}

type dsWedgeESEndpoint struct {
	ns      string
	svcName string
	baseURL string
	svc     *corev1.Service
}

type dsWedgeGuardCheck struct {
	esUnblockEnabled bool
	esEndpoints      []dsWedgeESEndpoint // test seam

	esStreaks      map[string]int
	kafkaFirstSeen state.FirstSeenLedger
}

// NewDatastoreWedgeGuard constructs the datastore-wedge-guard check,
// resolving NODE_AUTOMATION_ES_UNBLOCK_ENABLED once at construction.
func NewDatastoreWedgeGuard(d *probefw.Deps) probefw.Check {
	c := &dsWedgeGuardCheck{
		esUnblockEnabled: envx.Gate("NODE_AUTOMATION_ES_UNBLOCK_ENABLED", false),
		esStreaks:        map[string]int{},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameDatastoreWedgeGuard,
		Gauge:         dsWedgeGauge,
		WhyPrefix:     "datastore wedges: ",
		JoinSep:       ", ",
		EventCooldown: dsWedgeEventCooldown,
		Run:           c.run,
	})
}

func newDatastoreWedgeGuardForTest(d *probefw.Deps) (probefw.Check, *dsWedgeGuardCheck) {
	c := &dsWedgeGuardCheck{
		esUnblockEnabled: envx.Gate("NODE_AUTOMATION_ES_UNBLOCK_ENABLED", false),
		esStreaks:        map[string]int{},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameDatastoreWedgeGuard,
		Gauge:         dsWedgeGauge,
		WhyPrefix:     "datastore wedges: ",
		JoinSep:       ", ",
		EventCooldown: dsWedgeEventCooldown,
		Run:           c.run,
	}), c
}

func (c *dsWedgeGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	disc := c.discoverDatastores(ctx, sc)

	var queries []probefw.PromSweepQuery
	if len(disc.esEndpoints) > 0 {
		queries = append(queries, probefw.PromSweepQuery{Name: "pvc_free", Query: dsWedgePVCFreeRatioQuery, Optional: true})
	}
	if disc.hasKafka {
		queries = append(queries, probefw.PromSweepQuery{Name: "kafka_urp", Query: dsWedgeKafkaURPQuery, Optional: true})
	}
	if disc.hasValkey {
		queries = append(queries,
			probefw.PromSweepQuery{Name: "slot_pfail_fail", Query: dsWedgeValkeyFailQuery, Optional: true},
			probefw.PromSweepQuery{Name: "slot_migrating_importing", Query: dsWedgeValkeyMigrateQuery, Optional: true},
		)
	}
	if disc.hasRedis {
		queries = append(queries, probefw.PromSweepQuery{Name: "redis", Query: dsWedgeRedisMisconfQuery, Optional: true})
	}
	if disc.hasClickHouse {
		queries = append(queries, probefw.PromSweepQuery{Name: "clickhouse", Query: dsWedgeClickHouseQuery, Optional: true})
	}
	if len(queries) == 0 {
		return sc.Finish()
	}

	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{Queries: queries})
	if len(disc.esEndpoints) > 0 {
		c.evalElasticsearch(ctx, sc, disc, sw)
	}
	if disc.hasKafka || disc.hasValkey {
		c.evalKafkaAndValkey(ctx, sc, disc, sw)
	}
	if disc.hasRedis || disc.hasClickHouse {
		c.evalRedisPersistenceAndClickHouse(ctx, sc, disc.hasRedis, disc.hasClickHouse, sw)
	}

	return sc.Finish()
}

type dsWedgeDiscovery struct {
	esEndpoints   []dsWedgeESEndpoint
	hasKafka      bool
	hasValkey     bool
	hasRedis      bool
	hasClickHouse bool
	podsByNS      map[string][]*corev1.Pod
	kafkaReadyNS  map[string]bool
	podErr        error
}

func (c *dsWedgeGuardCheck) discoverDatastores(
	ctx context.Context,
	sc *probefw.SweepContext,
) dsWedgeDiscovery {
	var disc dsWedgeDiscovery
	useTestES := len(c.esEndpoints) > 0
	if useTestES {
		disc.esEndpoints = c.esEndpoints
	}

	svcs, svcErr := sc.Deps.AllServices(ctx)
	if svcErr == nil {
		for i := range svcs {
			svc := &svcs[i]
			if svc.DeletionTimestamp != nil {
				continue
			}
			if !useTestES && dsWedgeIsESService(svc) {
				port, scheme := dsWedgeESPortAndScheme(svc)
				disc.esEndpoints = append(disc.esEndpoints, dsWedgeESEndpoint{
					ns:      svc.Namespace,
					svcName: svc.Name,
					baseURL: fmt.Sprintf("%s://%s.%s.svc:%d", scheme, svc.Name, svc.Namespace, port),
					svc:     svc,
				})
			}
			if !disc.hasKafka && dsWedgeMatchesWorkload(svc.Name, svc.Labels, nil, "kafka", "strimzi") {
				disc.hasKafka = true
			}
			if !disc.hasValkey && dsWedgeMatchesWorkload(svc.Name, svc.Labels, nil, "redis", "valkey") {
				disc.hasValkey = true
				disc.hasRedis = true
			}
			if !disc.hasClickHouse && (dsWedgeMatchesWorkload(svc.Name, svc.Labels, nil, "clickhouse") ||
				svc.Labels["clickhouse.altinity.com/chi"] != "") {
				disc.hasClickHouse = true
			}
		}
	} else {
		if !apierrors.IsForbidden(svcErr) {
			sc.Report.InfraErr(fmt.Errorf("list services: %w", svcErr))
		}
		if !useTestES {
			reason := "service list error"
			if apierrors.IsForbidden(svcErr) {
				reason = "service list forbidden (403)"
			}
			sc.CarryLedgerWhere(reason, func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == "elasticsearch"
			})
		}
	}

	pods, podErr := sc.Deps.AllPods(ctx)
	disc.podErr = podErr
	if podErr == nil {
		disc.podsByNS = make(map[string][]*corev1.Pod)
		disc.kafkaReadyNS = make(map[string]bool)
		for i := range pods {
			p := &pods[i]
			if p.DeletionTimestamp != nil {
				continue
			}
			disc.podsByNS[p.Namespace] = append(disc.podsByNS[p.Namespace], p)
			if dsWedgeIsKafkaBrokerPod(p) {
				disc.kafkaReadyNS[p.Namespace] = true
			}
			if !disc.hasKafka && dsWedgeMatchesWorkload(p.Name, p.Labels, p.Spec.Containers, "kafka", "strimzi") {
				disc.hasKafka = true
			}
			if !disc.hasValkey && dsWedgeMatchesWorkload(p.Name, p.Labels, p.Spec.Containers, "redis", "valkey") {
				disc.hasValkey = true
				disc.hasRedis = true
			}
			if !disc.hasClickHouse && (dsWedgeMatchesWorkload(p.Name, p.Labels, p.Spec.Containers, "clickhouse") ||
				p.Labels["clickhouse.altinity.com/chi"] != "") {
				disc.hasClickHouse = true
			}
		}
	} else if !apierrors.IsForbidden(podErr) {
		sc.Report.InfraErr(fmt.Errorf("list pods: %w", podErr))
	}

	if len(disc.esEndpoints) == 0 {
		clear(c.esStreaks)
	}
	presenceIncomplete := svcErr != nil || podErr != nil
	if !disc.hasKafka && presenceIncomplete {
		sc.CarryLedgerWhere("kafka presence check failed", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "kafka"
		})
	} else if !disc.hasKafka {
		c.kafkaFirstSeen.Prune(func(string) bool { return false })
	}
	if !disc.hasValkey && presenceIncomplete {
		sc.CarryLedgerWhere("valkey presence check failed", func(_ string, lv []string) bool {
			return len(lv) > 3 && lv[0] == "valkey" && lv[3] != dsWedgeReasonBgsaveMisconf
		})
	}
	if presenceIncomplete && (!disc.hasRedis || !disc.hasClickHouse) {
		carryRedis := !disc.hasRedis
		carryCH := !disc.hasClickHouse
		sc.CarryLedgerWhere("datastore presence list failed", func(_ string, lv []string) bool {
			return len(lv) > 3 && ((carryRedis && lv[0] == "valkey" && lv[3] == dsWedgeReasonBgsaveMisconf) ||
				(carryCH && lv[0] == "clickhouse"))
		})
	}
	return disc
}

func (c *dsWedgeGuardCheck) evalElasticsearch(
	ctx context.Context,
	sc *probefw.SweepContext,
	disc dsWedgeDiscovery,
	sw probefw.PromSweepResult,
) {
	endpoints := disc.esEndpoints
	if sw.Skipped() || sw.Err != nil {
		sc.CarryLedgerWhere("prometheus unavailable", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "elasticsearch"
		})
		if sw.Err != nil && !sw.Unconfigured {
			sc.Report.InfraErr(sw.Err)
		}
		return
	}
	res, ok := sw.ByName("pvc_free")
	if !ok || res.Err != nil {
		sc.CarryLedgerWhere("prometheus pvc query failed", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "elasticsearch"
		})
		if res.Err != nil {
			sc.Report.InfraErr(res.Err)
		} else {
			sc.Report.InfraErr(errors.New("missing prometheus result pvc_free"))
		}
		return
	}
	pvcSamples := res.Samples

	if disc.podErr != nil {
		if apierrors.IsForbidden(disc.podErr) {
			sc.CarryLedgerWhere("pod list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == "elasticsearch"
			})
			return
		}
		sc.CarryLedgerWhere("pod list error", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "elasticsearch"
		})
		sc.Report.InfraErr(fmt.Errorf("list pods: %w", disc.podErr))
		return
	}
	podsByNS := disc.podsByNS

	pvcFreeRatio := map[string]float64{}
	for _, s := range pvcSamples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		ns := s.Metric["namespace"]
		pvcName := s.Metric["persistentvolumeclaim"]
		if ns == "" || pvcName == "" {
			continue
		}
		key := ns + "/" + pvcName
		if cur, ok := pvcFreeRatio[key]; !ok || s.Value < cur {
			pvcFreeRatio[key] = s.Value
		}
	}

	liveStreaks := map[string]bool{}
	for _, ep := range endpoints {
		freeRatio, hasPVC := dsWedgeESPVCMinFree(ep, podsByNS, pvcFreeRatio)
		if !hasPVC || freeRatio < dsWedgeESMinFreeRatio {
			continue
		}

		epKey := ep.ns + "/" + ep.svcName
		blockedIndices, qerr := c.fetchESReadOnlyIndices(ctx, sc.Deps, ep.baseURL)
		if qerr != nil {
			if dsWedgeIsESTLSOrAuthMismatch(qerr) {
				// TLS/HTTPS or authentication mismatch on an ES/OpenSearch endpoint:
				// skip gracefully without permanent FAIL + IncError churn.
				liveStreaks[epKey] = true
				sc.CarryLedgerWhere("elasticsearch tls/auth mismatch", func(k string, _ []string) bool {
					return k == "es/"+epKey
				})
				sc.Log.V(1).Info("skip elasticsearch probe: TLS/HTTPS or auth mismatch", "service", epKey, "error", qerr)
				continue
			}
			// Preserve any prior streak and emitted gauge on transient HTTP/probe
			// failures without advancing toward unblock (M15).
			liveStreaks[epKey] = true
			sc.CarryLedgerWhere("elasticsearch probe error", func(k string, _ []string) bool {
				return k == "es/"+epKey
			})
			sc.Report.InfraErr(fmt.Errorf("elasticsearch probe %s: %w", epKey, qerr))
			sc.Log.V(1).Info("elasticsearch settings probe failed", "service", epKey, "error", qerr)
			continue
		}
		if len(blockedIndices) == 0 {
			continue
		}

		liveStreaks[epKey] = true
		c.esStreaks[epKey]++

		sc.Emit("es/"+epKey,
			[]string{"elasticsearch", ep.ns, ep.svcName, "read_only_allow_delete"},
			fmt.Sprintf("ES/OS %s has %d read_only_allow_delete indices with %.0f%% PVC free", epKey, len(blockedIndices), freeRatio*100))

		if sc.Events != nil {
			sc.Events.Emit(ctx, "dswedge.es."+epKey, k8sevents.WarningEvent{
				Namespace: ep.ns,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Service",
					Namespace:  ep.ns,
					Name:       ep.svcName,
				},
				Reason: dsWedgeEventESReadOnly,
				Note:   fmt.Sprintf("Elasticsearch/OpenSearch %s retains index.blocks.read_only_allow_delete=true on %d indices despite >=20%% PVC free space", epKey, len(blockedIndices)),
			})
		}

		if c.esUnblockEnabled && c.esStreaks[epKey] >= dsWedgeESMinSweeps {
			c.unblockESReadOnly(ctx, sc, ep)
		}
	}

	for k := range c.esStreaks {
		if !liveStreaks[k] {
			delete(c.esStreaks, k)
		}
	}
}

func dsWedgeESPVCMinFree(ep dsWedgeESEndpoint, podsByNS map[string][]*corev1.Pod, pvcFreeRatio map[string]float64) (float64, bool) {
	if ep.svc == nil || len(ep.svc.Spec.Selector) == 0 {
		return 0, false
	}
	sel := labels.SelectorFromSet(ep.svc.Spec.Selector)
	var minFree float64
	hasPVC := false
	for _, pod := range podsByNS[ep.ns] {
		if !sel.Matches(labels.Set(pod.Labels)) {
			continue
		}
		for _, claimName := range kube.PodClaimedPVCs(pod) {
			ratio, ok := pvcFreeRatio[ep.ns+"/"+claimName]
			if !ok {
				// Fail closed if any matched ES/OS pod's PVC lacks a valid
				// free-ratio sample so a scrape dropout on a full node never
				// unblocks writes across the cluster.
				return 0, false
			}
			if !hasPVC || ratio < minFree {
				minFree = ratio
				hasPVC = true
			}
		}
	}
	return minFree, hasPVC
}

func dsWedgeIsESService(svc *corev1.Service) bool {
	if svc.DeletionTimestamp != nil ||
		svc.Spec.Type == corev1.ServiceTypeExternalName ||
		svc.Spec.ClusterIP == corev1.ClusterIPNone {
		return false
	}
	low := strings.ToLower(svc.Name)
	if strings.Contains(low, "metrics") || strings.Contains(low, "exporter") {
		return false
	}
	if strings.Contains(low, "elasticsearch") || strings.Contains(low, "opensearch") {
		return true
	}
	app := strings.ToLower(svc.Labels["app.kubernetes.io/name"])
	return strings.Contains(app, "elasticsearch") || strings.Contains(app, "opensearch")
}

func dsWedgeESPortAndScheme(svc *corev1.Service) (int32, string) {
	// Prefer explicit HTTP API port 9200 first, ignoring inter-node transport ports.
	for _, p := range svc.Spec.Ports {
		pname := strings.ToLower(p.Name)
		if strings.Contains(pname, "transport") {
			continue
		}
		if p.Port == 9200 {
			if strings.Contains(pname, "https") || strings.Contains(pname, "tls") {
				return p.Port, "https"
			}
			return p.Port, "http"
		}
	}
	for _, p := range svc.Spec.Ports {
		pname := strings.ToLower(p.Name)
		if strings.Contains(pname, "transport") || p.Port == 9300 {
			continue
		}
		if strings.Contains(pname, "http") || strings.Contains(pname, "tls") {
			if p.Port == 443 || strings.Contains(pname, "https") || strings.Contains(pname, "tls") {
				return p.Port, "https"
			}
			return p.Port, "http"
		}
	}
	return 9200, "http"
}

func dsWedgeNoRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

var dsWedgeFallbackHTTPClient = &http.Client{
	Timeout:       dsWedgeDefaultHTTPTimeout,
	CheckRedirect: dsWedgeNoRedirect,
}

func dsWedgeHTTPClientOrDefault(d *probefw.Deps) *http.Client {
	if d != nil && d.HTTPClient != nil {
		cloned := *d.HTTPClient
		cloned.CheckRedirect = dsWedgeNoRedirect
		return &cloned
	}
	return dsWedgeFallbackHTTPClient
}

type dsWedgeESTLSAuthErr struct {
	err error
}

func (e dsWedgeESTLSAuthErr) Error() string { return e.err.Error() }
func (e dsWedgeESTLSAuthErr) Unwrap() error { return e.err }

func dsWedgeIsESTLSOrAuthMismatch(err error) bool {
	if err == nil {
		return false
	}
	var te dsWedgeESTLSAuthErr
	if errors.As(err, &te) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "malformed http response") ||
		strings.Contains(msg, "http response to https client") ||
		strings.Contains(msg, "http request to an https server") ||
		strings.Contains(msg, "tls:") ||
		strings.Contains(msg, "x509:")
}

func (c *dsWedgeGuardCheck) fetchESReadOnlyIndices(ctx context.Context, d *probefw.Deps, baseURL string) ([]string, error) {
	url := strings.TrimRight(baseURL, "/") + "/_all/_settings?filter_path=*.settings.index.blocks.read_only_allow_delete"
	reqCtx, cancel := context.WithTimeout(ctx, dsWedgeDefaultHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := dsWedgeHTTPClientOrDefault(d).Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		return nil, err
	}
	defer httpx.DrainAndClose(resp.Body, dsWedgeDrainBytes)
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, dsWedgeESTLSAuthErr{err: fmt.Errorf("GET %s status %d", url, resp.StatusCode)}
	}
	if resp.StatusCode == http.StatusBadRequest {
		if body, _, rerr := httpx.ReadBounded(resp.Body, dsWedgeDrainBytes); rerr == nil &&
			strings.Contains(strings.ToLower(string(body)), "https") {
			return nil, dsWedgeESTLSAuthErr{err: fmt.Errorf("GET %s status 400 (HTTPS required)", url)}
		}
		return nil, fmt.Errorf("GET %s status %d", url, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("GET %s status %d", url, resp.StatusCode)
	}
	body, truncated, err := httpx.ReadBounded(resp.Body, dsWedgeHTTPMaxBodyBytes)
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, fmt.Errorf("GET %s response truncated", url)
	}
	var parsed map[string]struct {
		Settings struct {
			Index struct {
				Blocks struct {
					ReadOnlyAllowDelete string `json:"read_only_allow_delete"`
				} `json:"blocks"`
			} `json:"index"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	var blocked []string
	for idx, v := range parsed {
		if strings.EqualFold(v.Settings.Index.Blocks.ReadOnlyAllowDelete, "true") {
			blocked = append(blocked, idx)
		}
	}
	slices.Sort(blocked)
	return blocked, nil
}

func (c *dsWedgeGuardCheck) unblockESReadOnly(
	ctx context.Context,
	sc *probefw.SweepContext,
	ep dsWedgeESEndpoint,
) {
	d, log, now := sc.Deps, sc.Log, sc.Now
	ctx = heal.WithModuleIfUnset(ctx, CheckNameDatastoreWedgeGuard)
	if d.Policy != nil {
		ctx = heal.WithPolicy(ctx, d.Policy)
	}
	epKey := ep.ns + "/" + ep.svcName
	var obj corev1.Service
	if ep.svc != nil {
		obj = *ep.svc
	} else {
		obj.Namespace = ep.ns
		obj.Name = ep.svcName
	}
	if heal.ResolvePolicy(ctx, d.Policy).CheckDryRunAt(ctx, d.CS, &obj, "es-unblock-readonly", now) {
		return
	}
	healKey := probefw.SelfHealKey(CheckNameDatastoreWedgeGuard, "es-unblock/"+epKey)
	proceed, unverifiable, disruptionRecorded := d.HealAllowedTracked(ctx, log, heal.GateOpts{
		Obj:      &obj,
		Action:   "es-unblock-readonly",
		Heals:    &d.Heals,
		Key:      healKey,
		Cooldown: dsWedgeESUnblockCool,
		Now:      now,
	})
	if unverifiable {
		d.IncError(ctx)
		return
	}
	if !proceed {
		return
	}
	refundBudget := func() {
		if disruptionRecorded {
			d.RefundGrant(ctx, now)
		} else {
			d.RefundFleetBudget(ctx, now)
		}
	}

	putURL := strings.TrimRight(ep.baseURL, "/") + "/_all/_settings"
	reqCtx, cancel := context.WithTimeout(ctx, dsWedgeDefaultHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPut, putURL, strings.NewReader(`{"index.blocks.read_only_allow_delete":null}`))
	if err != nil {
		refundBudget()
		d.IncError(ctx)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := dsWedgeHTTPClientOrDefault(d).Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		d.IncError(ctx)
		log.Error(err, "elasticsearch unblock PUT failed", "service", epKey)
		return
	}
	defer httpx.DrainAndClose(resp.Body, dsWedgeDrainBytes)
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		refundBudget()
		d.Heals.Stamp(healKey, now)
		log.Info("SKIP: elasticsearch unblock PUT unauthorized/forbidden (auth required)",
			"service", epKey, "status", resp.StatusCode)
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		d.IncError(ctx)
		log.Error(fmt.Errorf("HTTP %d", resp.StatusCode), "elasticsearch unblock PUT rejected", "service", epKey)
		return
	}
	d.Heals.Stamp(healKey, now)
	log.Info("ACTION: cleared sticky read_only_allow_delete block on Elasticsearch/OpenSearch",
		"service", epKey)
}

func (c *dsWedgeGuardCheck) evalKafkaAndValkey(
	ctx context.Context,
	sc *probefw.SweepContext,
	disc dsWedgeDiscovery,
	sw probefw.PromSweepResult,
) {
	hasKafka, hasValkey := disc.hasKafka, disc.hasValkey
	log, now := sc.Log, sc.Now
	if sw.Skipped() || sw.Err != nil {
		sc.CarryLedgerWhere("prometheus unavailable", func(_ string, lv []string) bool {
			return len(lv) > 0 && ((hasKafka && lv[0] == "kafka") ||
				(hasValkey && len(lv) > 3 && lv[0] == "valkey" && lv[3] != dsWedgeReasonBgsaveMisconf))
		})
		if sw.Err != nil && !sw.Unconfigured {
			sc.Report.InfraErr(sw.Err)
		}
		return
	}

	if hasKafka {
		// Kafka / Strimzi UnderReplicatedPartitions > 0 sustained >=15m with Ready brokers.
		kRes, ok := sw.ByName("kafka_urp")
		if !ok || kRes.Err != nil {
			err := kRes.Err
			if err == nil {
				err = errors.New("missing prometheus result kafka_urp")
			}
			log.Info("WARN: kafka URP prom query failed — signal skipped", "error", err)
			sc.Report.InfraErr(err)
			sc.CarryLedgerWhere("prometheus kafka query failed", func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == "kafka"
			})
		} else {
			kafkaSamples := kRes.Samples
			liveKafka := map[string]bool{}
			emittedKafka := map[string]bool{}
			if len(kafkaSamples) > 0 {
				readyNS := disc.kafkaReadyNS
				perr := disc.podErr
				for _, s := range kafkaSamples {
					if math.IsNaN(s.Value) || s.Value <= 0 {
						continue
					}
					ns := s.Namespace()
					target := s.Label("cluster")
					if target == "" {
						target = s.Pod()
					}
					if target == "" {
						target = "kafka"
					}
					if ns == "" {
						ns = "kafka"
					}
					// Confirm brokers are Ready in that namespace if pod census succeeded.
					if perr == nil && !readyNS[ns] {
						continue
					}
					fsKey := "kafka/" + ns + "/" + target
					liveKafka[fsKey] = true
					if emittedKafka[fsKey] || !probefw.Persisted(&c.kafkaFirstSeen, fsKey, now, dsWedgeKafkaURPMinAge, log) {
						continue
					}
					emittedKafka[fsKey] = true
					sc.Emit(fsKey,
						[]string{"kafka", ns, target, "under_replicated_partitions"},
						fmt.Sprintf("Kafka %s/%s URP=%.0f >=%s", ns, target, s.Value, dsWedgeKafkaURPMinAge))
					if sc.Events != nil {
						sc.Events.Emit(ctx, "dswedge.kafka."+ns+"."+target, k8sevents.WarningEvent{
							Namespace: metav1.NamespaceDefault,
							Regarding: corev1.ObjectReference{
								APIVersion: "v1",
								Kind:       "Namespace",
								Name:       ns,
							},
							Reason: dsWedgeEventKafkaURP,
							Note:   fmt.Sprintf("Kafka %s/%s reports UnderReplicatedPartitions=%.0f >=15m with brokers Ready", ns, target, s.Value),
						})
					}
				}
			}
			c.kafkaFirstSeen.Prune(func(k string) bool { return liveKafka[k] })
		}
	}

	if hasValkey {
		// Valkey / Redis Cluster PFAIL/FAIL or MIGRATING/IMPORTING slots.
		for _, reason := range []string{"slot_pfail_fail", "slot_migrating_importing"} {
			vRes, ok := sw.ByName(reason)
			if !ok && vRes.Err == nil {
				vRes.Err = fmt.Errorf("missing prometheus result %s", reason)
			}
			c.recordValkeyResult(ctx, sc, vRes, reason)
		}
	}
}

func dsWedgeIsKafkaBrokerPod(p *corev1.Pod) bool {
	if !dsWedgePodReady(p) {
		return false
	}
	if comp := strings.ToLower(p.Labels["strimzi.io/component-type"]); comp != "" {
		return comp == "kafka"
	}
	if comp := strings.ToLower(p.Labels["app.kubernetes.io/component"]); comp != "" {
		if comp == "broker" || comp == "kafka" {
			return true
		}
		if strings.Contains(comp, "operator") || strings.Contains(comp, "exporter") ||
			strings.Contains(comp, "connect") || strings.Contains(comp, "bridge") ||
			strings.Contains(comp, "mirror") || strings.Contains(comp, "cruise-control") ||
			strings.Contains(comp, "zookeeper") {
			return false
		}
	}
	low := strings.ToLower(p.Name)
	for _, nonBroker := range []string{
		"operator", "exporter", "connect", "bridge", "mirror",
		"cruise-control", "zookeeper", "schema-registry", "ksql",
		"kafka-ui", "console", "entity-",
	} {
		if strings.Contains(low, nonBroker) {
			return false
		}
	}
	return strings.Contains(low, "kafka")
}

func dsWedgePodReady(p *corev1.Pod) bool {
	if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning {
		return false
	}
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}
