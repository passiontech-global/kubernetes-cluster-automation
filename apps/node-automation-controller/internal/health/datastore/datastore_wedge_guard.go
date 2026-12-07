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
	"cmp"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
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
	*probefw.Deps

	esUnblockEnabled bool
	esEndpoints      []dsWedgeESEndpoint // test seam

	esStreaks      map[string]int
	kafkaFirstSeen state.FirstSeenLedger
	emitted        state.GaugeLedger[string]
	eventCooldown  state.CooldownSet
}

// NewDatastoreWedgeGuard constructs the datastore-wedge-guard check,
// resolving NODE_AUTOMATION_ES_UNBLOCK_ENABLED once at construction.
func NewDatastoreWedgeGuard(d *probefw.Deps) probefw.Check {
	return &dsWedgeGuardCheck{
		Deps:             d,
		esUnblockEnabled: envx.Gate("NODE_AUTOMATION_ES_UNBLOCK_ENABLED", false),
		esStreaks:        map[string]int{},
	}
}

func (c *dsWedgeGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, dsWedgeEventCooldown)

	var rep probefw.SweepReport

	esEndpoints := c.discoverElasticsearch(ctx, &rep)
	hasKafka, hasValkey := c.discoverKafkaAndValkey(ctx, &rep)
	hasRedis, hasClickHouse := c.discoverRedisAndClickHouse(ctx, &rep)

	var queries []probefw.PromSweepQuery
	if len(esEndpoints) > 0 {
		queries = append(queries, probefw.PromSweepQuery{Name: "pvc_free", Query: dsWedgePVCFreeRatioQuery, Optional: true})
	}
	if hasKafka {
		queries = append(queries, probefw.PromSweepQuery{Name: "kafka_urp", Query: dsWedgeKafkaURPQuery, Optional: true})
	}
	if hasValkey {
		queries = append(queries,
			probefw.PromSweepQuery{Name: "slot_pfail_fail", Query: dsWedgeValkeyFailQuery, Optional: true},
			probefw.PromSweepQuery{Name: "slot_migrating_importing", Query: dsWedgeValkeyMigrateQuery, Optional: true},
		)
	}
	if hasRedis {
		queries = append(queries, probefw.PromSweepQuery{Name: "redis", Query: dsWedgeRedisMisconfQuery, Optional: true})
	}
	if hasClickHouse {
		queries = append(queries, probefw.PromSweepQuery{Name: "clickhouse", Query: dsWedgeClickHouseQuery, Optional: true})
	}
	if len(queries) == 0 {
		return rep.Result(&c.emitted, dsWedgeGauge.DeleteLabelValues,
			"datastore wedges: ", ", ")
	}

	sw := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{Queries: queries})
	if len(esEndpoints) > 0 {
		c.evalElasticsearch(ctx, log, now, &rep, esEndpoints, sw)
	}
	if hasKafka || hasValkey {
		c.evalKafkaAndValkey(ctx, log, now, &rep, hasKafka, hasValkey, sw)
	}
	if hasRedis || hasClickHouse {
		c.evalRedisPersistenceAndClickHouse(ctx, log, now, &rep, hasRedis, hasClickHouse, sw)
	}

	return rep.Result(&c.emitted, dsWedgeGauge.DeleteLabelValues,
		"datastore wedges: ", ", ")
}

func (c *dsWedgeGuardCheck) discoverElasticsearch(
	ctx context.Context,
	rep *probefw.SweepReport,
) []dsWedgeESEndpoint {
	endpoints := c.esEndpoints
	if len(endpoints) == 0 {
		svcs, err := c.AllServices(ctx)
		if err != nil {
			if apierrors.IsForbidden(err) {
				rep.CarryLedgerWhere(&c.emitted, "service list forbidden (403)", func(_ string, lv []string) bool {
					return len(lv) > 0 && lv[0] == "elasticsearch"
				})
				return nil
			}
			rep.CarryLedgerWhere(&c.emitted, "service list error", func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == "elasticsearch"
			})
			rep.InfraErr(fmt.Errorf("list services: %w", err))
			return nil
		}
		for i := range svcs {
			svc := &svcs[i]
			if dsWedgeIsESService(svc) {
				port := dsWedgeESPort(svc)
				endpoints = append(endpoints, dsWedgeESEndpoint{
					ns:      svc.Namespace,
					svcName: svc.Name,
					baseURL: fmt.Sprintf("http://%s.%s.svc:%d", svc.Name, svc.Namespace, port),
					svc:     svc,
				})
			}
		}
	}

	if len(endpoints) == 0 {
		clear(c.esStreaks)
		return nil
	}
	return endpoints
}

func (c *dsWedgeGuardCheck) evalElasticsearch(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
	endpoints []dsWedgeESEndpoint,
	sw probefw.PromSweepResult,
) {
	if sw.Skipped() || sw.Err != nil {
		rep.CarryLedgerWhere(&c.emitted, "prometheus unavailable", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "elasticsearch"
		})
		if sw.Err != nil && !sw.Unconfigured {
			rep.InfraErr(sw.Err)
		}
		return
	}
	res, ok := sw.ByName("pvc_free")
	if !ok || res.Err != nil {
		rep.CarryLedgerWhere(&c.emitted, "prometheus pvc query failed", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "elasticsearch"
		})
		if res.Err != nil {
			rep.InfraErr(res.Err)
		} else {
			rep.InfraErr(errors.New("missing prometheus result pvc_free"))
		}
		return
	}
	pvcSamples := res.Samples

	pods, err := c.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			rep.CarryLedgerWhere(&c.emitted, "pod list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == "elasticsearch"
			})
			return
		}
		rep.CarryLedgerWhere(&c.emitted, "pod list error", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "elasticsearch"
		})
		rep.InfraErr(fmt.Errorf("list pods: %w", err))
		return
	}
	podsByNS := map[string][]*corev1.Pod{}
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		podsByNS[p.Namespace] = append(podsByNS[p.Namespace], p)
	}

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
		blockedIndices, qerr := c.fetchESReadOnlyIndices(ctx, ep.baseURL)
		if qerr != nil {
			// Preserve any prior streak and emitted gauge on transient HTTP/probe
			// failures without advancing toward unblock (M15).
			liveStreaks[epKey] = true
			rep.CarryLedgerWhere(&c.emitted, "elasticsearch probe error", func(k string, _ []string) bool {
				return k == "es/"+epKey
			})
			rep.InfraErr(fmt.Errorf("elasticsearch probe %s: %w", epKey, qerr))
			log.V(1).Info("elasticsearch settings probe failed", "service", epKey, "error", qerr)
			continue
		}
		if len(blockedIndices) == 0 {
			continue
		}

		liveStreaks[epKey] = true
		c.esStreaks[epKey]++

		rep.Emit(dsWedgeGauge, "es/"+epKey,
			[]string{"elasticsearch", ep.ns, ep.svcName, "read_only_allow_delete"},
			fmt.Sprintf("ES/OS %s has %d read_only_allow_delete indices with %.0f%% PVC free", epKey, len(blockedIndices), freeRatio*100))

		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "dswedge.es."+epKey, dsWedgeEventCooldown, now, k8sevents.WarningEvent{
			Namespace: ep.ns,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Service",
				Namespace:  ep.ns,
				Name:       ep.svcName,
			},
			Reason:            dsWedgeEventESReadOnly,
			Note:              fmt.Sprintf("Elasticsearch/OpenSearch %s retains index.blocks.read_only_allow_delete=true on %d indices despite >=20%% PVC free space", epKey, len(blockedIndices)),
			ReportingInstance: cmp.Or(c.Name, CheckNameDatastoreWedgeGuard),
			Now:               now,
		})

		if c.esUnblockEnabled && c.esStreaks[epKey] >= dsWedgeESMinSweeps {
			c.unblockESReadOnly(ctx, log, now, ep)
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
				continue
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
	if svc.DeletionTimestamp != nil || svc.Spec.ClusterIP == corev1.ClusterIPNone {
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

func dsWedgeESPort(svc *corev1.Service) int32 {
	for _, p := range svc.Spec.Ports {
		if p.Port == 9200 || strings.Contains(strings.ToLower(p.Name), "http") {
			return p.Port
		}
	}
	return 9200
}

var dsWedgeFallbackHTTPClient = &http.Client{Timeout: dsWedgeDefaultHTTPTimeout}

func (c *dsWedgeGuardCheck) httpClientOrDefault() *http.Client {
	if c.Deps != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return dsWedgeFallbackHTTPClient
}

func (c *dsWedgeGuardCheck) fetchESReadOnlyIndices(ctx context.Context, baseURL string) ([]string, error) {
	url := strings.TrimRight(baseURL, "/") + "/_all/_settings?filter_path=*.settings.index.blocks.read_only_allow_delete"
	reqCtx, cancel := context.WithTimeout(ctx, dsWedgeDefaultHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClientOrDefault().Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		return nil, err
	}
	defer httpx.DrainAndClose(resp.Body, dsWedgeDrainBytes)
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
	log logr.Logger,
	now time.Time,
	ep dsWedgeESEndpoint,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameDatastoreWedgeGuard)
	epKey := ep.ns + "/" + ep.svcName
	healKey := probefw.SelfHealKey(CheckNameDatastoreWedgeGuard, "es-unblock/"+epKey)
	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: dsWedgeESUnblockCool, Now: now})
	if unverifiable {
		c.IncError(ctx)
		return
	}
	if !proceed {
		return
	}

	var obj corev1.Service
	if ep.svc != nil {
		obj = *ep.svc
	} else {
		obj.Namespace = ep.ns
		obj.Name = ep.svcName
	}
	if heal.ResolvePolicy(ctx, c.Policy).CheckDryRunAt(ctx, c.CS, &obj, "es-unblock-readonly", now) {
		c.RefundGrant(ctx, now)
		return
	}

	putURL := strings.TrimRight(ep.baseURL, "/") + "/_all/_settings"
	reqCtx, cancel := context.WithTimeout(ctx, dsWedgeDefaultHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPut, putURL, strings.NewReader(`{"index.blocks.read_only_allow_delete":null}`))
	if err != nil {
		c.RefundGrant(ctx, now)
		c.IncError(ctx)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClientOrDefault().Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		c.IncError(ctx)
		log.Error(err, "elasticsearch unblock PUT failed", "service", epKey)
		return
	}
	defer httpx.DrainAndClose(resp.Body, dsWedgeDrainBytes)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		c.IncError(ctx)
		log.Error(fmt.Errorf("HTTP %d", resp.StatusCode), "elasticsearch unblock PUT rejected", "service", epKey)
		return
	}
	c.Heals.Stamp(healKey, now)
	log.Info("ACTION: cleared sticky read_only_allow_delete block on Elasticsearch/OpenSearch",
		"service", epKey)
}

func (c *dsWedgeGuardCheck) discoverKafkaAndValkey(
	ctx context.Context,
	rep *probefw.SweepReport,
) (bool, bool) {
	hasKafka, hasValkey, podErr, svcErr := c.detectKafkaAndValkeyPresence(ctx)
	if podErr != nil && !apierrors.IsForbidden(podErr) {
		rep.InfraErr(fmt.Errorf("list pods: %w", podErr))
	}
	if svcErr != nil && !apierrors.IsForbidden(svcErr) {
		rep.InfraErr(fmt.Errorf("list services: %w", svcErr))
	}
	presenceIncomplete := podErr != nil || svcErr != nil
	if !hasKafka && presenceIncomplete {
		rep.CarryLedgerWhere(&c.emitted, "kafka presence check failed", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "kafka"
		})
	} else if !hasKafka {
		c.kafkaFirstSeen.Prune(func(string) bool { return false })
	}
	if !hasValkey && presenceIncomplete {
		rep.CarryLedgerWhere(&c.emitted, "valkey presence check failed", func(_ string, lv []string) bool {
			return len(lv) > 3 && lv[0] == "valkey" && lv[3] != dsWedgeReasonBgsaveMisconf
		})
	}
	return hasKafka, hasValkey
}

func (c *dsWedgeGuardCheck) evalKafkaAndValkey(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
	hasKafka bool,
	hasValkey bool,
	sw probefw.PromSweepResult,
) {
	if sw.Skipped() || sw.Err != nil {
		rep.CarryLedgerWhere(&c.emitted, "prometheus unavailable", func(_ string, lv []string) bool {
			return len(lv) > 0 && ((hasKafka && lv[0] == "kafka") ||
				(hasValkey && len(lv) > 3 && lv[0] == "valkey" && lv[3] != dsWedgeReasonBgsaveMisconf))
		})
		if sw.Err != nil && !sw.Unconfigured {
			rep.InfraErr(sw.Err)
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
			rep.InfraErr(err)
			rep.CarryLedgerWhere(&c.emitted, "prometheus kafka query failed", func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == "kafka"
			})
		} else {
			kafkaSamples := kRes.Samples
			liveKafka := map[string]bool{}
			emittedKafka := map[string]bool{}
			if len(kafkaSamples) > 0 {
				pods, perr := c.AllPods(ctx)
				readyNS := map[string]bool{}
				if perr == nil {
					for i := range pods {
						p := &pods[i]
						low := strings.ToLower(p.Name)
						if (strings.Contains(low, "kafka") || strings.Contains(low, "strimzi")) && dsWedgePodReady(p) {
							readyNS[p.Namespace] = true
						}
					}
				}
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
					rep.Emit(dsWedgeGauge, fsKey,
						[]string{"kafka", ns, target, "under_replicated_partitions"},
						fmt.Sprintf("Kafka %s/%s URP=%.0f >=%s", ns, target, s.Value, dsWedgeKafkaURPMinAge))
					probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "dswedge.kafka."+ns+"."+target, dsWedgeEventCooldown, now, k8sevents.WarningEvent{
						Namespace: metav1.NamespaceDefault,
						Regarding: corev1.ObjectReference{
							APIVersion: "v1",
							Kind:       "Namespace",
							Name:       ns,
						},
						Reason:            dsWedgeEventKafkaURP,
						Note:              fmt.Sprintf("Kafka %s/%s reports UnderReplicatedPartitions=%.0f >=15m with brokers Ready", ns, target, s.Value),
						ReportingInstance: cmp.Or(c.Name, CheckNameDatastoreWedgeGuard),
						Now:               now,
					})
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
			c.recordValkeyResult(ctx, log, now, vRes, reason, rep)
		}
	}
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
