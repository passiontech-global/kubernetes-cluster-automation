// rabbitmq_quorum_collect.go — the census + Prometheus signal
// collection half of the rabbitmq-quorum-health check (see
// rabbitmq_quorum_health.go for the check itself and
// rabbitmq_quorum_heals.go for what the findings drive): which pods
// are RabbitMQ cluster members — minus the clusters the
// go-kube-downscaler parked — and the alarm / raft-role / raft-term
// findings each sweep folds into one map.
package rabbitmq

import (
	"context"
	"math"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

// rabbitCensus is one sweep's view of the RabbitMQ fleet: member
// pods keyed both ways a signal can name them, the downscaled-cluster
// set that excuses parked members from every finding below, and the
// StatefulSet census backing Raft quorum safety.
type rabbitCensus struct {
	byName     map[string]*corev1.Pod // "ns/name" — findings key on it
	byPodName  map[string]*corev1.Pod // bare name — raft-term series fallback
	ambiguous  map[string]bool        // bare names colliding across namespaces
	members    []*corev1.Pod
	downscaled map[string]bool
	stsByKey   map[string]*appsv1.StatefulSet // "ns/stsName" -> owning StatefulSet
	stsErr     error
}

// collectRabbitCensus lists the pods and the RabbitmqCluster CRs,
// then keeps only live RabbitMQ members outside downscaled clusters.
// A RabbitmqCluster the go-kube-downscaler parked at
// spec.replicas:0 is asleep on purpose — its members' absence and
// any lingering alarm series are intent, not a quorum failure. A CR
// list failure fails open (empty set): the pod signatures keep
// their normal posture.
func collectRabbitCensus(ctx context.Context, d *probefw.Deps,
	log logr.Logger) (*rabbitCensus, error) {
	pods, err := d.AllPods(ctx)
	if err != nil {
		return nil, err
	}
	crs, err := d.AllUnstructured(ctx, k8smeta.GVRRabbitMQCluster)
	downscaled, err := kube.DownscaledClusterCRs(ctx, crs, err)
	if err != nil {
		log.Info("WARN: list rabbitmqclusters failed — downscaler awareness off",
			"error", err)
	}
	stss, stsErr := d.AllStatefulSets(ctx)
	if stsErr != nil {
		log.Info("WARN: list statefulsets failed — rabbitmq quorum-safe heal blocked",
			"error", stsErr)
	}
	c := &rabbitCensus{
		byName:     map[string]*corev1.Pod{},
		byPodName:  map[string]*corev1.Pod{},
		ambiguous:  map[string]bool{},
		downscaled: downscaled,
		stsByKey:   map[string]*appsv1.StatefulSet{},
		stsErr:     stsErr,
	}
	for i := range stss {
		c.stsByKey[stss[i].Namespace+"/"+stss[i].Name] = &stss[i]
	}
	for i := range pods {
		pod := &pods[i]
		if !isRabbitMQPod(pod) ||
			kube.DownscaledMemberPod(pod.Namespace, pod.Name, downscaled) {
			continue
		}
		c.byName[pod.Namespace+"/"+pod.Name] = pod
		// Bare-name fallback serves only series with NO namespace
		// label — and only while the name is unambiguous: two
		// RabbitMQ clusters in different namespaces can run
		// same-named pods (rabbitmq-server-0), and silently keeping
		// the last one would pool one cluster's raft terms into the
		// other's skew verdict.
		if prev, dup := c.byPodName[pod.Name]; dup &&
			(prev == nil || prev.Namespace != pod.Namespace) {
			c.ambiguous[pod.Name] = true
		}
		c.byPodName[pod.Name] = pod
		c.members = append(c.members, pod)
	}
	return c, nil
}

// resolvePod maps a Prometheus series' (namespace, pod) labels back
// to a census member. The namespace-qualified key wins whenever the
// series carries one — two RabbitMQ clusters in different namespaces
// can run same-named pods (rabbitmq-server-0), and resolving by bare
// name alone would pool one cluster's raft terms into the other's
// skew verdict. The bare-name index serves only series that lack a
// namespace label entirely.
func (c *rabbitCensus) resolvePod(ns, name string) *corev1.Pod {
	if ns != "" {
		return c.byName[ns+"/"+name]
	}
	// An ambiguous bare name resolves to NOTHING — guessing would
	// attribute one cluster's raft evidence to another's pod.
	if c.ambiguous[name] {
		return nil
	}
	return c.byPodName[name]
}

// rabbitPromFindings runs the three Prometheus signal families —
// the alarm/partition queries, quorum-queue raft role, and raft-term
// skew — and folds every attributed series into one findings map
// keyed "ns/pod" (or "cluster/<reason>" for a series with no pod
// label). Query failures warn and skip their family; the pod-side
// signatures are unaffected. The second return reports whether ANY
// family failed — a degraded sweep must not run clearQuiet, or a
// Prometheus flap would wipe first-seen stamps and read as
// recovery.
func rabbitPromFindings(ctx context.Context, d *probefw.Deps,
	log logr.Logger, c *rabbitCensus) (map[string]map[string]bool, bool) {
	if len(c.members) == 0 && len(c.downscaled) == 0 {
		return map[string]map[string]bool{}, false
	}
	alarmSpecs := []struct{ q, reason string }{
		{`rabbitmq_alarms_file_descriptor_limit == 1`, "fd_limit_alarm"},
		{`rabbitmq_alarms_memory_used_watermark == 1`, "memory_watermark_alarm"},
		{`rabbitmq_alarms_free_disk_space_watermark == 1`, "disk_watermark_alarm"},
		{`erlang_vm_dist_node_state != 3`, "mnesia_partition"},
	}
	queries := make([]probefw.PromSweepQuery, 0, len(alarmSpecs)+2)
	for _, sp := range alarmSpecs {
		queries = append(queries, probefw.PromSweepQuery{Name: sp.reason, Query: sp.q, Optional: true})
	}
	queries = append(queries,
		probefw.PromSweepQuery{Name: "raft_role", Query: `rabbitmq_raft_role`, Optional: true},
		probefw.PromSweepQuery{Name: "raft_term", Query: `max by (namespace, pod) (rabbitmq_raft_term)`, Optional: true},
	)
	sw := probefw.PromSweep(ctx, d, probefw.PromSweepOpts{Queries: queries})
	if sw.Skipped() || sw.Err != nil {
		return map[string]map[string]bool{}, sw.Degraded()
	}
	degraded := false
	findings := rabbitAlarmFindings(log, c, alarmSpecs, sw, &degraded)
	rabbitLeaderlessFindings(log, c, sw.At(len(alarmSpecs)), findings, &degraded)
	rabbitSkewFindings(log, c, sw.At(len(alarmSpecs)+1), findings, &degraded)
	return findings, degraded
}

// rabbitSeriesClusterID picks the best cluster discriminator a
// pod-less series carries — rabbitmq_cluster/cluster name first,
// then the erlang node name, then instance — so two RabbitMQ
// clusters sharing a namespace never pool into one finding key.
func rabbitSeriesClusterID(s promq.Sample) string {
	if id := s.Label("rabbitmq_cluster", "cluster", "node", "instance"); id != "" {
		return id
	}
	return "-"
}

// rabbitAlarmFindings processes the four watermark / dist-partition
// instant queries and seeds the findings map.
func rabbitAlarmFindings(log logr.Logger, c *rabbitCensus,
	alarmSpecs []struct{ q, reason string }, sw probefw.PromSweepResult,
	degraded *bool) map[string]map[string]bool {
	findings := map[string]map[string]bool{} // "ns/pod" -> reasons
	for i, q := range alarmSpecs {
		res := sw.At(i)
		if res.Err != nil {
			log.Info("WARN: rabbitmq prom query failed — signal skipped",
				"query", q.q, "error", res.Err)
			*degraded = true
			continue
		}
		for _, s := range res.Samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
				continue
			}
			podName := s.Pod()
			// Fail-closed: a series without a namespace label cannot
			// be attributed — a bare pod name is ambiguous across
			// namespaces, and guessing would heal the wrong cluster's
			// pod on a name collision.
			ns := s.Namespace()
			if ns == "" {
				continue
			}
			if podName != "" &&
				kube.DownscaledMemberPod(ns, podName, c.downscaled) {
				continue // parked cluster — stale series, not quorum evidence
			}
			key := ns + "/" + podName
			if podName == "" {
				// Cluster-level series (no pod label) still
				// attribute by namespace + cluster discriminator —
				// the bare "cluster/<reason>" key dropped the
				// namespace AND the emission path could never map
				// it back, silently hiding a fleet-wide alarm.
				key = "cluster/" + ns + "/" + rabbitSeriesClusterID(s)
			}
			if findings[key] == nil {
				findings[key] = map[string]bool{}
			}
			findings[key][q.reason] = true
		}
	}
	return findings
}

// rabbitLeaderlessFindings adds the quorum_leaderless signal — a
// quorum-queue Raft health check beyond the alarm queries:
//
// In a healthy multi-node RabbitMQ cluster, leadership is distributed across
// quorum queues, so a healthy follower can hold 0 queue leaders while every
// queue has a leader on another node. Therefore we aggregate rabbitmq_raft_role
// per (namespace, cluster/vhost, queue) across all reporting pods (H38c):
// a queue has lost leadership only when count > 0 and sum == 0 across all
// replicas reporting it.
func rabbitLeaderlessFindings(log logr.Logger, c *rabbitCensus,
	res probefw.PromQueryResult, findings map[string]map[string]bool,
	degraded *bool) {
	if res.Err != nil {
		log.Info("WARN: rabbitmq raft-role query failed — quorum_leaderless signal skipped",
			"error", res.Err)
		*degraded = true
		return
	}
	type queueTally struct {
		count int
		sum   float64
		pods  map[string]bool
	}
	byQueue := map[string]*queueTally{}
	for _, s := range res.Samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		podName := s.Pod()
		// Fail-closed like the alarm loop: no namespace label →
		// unattributable series, never resolved by bare pod name.
		ns := s.Namespace()
		if ns == "" || podName == "" {
			continue
		}
		if kube.DownscaledMemberPod(ns, podName, c.downscaled) {
			continue // parked cluster — stale series, not quorum evidence
		}
		cluster := ""
		if pod := c.resolvePod(ns, podName); pod != nil {
			cluster = rabbitClusterKey(pod)
		}
		if cluster == "" {
			cluster = s.Label("rabbitmq_cluster", "cluster")
		}
		vhost := s.Label("vhost")
		queue := s.Label("queue", "name", "raft_id")
		qKey := ns + "|" + cluster + "|" + vhost + "|" + queue
		t := byQueue[qKey]
		if t == nil {
			t = &queueTally{pods: map[string]bool{}}
			byQueue[qKey] = t
		}
		t.count++
		t.sum += s.Value
		t.pods[ns+"/"+podName] = true
	}
	for _, t := range byQueue {
		if t.count <= 0 || t.sum != 0 {
			continue // queue has a leader somewhere in the cluster — healthy
		}
		for podKey := range t.pods {
			if findings[podKey] == nil {
				findings[podKey] = map[string]bool{}
			}
			findings[podKey]["quorum_leaderless"] = true
		}
	}
}

// rabbitSkewFindings adds the quorum_skew signal — severe Raft-term
// lag: a member whose max rabbitmq_raft_term lags the cluster's
// highest term by >= 2 missed >= 2 elections — its WAL view is far
// behind the cluster's, and its queue replicas cannot vote
// meaningfully.
func rabbitSkewFindings(log logr.Logger, c *rabbitCensus,
	res probefw.PromQueryResult, findings map[string]map[string]bool,
	degraded *bool) {
	if res.Err != nil {
		log.Info("WARN: rabbitmq raft-term query failed — quorum_skew signal skipped",
			"error", res.Err)
		*degraded = true
		return
	}
	// Pool the max term per RabbitmqCLUSTER, not per namespace —
	// two clusters sharing one namespace must not judge each
	// other's terms (same hazard as the Ready-sibling census in
	// rabbitmq_quorum_heals.go, rabbitmq-quorum-heal): the younger
	// cluster's whole membership would lag the older cluster's term
	// and false-flag skew. Pods we cannot group cluster-wise fall
	// back to the namespace bucket (fail-safe, may over-flag) rather
	// than being skipped silently.
	maxTermByCluster := map[string]float64{}
	for _, s := range res.Samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		podName := s.Pod()
		ns := s.Namespace()
		pod := c.resolvePod(ns, podName)
		if ns == "" && pod != nil {
			ns = pod.Namespace
		}
		ck := ns
		if pod != nil {
			if k := rabbitClusterKey(pod); k != "" {
				ck = k
			}
		}
		if s.Value > maxTermByCluster[ck] {
			maxTermByCluster[ck] = s.Value
		}
	}
	for _, s := range res.Samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		podName := s.Pod()
		ns := s.Namespace()
		pod := c.resolvePod(ns, podName)
		if ns == "" && pod != nil {
			ns = pod.Namespace
		}
		if podName == "" || s.Value <= 0 {
			continue
		}
		ck := ns
		if pod != nil {
			if k := rabbitClusterKey(pod); k != "" {
				ck = k
			}
		}
		// Only judge members of clusters with a real term spread.
		if maxTermByCluster[ck]-s.Value < 2 {
			continue
		}
		if kube.DownscaledMemberPod(ns, podName, c.downscaled) {
			continue
		}
		key := ns + "/" + podName
		if findings[key] == nil {
			findings[key] = map[string]bool{}
		}
		findings[key]["quorum_skew"] = true
	}
}
