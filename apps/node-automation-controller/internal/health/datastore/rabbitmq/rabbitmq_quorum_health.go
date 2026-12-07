// rabbitmq_quorum_health.go — the rabbitmq-quorum-health check
// (rabbitmq-quorum-health): RabbitMQ alarms / Mnesia partition signals from
// Prometheus plus the stuck-unready pod heal while >=2 siblings
// stay Ready.
package rabbitmq

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// rabbitMQQuorumHealthCheck is the RabbitMQ quorum-health watchdog.
type rabbitMQQuorumHealthCheck struct {
	*probefw.Deps

	// seen tracks each Prometheus-flagged pod's first-seen sweep —
	// the >=10m persistence window for the alarm/partition heal;
	// pruned when the signal clears so a later flap re-arms.
	seen state.FirstSeenLedger
	// emitted is the emitted-gauge ledger — a tuple that stops
	// being reported gets DeleteLabelValues'd rather than leaking a
	// stale 1.
	emitted state.GaugeLedger[string]
}

// newRabbitMQQuorumHealthCheck builds the rabbitmq-quorum-health check — its state
// is the seen/emitted ledgers (zero value usable); heal cooldowns
// ride the shared Deps.Heals set via deletePodHeal.
func NewRabbitMQQuorumHealthCheck(d *probefw.Deps) probefw.Check {
	return &rabbitMQQuorumHealthCheck{Deps: d}
}

const (
	CheckNameRabbitMQQuorum = "rabbitmq-quorum-health"

	// rabbitmq-quorum-health — rabbitmq-quorum-health knobs.
	rabbitUnreadyMinAge  = 10 * time.Minute
	rabbitQuorumHealCool = 30 * time.Minute
)

var (
	// rabbitmq-quorum-health — RabbitMQ quorum/partition signal.
	rabbitMQQuorumUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_rabbitmq_quorum_unhealthy",
		Help: "1 while the RabbitMQ pod/cluster reports an alarm, partition, stuck-unready, quorum-leaderless or term-skew signature — rabbitmq-quorum-health/quorum-raft-health.",
	}, []string{"namespace", "pod", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		rabbitMQQuorumUnhealthyGauge)
}

// isRabbitMQPod reports whether the pod belongs to a RabbitMQ
// cluster — the operator stamps app.kubernetes.io/part-of=rabbitmq
// (stable across per-cluster renames) and
// app.kubernetes.io/component=rabbitmq.
func isRabbitMQPod(pod *corev1.Pod) bool {
	return pod.Labels["app.kubernetes.io/part-of"] == "rabbitmq" ||
		pod.Labels["app.kubernetes.io/component"] == "rabbitmq"
}

// rabbitClusterKey is the per-RabbitmqCluster census key —
// "<ns>/<app.kubernetes.io/name>", the label the cluster operator
// stamps with the owning CR's name. "" when the label is absent:
// those pods fall back to controller-owner grouping (ReadyByOwner)
// so two clusters sharing a namespace still never pool their Ready
// members (rabbitmq-quorum-heal).
func rabbitClusterKey(pod *corev1.Pod) string {
	if name := pod.Labels["app.kubernetes.io/name"]; name != "" {
		return pod.Namespace + "/" + name
	}
	return ""
}

// rabbitHealableReasons is the whitelist of findings that justify a
// member-pod delete — each clears on a fresh start. NOT
// disk_watermark_alarm (rabbitmq-quorum-heal): a pod delete cannot free the
// PVC, and the restart replays the quorum-queue WAL onto a
// still-full disk; a future unknown reason defaults to alert-only
// too. quorum-raft-health's quorum_leaderless / quorum_skew land in that same
// alert-only bucket on purpose: a leaderless quorum queue's
// membership is already degraded, and deleting a term-skewed member
// can drop the queue under its own Raft quorum (the operator, not a
// pod bounce, re-forms queue leadership).
var rabbitHealableReasons = map[string]bool{
	"mnesia_partition":       true,
	"stuck_unready":          true,
	"fd_limit_alarm":         true,
	"memory_watermark_alarm": true,
}

// rabbitHealableFindings reports whether the pod's finding set
// holds at least one delete-worthy reason.
func rabbitHealableFindings(reasons map[string]bool) bool {
	for r := range reasons {
		if rabbitHealableReasons[r] {
			return true
		}
	}
	return false
}

// rabbitReadySiblings counts the Ready members of pod's OWN
// RabbitmqCluster excluding the pod itself. The self-discount is
// the gray-failure guard: a member under a Prometheus alarm keeps
// reporting Ready, and counting it would let a 3-node cluster at
// 2/3 Ready approve a delete that drops it to 1/3 — Raft quorum
// loss (rabbitmq-quorum-heal). An unowned pod ALWAYS reads 0 — even
// when carrying app.kubernetes.io/name — so bare/unowned pods
// never pass quorum gates.
func rabbitReadySiblings(readyBySTS map[string]int, pod *corev1.Pod) int {
	ref := metav1.GetControllerOf(pod)
	if ref == nil || ref.Kind != "StatefulSet" {
		return 0
	}
	ready := readyBySTS[pod.Namespace+"/"+ref.Name]
	// The target may itself still report Ready under an alarm —
	// discount self so the guard requires GENUINELY other members.
	if ready > 0 && probefw.PodRunningReady(pod) {
		ready--
	}
	return ready
}

// checkRabbitMQQuorumHealth watches RabbitMQ quorum/partition
// health two ways: Prometheus alarms (fd-limit / memory / disk
// watermarks, erlang dist node_state != connected) and the
// stuck-unready pod signature — a rabbitmq pod unready >=10m while
// >=2 siblings stay Ready gets deleted (30m cooldown) so the
// cluster re-forms quorum around it. The sweep is collect
// (rabbitmq_quorum_collect.go) → heal (rabbitmq_quorum_heals.go) →
// report; Run below is only the orchestration.
func (p *rabbitMQQuorumHealthCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()

	census, err := collectRabbitCensus(ctx, p.Deps, log)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list pods: %w", err)}
	}
	findings, promDegraded := rabbitPromFindings(ctx, p.Deps, log, census)

	hp := newRabbitHealPass(p, log, now, census, findings)
	hp.scanUnready(ctx)
	hp.healPromFindings(ctx)
	if !promDegraded {
		// A degraded Prometheus sweep cannot prove a signal went
		// quiet — clearing first-seen stamps now would read the
		// outage as recovery and re-arm healed wedges.
		hp.clearQuiet(ctx)
	} else {
		// Even while Prometheus is degraded, prune first-seen stamps
		// for pods that are no longer in the live census.
		p.seen.Prune(func(k string) bool {
			podKey := strings.TrimPrefix(k, "prom/")
			_, ok := census.byName[podKey]
			return ok
		})
	}

	var rep probefw.SweepReport
	for key, reasons := range findings {
		rs := make([]string, 0, len(reasons))
		for r := range reasons {
			rs = append(rs, r)
		}
		slices.Sort(rs)
		joined := strings.Join(rs, "+")
		if strings.HasPrefix(key, "cluster/") {
			// Cluster-level series carry no pod — the key is
			// "cluster/<ns>/<cluster-id>"; the cluster id fills
			// the pod slot so two clusters in one namespace keep
			// distinct series (and the alert still names its
			// subject).
			parts := strings.SplitN(key, "/", 3)
			if len(parts) == 3 {
				rep.Flag(rabbitMQQuorumUnhealthyGauge, key+"/"+joined,
					[]string{parts[1], parts[2], joined})
				rep.Find(key + "(" + joined + ")")
			}
		} else if pod, ok := census.byName[key]; ok {
			ns := strings.SplitN(key, "/", 2)[0]
			rep.Flag(rabbitMQQuorumUnhealthyGauge, key+"/"+joined,
				[]string{ns, pod.Name, joined})
			rep.Find(key + "(" + joined + ")")
		}
	}
	if promDegraded {
		// Any failed PromQL family leaves findings incomplete —
		// reconciling against them would read the gap as recovery
		// and wipe gauges still backed by the failed query. Carry
		// every held series; fresh flags above win on key overlap.
		// A carried series is still a live finding — Find
		// accompanies every Carry or the check reports Pass while
		// the gauge stays 1. And a pod re-flagged THIS sweep under
		// a different reason-set must not keep its stale series:
		// the emitted key is findingsKey+"/"+reasons, so keys
		// sharing the pod's prefix are skipped wholesale.
		fresh := make(map[string]bool, len(findings))
		for k := range findings {
			fresh[k] = true
		}
		liveNS := make(map[string]bool)
		for _, pod := range census.members {
			liveNS[pod.Namespace] = true
		}
		for k, lv := range p.emitted.Last() {
			i := strings.LastIndex(k, "/")
			if i <= 0 {
				continue
			}
			subjectKey := k[:i]
			reasonStr := k[i+1:]
			// K8s-sourced stuck_unready is re-evaluated every sweep and
			// must never latch under Prometheus degradation.
			if reasonStr == "stuck_unready" || fresh[subjectKey] {
				continue
			}
			if strings.HasPrefix(subjectKey, "cluster/") {
				parts := strings.SplitN(subjectKey, "/", 3)
				if len(parts) != 3 || !liveNS[parts[1]] {
					continue
				}
			} else if _, ok := census.byName[subjectKey]; !ok {
				continue
			}
			rep.Carry(k, lv)
			rep.Find(k)
		}
	}
	return rep.Result(&p.emitted, rabbitMQQuorumUnhealthyGauge.DeleteLabelValues,
		"rabbitmq quorum/partition signals: ", ", ")
}
