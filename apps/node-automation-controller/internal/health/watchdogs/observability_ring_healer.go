// observability_ring_healer.go — P2 observability-ring-healer &
// vmagent persistent-queue eviction extensions for
// observability-pipeline-guard:
//
//  1. Loki/Tempo /ring stale peer observer & opt-in forget: queries
//     http://loki.loki.svc:3100/ring and http://tempo.tempo.svc:3200/ring
//     when those Services exist in the cluster, flags UNHEALTHY/LEAVING
//     peers whose Pod is missing >15m on
//     node_automation_observability_ring_stale_peers, and when
//     NODE_AUTOMATION_OBS_RING_HEAL_ENABLED=true sends POST /ring
//     (forget=<id>) behind HealAllowed + dry-run/self-heal enforcement.
//  2. vmagent persistent-queue check & opt-in eviction: queries
//     vm_persistentqueue_bytes_pending > 0 when VictoriaMetrics is the
//     active backend; if sustained >=15m and vmsingle/vmauth is healthy,
//     evicts the wedged vmagent pod via EvictPodV (1h cooldown) when
//     NODE_AUTOMATION_VMAGENT_QUEUE_EVICT_ENABLED=true.
package watchdogs

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	obsRingStaleMinAge        = 15 * time.Minute
	obsRingForgetCooldown     = 15 * time.Minute
	obsRingMaxForgetsPerSweep = 5
	obsVMAgentQueueMinAge     = 15 * time.Minute
	obsVMAgentEvictCooldown   = time.Hour
	obsRingMaxBodyBytes       = 1 << 20
	obsVMAgentPendingPromQL   = `vm_persistentqueue_bytes_pending > 0`
	obsRingEventReasonForget  = "ObservabilityRingPeerForgotten"
	obsVMAgentEventReason     = "VMAgentPersistentQueueEvicted"
)

var errRingNotConfigured = errors.New("observability ring endpoint not configured (HTTP 404)")

type obsRingEndpoint struct {
	component string
	namespace string
	svcName   string
	url       string
}

type ringPeerKey struct {
	component string
	peer      string
	state     string
}

type ringPeerEntry struct {
	ID        string
	State     string
	Address   string
	Timestamp time.Time
}

var defaultObsRingEndpoints = []obsRingEndpoint{
	{component: "loki", namespace: "loki", svcName: "loki", url: "http://loki.loki.svc:3100/ring"},
	{component: "tempo", namespace: "tempo", svcName: "tempo", url: "http://tempo.tempo.svc:3200/ring"},
}

var (
	obsRingStalePeersGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_observability_ring_stale_peers",
		Help: "1 while a Loki/Tempo /ring peer is UNHEALTHY or LEAVING with a missing Pod for >15m.",
	}, []string{"component", "peer", "state"})

	obsRingPeersForgottenTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_observability_ring_peers_forgotten_total",
		Help: "Stale Loki/Tempo /ring peers forgotten via POST /ring.",
	}, []string{"component"})

	obsVMAgentQueueEvictionsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_vmagent_queue_evictions_total",
		Help: "vmagent pods evicted via policy/v1 Eviction due to sustained vm_persistentqueue_bytes_pending while vmsingle/vmauth is healthy.",
	}, []string{"namespace", "workload"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		obsRingStalePeersGauge,
		obsRingPeersForgottenTotal,
		obsVMAgentQueueEvictionsTotal,
	)
}

func (p *observabilityPipelineCheck) reconcileObsRings(
	ctx context.Context, log logr.Logger, rep *probefw.SweepReport, now time.Time) {

	p.ringHeals.PruneExpired(now, obsRingForgetCooldown)
	endpoints := p.ringEndpoints
	if len(endpoints) == 0 {
		svcs, err := p.AllServices(ctx)
		if err != nil {
			log.V(1).Info("observability ring check: list services failed — skipping", "error", err)
			return
		}
		svcExists := make(map[string]bool, len(svcs))
		for i := range svcs {
			svcExists[svcs[i].Namespace+"/"+svcs[i].Name] = true
		}
		for _, ep := range defaultObsRingEndpoints {
			if svcExists[ep.namespace+"/"+ep.svcName] {
				endpoints = append(endpoints, ep)
			}
		}
	}
	if len(endpoints) == 0 {
		p.ringEmitted.Begin()
		p.ringEmitted.Prune(obsRingStalePeersGauge.DeleteLabelValues)
		p.ringPeerSeen.Prune(func(string) bool { return false })
		return
	}

	ctx = heal.WithModuleIfUnset(ctx, CheckNameObservabilityPipelineGuard)
	p.ringEmitted.Begin()
	liveSeen := map[string]bool{}
	failedComponents := map[string]bool{}
	forgotten := 0
	capLogged := false

	for _, ep := range endpoints {
		peers, ferr := p.fetchRingPeers(ctx, ep.url)
		if ferr != nil {
			if errors.Is(ferr, errRingNotConfigured) {
				log.V(1).Info("observability ring endpoint not configured (HTTP 404) — skipping",
					"component", ep.component, "url", ep.url)
				continue
			}
			failedComponents[ep.component] = true
			log.Info("WARN: observability ring fetch failed", "component", ep.component, "url", ep.url, "error", ferr)
			continue
		}
		nsPods, perr := p.PodsIn(ctx, ep.namespace)
		if perr != nil {
			failedComponents[ep.component] = true
			log.V(1).Info("observability ring check: list pods failed — carrying", "namespace", ep.namespace, "error", perr)
			continue
		}
		for _, peer := range peers {
			st := strings.ToUpper(strings.TrimSpace(peer.State))
			if st != "UNHEALTHY" && st != "LEAVING" {
				continue
			}
			if ringPeerHasPod(nsPods, peer) {
				continue
			}
			seenKey := ep.component + "/" + peer.ID
			liveSeen[seenKey] = true
			stale := false
			if !peer.Timestamp.IsZero() {
				stale = now.Sub(peer.Timestamp) > obsRingStaleMinAge
			} else {
				stale = probefw.Persisted(&p.ringPeerSeen, seenKey, now, obsRingStaleMinAge, log)
			}
			if !stale {
				continue
			}

			mk := ringPeerKey{component: ep.component, peer: peer.ID, state: st}
			p.ringEmitted.Set(obsRingStalePeersGauge, 1, mk, ep.component, peer.ID, st)
			rep.Find(fmt.Sprintf("%s_ring_stale(%s:%s)", ep.component, peer.ID, st))

			if !p.ringHealEnabled {
				continue
			}
			if forgotten >= obsRingMaxForgetsPerSweep {
				if !capLogged {
					capLogged = true
					log.V(1).Info("observability ring forget cap reached for sweep", "cap", obsRingMaxForgetsPerSweep)
				}
				continue
			}
			healKey := probefw.SelfHealKey(CheckNameObservabilityPipelineGuard, "ring-forget/"+seenKey)
			proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Heals: &p.ringHeals, Key: healKey, Cooldown: obsRingForgetCooldown, Now: now})
			if unverifiable {
				p.IncError(ctx)
				continue
			}
			if !proceed {
				continue
			}
			targetKey := "ring/" + seenKey
			if allowed, reason := p.TryAcquireTarget(ctx, CheckNameObservabilityPipelineGuard, targetKey, now); !allowed {
				p.RefundGrant(ctx, now)
				log.Info("DEFER: observability ring forget target circuit open",
					"component", ep.component, "peer", peer.ID, "reason", reason)
				continue
			}
			var targetObj metav1.Object
			if svc, serr := p.Service(ctx, ep.namespace, ep.svcName); serr == nil && svc != nil {
				targetObj = svc
			}
			if heal.ResolvePolicy(ctx, p.Policy).CheckDryRunAt(ctx, p.CS, targetObj, "forget-ring-peer", now) {
				p.RefundTarget(ctx, CheckNameObservabilityPipelineGuard, targetKey, now)
				p.RefundGrant(ctx, now)
				continue
			}
			if perr := p.forgetRingPeer(ctx, ep.url, peer.ID); perr != nil {
				if errors.Is(perr, errRingNotConfigured) {
					p.RefundTarget(ctx, CheckNameObservabilityPipelineGuard, targetKey, now)
					p.RefundGrant(ctx, now)
					continue
				}
				p.IncError(ctx)
				log.Error(perr, "forget stale observability ring peer failed",
					"component", ep.component, "peer", peer.ID)
				continue
			}
			forgotten++
			p.ringHeals.Stamp(healKey, now)
			obsRingPeersForgottenTotal.WithLabelValues(ep.component).Inc()
			_ = k8sevents.EmitWarningEvent(ctx, p.CS, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("obs-ring-forget."+ep.component+"."+peer.ID, seenKey, now),
				Namespace: ep.namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Service",
					Namespace:  ep.namespace,
					Name:       ep.svcName,
				},
				Reason:            obsRingEventReasonForget,
				Note:              fmt.Sprintf("Forgot stale %s /ring peer %s (state=%s, pod missing >15m)", ep.component, peer.ID, st),
				ReportingInstance: p.Name,
				Now:               now,
			})
			log.Info("ACTION: forgot stale observability ring peer",
				"component", ep.component, "peer", peer.ID, "state", st)
		}
	}

	if len(failedComponents) > 0 {
		for mk, lv := range p.ringEmitted.Last() {
			if failedComponents[mk.component] {
				p.ringEmitted.Set(obsRingStalePeersGauge, 1, mk, lv...)
				rep.Find(fmt.Sprintf("%s_ring_stale(%s:%s)", mk.component, mk.peer, mk.state))
			}
		}
	}
	p.ringPeerSeen.Prune(func(k string) bool {
		if liveSeen[k] {
			return true
		}
		comp, _, _ := strings.Cut(k, "/")
		return failedComponents[comp]
	})
	for mk := range p.ringEmitted.Last() {
		seenKey := mk.component + "/" + mk.peer
		if !liveSeen[seenKey] && !failedComponents[mk.component] {
			p.RecordTargetHealthy(ctx, CheckNameObservabilityPipelineGuard, "ring/"+seenKey)
		}
	}
	p.ringEmitted.Prune(obsRingStalePeersGauge.DeleteLabelValues)
}

func (p *observabilityPipelineCheck) ringHTTPClient(ringURL string) (*http.Client, error) {
	base, err := url.Parse(ringURL)
	if err != nil {
		return nil, err
	}
	timeout := p.checkTimeoutOrDefault()
	if p.HTTPClient != nil {
		return httpx.EnsureSameOriginClient(p.HTTPClient, base, timeout, 4), nil
	}
	p.ringHTTPMu.Lock()
	if p.ringFallbackClient == nil {
		p.ringFallbackClient = httpx.NewSameOriginClient(base, timeout, 4)
	}
	baseClient := p.ringFallbackClient
	p.ringHTTPMu.Unlock()
	cloned := *baseClient
	cloned.Timeout = timeout
	cloned.CheckRedirect = httpx.SameOriginRedirectPolicy(base)
	return &cloned, nil
}

func (p *observabilityPipelineCheck) fetchRingPeers(ctx context.Context, ringURL string) ([]ringPeerEntry, error) {
	hc, err := p.ringHTTPClient(ringURL)
	if err != nil {
		return nil, err
	}
	tctx, cancel := context.WithTimeout(ctx, p.checkTimeoutOrDefault())
	defer cancel()
	req, err := http.NewRequestWithContext(tctx, http.MethodGet, ringURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, text/html")
	resp, err := hc.Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		return nil, err
	}
	defer httpx.DrainAndClose(resp.Body, 4096)
	if resp.StatusCode == http.StatusNotFound {
		return nil, errRingNotConfigured
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("GET %s returned HTTP %d", ringURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, obsRingMaxBodyBytes))
	if err != nil {
		return nil, err
	}
	return parseRingPeers(body)
}

func (p *observabilityPipelineCheck) forgetRingPeer(ctx context.Context, ringURL, peerID string) error {
	hc, err := p.ringHTTPClient(ringURL)
	if err != nil {
		return err
	}
	tctx, cancel := context.WithTimeout(ctx, p.checkTimeoutOrDefault())
	defer cancel()
	form := url.Values{"forget": {peerID}}.Encode()
	req, err := http.NewRequestWithContext(tctx, http.MethodPost, ringURL, strings.NewReader(form))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		return err
	}
	defer httpx.DrainAndClose(resp.Body, 4096)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("POST %s forget=%s returned HTTP %d", ringURL, peerID, resp.StatusCode)
	}
	return nil
}

func (p *observabilityPipelineCheck) checkTimeoutOrDefault() time.Duration {
	if p.Cfg.Timeouts.Check > 0 {
		return p.Cfg.Timeouts.Check
	}
	return 10 * time.Second
}

var (
	ringTRPattern   = regexp.MustCompile(`(?is)<tr\b[^>]*>(.*?)</tr>`)
	ringTDPattern   = regexp.MustCompile(`(?is)<t[dh]\b[^>]*>(.*?)</t[dh]>`)
	ringHTMLStripRe = regexp.MustCompile(`<[^>]+>`)
)

func parseRingPeers(body []byte) ([]ringPeerEntry, error) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "{") {
		var payload struct {
			Shards []struct {
				ID        string `json:"id"`
				State     string `json:"state"`
				Address   string `json:"address"`
				Timestamp string `json:"timestamp"`
			} `json:"shards"`
		}
		if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
			return nil, fmt.Errorf("parse ring json: %w", err)
		}
		out := make([]ringPeerEntry, 0, len(payload.Shards))
		for _, s := range payload.Shards {
			if s.ID == "" {
				continue
			}
			out = append(out, ringPeerEntry{
				ID:        s.ID,
				State:     s.State,
				Address:   s.Address,
				Timestamp: parseRingTimestamp(s.Timestamp),
			})
		}
		return out, nil
	}

	// dskit HTML table parser: columns [ID, State, Timestamp, Zone, Tokens, Ownership, Address, ...]
	var out []ringPeerEntry
	for _, trMatch := range ringTRPattern.FindAllStringSubmatch(trimmed, -1) {
		cells := ringTDPattern.FindAllStringSubmatch(trMatch[1], -1)
		if len(cells) < 3 {
			continue
		}
		clean := func(i int) string {
			if i >= len(cells) {
				return ""
			}
			return strings.TrimSpace(ringHTMLStripRe.ReplaceAllString(cells[i][1], ""))
		}
		id := clean(0)
		state := clean(1)
		if id == "" || strings.EqualFold(id, "ID") || strings.EqualFold(state, "State") {
			continue
		}
		addr := clean(6)
		if addr == "" {
			addr = clean(3)
		}
		out = append(out, ringPeerEntry{
			ID:        id,
			State:     state,
			Timestamp: parseRingTimestamp(clean(2)),
			Address:   addr,
		})
	}
	return out, nil
}

func parseRingTimestamp(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05 -0700 MST",
		"2006-01-02 15:04:05 +0000 UTC",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func ringPeerHasPod(nsPods []*corev1.Pod, peer ringPeerEntry) bool {
	peerIP := peer.Address
	if host, _, err := net.SplitHostPort(peer.Address); err == nil {
		peerIP = host
	}
	for _, pod := range nsPods {
		if pod.DeletionTimestamp != nil ||
			pod.Status.Phase == corev1.PodSucceeded ||
			pod.Status.Phase == corev1.PodFailed {
			continue
		}
		if pod.Name == peer.ID {
			return true
		}
		if peerIP != "" && pod.Status.PodIP != "" && pod.Status.PodIP == peerIP {
			return true
		}
	}
	return false
}

func (p *observabilityPipelineCheck) reconcileVMAgentQueue(
	ctx context.Context, log logr.Logger, rep *probefw.SweepReport, now time.Time, res probefw.PromQueryResult) {

	p.vmQueueHeals.PruneExpired(now, obsVMAgentEvictCooldown)
	if res.Err != nil {
		log.V(1).Info("vmagent persistentqueue PromQL query failed — skipping", "error", res.Err)
		return
	}
	samples := res.Samples
	if len(samples) == 0 {
		p.vmQueueSeen.Prune(func(string) bool { return false })
		return
	}

	pods, err := p.AllPods(ctx)
	if err != nil {
		log.V(1).Info("vmagent persistentqueue: pod census failed — skipping", "error", err)
		return
	}
	if !vmBackendHealthy(pods) {
		log.Info("skip vmagent persistentqueue heal: vmsingle/vmauth not healthy")
		return
	}

	liveSeen := map[string]bool{}
	for _, s := range samples {
		if s.Value <= 0 {
			continue
		}
		ns := s.Namespace()
		if ns == "" {
			ns = obsVMEventNS
		}
		podName := s.Pod()
		pod := findVMAgentPod(pods, ns, podName)
		if pod == nil {
			continue
		}
		key := pod.Namespace + "/" + pod.Name
		liveSeen[key] = true
		if !probefw.Persisted(&p.vmQueueSeen, key, now, obsVMAgentQueueMinAge, log) {
			continue
		}
		rep.Find(fmt.Sprintf("vmagent_persistentqueue_pending(%s:%.0fB)", key, s.Value))
		if !p.vmQueueEvictEnabled {
			continue
		}
		ctrlKey := kube.PodControllerKey(pod)
		if ctrl := metav1.GetControllerOf(pod); ctrl != nil && ctrl.Kind == "DaemonSet" && pod.Spec.NodeName != "" {
			ctrlKey += "/" + pod.Spec.NodeName
		}
		healKey := probefw.SelfHealKey(CheckNameObservabilityPipelineGuard, "vmagent-queue/"+ctrlKey)
		outcome := p.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
			Check:             CheckNameObservabilityPipelineGuard,
			HealKey:           healKey,
			TargetKey:         ctrlKey,
			Pod:               pod,
			Heals:             &p.vmQueueHeals,
			Cooldown:          obsVMAgentEvictCooldown,
			Now:               now,
			Scope:             probefw.ScopeForPodOwner(pod),
			AllowUnowned:      false,
			SkipDefaultMetric: true,
		})
		if outcome == probefw.EvictApplied {
			obsVMAgentQueueEvictionsTotal.WithLabelValues(pod.Namespace, vmAgentWorkloadName(pod)).Inc()
			_ = k8sevents.EmitWarningEvent(ctx, p.CS, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("vmagent-queue-evict."+pod.Name, key, now),
				Namespace: pod.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  pod.Namespace,
					Name:       pod.Name,
					UID:        pod.UID,
				},
				Reason:            obsVMAgentEventReason,
				Note:              fmt.Sprintf("Evicted vmagent pod %s due to sustained vm_persistentqueue_bytes_pending (%.0f bytes) while vmsingle/vmauth is healthy", key, s.Value),
				ReportingInstance: p.Name,
				Now:               now,
			})
			log.Info("ACTION: evicted wedged vmagent pod with pending persistentqueue",
				"pod", key, "bytesPending", s.Value)
		}
	}
	p.vmQueueSeen.Prune(func(k string) bool { return liveSeen[k] })
}

func vmBackendHealthy(pods []corev1.Pod) bool {
	for i := range pods {
		pod := &pods[i]
		if pod.Namespace != obsVMEventNS || pod.DeletionTimestamp != nil ||
			pod.Status.Phase != corev1.PodRunning || !kube.PodReadyCond(pod) {
			continue
		}
		appName := pod.Labels["app.kubernetes.io/name"]
		if appName == "vmsingle" || appName == "vmauth" ||
			strings.HasPrefix(pod.Name, "vmsingle-") ||
			strings.HasPrefix(pod.Name, "vmauth-") {
			return true
		}
	}
	return false
}

func findVMAgentPod(pods []corev1.Pod, ns, podName string) *corev1.Pod {
	for i := range pods {
		pod := &pods[i]
		if pod.Namespace != ns || pod.DeletionTimestamp != nil ||
			pod.Status.Phase != corev1.PodRunning {
			continue
		}
		if podName != "" && pod.Name == podName {
			return pod
		}
		if podName == "" && (pod.Labels["app.kubernetes.io/name"] == "vmagent" ||
			strings.HasPrefix(pod.Name, "vmagent-")) {
			return pod
		}
	}
	return nil
}

func vmAgentWorkloadName(pod *corev1.Pod) string {
	if ref := metav1.GetControllerOf(pod); ref != nil && ref.Name != "" {
		if ref.Kind == "ReplicaSet" {
			if i := strings.LastIndex(ref.Name, "-"); i > 0 {
				return ref.Name[:i]
			}
		}
		return ref.Name
	}
	if app := pod.Labels["app.kubernetes.io/name"]; app != "" {
		return app
	}
	return "vmagent"
}
