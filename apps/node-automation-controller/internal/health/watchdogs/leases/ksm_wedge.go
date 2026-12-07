// ksm_wedge.go — the kube-state-metrics wedge half of the
// controller-lease-guard check: detection shape c) documented in
// controller_lease_guard.go — a KSM pod whose log tail (or its
// kube_state_metrics_*_total error counters) shows a continuous
// reflector watch/list failure or a stuck 401 Unauthorized /
// expired SA token — the pod stays Ready while every kube_* metric
// it serves silently goes stale. The signature table, the 10m
// persistence window and the pod-bounce healer live here; the
// check type, the (a)/(b) lease-side duties and the shared
// controllerLeaseUnhealthyGauge live in controller_lease_guard.go.
package leases

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// A KSM reflector/401 signature must persist 10m before the pod
	// counts as wedged — a single retry burst is self-healing.
	ksmWedgeMinAge     = 10 * time.Minute
	ksmPodHealCooldown = 30 * time.Minute
	// The metrics half of the wedge OR holds to the same
	// sustained-failure bar: ANY increase >0 fires on one routine
	// reflector retry per 10m window and bounces the pod every
	// cooldown — a wedged stream instead climbs past this floor
	// within the window.
	ksmReflectorErrorMinIncrease = 5
	// Log-tail bounds reuse the shared probefw tail defaults (200
	// lines / 256 KiB / 8s) — same shape as every pod-log probe.
	ksmLogTailLines = probefw.DefaultTailLines
	ksmLogMaxBytes  = probefw.LogMaxBytes
	ksmLogTimeout   = probefw.LogTimeout

	// node_automation_controller_lease_unhealthy reason labels.
	leaseReasonKSMUnauthorized    = "ksm_unauthorized"
	leaseReasonKSMReflectorErrors = "ksm_reflector_errors"
)

// ksmWedgeSignatures map a lower-cased log marker to the reason it
// reports — ordered most-specific first so a reflector line whose
// cause is a 401 still classifies as the auth wedge. "the server has
// asked for the client to provide credentials" is client-go's
// canonical expired-SA-token 401. The 401 spellings are matched as
// full phrases ("401 unauthorized" / "status code 401") — a bare
// "401" substring would false-positive on any log line that merely
// carries the number (a metric value, a line number, a byte count).
// Bare "unauthorized" is likewise not a marker: matching is
// return-first substring, so the generic word sat ahead of the full
// phrases, left them dead, and misfiled every line merely carrying
// the word — an RBAC "unauthorized"/forbidden list error bounced the
// pod as an auth wedge with the wrong cause. Only the full-phrase
// 401/token spells classify auth; a bare "Unauthorized" tail now
// reads as the generic reflector reason (or clean with no marker).
var ksmWedgeSignatures = []struct {
	marker string
	reason string
}{
	{"401 unauthorized", leaseReasonKSMUnauthorized},
	{"status code 401", leaseReasonKSMUnauthorized},
	{"provide credentials", leaseReasonKSMUnauthorized},
	{"token expired", leaseReasonKSMUnauthorized},
	{"failed to list", leaseReasonKSMReflectorErrors},
	{"failed to watch", leaseReasonKSMReflectorErrors},
	{"unable to sync caches", leaseReasonKSMReflectorErrors},
}

// ---------------------------------------------------------------------------
// kube-state-metrics wedge healer
// ---------------------------------------------------------------------------

// checkKSMWedged scans Running kube-state-metrics pods for the
// reflector/token wedge, recording this sweep's tuples and finding
// strings on rep. A signature that persists past ksmWedgeMinAge
// reports the pod on the gauge AND bounces it — the restart
// re-mounts a fresh SA token and re-opens the watch streams a
// wedged client cannot recover.
func (p *controllerLeaseGuardCheck) checkKSMWedged(ctx context.Context,
	log logr.Logger, now time.Time, rep *probefw.SweepReport, lastEmitted map[string][]string) error {

	pods, err := p.AllPods(ctx)
	if err != nil {
		// Never evaluated — carry the held ksm tuples forward so the
		// sweep-end reconcile keeps their series (the scan failed;
		// nothing was proven resolved).
		for k, lv := range lastEmitted {
			if len(lv) == 3 && strings.HasPrefix(lv[2], "ksm_") {
				rep.Carry(k, lv)
			}
		}
		return fmt.Errorf("list pods (kube-state-metrics wedge scan): %w", err)
	}
	wedgeLive := map[string]bool{}
	scanLive := map[string]bool{}
	// Memoize the single cluster-wide by-(pod) Prometheus error query across
	// every KSM pod in this sweep that passes/misses its log tail check.
	var promErrsByPod map[string]float64
	var promErrsErr error
	var promErrsLoaded bool
	getPromErrs := func(ctx context.Context) (map[string]float64, error) {
		if !promErrsLoaded {
			promErrsByPod, promErrsErr = p.ksmReflectorErrorIncreasesByPod(ctx)
			promErrsLoaded = true
		}
		return promErrsByPod, promErrsErr
	}
	for i := range pods {
		pod := &pods[i]
		if !isKSMPod(pod) || pod.DeletionTimestamp != nil ||
			pod.Status.Phase != corev1.PodRunning {
			continue
		}
		key := pod.Namespace + "/" + pod.Name
		scanLive[key] = true
		// stampPatch delivers this pod's first-seen merge patch —
		// the durable half of the wedge window below: the window
		// gates a pod bounce, so the stamp lives on the pod itself
		// (and dies with it) for a restarted operator to resume
		// rather than re-arming a signature that already held.
		stampPatch := func(ctx context.Context, data []byte) error {
			ctx = heal.WithModuleIfUnset(ctx, CheckNameControllerLeaseGuard)
			executed, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     p.CS,
				Obj:    pod,
				Action: "stamp-ksm-wedge",
				Now:    now,
				Policy: p.Policy,
			}, func(pctx context.Context) error {
				_, perr := p.CS.CoreV1().Pods(pod.Namespace).Patch(pctx,
					pod.Name, types.MergePatchType, data,
					metav1.PatchOptions{})
				return perr
			})
			if err == nil && executed {
				kube.RecordAnnoPatch(ctx, pod, data)
			}
			return err
		}
		reason, err := p.ksmWedgeReasonWithProm(ctx, pod, getPromErrs)
		if err != nil {
			// Inconclusive, not clean — a broken log/metrics read
			// must not read as "no wedge": keep the first-seen
			// tracking and any held series for this pod.
			log.Info("WARN: ksm wedge signature inconclusive",
				"pod", key, "error", err)
			wedgeLive[key] = true
			for k, lv := range lastEmitted {
				if strings.HasPrefix(k, key+"/") {
					rep.Carry(k, lv)
					// A held series with no finding reads Pass
					// while the gauge still shows 1 — re-assert the
					// warning in the same "ns/name(reason)" shape
					// the live emit uses.
					rep.Find(key + "(" + strings.TrimPrefix(k, key+"/") + ")")
				}
			}
			continue
		}
		if reason == "" {
			// Resolved — the pod evaluated healthy, so the stamp
			// must leave BOTH clocks (a lingering annotation would
			// fast-trip the next wedge's window). A failed clear is
			// Warn'd inside and tolerated: the ledger Forget already
			// landed, only the durable half can linger a sweep.
			_ = heal.ClearPersistedFirstSeen(ctx, log, &p.wedgeSeen,
				pod, kube.AnnoFirstSeenKSMWedge, key, stampPatch)
			continue
		}
		wedgeLive[key] = true
		// The window gates the pod-delete remediation below — the
		// annotation-backed variant, so an operator restart resumes
		// the count instead of sitting a proven wedge out a second
		// full window (the inconclusive path above deliberately
		// does NOT clear: it keeps tracking + carried series).
		if !heal.FirstSeenPersisted(ctx, log, &p.wedgeSeen, pod,
			kube.AnnoFirstSeenKSMWedge, key, ksmWedgeMinAge, now,
			stampPatch) {
			continue
		}
		p.emitUnhealthy(rep, pod.Namespace, pod.Name, reason)
		rep.Find(key + "(" + reason + ")")
		// Only a pod with a controller owner is bouncable — the
		// owner recreates it (fresh SA token mount). A lone,
		// controller-less pod would be deleted PERMANENTLY, killing
		// kube-state-metrics outright, so the heal skips it and the
		// gauge alone carries the alert.
		if metav1.GetControllerOf(pod) == nil {
			log.Info("SKIP: wedged ksm pod has no controller owner — bounce would not be recreated",
				"pod", key)
			continue
		}
		// The heal cooldown keys on the pod's controller (the
		// ReplicaSet/StatefulSet key survives pod replacement —
		// kube.PodControllerKey), so the replacement pod the bounce
		// spawns cannot re-arm a fresh heal window under a new name.
		p.DeletePodHeal(ctx, log, probefw.PodHealOpts{Check: CheckNameControllerLeaseGuard, TargetKey: kube.PodControllerKey(pod), Pod: pod, Cooldown: ksmPodHealCooldown, Now: now})
	}
	p.wedgeSeen.Prune(func(k string) bool { return wedgeLive[k] })
	// The scan clock only tracks pods the log channel could still
	// see — entries for pods that left the candidate set (deleted,
	// stopped, or lost the ksm label) are dropped so a pod
	// re-entering later bootstraps against its own last read.
	for k := range p.logScanAt {
		if !scanLive[k] {
			delete(p.logScanAt, k)
		}
	}
	return nil
}

// isKSMPod matches kube-state-metrics pods by the
// app.kubernetes.io/name label the kube-prometheus-stack chart
// ships, falling back to the deployment name prefix for installs
// without the label.
func isKSMPod(pod *corev1.Pod) bool {
	return pod.Labels["app.kubernetes.io/name"] == "kube-state-metrics" ||
		strings.HasPrefix(pod.Name, "kube-state-metrics-")
}

// ksmWedgeReason resolves this sweep's wedge signature for one
// kube-state-metrics pod. The log tail is the primary signal — the
// injected seam in tests, the bounded GetLogs tail in production;
// when the tail reads clean — OR fails outright (a hung kubelet
// :10250 on the pod's node turns every log read into a timeout) —
// the Prometheus counter increase is the "or metrics" half of the
// detection (a spamming reflector can rotate the 401 storm out of
// the last tail lines between sweeps). "" is clean; an error means
// BOTH channels failed — inconclusive.
func (p *controllerLeaseGuardCheck) ksmWedgeReason(ctx context.Context,
	pod *corev1.Pod) (string, error) {
	return p.ksmWedgeReasonWithProm(ctx, pod, p.ksmReflectorErrorIncreasesByPod)
}

func (p *controllerLeaseGuardCheck) ksmWedgeReasonWithProm(ctx context.Context,
	pod *corev1.Pod,
	getPromErrs func(context.Context) (map[string]float64, error)) (string, error) {

	probe := p.ksmLogProbe
	if probe == nil {
		probe = func(ctx context.Context, pod *corev1.Pod) (string, time.Time, time.Time, error) {
			return ksmLogTailWedge(ctx, p.CS, pod)
		}
	}
	var logErr error
	reason, newest, streamNewest, logErr := probe(ctx, pod)
	if logErr == nil {
		// The scan boundary advances on every successful read — a
		// failed fetch must not push it forward. It advances in the
		// KUBELET's clock domain: streamNewest is the newest stamp
		// on any line read; p.Now() (controller clock) is only the
		// fallback for a stream with no parseable timestamp at
		// all. Freshness: the signature needs a line newer than
		// this pod's previous scan; a stale-only tail reads as "no
		// fresh log evidence" and falls through to the metrics
		// channel below.
		key := pod.Namespace + "/" + pod.Name
		prevScan, scanned := probefw.AdvanceLogScanAt(&p.logScanAt, key, streamNewest, p.Now())
		if reason != "" && !probefw.LogLineFresh(scanned, newest, prevScan) {
			reason = ""
		}
	}
	if reason != "" {
		return reason, nil
	}
	byPod, err := getPromErrs(ctx)
	if err != nil {
		if logErr != nil {
			return "", fmt.Errorf("log tail: %w (prometheus: %w)", logErr, err)
		}
		return "", fmt.Errorf("prometheus: %w", err)
	}
	if byPod[pod.Name] >= ksmReflectorErrorMinIncrease {
		return leaseReasonKSMReflectorErrors, nil
	}
	if logErr != nil {
		return "", fmt.Errorf("log tail: %w", logErr)
	}
	return "", nil
}

// ksmLogTailWedge is the production log-tail probe: the pod's last
// ksmLogTailLines lines (bounded by ksmLogMaxBytes / ksmLogTimeout)
// scanned for the wedge signatures — the reason of the first hit,
// the newest matching line's kubelet timestamp, "" when clean. A
// fetch failure is inconclusive, not healthy.
func ksmLogTailWedge(ctx context.Context, cs kubernetes.Interface,
	pod *corev1.Pod) (string, time.Time, time.Time, error) {

	reason := ""
	bestIdx := len(ksmWedgeSignatures)
	matched, newest, streamNewest, err := kube.ReadPodLogTailTimed(ctx, cs, pod, kube.PodLogOpts{
		TailLines:    ksmLogTailLines,
		SinceSeconds: 360,
		MaxBytes:     ksmLogMaxBytes,
		Timeout:      ksmLogTimeout,
		Timestamps:   true,
	}, func(line string) bool {
		l := strings.ToLower(line)
		for idx, sig := range ksmWedgeSignatures {
			if strings.Contains(l, sig.marker) {
				if idx < bestIdx {
					bestIdx = idx
					reason = sig.reason
				}
				return true
			}
		}
		return false
	})
	if err != nil {
		return "", time.Time{}, time.Time{}, err
	}
	if !matched {
		return "", time.Time{}, streamNewest, nil
	}
	return reason, newest, streamNewest, nil
}

const ksmReflectorErrorsByPodQuery = `(sum by (pod) (increase(kube_state_metrics_list_total{result="error"}[10m])) or (sum by (pod) (increase(kube_state_metrics_watch_total{result="error"}[10m])) * 0)) + (sum by (pod) (increase(kube_state_metrics_watch_total{result="error"}[10m])) or (sum by (pod) (increase(kube_state_metrics_list_total{result="error"}[10m])) * 0))`

// ksmReflectorErrorIncreasesByPod fetches the batched per-pod reflector error
// increases for all KSM pods in one PromQL query: KSM exports per-resource
// list/watch counters labelled result="error" — a wedged stream shows a
// continuous increase. The caller applies ksmReflectorErrorMinIncrease as the
// wedge floor. A missing series is clean; a query failure is inconclusive.
func (p *controllerLeaseGuardCheck) ksmReflectorErrorIncreasesByPod(
	ctx context.Context) (map[string]float64, error) {

	sw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{Name: "ksm_reflector_err", Query: ksmReflectorErrorsByPodQuery}},
	})
	if sw.Unconfigured {
		return nil, nil
	}
	if !sw.OK() {
		return nil, sw.Err
	}
	out := map[string]float64{}
	for _, s := range sw.At(0).Samples {
		podName := s.Pod()
		if podName == "" {
			continue
		}
		out[podName] += s.Value
	}
	return out, nil
}
