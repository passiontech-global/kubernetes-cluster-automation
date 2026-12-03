// cftunnel_proxy_watchdog.go — port of the
// cloudflare-tunnel-proxy-config-watchdog CronJob (infrastructure/
// base/helm/helm-releases/cloudflare-tunnel-gateway-controller/
// proxy-config-watchdog.yaml in passiontech-fluxcd).
//
// Self-heals two dead-but-observed failure modes of the proxy
// gateway (2026-09-30):
//
//  1. A fresh proxy pod sits Running but /readyz reports "no config
//     loaded" forever: the controller's endpoint-reconciler pushes
//     config on EndpointSlice events and the new pod's event is
//     occasionally missed -> it never receives config -> never Ready
//     -> the rollout never finishes. Fix: re-annotate the headless
//     EndpointSlice, which emits an event -> the reconciler resyncs
//     and pushes config to every endpoint (incl. notReady ones, via
//     publishNotReadyAddresses). Harmless during normal pod startup,
//     so no age filter — same as the shell.
//
//  2. The Deployment carries a stale Progressing/ProgressDeadlineExceeded
//     condition from a previous failed rollout: every later helm
//     upgrade dies "failed early due to stalled resources" and the
//     rollback fails too — permanent deadlock. Fix: remove the
//     condition via a status JSONPatch; the controller re-sets it
//     itself if the rollout is genuinely still stalled.
//
// Two later additions ride the same sweep from sibling files:
// cloudflared-wedge-heal restarts provably wedged cloudflared
// connectors (cloudflared_wedge.go) and cf-gateway-sync-error
// mirrors the gateway controller's sync failures to a gauge
// (sync_audit.go).
//
// namespace is configurable because the helm release's namespace
// differs per cluster (base default: cloudflare-tunnel-system).
package cftunnelproxywatchdog

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	cfTunnelProxyDeployName   = "cloudflare-tunnel-gateway-controller-proxy"
	cfTunnelProxyPodSelector  = "app.kubernetes.io/component=proxy,app.kubernetes.io/instance=cloudflare-tunnel-gateway-controller"
	cfTunnelProxySliceService = "cloudflare-tunnel-gateway-controller-proxy-headless"
	cfTunnelResyncAnno        = kube.AnnoWatchdogForceResync

	// cloudflared-wedge-heal — cloudflared wedge healer. The proxy gateway's pods
	// are cloudflared connectors; the ingress controller release
	// (cloudflare-tunnel-ingress-controller ns) runs the same binary
	// under a different label scheme. A connector stuck on a fatal
	// startup error or a dead edge-connection loop reports
	// Ready=False forever and config resyncs cannot revive it —
	// only a pod restart can.
	cfTunnelConnectorNS       = "cloudflare-tunnel-ingress-controller"
	cfTunnelConnectorSelector = "app=controlled-cloudflared-connector"
	// A pod must hold Ready=False this long before its logs are even
	// read — protects normal rollout startup churn.
	cfTunnelUnreadyMinAge = 5 * time.Minute
	// Forced config resyncs are paced like the heal cooldown: the
	// resync annotation VALUE must churn to emit an event, but doing
	// that on every 5m sweep while a pod sits unready is an
	// event storm on the EndpointSlice — at most one forced resync
	// per 10m; gated sweeps only log the unready count.
	cfTunnelResyncCooldown = 10 * time.Minute
	// Per-pod delete cooldown: the Deployment's own backoff plus this
	// guard keeps a crash-looping connector from being deleted every
	// sweep.
	cfTunnelHealCooldown      = 10 * time.Minute
	cfTunnelMaxHealsPerTarget = 2
	// cfTunnelHealAnno is the durable half of that cooldown, stamped
	// on the pod's owning ReplicaSet (RFC3339 via heal.StampPersisted)
	// so it survives operator restarts where the in-RAM lastHeal
	// ledger cannot. The ReplicaSet — not a shared Deployment — is the
	// object that maps 1:1 to the ledger key (kube.PodControllerKey)
	// and dies with its workload, so stamps can neither collide
	// between controllers nor accumulate on decommissioned releases.
	cfTunnelHealAnno     = "passiontech.dev/last-cloudflared-heal"
	cfTunnelLogTailLines = 200
	cfTunnelLogMaxBytes  = 256 << 10
	cfTunnelLogTimeout   = 8 * time.Second
	// cfTunnelLogSinceSeconds bounds the wedge-signature scan to the
	// last 15m of container log — a fatal startup error from a PREVIOUS
	// incident (pod restarted since, logs still in the ring buffer)
	// must not trigger a fresh delete of a now-healthy connector.
	cfTunnelLogSinceSeconds = 900

	// cf-gateway-sync-error — gateway controller sync-error audit. The controller
	// logs "failed to update tunnel configuration" (Cloudflare API
	// rejected the Route push), "429 Too Many Requests" (API rate
	// limit — a desync is accumulating silently), or an
	// "authentication error" (dead API token). The watchdog's 5m
	// sweep reads a bounded log tail and mirrors the finding to the
	// gauge; a clean tail for a full clear-window resets it.
	cfTunnelGatewayCtrlSelector   = "app.kubernetes.io/name=cloudflare-tunnel-gateway-controller"
	cfTunnelGatewayCtrlDeployName = "cloudflare-tunnel-gateway-controller"
	cfTunnelSyncErrSinceSeconds   = int64(300)
	cfTunnelSyncErrTailLines      = int64(200)
	cfTunnelSyncErrClearAfter     = 5 * time.Minute
	cfTunnelSyncErrHealCooldown   = time.Hour
	cfTunnelSyncErrMinSweeps      = 2
	cfTunnelSyncErrLogTimeout     = 8 * time.Second
	cfTunnelSyncErrLogMaxBytes    = 256 << 10
)

type cfTunnelProxyWatchdog struct {
	cs kubernetes.Interface
	// dyn feeds the maintenance mutex's autopilot-Plan signal — the
	// cloudflared pod deletes defer while a drain or k0s upgrade is
	// in flight. Nil (literal test fixtures) leaves the gate
	// unarmed — the standard unarmed-seam convention.
	dyn dynamic.Interface
	// queue is the module's ops name — stamped from Deps.Name (the
	// registry row) so the periodic's name and the registration log
	// come from one place.
	queue     string
	namespace string
	// lastHeal is kube.PodControllerKey -> last delete time; bounds
	// restart churn on a workload that wedges again immediately after
	// recreation. Keyed by the pod's CONTROLLER (ReplicaSet), not the
	// pod name: a recreated pod carries a fresh name suffix, so a
	// pod-name cooldown never suppressed the re-heal — the replacement
	// was deleted every sweep until the wedge cleared. The in-RAM half
	// is widened by cfTunnelHealAnno on the owning ReplicaSet
	// (healCooledDown/stampHealPersisted) so the cooldown survives an
	// operator restart.
	lastHeal state.CooldownSet
	// lastResync paces check 1: service -> last forced-resync sweep.
	// One sweep per cfTunnelResyncCooldown stamps the headless
	// EndpointSlices; the sweeps in between only log the unready
	// count. Keyed on the (single) headless proxy Service so a second
	// service inherits its own pacing for free.
	lastResync state.CooldownSet
	// verdict memoizes the maintenance-mutex evaluation so the
	// sweep pays one evaluation per TTL window.
	verdict *maintenance.Verdict
	// now is a test seam for cooldown/age checks.
	now shared.Clock
	// syncErrLast is the namespace -> sweep time of the last log tail
	// that carried a sync-error signature (cf-gateway-sync-error). The gauge stays
	// 1 until a sweep reads a clean tail at least
	// cfTunnelSyncErrClearAfter after the last errored one — a single
	// clean sweep between error sweeps would flap the series.
	// state.CooldownSet is the shared last-stamp ledger — the
	// hand-rolled map it replaced did exactly its Stamp/CooledDown/
	// Forget job.
	syncErrLast       state.CooldownSet
	syncErrStreak     state.StreakLedger
	syncHealCooldown  state.CooldownSet
	syncLogLastScanTS map[string]time.Time
	syncHealEnabled   bool
	syncHealMode      string
	// podCensus memoizes the per-sweep pod lists — the three duties
	// (resync, wedge scan, sync-error audit) each used to LIST the
	// same namespaces under different selectors; one unfiltered
	// list per namespace per sweep serves all three with the label
	// match moved client-side. run() rebuilds it every sweep so a
	// deleted pod never lingers into the next pass; a nil census
	// (direct test calls bypassing run) lazily self-initializes.
	podCensus *podCensus
}

// podCensus is the per-sweep pod-list memo — keyed by namespace,
// error cached with the list so every consumer sees the same
// verdict without re-hitting the apiserver.
type podCensus struct {
	lists map[string]nsPodList
}

type nsPodList struct {
	pods []corev1.Pod
	err  error
}

// podsInNS returns the sweep's pod list for one namespace,
// listing at most once per census.
func (w *cfTunnelProxyWatchdog) podsInNS(ctx context.Context,
	ns string) ([]corev1.Pod, error) {
	if w.podCensus == nil {
		w.podCensus = &podCensus{lists: map[string]nsPodList{}}
	}
	if l, ok := w.podCensus.lists[ns]; ok {
		return l.pods, l.err
	}
	pods, err := kube.ListAll(ctx, metav1.ListOptions{
		Limit: kube.DefaultListPageSize,
	}, kube.Pods(w.cs, ns))
	if err != nil {
		err = fmt.Errorf("list pods in %s: %w", ns, err)
	}
	w.podCensus.lists[ns] = nsPodList{pods: pods, err: err}
	return pods, err
}

var selectorCache sync.Map // string -> labels.Selector

// matchPodSelector filters a census pod list by a label-selector
// string — the census reads pods unfiltered so every duty shares
// the one apiserver List per namespace per sweep; the match the
// server-side LabelSelector used to do moves client-side.
func matchPodSelector(pods []corev1.Pod, selStr string) ([]corev1.Pod, error) {
	var sel labels.Selector
	if cached, ok := selectorCache.Load(selStr); ok {
		sel = cached.(labels.Selector)
	} else {
		var err error
		sel, err = labels.Parse(selStr)
		if err != nil {
			return nil, fmt.Errorf("parse pod selector %q: %w", selStr, err)
		}
		selectorCache.Store(selStr, sel)
	}
	var out []corev1.Pod
	for i := range pods {
		if sel.Matches(labels.Set(pods[i].Labels)) {
			out = append(out, pods[i])
		}
	}
	return out, nil
}

// Setup registers the periodic sweep — only on
// clusters running the cloudflare-tunnel-gateway-controller release
// (enabled=false skips registration entirely).
func Setup(d shared.Deps) error {
	return shared.SetupWithConfig(d, configFromEnv, func(cfg watchdogConfig) error {
		logf.Log.WithName(d.Name).Info("registered",
			"namespace", cfg.namespace, "interval", cfg.interval,
			"syncHealEnabled", cfg.syncHealEnabled, "syncHealMode", cfg.syncHealMode)
		w := &cfTunnelProxyWatchdog{
			cs:              d.CS,
			dyn:             d.Dyn,
			queue:           d.Name,
			namespace:       cfg.namespace,
			verdict:         d.Maintenance,
			syncHealEnabled: cfg.syncHealEnabled,
			syncHealMode:    cfg.syncHealMode,
		}
		return shared.AddPeriodic(d.Mgr, w.queue, cfg.interval, w.run)
	})
}

// watchdogConfig is the module's env-resolved knob set.
type watchdogConfig struct {
	namespace       string
	interval        time.Duration
	syncHealEnabled bool
	syncHealMode    string
}

// configFromEnv resolves the CF_TUNNEL_WATCHDOG_* knobs.
// SetupWithConfig runs it before the Deps.Disabled gate — see
// corednspatcher: invalid knob values must warn even when the module
// is disabled (CF_TUNNEL_WATCHDOG_ENABLED=false, resolved by
// setupModules into Deps.Disabled).
func configFromEnv() watchdogConfig {
	mode := strings.ToLower(strings.TrimSpace(envx.Getenv("CF_TUNNEL_GATEWAY_SYNC_HEAL_MODE", "evict")))
	if mode != "evict" && mode != "resync" {
		logf.Log.Info("WARN: invalid CF_TUNNEL_GATEWAY_SYNC_HEAL_MODE — falling back to evict", "value", mode)
		mode = "evict"
	}
	return watchdogConfig{
		namespace:       envx.Getenv("CF_TUNNEL_WATCHDOG_NAMESPACE", "cloudflare-tunnel-system"),
		interval:        envx.GetenvDuration("CF_TUNNEL_WATCHDOG_INTERVAL", 5*time.Minute),
		syncHealEnabled: envx.Gate("CF_TUNNEL_GATEWAY_SYNC_HEAL_ENABLED", false),
		syncHealMode:    mode,
	}
}

func (w *cfTunnelProxyWatchdog) run(ctx context.Context) error {
	log := logf.FromContext(ctx)
	// Fresh pod census for this sweep — the three duties share it
	// (see podCensus); rebuilt here so last sweep's deletes and
	// creations never leak into this pass's verdicts.
	w.podCensus = &podCensus{lists: map[string]nsPodList{}}
	// Release it when the sweep ends: the census holds every listed
	// pod of every watched namespace, and between cycles (nil
	// census) podsInNS lazily re-arms — holding the lists for the
	// whole idle window pinned memory nothing reads.
	defer func() { w.podCensus = nil }()
	resynced, err := w.resyncUnreadyProxies(ctx)
	if err != nil {
		return err
	}
	cleared, err := w.clearStaleStall(ctx)
	if err != nil {
		return err
	}
	// cloudflared-wedge-heal — third check: wedged cloudflared connectors need a
	// pod restart, not a config resync. Runs after the resync pass
	// so freshly-configured pods get their grace window first.
	healed, err := w.healCloudflaredWedges(ctx)
	if err != nil {
		return err
	}
	// cf-gateway-sync-error — the sync-error audit is observational (gauge only, no
	// heal), so its failures never abort the sweep; the function
	// logs them itself.
	w.auditControllerSyncErrors(ctx)
	log.Info("sweep done", "resyncedSlices", resynced, "stallCleared", cleared,
		"wedgesHealed", healed)
	return nil
}

// resyncUnreadyProxies is check 1: any Running proxy pod whose Ready
// condition isn't True forces a resync event on every EndpointSlice
// of the headless proxy Service. Returns how many slices got the
// resync annotation (0 when every proxy pod is already ready).
func (w *cfTunnelProxyWatchdog) resyncUnreadyProxies(ctx context.Context) (int, error) {
	log := logf.FromContext(ctx)
	now := w.now.Now()
	all, err := w.podsInNS(ctx, w.namespace)
	if err != nil {
		return 0, err
	}
	pods, err := matchPodSelector(all, cfTunnelProxyPodSelector)
	if err != nil {
		return 0, err
	}
	var unready []string
	for i := range pods {
		if pods[i].DeletionTimestamp == nil &&
			pods[i].Status.Phase == corev1.PodRunning &&
			!kube.PodReadyCond(&pods[i]) {
			unready = append(unready, pods[i].Name)
		}
	}
	if len(unready) == 0 {
		log.Info("all proxy pods ready", "namespace", w.namespace)
		return 0, nil
	}
	// Sweep pacing: at most one forced resync per cooldown window.
	// The stamp VALUE below must churn to emit the EndpointSlice
	// event — but with the gate holding, consecutive stamps are >=
	// the cooldown apart, so the churn stays real while the event
	// rate stays bounded. Gated sweeps still log so an unready pod
	// never disappears from the ops view.
	w.lastResync.PruneExpired(now, cfTunnelResyncCooldown)
	if w.lastResync.CooledDown(cfTunnelProxySliceService, cfTunnelResyncCooldown, now) {
		log.Info("resync inside cooldown — unready pods counted only",
			"namespace", w.namespace, "notReadyPods", len(unready), "pods", unready)
		return 0, nil
	}
	// Paged like every sweep list — the headless Service usually owns
	// a handful of slices, but the selector-scoped List still gets
	// the shared 500-per-page bound.
	epsItems, err := kube.ListAll(ctx, metav1.ListOptions{
		LabelSelector: discoveryv1.LabelServiceName + "=" + cfTunnelProxySliceService,
		Limit:         kube.DefaultListPageSize,
	}, kube.EndpointSlices(w.cs, w.namespace))
	if err != nil {
		return 0, fmt.Errorf("list proxy endpointslices in %s: %w", w.namespace, err)
	}
	// kubectl annotate --overwrite: merge patch sets/replaces the key.
	// The stamp stays unix — the VALUE churn is the resync signal
	// (each gated sweep stamps >= the cooldown apart, so consecutive
	// values always differ and the EndpointSlice emits its event).
	patch, err := kube.MergePatchAnnos(map[string]any{
		cfTunnelResyncAnno: strconv.FormatInt(now.Unix(), 10),
	})
	if err != nil {
		return 0, fmt.Errorf("marshal resync patch: %w", err)
	}
	patched := 0
	for i := range epsItems {
		eps := &epsItems[i]
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     w.cs,
			Obj:    eps,
			Action: "resync-proxy-endpointslice",
			Now:    now,
		}, func(ctx context.Context) error {
			_, perr := w.cs.DiscoveryV1().EndpointSlices(w.namespace).Patch(ctx,
				eps.Name, types.MergePatchType,
				patch, metav1.PatchOptions{})
			return perr
		})
		if err != nil {
			return 0, fmt.Errorf("resync patch endpointslice/%s: %w",
				eps.Name, err)
		}
		if executed {
			patched++
		}
	}
	if patched == 0 {
		return 0, nil
	}
	// Delivered-only: the pacing stamp lands after at least one slice took
	// the annotation — a failed patch loop returns above and the
	// next sweep retries ungated.
	w.lastResync.Stamp(cfTunnelProxySliceService, now)
	log.Info("ACTION: forced proxy config resync",
		"namespace", w.namespace, "notReadyPods", len(unready),
		"pods", unready, "slices", patched)
	return patched, nil
}

// clearStaleStall is check 2: drop a lingering
// Progressing/ProgressDeadlineExceeded status condition so helm can
// upgrade again. Missing deployment = cluster without the release —
// quiet no-op (the shell's `2>/dev/null || true`). Reports whether a
// condition was removed.
func (w *cfTunnelProxyWatchdog) clearStaleStall(ctx context.Context) (bool, error) {
	log := logf.FromContext(ctx)
	d, err := w.cs.AppsV1().Deployments(w.namespace).
		Get(ctx, cfTunnelProxyDeployName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("get deployment %s/%s: %w",
			w.namespace, cfTunnelProxyDeployName, err)
	}
	idx := -1
	for i, c := range d.Status.Conditions {
		if c.Type == appsv1.DeploymentProgressing &&
			c.Reason == "ProgressDeadlineExceeded" {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false, nil
	}
	// Only clear the stall marker once the rollout has fully converged:
	// a deployment with in-progress surge pods or stale generation IS
	// legitimately Progressing/stalled even if old pods keep ReadyReplicas
	// at desired — removing ProgressDeadlineExceeded mid-rollout would mask
	// the stall and unblock Helm upgrades over a broken rollout.
	desired := int32(1)
	if d.Spec.Replicas != nil {
		desired = *d.Spec.Replicas
	}
	if d.Status.ObservedGeneration != d.Generation ||
		d.Status.Replicas != desired ||
		d.Status.UpdatedReplicas != desired ||
		d.Status.ReadyReplicas != desired ||
		d.Status.AvailableReplicas != desired {
		log.Info("stale-stall clear skipped — rollout not yet converged",
			"deployment", w.namespace+"/"+cfTunnelProxyDeployName,
			"generation", d.Generation, "observed", d.Status.ObservedGeneration,
			"replicas", d.Status.Replicas, "updated", d.Status.UpdatedReplicas,
			"ready", d.Status.ReadyReplicas, "available", d.Status.AvailableReplicas,
			"desired", desired)
		return false, nil
	}
	// TOCTOU: the deployment controller rewrites .status.conditions
	// constantly, so idx can point at a DIFFERENT condition by the
	// time this patch lands — an unguarded remove could then delete
	// e.g. a fresh Available=False. The test op makes the remove
	// conditional on the slot still holding the stale
	// ProgressDeadlineExceeded; the API server rejects the whole
	// patch with Invalid when the precondition misses. That rejection
	// is the EXPECTED raced outcome, not a sweep failure: this
	// function returns (false, nil) for it so run() proceeds to
	// healCloudflaredWedges/audit and the periodic loop doesn't
	// IncError — the next sweep re-reads and retries anyway. Real
	// patch failures (conn refused, RBAC) still propagate.
	patch := []byte(fmt.Sprintf(
		`[{"op":"test","path":"/status/conditions/%d/reason","value":"ProgressDeadlineExceeded"},`+
			`{"op":"remove","path":"/status/conditions/%d"}]`, idx, idx))
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     w.cs,
		Obj:    d,
		Action: "clear-stale-progress-deadline",
		Now:    w.now.Now(),
	}, func(ctx context.Context) error {
		_, perr := w.cs.AppsV1().Deployments(w.namespace).Patch(ctx,
			cfTunnelProxyDeployName, types.JSONPatchType, patch,
			metav1.PatchOptions{}, "status")
		return perr
	})
	if err != nil {
		if apierrors.IsInvalid(err) || apierrors.IsConflict(err) {
			log.Info("stale-stall clear raced with the deployment "+
				"controller — retrying next sweep",
				"deployment", w.namespace+"/"+cfTunnelProxyDeployName)
			return false, nil
		}
		return false, fmt.Errorf("patch deployment %s/%s status: %w",
			w.namespace, cfTunnelProxyDeployName, err)
	}
	if !executed {
		return false, nil
	}
	log.Info("CLEAR: removed stale ProgressDeadlineExceeded condition — "+
		"helm can upgrade again",
		"deployment", w.namespace+"/"+cfTunnelProxyDeployName)
	return true, nil
}
