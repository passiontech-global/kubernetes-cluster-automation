// concourse-workdir-janitor — port of the bash CronJob in
// passiontech-fluxcd
// (infrastructure/passiontech-k0s-cicd/concourse/concourse-workdir-janitor.yaml).
//
// One job per run (every 30m): when the work-dir exceeds the cap OR
// nodefs crosses the threshold, replace worker pods ONE AT A TIME —
// the sts init container `concourse-worker-init-rm` (custom in
// values.yaml — cleanUpWorkDirOnStart=false) wipes /concourse-work-dir
// except shared-cache/{go-mod,mise,ci-tool,node-deps} at pod start.
//
// The shared-cache prune that used to be job 1 (pods/exec SPDY of a
// prune.sh ConfigMap into every worker pod) is gone: ns concourse is
// VAP workload-no-hostpath Deny so it was the only in-pod path, but
// node-host-agent now prunes <openebs>/pvc-*/shared-cache natively on
// the worker node every 15m (apps/node-host-agent/internal/sweeper/
// concourse_cache.go) — no pods/exec grant, no script ConfigMap.
//
// Why this exists: openebs-hostpath does NOT enforce PVC quota (the
// PVC `size` is metadata — the worker writes straight onto the node
// fs) and Concourse/baggageclaim has no byte cap either (it only
// sweeps volumes that lost their references, and
// containerPlacementStrategy=volume-locality deliberately keeps
// resource/task caches) → the work-dir grows unbounded (2026-10-29:
// ~250G, 831 live volumes on one node, nodefs 74%). Kubelet imageGC
// only collects images and nodefs eviction (<10%) does not remove PVC
// data — this janitor is the only mechanism bounding Concourse disk.
//
// Measurement: openebs-hostpath is a hostPath volume on the node root
// device, so kubelet never `du`s the PVC dir — statfs() makes
// `concourse-work-dir.usedBytes` in stats/summary identical to
// `node.fs.usedBytes` (which includes ~30GiB of OS + containerd
// imageFs + other pods), while `du -sk /concourse-work-dir` directly
// costs >90s over millions of overlay files. For an accurate,
// zero-I/O (<50ms) Concourse-only reading the janitor stamps the
// annotation `passiontech.dev/baseline-nodefs-gib` on the
// worker pod right after init-rm wiped the work-dir
// (workdir = nodefs_used - baseline). A worker pod recreated outside
// the wipe path gets the same stamp on first sighting while it is
// still inside cjBaselineStampWindow of Ready — its work-dir is
// near-empty then, so the current nodefs reading is the baseline.
// When the annotation is missing
// the baseline is estimated as imageFs_used + 32GiB (OS/k0s/other
// PVCs outside imageFs — measured 29-35GiB on the worker nodes).
//
// The host-agent prune runs continuously independent of this run, so
// freed cache disk is already reflected in the stats read here — the
// keep-cache check below still avoids unnecessary wipes. The cache is
// kept only when workdir <= cap AND nodefs is under the threshold;
// unreadable stats FAIL OPEN to a wipe (the cleanup ability must
// never be lost to a broken metrics path).
//
// Why sequential pod delete and not `rollout restart`: the worker sts
// uses podManagementPolicy=Parallel, so a rollout restarts ALL
// workers at once → "no workers" (incident 2026-10-28). The loop
// deletes one pod, waits for the replacement to go Ready (init-rm
// rm -rf of a hundreds-of-GB work-dir takes many minutes — the helm
// release itself had to raise its timeout to 30m) and only then moves
// on — hardAntiAffinity keeps the workers on separate nodes so ≥1
// worker always accepts builds.
//
// Why land-worker before delete (2026-10-29): previously only the
// pre-stop hook retired the worker and builds running past the 60s
// grace were cut. Now each pod is landed via the ATC first (no new
// builds scheduled to it), we wait for state=landed (running builds
// finish, bounded by drainTimeout) and only then delete. ATC login is
// fail-open: without it land/drain/prune are skipped and the pod is
// deleted as before — the pre-stop retire + grace remains the
// fallback.
//
// Why pod delete and not `fly retire-worker`: retire makes the worker
// process exit → the container restarts INSIDE the same pod → the
// init container never re-runs → the work-dir is not wiped. Pod
// delete is the only trigger for init-rm. `fly prune-worker` must run
// right after the old pod terminated — while the new pod is still
// inside init-rm, BEFORE the concourse-worker container starts and
// re-registers state=running — to delete the worker record plus its
// volumes/containers (ON DELETE CASCADE) from PostgreSQL; ATC skips
// prune on a `running` worker, which would leave ghost volumes.
//
// The whole run is bounded by context.WithTimeout(cjRunTimeout) — the
// replacement for the CronJob's activeDeadlineSeconds=11400.
//
// 2.7 — Cluster Maintenance Mutex: the whole wipe cycle defers while
// deliberate maintenance is in flight — replacing a worker pod
// mid-drain/upgrade fights the operator doing the work and can wedge
// a PDB for hours. The check itself is maintenance.MaintenanceActive —
// the canonical implementation every deferring module runs (cordon/
// drain, kured reboot lock, autopilot Plan):
//
//	a) any node spec.unschedulable — a cordon/drain is running;
//	b) DaemonSet kube-system/kured carrying the
//	   weave.works/kured-node-lock annotation — a reboot drain in
//	   progress;
//	c) an autopilot.k0sproject.io/v1beta2 Plan exists whose
//	   status.state is neither Schedulable nor Completed — a k0s
//	   cluster upgrade is in flight.
//
// A check that cannot be evaluated (API failure) errors the run —
// the wipe is destructive enough that "unknown" must mean "no".
//
// File layout: this file holds the module contract, the janitor
// struct and the run pipeline; wipe_cycle.go the per-pod wipe cycle
// (land → drain → delete → prune → waitReady), worker_stall.go the
// concourse-worker-stall verdict, kubelet_stats.go the stats/summary
// reading, pod_ops.go the pod lifecycle calls, helpers.go the ATC
// credential/baseline helpers, concourse_janitor_atc.go the ATC HTTP
// client.
package concoursejanitor

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	hosthttpx "github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	cjNamespace   = "concourse"
	cjStatefulSet = "concourse-worker"
	// The controller runs in ns node-ops — the cross-namespace short
	// DNS name is required (bare "concourse-web" would not resolve).
	cjATCBase    = "http://concourse-web.concourse:8080"
	cjSecretName = "concourse-web"
	cjSecretKey  = "local-users"

	cjATCURLEnv            = "CONCOURSE_JANITOR_ATC_URL"
	cjSecretNamespaceEnv   = "CONCOURSE_JANITOR_SECRET_NAMESPACE"
	cjSecretNameEnv        = "CONCOURSE_JANITOR_SECRET_NAME"
	cjMaxWorkdirGiBEnv     = "CONCOURSE_JANITOR_MAX_WORKDIR_GIB"
	cjMinNodefsPctEnv      = "CONCOURSE_JANITOR_MIN_NODEFS_PCT"
	cjMinReclaimableGiBEnv = "CONCOURSE_JANITOR_MIN_RECLAIMABLE_GIB"
	cjCombinedWarnGiBEnv   = "CONCOURSE_JANITOR_COMBINED_WARN_GIB"

	cjMaxWorkdirGiB     = 65 // work-dir cap (baggageclaim) — the disk limit Concourse lacks
	cjCombinedWarnGiB   = 85 // warn when shared_cache_bytes + baggageclaim_bytes exceeds this
	cjMinNodefsPct      = 75 // nodefs pressure threshold (requires >= minReclaimableGiB)
	cjMinReclaimableGiB = 25 // minimum Concourse baggageclaim GiB to wipe on nodefs pressure

	cjRunTimeout   = 190 * time.Minute // was activeDeadlineSeconds=11400
	cjDrainTimeout = 30 * time.Minute  // wait for in-flight builds post-land
	// cjLandFailWait bounds the drain confirmation when land-worker
	// itself failed — the drain never started, so waiting the full
	// drainTimeout only stalls the sweep while state reads
	// "running". The pod delete then proceeds on the same policy as
	// a timed-out drain.
	cjLandFailWait = time.Minute
	// cjPruneStateTimeout bounds the worker-state poll inside
	// maybePruneWorker — the ATC de-registers a dead worker
	// asynchronously, so a single "running" read right after pod
	// delete does not prove the prune window closed.
	cjPruneStateTimeout = time.Minute
	cjDeleteTimeout     = 5 * time.Minute
	cjUIDPollTimeout    = 5 * time.Minute  // wait for the replacement pod object
	cjReadyTimeout      = 45 * time.Minute // init-rm rm -rf of a huge work-dir
	cjReqTimeout        = 30 * time.Second // kubectl --request-timeout equivalent
	cjATCTimeout        = 15 * time.Second
	cjFastPoll          = 5 * time.Second  // uid/delete waits (bash `sleep 5`)
	cjSlowPoll          = 10 * time.Second // drain/ready waits (bash `sleep 10`)

	// concourse-worker-stall — stalled / Garden max-containers recovery. A worker
	// pod Running+Ready this long is steady-state; only a TSA or
	// Garden fault on such a pod justifies a wipe despite an
	// under-cap cache. Under 15m the pod may still be finishing
	// init-rm from a previous wipe — replacing it again would thrash.
	cjSteadyWorkerMinAge = 15 * time.Minute
	// cjWipeMinSteadyAge requires a Ready worker pod to stay steady
	// for at least 2h before a wipe cycle replaces it, avoiding thrash
	// after node reboots or recent replacements.
	cjWipeMinSteadyAge = 2 * time.Hour
	// cjWipeCooldown enforces a minimum 6h interval between wipes of
	// the same worker pod name.
	cjWipeCooldown = 6 * time.Hour
	// The Garden/baggageclaim fault signatures appear in the
	// concourse-worker container's stdout; a bounded tail suffices —
	// the lines repeat on every volume/container creation attempt.
	cjWorkerContainer   = "concourse-worker"
	cjWorkerLogTailLine = 50
)

// nodeStatsReader reads kubelet stats/summary through the apiserver
// node proxy. Missing counters return -1 so callers can distinguish
// "absent" from a real 0 (the bash sed pipeline produced "" there).
type nodeStatsReader interface {
	Summary(ctx context.Context, node string) (nodefsUsed, nodefsCap, imageFsUsed int64, err error)
}

// atcIface is the slice of the Concourse ATC API the janitor needs
// (was `fly` in bash — see concourse_janitor_atc.go).
type atcIface interface {
	login(ctx context.Context, user, pass string) error
	workers(ctx context.Context) ([]workerRef, error)
	workerState(ctx context.Context, name string) (string, error)
	workerStates(ctx context.Context) (map[string]string, error)
	landWorker(ctx context.Context, name string) error
	pruneWorker(ctx context.Context, name string) error
}

// cjConfig groups the timeout/poll knobs the wipe cycle waits on —
// populated from the cj* consts in Setup (production values match the
// bash ones); tests shrink them.
type cjConfig struct {
	runTimeout        time.Duration
	reqTimeout        time.Duration
	drainTimeout      time.Duration
	landFailWait      time.Duration
	pruneStateWait    time.Duration
	deleteTimeout     time.Duration
	uidPollTimeout    time.Duration
	readyTimeout      time.Duration
	fastPoll          time.Duration
	slowPoll          time.Duration
	maxWorkdirGiB     int64
	minNodefsPct      int64
	minReclaimableGiB int64
	combinedWarnGiB   int64
	atcURL            string
	secretNamespace   string
	secretName        string
}

type concourseWorkdirJanitor struct {
	cs kubernetes.Interface
	// queue is the module's ops name — stamped from Deps.Name (the
	// registry row) so the periodic's name and every IncError label
	// come from one place.
	queue string
	stats nodeStatsReader
	prom  concourseMetricsReader
	atc   atcIface
	// dyn reads the autopilot Plan CR for maintenance-mutex
	// signal (c) — no typed client exists for it.
	dyn         dynamic.Interface
	maintenance *maintenance.Verdict
	// now is the clock seam — tests pin it so the mid-init-rm guard
	// is deterministic. nil -> time.Now.
	now shared.Clock
	cfg cjConfig
	// wipeCooldowns tracks the last successful wipe timestamp per pod
	// name so a worker is never wiped more than once per cjWipeCooldown.
	wipeCooldowns state.CooldownSet
	// workerLogTail fetches the tail of the pod's concourse-worker
	// container log — the injected seam in tests, the bounded
	// GetLogs tail in production (nil → real fetch).
	workerLogTail func(ctx context.Context, pod *corev1.Pod) (string, error)
}

type cjSetupConfig struct {
	prom              *cjPromMetrics
	maxWorkdirGiB     int64
	minNodefsPct      int64
	minReclaimableGiB int64
	combinedWarnGiB   int64
	atcURL            string
	secretNamespace   string
	secretName        string
}

func loadCJSetupConfig() cjSetupConfig {
	minNodefsPct := envx.GetenvIntMin(cjMinNodefsPctEnv, cjMinNodefsPct, 1)
	if minNodefsPct > 99 {
		minNodefsPct = cjMinNodefsPct
	}
	return cjSetupConfig{
		prom:              newConcoursePromMetrics(),
		maxWorkdirGiB:     int64(envx.GetenvIntMin(cjMaxWorkdirGiBEnv, cjMaxWorkdirGiB, 1)),
		minNodefsPct:      int64(minNodefsPct),
		minReclaimableGiB: int64(envx.GetenvIntMin(cjMinReclaimableGiBEnv, cjMinReclaimableGiB, 1)),
		combinedWarnGiB:   int64(envx.GetenvIntMin(cjCombinedWarnGiBEnv, cjCombinedWarnGiB, 1)),
		atcURL:            envx.Getenv(cjATCURLEnv, cjATCBase),
		secretNamespace:   envx.Getenv(cjSecretNamespaceEnv, cjNamespace),
		secretName:        envx.Getenv(cjSecretNameEnv, cjSecretName),
	}
}

// Setup registers the 30-minute sweep (was the
// CronJob schedule `7,37 * * * *`). The CONCOURSE_JANITOR_ENABLED
// gate is opt-in — resolved by setupModules into Deps.Disabled, so
// disabled clusters skip registration entirely, same contract as
// volumeattachment-cleaner.
func Setup(d shared.Deps) error {
	mgr, cs, dyn := d.Mgr, d.CS, d.Dyn
	return shared.SetupWithConfig(d, loadCJSetupConfig, func(sc cjSetupConfig) error {
		atcURL, err := url.Parse(sc.atcURL)
		if err != nil || atcURL.Scheme == "" || atcURL.Host == "" {
			return fmt.Errorf("invalid %s %q: must be an absolute URL", cjATCURLEnv, sc.atcURL)
		}
		j := &concourseWorkdirJanitor{
			cs:          cs,
			queue:       d.Name,
			stats:       &kubeletStatsReader{cs: cs},
			prom:        sc.prom,
			atc:         newATCClient(sc.atcURL, hosthttpx.NewSameOriginClient(atcURL, cjATCTimeout, 16)),
			dyn:         dyn,
			maintenance: d.Maintenance,
			now:         shared.SystemClock,

			cfg: cjConfig{
				runTimeout:        cjRunTimeout,
				reqTimeout:        cjReqTimeout,
				drainTimeout:      cjDrainTimeout,
				landFailWait:      cjLandFailWait,
				pruneStateWait:    cjPruneStateTimeout,
				deleteTimeout:     cjDeleteTimeout,
				uidPollTimeout:    cjUIDPollTimeout,
				readyTimeout:      cjReadyTimeout,
				fastPoll:          cjFastPoll,
				slowPoll:          cjSlowPoll,
				maxWorkdirGiB:     sc.maxWorkdirGiB,
				minNodefsPct:      sc.minNodefsPct,
				minReclaimableGiB: sc.minReclaimableGiB,
				combinedWarnGiB:   sc.combinedWarnGiB,
				atcURL:            sc.atcURL,
				secretNamespace:   sc.secretNamespace,
				secretName:        sc.secretName,
			},
		}
		return shared.AddPeriodicWithTimeout(mgr, j.queue, 30*time.Minute, j.cfg.runTimeout, j.run)
	})
}

func (j *concourseWorkdirJanitor) secretNamespace() string {
	return cmp.Or(j.cfg.secretNamespace, cjNamespace)
}

func (j *concourseWorkdirJanitor) secretName() string {
	return cmp.Or(j.cfg.secretName, cjSecretName)
}

func (j *concourseWorkdirJanitor) maxWorkdirGiB() int64 {
	if j.cfg.maxWorkdirGiB > 0 {
		return j.cfg.maxWorkdirGiB
	}
	return cjMaxWorkdirGiB
}

func (j *concourseWorkdirJanitor) minNodefsPct() int64 {
	if j.cfg.minNodefsPct > 0 {
		return j.cfg.minNodefsPct
	}
	return cjMinNodefsPct
}

func (j *concourseWorkdirJanitor) minReclaimableGiB() int64 {
	if j.cfg.minReclaimableGiB > 0 {
		return j.cfg.minReclaimableGiB
	}
	return cjMinReclaimableGiB
}

func (j *concourseWorkdirJanitor) combinedWarnGiB() int64 {
	if j.cfg.combinedWarnGiB > 0 {
		return j.cfg.combinedWarnGiB
	}
	return cjCombinedWarnGiB
}

func (j *concourseWorkdirJanitor) nowTime() time.Time {
	if j.now == nil {
		return time.Now()
	}
	return j.now.Now()
}

func (j *concourseWorkdirJanitor) maintenanceActive(ctx context.Context) (bool, string, error) {
	mctx, cancel := context.WithTimeout(ctx, j.cfg.reqTimeout)
	defer cancel()
	return j.maintenance.Active(mctx, j.cs, j.dyn, j.nowTime())
}

func (j *concourseWorkdirJanitor) run(ctx context.Context) error {
	log := logf.FromContext(ctx)

	// 2.7 maintenance mutex — defer the whole wipe cycle while any
	// deliberate maintenance is in flight (cordon/drain, kured
	// reboot lock, autopilot upgrade). An unverifiable check errors
	// the run: the wipe is destructive enough that "unknown" must
	// mean "no". Uses d.Maintenance (*maintenance.Verdict memoized TTL
	// + informer NodeReader cache).
	held, why, err := j.maintenanceActive(ctx)
	if err != nil {
		return err
	}
	if held {
		log.Info("DEFER: cluster maintenance in progress — wipe cycle skipped",
			"why", why)
		return nil
	}

	// Whole-run bound — replaces the CronJob's activeDeadlineSeconds.
	ctx, cancel := context.WithTimeout(ctx, j.cfg.runTimeout)
	defer cancel()

	// ATC auth is fail-closed: without verified ATC access we cannot
	// land, confirm active_tasks==0, verify running siblings, or prune
	// ghost volumes — abort the run instead of deleting pods blind.
	if j.atc == nil {
		metrics.IncError(cmp.Or(j.queue, "concourse-workdir-janitor"))
		return errors.New("ATC client unavailable — aborting janitor run")
	}
	user, pass, err := j.atcCredentials(ctx)
	if err != nil {
		metrics.IncError(cmp.Or(j.queue, "concourse-workdir-janitor"))
		log.Error(err, "ATC credentials unreadable — aborting janitor run",
			"namespace", j.secretNamespace(), "secret", j.secretName(), "key", cjSecretKey)
		return fmt.Errorf("read ATC credentials %s/%s: %w", j.secretNamespace(), j.secretName(), err)
	}
	if err := j.atc.login(ctx, user, pass); err != nil {
		metrics.IncError(cmp.Or(j.queue, "concourse-workdir-janitor"))
		log.Error(err, "ATC login failed — aborting janitor run")
		return fmt.Errorf("ATC login failed: %w", err)
	}
	flyOK := true
	log.Info("fly login OK", "user", user)

	replicas, err := j.workerReplicas(ctx)
	if err != nil {
		return err // bash: "FAIL: sts concourse-worker not found" + exit 1
	}
	log.Info("concourse-worker replicas", "statefulset", cjStatefulSet,
		"replicas", replicas)

	wiped, skipped := 0, 0
	var workerPods []corev1.Pod
	var atcStates map[string]string
	var workerPodsLoaded bool
	// Descending ordinals — order is irrelevant (Parallel policy) as
	// long as it is sequential: ≥1 worker always serves builds.
	for i := replicas - 1; i >= 0; i-- {
		// Re-check the maintenance mutex before EACH worker: a run
		// with several wipes takes hours (drain+waitReady per pod), so
		// a cordon/drain, reboot lock or upgrade that starts mid-run
		// must stop the remaining wipes — replacing worker N while the
		// operator works fights them exactly like the pre-cycle check
		// prevents for the first worker. Same fail-closed contract: an
		// unverifiable check errors the run, "unknown" means "no".
		held, why, merr := j.maintenanceActive(ctx)
		if merr != nil {
			return merr
		}
		if held {
			log.Info("DEFER: cluster maintenance started mid-run — remaining workers skipped",
				"why", why, "remainingWorkers", i+1)
			return nil
		}
		pod := fmt.Sprintf("%s-%d", cjStatefulSet, i)
		// Keep-at-least-one-Ready guard: wiping the LAST serving
		// worker leaves zero builds capacity for the whole
		// init-rm + Ready window (a single-replica Concourse hits
		// this every run; a multi-replica one hits it when every
		// sibling is already down). An unverifiable census fails
		// closed like the maintenance mutex — the wipe is
		// destructive enough that "unknown" means "no".
		if !workerPodsLoaded {
			var rerr error
			workerPods, rerr = j.listWorkerPods(ctx)
			if rerr != nil {
				return rerr
			}
			atcStates, rerr = j.listATCWorkerStates(ctx, flyOK, log)
			if rerr != nil {
				return rerr
			}
			workerPodsLoaded = true
		}
		if readyWorkerSiblings(workerPods, pod, atcStates) == 0 {
			log.Info("SKIP: no other Ready worker — wiping would leave zero serving capacity",
				"pod", pod)
			skipped++
			continue
		}
		w, err := j.processPod(ctx, pod, flyOK, log)
		if err != nil {
			return err // bash `exit 1` — abort the whole run
		}
		if w {
			wiped++
			// A wipe takes minutes to drain + waitReady, so refresh the
			// sibling readiness census before the next worker iteration.
			workerPodsLoaded = false
		} else {
			skipped++
		}
	}
	log.Info("workdir-janitor done", "wiped", wiped, "skipped", skipped)
	return nil
}

// listATCWorkerStates fetches the live ATC worker states map. It fails
// closed on any error so quorum decisions never degrade to pod readiness
// alone while ATC is unreachable.
func (j *concourseWorkdirJanitor) listATCWorkerStates(ctx context.Context, flyOK bool, log logr.Logger) (map[string]string, error) {
	if !flyOK || j.atc == nil {
		return nil, errors.New("ATC unavailable — refusing quorum evaluation")
	}
	cctx, cancel := context.WithTimeout(ctx, j.cfg.reqTimeout)
	defer cancel()
	states, err := j.atc.workerStates(cctx)
	if err != nil {
		log.Error(err, "list ATC worker states failed — aborting fail-closed")
		metrics.IncError(cmp.Or(j.queue, "concourse-workdir-janitor"))
		return nil, fmt.Errorf("list ATC worker states: %w", err)
	}
	return states, nil
}
