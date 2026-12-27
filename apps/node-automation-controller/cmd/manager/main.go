// node-automation-controller — Go operator (controller-runtime)
// replacing the shell-operator Deployment + 10 bash hooks in
// passiontech-fluxcd (infrastructure/base/node-ops/node-ops-operator).
//
// Interface contract kept 1:1 so the surrounding GitOps stack is
// untouched:
//   - Prometheus metrics on :9115/metrics (ServiceMonitor scrapes the
//     "metrics" containerPort).
//   - Health/readiness probes on :8081/healthz and :8081/readyz.
//   - Legacy counter shell_operator_hook_run_errors_total{queue} is
//     still emitted (see internal/metrics) so existing alerts fire.
//   - Feature gates via env (same flag ConfigMaps as before):
//     CILIUM_TAINT_REAPER_ENABLED, FLUENTBIT_ROLLER_ENABLED,
//     NODE_LABELER_CONFIG_PATH.
//   - The ported kubectl-CronJob modules are default-ON:
//     COREDNS_PATCHER_ENABLED / _ZONE_WHEN / _ZONE_MIN_DOMAINS,
//     METRICS_SERVER_PATCHER_ENABLED, CF_TUNNEL_WATCHDOG_ENABLED /
//     _NAMESPACE / _INTERVAL — an explicit "false" opts out.
//   - Proportional replica pinning (replaces the
//     cluster-proportional-autoscaler Deployments):
//     COREDNS_MIN_REPLICAS / COREDNS_NODES_PER_REPLICA (default 4/1),
//     METRICS_SERVER_MIN_REPLICAS / METRICS_SERVER_NODES_PER_REPLICA
//     (default 3/1). minReplicas<=0 disables the pin and leaves
//     .spec.replicas untouched so standalone CPA can be re-enabled.
//   - The ported kuberhealthy HealthChecks are default-ON too:
//     CLUSTER_HEALTH_PROBES_ENABLED / _INTERVAL plus the per-check
//     HEALTH_* knobs (see internal/clusterhealthprobes).
//   - `-modules name1,name2,@group` runs only the listed modules —
//     registry ops names from internal/registry, or a whole registry
//     section via an @-selector (@system, @node, @apiserver,
//     @janitors, @integration, @health); default: all — blast-radius
//     control for isolating a module or splitting auditors from
//     healers across Deployments. Health-sweep check names are
//     registry names too: a check row contributes a check to the
//     cluster-health-probes roster rather than a runnable, so
//     "dns-status-internal,cluster-health-probes" sweeps just that
//     check while a check row selected alone wires nothing (and
//     cluster-health-probes selected alone sweeps an empty roster).
//
// Registration gates (the *_ENABLED flags that decide whether a
// module wires anything at all) live in the shared.Module registry —
// see internal/registry; registry.SetupModules evaluates them and
// stamps Deps.Disabled. Modules still resolve their own knobs and
// sub-feature gates from env inside Setup — see libs/hostkit/envx
// for the parsing helpers (the Getenv*/Gate strict family; its
// warnings are routed into the logr pipeline by internal/shared).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	authv1 "k8s.io/api/authorization/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/leaderelect"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/registry"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx/pprofx"
)

var version = "dev"

func main() {
	if err := run(ctrl.SetupSignalHandler(), os.Args[1:]); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			os.Exit(1)
		}
	}
}

func run(sigCtx context.Context, args []string) error {
	var metricsAddr, probeAddr, pprofAddr, modulesFilter, modeFlag, leaderIDFlag string
	var showVersion, leaderElect bool
	var leaseDuration, renewDeadline, retryPeriod time.Duration
	fs := flag.NewFlagSet("node-automation-controller", flag.ContinueOnError)
	fs.StringVar(&metricsAddr, "metrics-bind-address", ":9115",
		"address the Prometheus metrics endpoint binds to")
	fs.StringVar(&probeAddr, "health-probe-bind-address", ":8081",
		"address the health/readiness probe endpoints bind to")
	fs.StringVar(&pprofAddr, "pprof-bind-address",
		envx.LookupString("NODE_AUTOMATION_PPROF_BIND_ADDRESS", "127.0.0.1:9116"),
		"LOOPBACK-ONLY address the /debug/pprof endpoints bind to "+
			"(empty disables the listener; env "+
			"NODE_AUTOMATION_PPROF_BIND_ADDRESS feeds the default)")
	fs.BoolVar(&showVersion, "version", false, "print version and exit")
	fs.BoolVar(&leaderElect, "leader-elect", false,
		"enable leader election via a coordination.k8s.io Lease — "+
			"required when running more than one replica")
	// Lease timing knobs. 0 = unset: the matching *time.Duration field
	// in ctrl.Options stays nil and controller-runtime keeps its
	// compiled-in defaults (15s/10s/2s) — running without these flags
	// is byte-for-byte the old behavior. Deployments pass explicit
	// values via args (see node-automation-controller/deployment.yaml
	// in passiontech-fluxcd: 180s/120s/5s, sized for the multi-minute
	// Nebula dataplane blips of incident 2026-11-04 where the 10s
	// RenewDeadline was eaten by the 5s lease-client timeout →
	// "leader election lost" → fleet-wide manager restarts).
	// The required ordering LeaseDuration > RenewDeadline >
	// RetryPeriod*JitterFactor(1.2) is already enforced by client-go's
	// NewLeaderElector — an invalid combo fails mgr.Start → exit 1 →
	// visible CrashLoopBackOff, so no extra validation here.
	fs.DurationVar(&leaseDuration, "leader-elect-lease-duration", 0,
		"duration non-leader candidates wait before force-acquiring the "+
			"Lease; 0 keeps the controller-runtime default (15s)")
	fs.DurationVar(&renewDeadline, "leader-elect-renew-deadline", 0,
		"duration the leader retries renewing the Lease before giving "+
			"up; 0 keeps the controller-runtime default (10s)")
	fs.DurationVar(&retryPeriod, "leader-elect-retry-period", 0,
		"interval between Lease renew/acquire attempts; 0 keeps the "+
			"controller-runtime default (2s)")
	// Blast-radius allowlist: an empty value (the default) runs the
	// whole registry; otherwise only the named modules — or every
	// module in a named @group — wire their runnables. Metrics
	// predeclaration is NOT affected — every queue's series still
	// exists so /metrics shows the full fleet.
	fs.StringVar(&modulesFilter, "modules", "",
		"comma-separated module names or @groups to run (default: all); "+
			"names are the registry ops names from internal/registry "+
			"(health-sweep check names count as module names — a check "+
			"row still needs cluster-health-probes to run) and "+
			"@<group> expands to a whole section (e.g. @janitors)")
	fs.StringVar(&modeFlag, "mode", registry.ModeAll,
		"execution profile: all (default), auditor, or healer (ADR-108 Stage 2); "+
			"cannot be combined with -modules")
	fs.StringVar(&leaderIDFlag, "leader-election-id", "",
		"override coordination.k8s.io Lease name (defaults to "+
			leaderElectionID+" for all, node-ops-auditor.passiontech.dev for auditor, "+
			"node-ops-healer.passiontech.dev for healer)")
	opts := zap.Options{Development: false}
	opts.BindFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}

	if showVersion {
		fmt.Printf("node-automation-controller %s\n", version)
		return nil
	}

	ctrl.SetLogger(wrapShutdownLeaderLogger(zap.New(zap.UseFlagOptions(&opts)), sigCtx))
	log := ctrl.Log.WithName("main")

	if pprofAddr != "" {
		if err := httpx.ValidateLoopbackAddr(pprofAddr); err != nil {
			log.Error(err, "invalid -pprof-bind-address", "addr", pprofAddr)
			return err
		}
	}

	// Resolve the -mode / -modules allowlist before touching the cluster: an
	// unknown name or conflicting combination fails boot here (fail fast).
	moduleNames := registry.ParseModulesFlag(modulesFilter)
	normMode := strings.ToLower(strings.TrimSpace(modeFlag))
	if normMode == "" {
		normMode = registry.ModeAll
	}
	if normMode != registry.ModeAll && len(moduleNames) > 0 {
		return errors.New("-mode and -modules are mutually exclusive when -mode is not 'all'")
	}
	if normMode != registry.ModeAll {
		var merr error
		moduleNames, merr = registry.ResolveModeModules(normMode)
		if merr != nil {
			log.Error(merr, "invalid -mode")
			return merr
		}
	}
	effLeaderID := strings.TrimSpace(leaderIDFlag)
	if effLeaderID == "" {
		switch normMode {
		case registry.ModeAuditor:
			effLeaderID = leaderelect.DefaultAuditorLeaderElectionID
		case registry.ModeHealer:
			effLeaderID = leaderelect.DefaultHealerLeaderElectionID
		default:
			effLeaderID = leaderElectionID
		}
	}
	mods, err := registry.FilterModules(moduleNames)
	if err != nil {
		log.Error(err, "invalid -modules allowlist")
		return err
	}
	if len(moduleNames) > 0 {
		log.Info("modules allowlist active", "mode", normMode, "count", len(mods),
			"names", strings.Join(moduleNames, ","))
	}

	defaultHealStateLease := leaderelect.DefaultHealStateLeaseNameForMode(normMode)
	healStateLeaseName := strings.TrimSpace(envx.LookupString("NODE_AUTOMATION_HEAL_STATE_LEASE_NAME", defaultHealStateLease))
	safetyVerdictsLeaseName := strings.TrimSpace(envx.LookupString("NODE_AUTOMATION_SAFETY_VERDICTS_LEASE_NAME",
		leaderelect.DefaultSafetyVerdictsLeaseName))
	if normMode == registry.ModeHealer || (normMode == registry.ModeAuditor && safetyVerdictsLeaseName != "") {
		if err := leaderelect.ValidateSafetyVerdictsLeaseName(safetyVerdictsLeaseName, effLeaderID, healStateLeaseName); err != nil {
			log.Error(err, "invalid safety verdicts Lease configuration", "mode", normMode)
			return fmt.Errorf("invalid NODE_AUTOMATION_SAFETY_VERDICTS_LEASE_NAME in -mode=%s: %w", normMode, err)
		}
	}

	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	// The manager cache carries CustomResourceDefinitions (the
	// informer behind webhookguard's conversion census and the kine
	// census's size side table) — the type must be in the scheme for
	// the informer's protobuf-negotiated decodes to resolve it. The
	// generated AddToScheme registers the kind, its conversions and
	// its protobuf codecs in one call (client-go exposes no separate
	// "protobuf scheme" entry point; codec registration rides the
	// scheme builder).
	utilruntime.Must(apiextensionsv1.AddToScheme(scheme))

	cfg, err := ctrl.GetConfig()
	if err != nil {
		log.Error(err, "unable to get kubeconfig")
		return err
	}
	if err := tuneClientConfig(cfg); err != nil {
		log.Error(err, "unable to tune kube client config")
		return err
	}

	apiPressure := kube.NewAPIPressureTracker(kube.APIPressureConfig{
		Enabled: envx.Gate("NODE_AUTOMATION_API_SELF_THROTTLE_ENABLED", true),
	})
	kube.SetDefaultAPIPressureTracker(apiPressure)
	if apiPressure.Enabled() {
		prevWrap := cfg.WrapTransport
		cfg.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
			if prevWrap != nil {
				rt = prevWrap(rt)
			}
			return apiPressure.WrapTransport(rt)
		}
	}

	// The endpoint-guard warning filter is installed BEFORE anything
	// is built from this config — ctrl.NewManager first, then the
	// clients: the manager derives its own cached client and REST
	// mapper's transports from cfg when it is constructed, and
	// buildKubeClients clones the same config for the direct clients.
	// A handler assigned only after NewManager returns would reach
	// buildKubeClients but not the manager's captured copy of the
	// config, so the guard's Endpoints write on hosted planes could
	// still surface as a manager-side warning. Installing it here also
	// lets Setup reuse THIS dynamic client instead of cloning cfg into
	// a second one — which would duplicate the http.Transport and its
	// TLS connection pool just to silence one warning header.
	cfg.WarningHandler = k8sevents.NewWarningHandler()

	// leaseStolen is the LeaseLossWatchdog's flag, shared with the
	// releaseGuardedLock: once the watchdog proves a foreign holder it
	// sets the flag BEFORE cancelling the work context, so the old
	// leader's deferred tryRelease (LeaderElectionReleaseOnCancel)
	// is refused instead of wiping the new leader's Lease record.
	var leaseStolen atomic.Bool
	leaderNS := resolveLeaderNamespace()
	freezeNS := envx.Getenv("POD_NAMESPACE", leaderNS)

	// workCtx wraps the signal context so the LeaseLossWatchdog can
	// stop the entire manager on a proven foreign lease holder —
	// cancelling propagates to every runnable group (leader-gated
	// modules included) and the deferred leader-election release
	// runs under releaseGuardedLock, which leaseStolen has already
	// armed against clobbering the new holder's record.
	workCtx, workCancel := context.WithCancel(sigCtx)
	defer workCancel()
	// mgrDone closes when run() returns — i.e. after mgr.Start has
	// fully exited (or on any earlier boot failure, where the
	// process exits anyway). The election broadcaster's Shutdown
	// rides THIS channel, not workCtx.Done(): the watchdog's
	// workCancel fires mid-drain and must not kill the event sink
	// while leader-gated runnables are still stopping.
	mgrDone := make(chan struct{})
	defer close(mgrDone)
	// The guarded resource lock is built only when election is on —
	// ctrl.Options ignores the interface otherwise, and building it
	// unconditionally would spend three client constructions on a
	// binary that never campaigns.
	var leaderLock resourcelock.Interface
	if leaderElect {
		var err error
		leaderLock, err = buildLeaderLockWithID(cfg, scheme, leaderNS, effLeaderID,
			renewDeadline, &leaseStolen, mgrDone)
		if err != nil {
			log.Error(err, "unable to build leader election lock")
			return err
		}
	}
	clients, err := buildKubeClients(cfg)
	if err != nil {
		log.Error(err, "unable to create kube clients")
		return err
	}
	watchCRDs := canWatchCRDs(sigCtx, clients.cs, log)
	kube.SetCRDInformerEnabled(watchCRDs)
	watchPods := canWatchKubeSystemPods(sigCtx, clients.cs, log)
	kube.SetKubeSystemPodInformerEnabled(watchPods)

	crdSize := kube.NewCRDSizeTable(1024)
	mgr, err := ctrl.NewManager(managerConfig(cfg),
		buildMgrOptions(scheme, metricsAddr, probeAddr, leaderElect,
			leaseDuration, renewDeadline, retryPeriod, leaderNS, effLeaderID, leaderLock, crdSize, watchCRDs, watchPods))
	if err != nil {
		log.Error(err, "unable to create manager")
		return err
	}
	cs, dyn, meta := clients.cs, clients.dyn, clients.meta
	probeCS, probeDyn := clients.probeCS, clients.probeDyn
	probeMeta := clients.probeMeta

	// The global heal budget — the aggregate blast-radius cap every
	// heal-gated module shares (platform/heal consults it inside
	// AllowedV, so the per-target cooldowns keep working and only
	// the fleet-wide rate is throttled). NODE_AUTOMATION_HEAL_
	// BUDGET_MAX=0 disables the gate; the exhaustion counter is
	// wired through the package's hook because platform cannot
	// import internal/metrics (depguard leaf rule).
	heal.ConfigureBudget(
		envx.GetenvInt("NODE_AUTOMATION_HEAL_BUDGET_MAX", 10),
		envx.GetenvDuration("NODE_AUTOMATION_HEAL_BUDGET_WINDOW", 5*time.Minute))
	heal.SetBudgetExhaustedHook(metrics.HealBudgetExhaustedTotal.Inc)

	// The SSA ping-pong defense — a heal re-patching the same object
	// past the loop threshold inside the window while a Flux GitOps
	// manager owns fields on it skips the write and reports instead
	// of fighting the drift (platform/heal consults the gate at the
	// desired-state patch sites). NODE_AUTOMATION_HEAL_FLUX_CONFLICT_
	// LOOP_MAX=0 disables the gate; conflicts count on
	// node_automation_heal_gitops_conflict_total (alert
	// GitOpsAutoHealConflict) — fix the drift in Git, not in the
	// live object.
	heal.ConfigureFluxConflictLoop(
		envx.GetenvInt("NODE_AUTOMATION_HEAL_FLUX_CONFLICT_LOOP_MAX", 3),
		envx.GetenvDuration("NODE_AUTOMATION_HEAL_FLUX_CONFLICT_WINDOW", 30*time.Minute))
	heal.SetFluxConflictHook(func(sig heal.FluxConflictSignal) {
		metrics.HealGitOpsConflictTotal.WithLabelValues(sig.Manager).Inc()
		ctrl.Log.WithName("heal").Info("GitOpsAutoHealConflict: heal patch skipped — "+
			"Flux Heal-Revert Loop (fix the drift in Git)",
			"kind", sig.Kind, "namespace", sig.Namespace,
			"name", sig.Name, "manager", sig.Manager, "key", sig.Key)
	})

	// The per-target non-convergent circuit breaker — the other half
	// of the budget above: one (module,node) remediated 3 times
	// inside 3h without the target converging defers further
	// remediation until the window expires or the target reports
	// healthy (RecordTargetHealthy from each module's recovery path).
	shared.WireTargetBreakerWithContext(workCtx, cs)

	// Centralized Cluster Partition Guard (platform/heal): tracks
	// worker NotReady and shared newly-asserted NodeCondition
	// transitions across sweeps and freezes destructive heals when
	// >=30% of workers (min 2) degrade inside 5m until <15% remain.
	heal.ConfigurePartitionGuard(heal.PartitionGuardConfig{
		Enabled:    envx.Gate("NODE_AUTOMATION_PARTITION_GUARD_ENABLED", true),
		TripRatio:  envx.GetenvFloat("NODE_AUTOMATION_PARTITION_GUARD_TRIP_RATIO", heal.DefaultPartitionTripRatio),
		ClearRatio: envx.GetenvFloat("NODE_AUTOMATION_PARTITION_GUARD_CLEAR_RATIO", heal.DefaultPartitionClearRatio),
		Window:     envx.GetenvDuration("NODE_AUTOMATION_PARTITION_GUARD_WINDOW", heal.DefaultPartitionWindow),
		MinNodes:   envx.GetenvInt("NODE_AUTOMATION_PARTITION_GUARD_MIN_NODES", heal.DefaultPartitionMinNodes),
	})
	shared.WirePartitionGuardWithContext(workCtx, cs, leaderNS)

	// Wave 3 unified fleet-wide remediation disruption budget & cross-controller
	// managedFields revert-war guard (default observe-only; opt-in enforce via
	// NODE_AUTOMATION_GLOBAL_DISRUPTION_BUDGET_ENFORCE_ENABLED=true).
	heal.ConfigureGlobalDisruptionBudget(heal.GlobalDisruptionBudgetConfig{
		Enabled:      true,
		Enforce:      envx.Gate("NODE_AUTOMATION_GLOBAL_DISRUPTION_BUDGET_ENFORCE_ENABLED", false),
		MaxMutations: envx.GetenvInt("NODE_AUTOMATION_GLOBAL_DISRUPTION_BUDGET_MAX", heal.DefaultGlobalDisruptionMaxMutations),
		Window:       envx.GetenvDuration("NODE_AUTOMATION_GLOBAL_DISRUPTION_BUDGET_WINDOW", heal.DefaultGlobalDisruptionWindow),
		CordonPct:    envx.GetenvInt("NODE_AUTOMATION_GLOBAL_DISRUPTION_BUDGET_CORDON_PCT", heal.DefaultGlobalDisruptionCordonPct),
	})
	shared.WireGlobalDisruptionBudget(workCtx, cs, leaderNS)

	// Sibling Lease persistence for heal.Budget and heal.TargetBreaker:
	// survives controller restarts and leader failovers without touching
	// the active leader-election Lease. Empty disables persistence.
	// Skipped in -mode=auditor (read-only auditor never spends heal state);
	// default Lease name is mode-scoped so -mode=healer never collides with -mode=all.
	var healStateStore *leaderelect.HealStateStore
	if normMode != registry.ModeAuditor && healStateLeaseName != "" {
		healStateStore = leaderelect.NewHealStateStoreWithLeaderLease(cs, leaderNS, healStateLeaseName, effLeaderID,
			heal.DefaultPolicy(), ctrl.Log.WithName("heal-state-lease"))
		if leaderElect {
			healStateStore.LeaseStolen = &leaseStolen
			healStateStore.LeaderLeaseName = effLeaderID
			healStateStore.LeaderIdentity = leaderLock.Identity()
		} else {
			if err := healStateStore.Hydrate(sigCtx); err != nil {
				log.Info("WARN: boot heal-state Lease hydration failed — continuing in-RAM",
					"namespace", leaderNS, "lease", healStateLeaseName, "error", err)
			}
		}
		if err := mgr.Add(healStateStore); err != nil {
			log.Error(err, "unable to add heal state Lease persistence")
			return err
		}
	}

	// ADR-108 cross-process safety verdicts Lease: in split mode, -mode=auditor
	// publishes the 4 safety gates (StatefulQuorumGate, RegistryAuthFreeze,
	// external etcd CP freeze trips, RecoveryPacer storm signals) and
	// -mode=healer reads them with fail-closed semantics when stale/unreadable.
	switch normMode {
	case registry.ModeAuditor:
		if safetyVerdictsLeaseName != "" {
			svStore := leaderelect.NewSafetyVerdictStore(cs, leaderNS, safetyVerdictsLeaseName,
				leaderelect.SafetyVerdictModeWriter, heal.DefaultPolicy(),
				ctrl.Log.WithName("safety-verdicts-writer"), effLeaderID, healStateLeaseName)
			if leaderElect {
				svStore.LeaseStolen = &leaseStolen
			}
			if err := mgr.Add(svStore); err != nil {
				log.Error(err, "unable to add safety verdicts writer")
				return err
			}
		}
	case registry.ModeHealer:
		heal.DefaultPolicy().RequireCrossProcessSafety(heal.DefaultStatefulQuorumMaxAge)
		svStore := leaderelect.NewSafetyVerdictStore(probeCS, leaderNS, safetyVerdictsLeaseName,
			leaderelect.SafetyVerdictModeReader, heal.DefaultPolicy(),
			ctrl.Log.WithName("safety-verdicts-reader"), effLeaderID, healStateLeaseName)
		if err := svStore.SyncOnce(sigCtx); err != nil {
			log.Info("WARN: boot safety-verdicts Lease hydration failed — healer gates will fail closed until fresh verdicts arrive",
				"namespace", leaderNS, "lease", safetyVerdictsLeaseName, "error", err)
		}
		if err := mgr.Add(svStore); err != nil {
			log.Error(err, "unable to add safety verdicts reader")
			return err
		}
	}

	dryRunRaw := envx.Getenv("NODE_AUTOMATION_DRY_RUN_MODULES", "")
	dryRunSel, err := registry.ResolveDryRunModules(dryRunRaw)
	if err != nil {
		log.Error(err, "invalid NODE_AUTOMATION_DRY_RUN_MODULES", "value", dryRunRaw)
		return err
	}
	if normMode == registry.ModeAuditor {
		// ADR-108 split-RBAC safety: -mode=auditor is strictly read-only, so
		// force dry-run across all auditor modules (cluster-health-probes,
		// admission-webhook-guard, pdb-deadlock-watchdog, csr-watcher, etc.)
		// blocking both K8s mutations and external SQL/HTTP mutations.
		dryRunSel.All = true
	}
	heal.ConfigureDryRun(dryRunSel.All, dryRunSel.Modules)
	shared.WireDryRun(cs)
	if dryRunSel.All || len(dryRunSel.Modules) > 0 {
		log.Info("dry-run self-heal mode active",
			"all", dryRunSel.All, "moduleCount", len(dryRunSel.Modules),
			"raw", dryRunRaw)
	}

	shared.WireEscalation()
	escalationURL := envx.Getenv("HOLMES_ESCALATION_WEBHOOK_URL", "")
	escalationToken := envx.Getenv("HOLMES_ESCALATION_AUTH_TOKEN", "")
	if err := heal.ConfigureEscalation(heal.EscalationConfig{
		WebhookURL: escalationURL,
		AuthToken:  escalationToken,
	}); err != nil {
		log.Info("WARN: invalid HOLMES_ESCALATION_WEBHOOK_URL — guardrail escalation disabled (fail-open)",
			"error", err)
	} else if escalationURL != "" {
		log.Info("guardrail escalation webhook enabled",
			"hasAuthToken", escalationToken != "")
	}
	defer func() {
		dctx, dcancel := context.WithTimeout(context.Background(), httpx.DefaultShutdownBudget)
		defer dcancel()
		shared.ShutdownTargetBreaker(dctx)
		shared.ShutdownPartitionGuard(dctx)
		shared.ShutdownGlobalDisruptionBudget(dctx)
		heal.ShutdownEscalation(dctx)
	}()

	// NodeReader on the shared verdict: the maintenance mutex's node
	// census (active-cordon signal) rides the manager's informer
	// cache — the same CachedNodeReader posture clusterhealthprobes
	// wires — instead of a direct apiserver LIST per TTL evaluation.
	census := kube.NewSharedCensus(kube.DefaultSharedCensusTTL)
	census.BaseCtx = workCtx
	defer census.Close()

	nodeReader := kube.CachedNodeReader(mgr.GetClient())
	topology := kube.NewTopologyDetector(kube.TopologyOpts{
		CS:         probeCS,
		Dyn:        probeDyn,
		NodeReader: nodeReader,
		Mode:       kube.TopologyModeFromEnv(),
		OnObserve: func(t kube.ClusterTopology) {
			metrics.ObserveClusterTopology(t.CPHosting, t.IsK0smotronManagement)
		},
	})

	deps := shared.Deps{Mgr: mgr, CS: cs, Dyn: dyn, Meta: meta,
		ProbeCS: probeCS, ProbeDyn: probeDyn, ProbeMeta: probeMeta,
		Maintenance: &maintenance.Verdict{
			NodeReader:      nodeReader,
			FreezeNamespace: freezeNS,
		},
		CRDSize:  crdSize,
		Census:   census,
		Topology: topology,
		ReadFile: os.ReadFile,
		Log:      ctrl.Log}
	if err := registry.SetupModules(deps, mods); err != nil {
		return err
	}

	// selfheal-alert-coverage fast dead-leader lease preemption: without it a leader
	// whose node dies holds the 180s LeaseDuration while every heal
	// module on the standby idles. The sweep runs on every replica
	// and shortens the Lease to 1s only when the holder is provably
	// dead — gated on -leader-elect because without election there
	// is no Lease object to preempt.
	if leaderElect {
		if err := mgr.Add(&leasePreemptRunnable{
			// probeCS, not cs: the preemptor's Lease/pod/node reads
			// are exactly the watch-cache-served snapshots the probe
			// clientset exists for — a dead-holder proof must not
			// queue behind the shared client's heavier reads.
			preemptor: &leaderelect.Preemptor{CS: probeCS, Namespace: leaderNS, LeaseName: effLeaderID},
			log:       ctrl.Log.WithName("leader-lease-preemptor"),
		}); err != nil {
			log.Error(err, "unable to add leader lease preemptor")
			return err
		}
		// LeaseLossWatchdog: the leader-side half of the same
		// contract — poll the Lease every 5s and, on a foreign
		// holder, cancel the work context below so all leader-gated
		// modules stop inside one poll interval instead of riding
		// out the Active-Active Split-Brain window.
		if err := mgr.Add(&leaseLossWatchdog{
			cs:            probeCS,
			namespace:     leaderNS,
			leaseName:     effLeaderID,
			selfID:        leaderLock.Identity(),
			stolen:        &leaseStolen,
			cancel:        workCancel,
			log:           ctrl.Log.WithName("lease-loss-watchdog"),
			renewDeadline: renewDeadline,
			retryPeriod:   retryPeriod,
		}); err != nil {
			log.Error(err, "unable to add lease loss watchdog")
			return err
		}
	}

	// cluster-maintenance-stamper: the dedicated L1↔L3 write half —
	// the ONLY writer of passiontech.dev/cluster-maintenance-until
	// (Verdict.Active is read-only): stamps it on every node under
	// cluster upgrade, or only the target node under node-level
	// maintenance, and removes controller-owned stamps once
	// maintenance ends. First pass on Start, then every 30s. Plain
	// Runnable ⇒ leader-gated when election is on, always-on in
	// single-replica mode. Skipped in -mode=auditor (read-only RBAC
	// cannot patch Nodes; -mode=healer owns Node maintenance stamping).
	if normMode != registry.ModeAuditor {
		if err := mgr.Add(&maintenanceStamperRunnable{
			cs: cs, dyn: dyn, nodeReader: mgr.GetClient(),
			log:     ctrl.Log.WithName("cluster-maintenance-stamper"),
			tracker: maintenance.StampTracker{FreezeNamespace: freezeNS},
		}); err != nil {
			log.Error(err, "unable to add cluster maintenance stamper")
			return err
		}
	}

	liveness := shared.NewLiveness()
	workCtx = shared.WithLiveness(workCtx, liveness)

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		log.Error(err, "unable to add healthz check")
		return err
	}
	if err := mgr.AddHealthzCheck("periodic-loops", liveness.Check); err != nil {
		log.Error(err, "unable to add periodic-loops healthz check")
		return err
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		log.Error(err, "unable to add readyz check")
		return err
	}
	if err := mgr.AddReadyzCheck("informer-cache", func(req *http.Request) error {
		if workCtx.Err() != nil {
			return errors.New("manager shutting down")
		}
		cctx, cancel := context.WithTimeout(req.Context(), 50*time.Millisecond)
		defer cancel()
		if !mgr.GetCache().WaitForCacheSync(cctx) {
			return errors.New("informer cache not synced")
		}
		return nil
	}); err != nil {
		log.Error(err, "unable to add informer-cache readyz check")
		return err
	}

	var pprofBind string
	var pprofErr atomic.Pointer[error]
	if pprofAddr != "" {
		pprofSrv, err := httpx.New(pprofAddr, pprofx.NewMux(), pprofServerOpts)
		if err != nil {
			log.Error(err, "unable to bind pprof loopback listener", "addr", pprofAddr)
			return err
		}
		pprofBind = pprofSrv.Addr()
		defer func() {
			sctx, scancel := context.WithTimeout(context.Background(), httpx.DefaultShutdownBudget)
			defer scancel()
			if serr := pprofSrv.Shutdown(sctx); serr != nil {
				log.Error(serr, "pprof loopback server shutdown failed")
			}
		}()
		pprofErrCh := pprofSrv.Serve()
		go func() {
			if err := <-pprofErrCh; err != nil {
				pprofErr.Store(&err)
				workCancel()
			}
		}()
	}

	log.Info("starting manager", "version", version,
		"leaderElection", leaderElect, "metricsAddr", metricsAddr,
		"probeAddr", probeAddr, "pprofAddr", pprofBind,
		// 0s in this line means "controller-runtime default" — see the
		// flag comments above.
		"leaseDuration", leaseDuration, "renewDeadline", renewDeadline,
		"retryPeriod", retryPeriod)
	if err := mgr.Start(workCtx); err != nil {
		log.Error(err, "manager exited")
		return err
	}
	if ep := pprofErr.Load(); ep != nil {
		log.Error(*ep, "pprof loopback server exited")
		return *ep
	}
	return nil
}

// pprofServerOpts keeps the loopback-only profile listener bounded
// against slowloris headers/reads while leaving WriteTimeout at 0 so
// pprof.Profile/Trace legitimately outlive their sampling windows.
var pprofServerOpts = httpx.Opts{
	ReadHeaderTimeout: 5 * time.Second,
	ReadTimeout:       15 * time.Second,
	WriteTimeout:      0,
	IdleTimeout:       60 * time.Second,
}

func canWatchCRDs(ctx context.Context, cs kubernetes.Interface, log logr.Logger) bool {
	return canListWatchResource(ctx, cs, log,
		"apiextensions.k8s.io", "customresourcedefinitions", "",
		"SSAR denied or failed for CRD informer — falling back to targeted dynamic reads")
}

func canWatchKubeSystemPods(ctx context.Context, cs kubernetes.Interface, log logr.Logger) bool {
	return canListWatchResource(ctx, cs, log,
		"", "pods", "kube-system",
		"SSAR denied or failed for kube-system Pod informer — falling back to direct Pod reads")
}

func canListWatchResource(ctx context.Context, cs kubernetes.Interface, log logr.Logger,
	group, resource, namespace, deniedMsg string) bool {
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, verb := range []string{"list", "watch"} {
		sar := &authv1.SelfSubjectAccessReview{
			Spec: authv1.SelfSubjectAccessReviewSpec{
				ResourceAttributes: &authv1.ResourceAttributes{
					Group:     group,
					Resource:  resource,
					Namespace: namespace,
					Verb:      verb,
				},
			},
		}
		res, err := cs.AuthorizationV1().SelfSubjectAccessReviews().Create(
			sctx, sar, metav1.CreateOptions{})
		if err != nil || res == nil || !res.Status.Allowed {
			log.Info(deniedMsg,
				"verb", verb, "allowed", res != nil && res.Status.Allowed, "error", err)
			return false
		}
	}
	return true
}
