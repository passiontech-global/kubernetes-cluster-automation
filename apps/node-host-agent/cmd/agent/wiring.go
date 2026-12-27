// wiring.go — the subsystem registry: one Descriptor per subsystem,
// in the same startup order the sequential wiring blocks used to
// run. Every entry reads the shared inputs off *wiring (computed
// once in buildAgentConfig) and the wire loop appends to
// w.subsystems — the startup order of that slice is unchanged.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/agent"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/apiprober"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/concoursecache"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/hostconfig"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/hostmetrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/hubsync"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/janitor"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/nethealth"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/nodereporter"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/rebootexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/selffence"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/sweeper"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// wiring carries the shared inputs buildAgentConfig computes once —
// the registry the subsystems register on, the lazy shared kube
// clientset, and the hostctx.Deps watchdog/host-context bundle (the
// watchdog conf + its per-cycle reloader, the systemd client, and
// every resolved host path/dir/env-derived knob) — so each
// descriptor's Build closure reads them instead of re-deriving and
// splices w.Deps straight into the subsystem EnvDeps.
type wiring struct {
	reg        *prometheus.Registry
	subsystems []agent.Subsystem

	// Per-descriptor wire outcome, recorded by resolveAndBuild:
	// resolved is the RESOLVED enable mode (env flag vs default,
	// ModeAuto run through Auto) — true even when a needs-gate or
	// Build failure keeps the subsystem out of w.subsystems; built
	// marks only the descriptors that appended. The startup log
	// splits the missing names on the pair: resolved-off → "off",
	// resolved-on-but-not-built → "skipped".
	resolved map[string]bool
	built    map[string]bool

	csOnce func() (kubernetes.Interface, error)

	// coord is the ONE shared nodecoord.Coord every consumer gets —
	// the annotation cache, confirmed-window memory and the
	// singleflight fetch are process-wide state, so per-subsystem
	// handles would each keep their own (and stampede the apiserver
	// independently). Built lazily by coordOnce on first use.
	coordMu sync.Mutex
	coord   *nodecoord.Coord

	// census is the ONE shared kubeutil.ClusterCensus reflector cache shared
	// between nethealth and workerhygiene (OPT-1), eliminating
	// periodic cluster-wide paginated LISTs. Built lazily on first use.
	censusMu        sync.Mutex
	census          *kubeutil.ClusterCensus
	censusStartOnce sync.Once
	apiPressure     *kubeutil.APIPressureTracker
	daemonCtxMu     sync.Mutex
	daemonCtx       context.Context

	// coord is the ONE shared nodecoord.Coord every consumer gets.
	// In pod mode when csOnce() transiently fails at boot, lazyCoord
	// adapts the shared *nodecoord.Coord so optional consumers hold the
	// same instance and upgrade automatically once csOnce() succeeds.
	lazyCoord *lazyCoordAdapter

	// Deps is the shared watchdog/host context — embedded so the
	// Build closures read w.Watchdog, w.HostPath(...), w.VarsDir
	// etc. directly and splice w.Deps into every EnvDeps.
	hostctx.Deps

	standalone bool
	defKube    bool

	podName string
}

// Needs marks which shared inputs a descriptor's Build consumes —
// the wire loop gates on them before Build runs: an empty node/pod
// name or a kube-client build failure skips the subsystem (never
// fatal: the metrics/probe endpoints and other subsystems still
// serve), and PodModeOnly entries never run on standalone hosts.
type Needs struct {
	Kube           bool // lazily-built shared clientset via csOnce
	NodeName       bool // non-empty resolved node name
	PodName        bool // non-empty POD_NAME
	PodModeOnly    bool // skipped when w.standalone
	StandaloneOnly bool // skipped when !w.standalone
}

// Descriptor is one row of the subsystem registry: the env flag and
// its tri-state default, an optional auto-detect for the resolved
// ModeAuto, the shared-input gates, and the Build closure that
// constructs the subsystem. Build closures are the only place
// subsystem packages are referenced — the wire loop is generic.
type Descriptor struct {
	Name string
	// EnvFlag is the NODE_HOST_AGENT_ENABLE_* knob; empty means "no
	// env gate".
	EnvFlag string
	// Default is the mode an unset, empty, "auto" or unrecognised
	// flag resolves to; ModeAuto defers the decision to Auto.
	Default envx.Mode
	// Auto resolves a ModeAuto flag to enabled/disabled (nil → off).
	Auto  func(w *wiring) bool
	Needs Needs
	// Build constructs the subsystem(s) this descriptor contributes,
	// in append order; cs is the shared lazily-built clientset and
	// is non-nil only when Needs.Kube is set. Most descriptors
	// return exactly one subsystem — hostmetrics may return two
	// (the latch ticker plus the standalone textfile writer). A
	// non-nil error logs "<name> setup failed" and the descriptor
	// is held back from Config.Subsystems.
	Build func(w *wiring, cs kubernetes.Interface) ([]agent.Subsystem, error)
}

// subsOf adapts a single-subsystem constructor result to the
// []agent.Subsystem Build shape — the generic lets each Build
// closure pass its New(...) call straight through instead of
// unwrapping the concrete (T, error) pair.
func subsOf[S agent.Subsystem](s S, err error) ([]agent.Subsystem, error) {
	if err != nil {
		return nil, err
	}
	return []agent.Subsystem{s}, nil
}

// std is the shared Build-closure body for the plain descriptors:
// the EnvDeps → ConfigFromEnv → New → subsOf pipeline each one
// repeats. deps is the package EnvDeps already spliced with its
// shared inputs (w.Deps, the lazily-built kube client, a resolved
// hostname, …); cfgFn/newFn are the package's ConfigFromEnv/New
// pair. The bespoke descriptors (concourse-cache, hostmetrics,
// hubsync) keep their own Build bodies.
func std[D any, C any, S agent.Subsystem](w *wiring, deps D,
	cfgFn func(D) C,
	newFn func(C, prometheus.Registerer) (S, error),
) ([]agent.Subsystem, error) {
	return subsOf(newFn(cfgFn(deps), w.reg))
}

// coordOnce returns the shared nodecoord.Coord bound to the shared
// clock — every subsystem that needs the L1↔L3 maintenance gate
// reads the same cached verdict instead of building (and fetching)
// its own. Passing cs == nil initializes a shared lazy-retry adapter
// that resolves the clientset cleanly once csOnce() succeeds.
func (w *wiring) coordOnce(cs kubernetes.Interface) *nodecoord.Coord {
	w.coordMu.Lock()
	defer w.coordMu.Unlock()
	if w.coord == nil {
		if cs != nil {
			c := nodecoord.NewKube(w.Deps.NodeName, cs)
			c.Now = w.Clock.Now
			w.coord = c
		} else {
			a := &lazyCoordAdapter{
				nodeName: w.Deps.NodeName,
				nowFn:    w.Clock.Now,
				csOnce:   w.csOnce,
			}
			w.lazyCoord = a
			w.coord = a.coord()
		}
		return w.coord
	}
	if cs != nil && w.lazyCoord != nil {
		w.lazyCoord.bind(cs)
	}
	return w.coord
}

// optionalKubeCoord resolves cs and the shared *nodecoord.Coord for
// subsystems that can still run without Kubernetes (e.g. standalone hubs).
// When csOnce() fails transiently in pod mode (!w.standalone), it returns a
// shared lazy *nodecoord.Coord so maintenance gates engage once the API
// client recovers instead of remaining permanently disabled.
func (w *wiring) optionalKubeCoord() (kubernetes.Interface, *nodecoord.Coord) {
	if w.NodeName == "" {
		return nil, nil
	}
	if cs, err := w.csOnce(); err == nil {
		return cs, w.coordOnce(cs)
	}
	if w.standalone {
		return nil, nil
	}
	return nil, w.coordOnce(nil)
}

type lazyCoordAdapter struct {
	nodeName string
	nowFn    func() time.Time
	csOnce   func() (kubernetes.Interface, error)

	mu   sync.Mutex
	real *nodecoord.Coord
}

func (a *lazyCoordAdapter) bind(cs kubernetes.Interface) *nodecoord.Coord {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.real == nil && cs != nil {
		c := nodecoord.NewKube(a.nodeName, cs)
		c.Now = a.nowFn
		a.real = c
	}
	return a.real
}

func (a *lazyCoordAdapter) resolve() (*nodecoord.Coord, error) {
	a.mu.Lock()
	if a.real != nil {
		c := a.real
		a.mu.Unlock()
		return c, nil
	}
	a.mu.Unlock()
	cs, err := a.csOnce()
	if err != nil {
		return nil, err
	}
	return a.bind(cs), nil
}

func (a *lazyCoordAdapter) coord() *nodecoord.Coord {
	return &nodecoord.Coord{
		Now: a.nowFn,
		GetNode: func(ctx context.Context) (map[string]string, []string, error) {
			c, err := a.resolve()
			if err != nil {
				return nil, nil, err
			}
			return c.GetNode(ctx)
		},
		GetAnnos: func(ctx context.Context) (map[string]string, error) {
			c, err := a.resolve()
			if err != nil {
				return nil, err
			}
			return c.GetAnnos(ctx)
		},
		PatchNodeStatus: func(ctx context.Context, cond nodecoord.StatusCondition) error {
			c, err := a.resolve()
			if err != nil {
				return err
			}
			return c.PatchNodeStatus(ctx, cond)
		},
		PatchPodAnno: func(ctx context.Context, ns, name string, annos map[string]string) error {
			c, err := a.resolve()
			if err != nil {
				return err
			}
			return c.PatchPodAnno(ctx, ns, name, annos)
		},
	}
}

func (w *wiring) setDaemonCtx(ctx context.Context) {
	w.daemonCtxMu.Lock()
	w.daemonCtx = ctx
	w.daemonCtxMu.Unlock()
	w.maybeStartCensus()
}

func (w *wiring) maybeStartCensus() {
	w.daemonCtxMu.Lock()
	ctx := w.daemonCtx
	w.daemonCtxMu.Unlock()
	if ctx == nil {
		return
	}
	w.censusMu.Lock()
	census := w.census
	w.censusMu.Unlock()
	if census == nil {
		return
	}
	w.censusStartOnce.Do(func() {
		census.Start(ctx)
	})
}

// censusOnce returns the shared kubeutil.ClusterCensus reflector cache so
// nethealth and workerhygiene/runtime_udp_stale share one minimal-projection
// watch store instead of issuing independent cluster-wide LISTs (OPT-1).
func (w *wiring) censusOnce(cs kubernetes.Interface) *kubeutil.ClusterCensus {
	if cs == nil {
		return nil
	}
	w.censusMu.Lock()
	defer w.censusMu.Unlock()
	if w.census == nil {
		w.census = kubeutil.NewClusterCensus(cs, w.Clock.Now)
		w.census.SetPressureTracker(w.apiPressure)
	}
	return w.census
}

// lazyCensus initializes (if needed) and starts the shared ClusterCensus
// once a lazily recovered clientset becomes available after startup.
func (w *wiring) lazyCensus(cs kubernetes.Interface) *kubeutil.ClusterCensus {
	c := w.censusOnce(cs)
	w.maybeStartCensus()
	return c
}

// onOff adapts a bool default (the standalone-flipped defKube) to the
// tri-state flag model.
func onOff(b bool) envx.Mode {
	if b {
		return envx.ModeOn
	}
	return envx.ModeOff
}

// descriptors is the subsystem registry — the ordered table the wire
// loop drives. The per-entry doc comments carry the rationale the old
// wire* methods documented; entry order IS the startup order.
func (w *wiring) descriptors() []Descriptor {
	return []Descriptor{
		// sweeper: openebs orphan pvc-* dir cleanup.
		{
			Name:    "sweeper",
			EnvFlag: envnames.EnvEnableSweeper,
			Default: onOff(w.defKube),
			Needs:   Needs{Kube: true},
			Build: func(w *wiring, cs kubernetes.Interface) ([]agent.Subsystem, error) {
				return std(w, sweeper.EnvDeps{Deps: w.Deps, Client: cs,
					Coord: w.coordOnce(cs), Pressure: w.apiPressure},
					sweeper.ConfigFromEnv, sweeper.New)
			},
		},
		// concourse-cache: native shared-cache pruner.
		// Pure host-fs work — no kube client — but it only makes
		// sense on nodes running concourse workers, so standalone
		// hosts default it off. Replaces the old CronJob + pods/exec
		// path.
		{
			Name:    "concourse-cache",
			EnvFlag: envnames.EnvEnableConcourseCache,
			Default: onOff(w.defKube),
			Build: func(w *wiring, _ kubernetes.Interface) ([]agent.Subsystem, error) {
				knobs := concoursecache.ConfigFromEnv()
				pr, err := concoursecache.New(knobs.Config, w.reg)
				if err != nil {
					return nil, err
				}
				return []agent.Subsystem{pr.Runner(knobs.CacheRoot, knobs.Interval)}, nil
			},
		},
		// apiprober: apiserver watch-cache wedge guard.
		// "auto" (default) = enabled; a missing socket is NOT a
		// startup gate — the prober self-gates each cycle
		// (cycles{no_socket}, logged once per state-change) so it
		// stays quiet on controllers and still comes alive when
		// api-local-lb is installed after this pod started. "false"
		// disables explicitly.
		// /etc/api-backend-guard.conf is rendered by hostconfig on
		// api-lb VMs — the fallback layer below the env vars for the
		// socket/backend/backends/mode/token/ca knobs (env →
		// guard.conf → compiled default). Absent elsewhere — zero
		// value.
		{
			Name:    "apiprober",
			EnvFlag: envnames.EnvEnableApiprober,
			Default: envx.ModeOn,
			Build: func(w *wiring, _ kubernetes.Interface) ([]agent.Subsystem, error) {
				return std(w, apiprober.EnvDeps{Deps: w.Deps},
					apiprober.ConfigFromEnv, apiprober.New)
			},
		},
		// hostmetrics: scrape-time collector + latch-ticker
		// subsystem.
		// BUG-H5: the latch-maintenance ticker runs in BOTH modes —
		// on the DaemonSet Prometheus may not scrape for long
		// stretches, so latches can't ride Collect() alone; the
		// collector registers on the shared registry AND its Latches
		// half runs as the subsystem.
		{
			Name:    "hostmetrics",
			EnvFlag: envnames.EnvEnableHostmetrics,
			Default: envx.ModeOn,
			Build: func(w *wiring, _ kubernetes.Interface) ([]agent.Subsystem, error) {
				var coord *nodecoord.Coord
				if !w.standalone && w.NodeName != "" {
					_, coord = w.optionalKubeCoord()
				}
				hm := hostmetrics.New(hostmetrics.ConfigFromEnv(hostmetrics.EnvDeps{
					Deps:                w.Deps,
					Coord:               coord,
					Standalone:          w.standalone,
					OverlayEgressRelays: w.Watchdog.OverlayEgressRelays,
					NebulaNet:           w.Watchdog.NebulaNet,
				}))
				// Registration is fallible — a duplicate/conflicting
				// collector must surface as "hostmetrics setup
				// failed", not a MustRegister panic.
				if err := hm.Register(w.reg); err != nil {
					return nil, fmt.Errorf("register hostmetrics collector: %w", err)
				}
				subs := []agent.Subsystem{hm.Latches()}
				// Standalone hosts have no Prometheus scrape — the
				// legacy prom_emit contract is kept by rendering the
				// same series into the node-exporter textfile dir on
				// a ticker (appended after the latch ticker, same as
				// the old Extra hook).
				if w.standalone {
					subs = append(subs, cycle.Every(
						"hostmetrics-textfile",
						envx.Duration(envnames.EnvTextfileInterval,
							30*time.Second),
						func(ctx context.Context) {
							if err := hm.WriteTextfile(w.TextfileDir); err != nil {
								logger().Error("hostmetrics textfile write failed",
									"dir", w.TextfileDir, "error", err)
							}
						}))
				}
				return subs, nil
			},
		},
		// workerhygiene: worker-only watchdog checks.
		// Needs a node name (pods are filtered by spec.nodeName) and
		// a kube client; either missing skips the subsystem — never
		// aborts the agent. The DaemonSet sets
		// NODE_HOST_AGENT_NODE_NAME and NODE_NAME via the downward
		// API — the explicit override env wins.
		{
			Name:    "workerhygiene",
			EnvFlag: envnames.EnvEnableHygiene,
			Default: onOff(w.defKube),
			Needs:   Needs{Kube: true, NodeName: true},
			Build: func(w *wiring, cs kubernetes.Interface) ([]agent.Subsystem, error) {
				return std(w, workerhygiene.EnvDeps{Deps: w.Deps, Client: cs,
					Coord: w.coordOnce(cs), Census: w.censusOnce(cs)},
					workerhygiene.ConfigFromEnv, workerhygiene.New)
			},
		},
		// nethealth: DNS/overlay/nebula/fail2ban watchdog modules.
		// Runs on workers AND hub nodes; no kube client needed.
		{
			Name:    "nethealth",
			EnvFlag: envnames.EnvEnableNethealth,
			Default: envx.ModeOn,
			Build: func(w *wiring, _ kubernetes.Interface) ([]agent.Subsystem, error) {
				// nodecoord is optional: nethealth runs on standalone
				// hub nodes too where no kube clientset exists. In pod
				// mode a transient boot failure falls back to the shared
				// lazy Coord and lazy KubeClientFn/CensusFn rather than
				// disabling cluster-aware checks and holds forever.
				cs, coord := w.optionalKubeCoord()
				var clientFn func() (kubernetes.Interface, error)
				var censusFn func(kubernetes.Interface) *kubeutil.ClusterCensus
				if !w.standalone && cs == nil && w.NodeName != "" {
					clientFn = w.csOnce
					censusFn = w.lazyCensus
				}
				return std(w, nethealth.EnvDeps{
					Deps:         w.Deps,
					Coord:        coord,
					Client:       cs,
					Census:       w.censusOnce(cs),
					KubeClientFn: clientFn,
					CensusFn:     censusFn,
					NodeName:     w.NodeName,
				}, nethealth.ConfigFromEnv, nethealth.New)
			},
		},
		// janitor: watchdog-state latch reaper + retired-unit sweep.
		// Pure host-fs/systemd work — runs on every node class
		// (workers, controllers, standalone hubs): the shared state
		// dir accumulates latches from every subsystem and ghost unit
		// records outlive the pruned unit files. No kube client
		// needed.
		{
			Name:    "janitor",
			EnvFlag: envnames.EnvEnableJanitor,
			Default: envx.ModeOn,
			Build: func(w *wiring, _ kubernetes.Interface) ([]agent.Subsystem, error) {
				return std(w, janitor.EnvDeps{Deps: w.Deps},
					janitor.ConfigFromEnv, janitor.New)
			},
		},
		// nodereporter: state latches → NodeConditions/Events.
		// Replaces the NPD watchdog-state/filelog monitors; needs the
		// kube client and a node name.
		{
			Name:    "nodereporter",
			EnvFlag: envnames.EnvEnableReporter,
			Default: onOff(w.defKube),
			Needs:   Needs{Kube: true, NodeName: true},
			Build: func(w *wiring, cs kubernetes.Interface) ([]agent.Subsystem, error) {
				return std(w, nodereporter.EnvDeps{Deps: w.Deps, Client: cs},
					nodereporter.ConfigFromEnv, nodereporter.New)
			},
		},
		// controllerhygiene: control-plane guards.
		// "auto" (default): enabled iff this host runs k0scontroller —
		// workers and bare API LB VMs self-disable.
		{
			Name:    "controllerhygiene",
			EnvFlag: envnames.EnvEnableControllerhygiene,
			Default: envx.ModeAuto,
			Auto: func(w *wiring) bool {
				return controllerhygiene.ShouldRun(w.HostRoot)
			},
			Build: func(w *wiring, _ kubernetes.Interface) ([]agent.Subsystem, error) {
				// nodecoord is optional: controllerhygiene keeps
				// running without kube, using the shared lazy Coord in pod mode.
				cs, coord := w.optionalKubeCoord()
				var clientFn func() (kubernetes.Interface, error)
				if !w.standalone && cs == nil {
					clientFn = w.csOnce
				}
				cfg := controllerhygiene.ConfigFromEnv(controllerhygiene.EnvDeps{
					Deps:         w.Deps,
					Coord:        coord,
					Client:       cs,
					KubeClientFn: clientFn,
				})
				if ratio, ok := testStatFSFreeRatio(); ok {
					const total int64 = 100 << 30
					free := int64(ratio * float64(total))
					cfg.StatFSFn = func(string) (int64, int64, error) { return free, total, nil }
				}
				return subsOf(controllerhygiene.New(cfg, w.reg))
			},
		},
		// hostconfig: declarative host converger.
		// "auto" (default): enabled iff the vars dir actually carries
		// defaults.yaml — pods without the node-config-vars mount and
		// standalone hosts without config self-disable.
		{
			Name:    "hostconfig",
			EnvFlag: envnames.EnvEnableHostconfig,
			Default: envx.ModeAuto,
			Auto: func(w *wiring) bool {
				_, err := os.Stat(filepath.Join(w.VarsDir, "defaults.yaml"))
				return err == nil
			},
			Build: func(w *wiring, _ kubernetes.Interface) ([]agent.Subsystem, error) {
				hostname, _ := os.Hostname()
				_, coord := w.optionalKubeCoord()
				return std(w, hostconfig.EnvDeps{Deps: w.Deps, Hostname: hostname, Coord: coord},
					hostconfig.ConfigFromEnv, hostconfig.New)
			},
		},
		// hubsync: SSH converge of standalone targets.
		// Pod-mode only (it IS the converge fleet's client side — a
		// standalone target never converges other targets). Default
		// ModeOn preserves legacy DaemonSet behaviour when unset;
		// setting NODE_HOST_AGENT_ENABLE_HUBSYNC=false skips building
		// hubsync completely so worker pods never start leaseLoop.
		{
			Name:    "hubsync",
			EnvFlag: envnames.EnvEnableHubsync,
			Default: envx.ModeOn,
			Needs:   Needs{Kube: true, PodName: true, PodModeOnly: true},
			Build: func(w *wiring, cs kubernetes.Interface) ([]agent.Subsystem, error) {
				var coord *nodecoord.Coord
				if w.NodeName != "" {
					coord = w.coordOnce(cs)
				}
				hsCfg := hubsync.ConfigFromEnv(hubsync.EnvDeps{
					Deps:        w.Deps,
					Client:      cs,
					Identity:    w.podName,
					LocalBinary: resolveLocalBinary(),
					BuildEpoch:  hubsync.ParseBuildEpoch(buildEpoch),
					Coord:       coord,
				})
				if !hubsync.Enabled(hsCfg.SSHKeyPath) {
					logger().Info("hubsync: converge key not mounted yet — polling until it appears",
						"path", hsCfg.SSHKeyPath)
				}
				return subsOf(hubsync.New(hsCfg, w.reg))
			},
		},
		// kinedb: kine DB VM probe/compact-guard/maintenance.
		// "auto" (default): Detect() — the postgres .env exists under
		// hostRoot or a kine_db:true extra-host entry names this
		// host.
		{
			Name:    "kinedb",
			EnvFlag: envnames.EnvEnableKinedb,
			Default: envx.ModeAuto,
			Needs:   Needs{StandaloneOnly: true},
			Auto: func(w *wiring) bool {
				// Auto-enable only in standalone systemd mode so DaemonSet
				// pods on nodes with /opt/apps/postgres/.env never auto-enable
				// container-CLI kinedb probes in pod mount/net namespaces.
				return w.standalone && kinedb.Detect(w.HostRoot, w.VarsDir)
			},
			Build: func(w *wiring, _ kubernetes.Interface) ([]agent.Subsystem, error) {
				var kcs kubernetes.Interface
				var clientFn func() (kubernetes.Interface, error)
				if w.csOnce != nil {
					if cs, err := w.csOnce(); err == nil && cs != nil {
						kcs = cs
					} else {
						clientFn = w.csOnce
					}
				}
				cfg := kinedb.ConfigFromEnv(kinedb.EnvDeps{
					Deps:         w.Deps,
					Client:       kcs,
					KubeClientFn: clientFn,
				})
				if ratio, ok := testStatFSFreeRatio(); ok {
					cfg.StatFSFn = func(string) (float64, error) { return ratio, nil }
				}
				return subsOf(kinedb.New(cfg, w.reg))
			},
		},
		// rebootexec: P13 host-side coordinated reboot executor (opt-in).
		{
			Name:    "rebootexec",
			EnvFlag: envnames.EnvRebootExecEnabled,
			Default: envx.ModeOff,
			Needs:   Needs{Kube: true, NodeName: true},
			Build: func(w *wiring, cs kubernetes.Interface) ([]agent.Subsystem, error) {
				return std(w, rebootexec.EnvDeps{
					Deps:   w.Deps,
					Client: cs,
					Coord:  w.coordOnce(cs),
				}, rebootexec.ConfigFromEnv, rebootexec.New)
			},
		},
		// selffence: P15 lightweight peer-consensus self-fencing (opt-in, worker nodes only).
		{
			Name:    "selffence",
			EnvFlag: envnames.EnvSelfFenceEnabled,
			Default: envx.ModeOff,
			Needs:   Needs{Kube: true, PodModeOnly: true, NodeName: true},
			Build: func(w *wiring, cs kubernetes.Interface) ([]agent.Subsystem, error) {
				if controllerhygiene.ShouldRun(w.HostRoot) {
					return nil, errors.New("selffence strictly forbidden on control-plane hosts")
				}
				var coord *nodecoord.Coord
				if cs != nil {
					coord = w.coordOnce(cs)
				} else {
					cs, coord = w.optionalKubeCoord()
				}
				var clientFn func() (kubernetes.Interface, error)
				if !w.standalone && cs == nil && w.NodeName != "" {
					clientFn = w.csOnce
				}
				return std(w, selffence.EnvDeps{
					Deps:         w.Deps,
					Client:       cs,
					Coord:        coord,
					KubeClientFn: clientFn,
				}, selffence.ConfigFromEnv, selffence.New)
			},
		},
	}
}

// resolveAndBuild drives one descriptor: resolve the enable mode,
// apply the needs-gates, Build, append. The resolved mode lands in
// w.resolved BEFORE the gates run — a needs-gate skip or Build
// failure still counts as "resolved on" (it is not "subsystem
// constructed"), so the startup log can tell configured-off apart
// from wanted-but-held-back. w.built marks only the descriptors
// that actually appended a subsystem.
func (w *wiring) resolveAndBuild(d Descriptor) {
	resolved := true
	if (d.Needs.PodModeOnly && w.standalone) || (d.Needs.StandaloneOnly && !w.standalone) {
		resolved = false
	} else if d.EnvFlag != "" {
		switch mode := envx.ModeEnv(d.EnvFlag, d.Default); mode {
		case envx.ModeOff:
			resolved = false
		case envx.ModeAuto:
			resolved = d.Auto != nil && d.Auto(w)
		}
	}
	w.resolved[d.Name] = resolved
	if !resolved {
		return
	}
	if d.Needs.NodeName && w.NodeName == "" {
		logger().Error(d.Name + " disabled: node name empty " +
			"(NODE_HOST_AGENT_NODE_NAME/NODE_NAME unset)")
		return
	}
	if d.Needs.PodName && w.podName == "" {
		logger().Error(d.Name + " disabled: pod name empty (POD_NAME unset)")
		return
	}
	var cs kubernetes.Interface
	if d.Needs.Kube {
		var err error
		if cs, err = w.csOnce(); err != nil {
			logger().Warn(d.Name+" deferring startup: kubernetes client unavailable at boot — will retry",
				"error", err)
			w.subsystems = append(w.subsystems, &deferredKubeSubsystem{
				name:  d.Name,
				w:     w,
				build: d.Build,
			})
			// Leave w.built[d.Name] false at boot so startup report.Skipped
			// honestly reflects descriptors still waiting on kube credentials
			// until deferredKubeSubsystem retries and builds them.
			return
		}
	}
	subs, err := d.Build(w, cs)
	if err != nil {
		logger().Error(d.Name+" setup failed", "error", err)
		return
	}
	w.subsystems = append(w.subsystems, subs...)
	w.built[d.Name] = true
}

var (
	deferredKubeRetryInitial = 2 * time.Second
	deferredKubeRetryMax     = 30 * time.Second
)

// deferredKubeSubsystem preserves descriptor slot order and retries csOnce()
// with exponential backoff when kube client construction fails transiently at
// boot. Once built, subs are cached across agent supervisor restarts so
// Prometheus collectors are never double-registered.
type deferredKubeSubsystem struct {
	name  string
	w     *wiring
	build func(*wiring, kubernetes.Interface) ([]agent.Subsystem, error)

	mu    sync.Mutex
	built []agent.Subsystem
}

func (s *deferredKubeSubsystem) Name() string { return s.name }

func (s *deferredKubeSubsystem) Run(ctx context.Context) {
	subs := s.ensureBuilt(ctx)
	if len(subs) == 0 {
		return
	}
	if len(subs) == 1 {
		subs[0].Run(ctx)
		return
	}
	var wg sync.WaitGroup
	for _, sub := range subs {
		wg.Add(1)
		go func(sub agent.Subsystem) {
			defer wg.Done()
			sub.Run(ctx)
		}(sub)
	}
	wg.Wait()
}

func (s *deferredKubeSubsystem) ensureBuilt(ctx context.Context) []agent.Subsystem {
	s.mu.Lock()
	if len(s.built) > 0 {
		subs := s.built
		s.mu.Unlock()
		return subs
	}
	s.mu.Unlock()

	backoff := deferredKubeRetryInitial
	for {
		cycle.Heartbeat(ctx)
		if ctx.Err() != nil {
			return nil
		}
		cs, err := s.w.csOnce()
		if err == nil {
			_ = s.w.coordOnce(cs)
			s.mu.Lock()
			if len(s.built) == 0 {
				subs, berr := s.build(s.w, cs)
				if berr != nil {
					err = berr
				} else {
					s.built = subs
					s.w.maybeStartCensus()
				}
			}
			built := s.built
			s.mu.Unlock()
			if err == nil {
				logger().Info(s.name+" recovered kubernetes client — subsystem active",
					"count", len(built))
				return built
			}
			logger().Error(s.name+" setup failed on retry", "error", err)
		} else {
			logger().Warn(s.name+" waiting for kubernetes client",
				"backoff", backoff, "error", err)
		}
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
		backoff = min(backoff*2, deferredKubeRetryMax)
	}
}
