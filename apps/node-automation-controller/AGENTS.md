# node-automation-controller

controller-runtime operator replacing the shell-operator Deployment +
bash hooks for node lifecycle automation. All logic is compiled in —
no shell, no `kubectl`/`jq`/`curl` forks. One binary runs 34 wired
modules (33 `moduleRows` + `cluster-health-probes`) plus a 168-check
cluster-health sweep (202 total registry rows), grouped in six domain
trees; the interface contract is Prometheus metrics on
`:9115/metrics` plus `/healthz`+`/readyz` on `:8081` (kept
byte-stable with the shell-operator alerts).

## Directory map

- `cmd/manager` — entrypoint. `main.go` parses flags (incl.
  `-modules name,@group` blast-radius allowlist and the leader-elect
  lease knobs), builds the informer cache shape, and hands
  `shared.Deps` to `registry.SetupModules`.
- `internal/shared` — the module contract: `Module`/`Deps` (registry
  row + injected clients), `Periodic`/`AddPeriodic` (crontab
  replacement, panics recovered into run errors),
  `CountReconcile`/`ReconcileFunc` (reconciler error accounting),
  `SetupWithConfig`/`SetupNoConfig` (parse-knobs-before-gate
  ordering — every gated Setup goes through one of them, never a
  hand-rolled `if d.Disabled`), `Clock` (alias of
  `libs/hostkit/timex.Clock`).
- `internal/registry` — the single `[]shared.Module` registration
  table + `-modules` allowlist resolution + the boot wiring loop.
  Adding a module = one import + one row here.
- `libs/hostkit` (repo root, separate Go module wired via replace +
  go.work) — shared leaf libraries: `envx` (env knobs + the
  SetWarnf warning hook), `envdoc` (the AST env-coverage scanner
  internal/envdoc's test drives), `ledger` (CooldownSet/
  FirstSeenLedger/StreakLedger/SeenSet — `internal/platform/state`
  type-aliases them; GaugeLedger stays Prometheus-typed and local),
  `nodecond` (node-condition + coordination-annotation helpers —
  `kube.ParseAnnoTime` delegates to `nodecond.ParseAnnoTime`),
  `httpx` (+ `httpx/pprofx`) for pooled transports, `timex`/`logx`/
  `fsx` for the clock/logger/filesystem seams.
- `internal/platform/*` — leaf libraries: `kube` (paged lists —
  `ListAllUnstructured` for the dynamic client — node/pod/patch
  helpers incl. `RestartTemplatePatch`, comma-set parsing, the GVR
  registry, annotation keys + timestamp stamps, maintenance mutex,
  the Flux artifact-stale signature `fluxconditions.go`,
  `sweep_overlay.go` — the per-sweep write overlay (`internal/probefw/snapshot_overlay.go`
  installs it via `probefw.WithSweepSnapshot`): annotation deltas
  (`EffectiveAnno`/`RecordAnnoPatch`), pod-template annotation
  deltas (`EffectiveTemplateAnnos`/`RecordTemplateAnnos` — the
  spec.template.metadata.annotations path RecordAnnoPatch cannot
  express), pod tombstones, and per-workload disruption
  reservations, all keyed by `overlayObjKey` (UID, else a
  kind/ns/name synthetic key) so mid-sweep writes are visible to
  later checks without mutating shared snapshot objects or
  re-listing the pod census per delete — and
  `partial_meta.go` — `ListPartialOrFallback`, the
  PartialObjectMetadata read path: metadata client → dynamic →
  typed-core fallback for fake-client tests),
  `state` (type aliases onto `libs/hostkit/ledger` —
  CooldownSet/FirstSeen/Seen/Streak — plus the Prometheus-typed
  GaugeLedger), `maintenance` (the shared `Verdict` +
  `MaintenanceActive`/`StampMaintenanceTargets` +
  `MaintenanceSnapshotProvider` every gated module consults via
  `shared.Deps.Maintenance`), `helmprune` (superseded Helm
  secret pruning), `flux` (Flux artifact-stale signature +
  source-nudge helpers),
  `heal` (cooldown → maintenance-mutex → UID-delete → stamp;
  `PersistedCooledDown`/`StampPersisted`/`StampPersistedMulti` for
  the wider-of in-RAM+annotation cooldown; `AllowedVPersisted`
  folding that cooldown into the AllowedV preamble for sites that
  heal against a persisted stamp), `reap` (the janitor
  collect-cap-confirm-UID-delete sweep skeleton),
  `leaderelect` (the selfheal-alert-coverage fast dead-leader Lease preemption sweep —
  the standby that must shorten a provably-dead holder's Lease,
  wired as a `NeedLeaderElection()=false` runnable in main.go;
  staleness is proven by an observed-change watch on
  (renewTime, holderIdentity) measured on the standby's own clock,
  and the election namespace is resolved once in cmd/manager from
  the service-account namespace file and shared by the controller-
  runtime elector and the Preemptor),
  `testhelp` (leaf-level k8s fakes — importable by platform tests,
  which `internal/testutil` cannot reach).
- `internal/metrics`, `internal/promq`, `internal/probefw` — leaf
  packages: the metric vectors (ops-contract and multi-consumer
  series live here forever; a single-check series colocates as a
  private var + `init()` registration inside the check file that
  consumes it), the Prometheus instant-query client, and the
  health-check framework (Deps/Config/Check/Result + the sweep
  snapshot/heal/persisted helpers). probefw is a top-level leaf —
  not under `health/` — because `shared.CheckReg.New` is typed
  `func(*probefw.Deps) probefw.Check`: the contract layer must be
  able to name the type (it may use platform/metrics/promq but
  never shared/registry/testutil or a domain module).
- `internal/{apiserver,health,integration,janitor,node,system}/*` —
  the modules, one package per module grouped by domain. Health
  checks live under `health/<sub>/` on top of `internal/probefw`;
  every check is a `CheckReg` row in the registry's health section
  whose collection order into `Deps.CheckRegs` IS the sweep order
  (ops contract — the check rows' relative order must not change).
  `apiserver/webhookguard` is the one module with subpackages —
  `bootwebhooks`, `circuitbreaker`, `criticalns`, `guardstate`,
  `orphansweep`, `timeoutclamp`, `unmeshed` are leaf duties the
  facade's single `Setup`/sweep orchestrates (one registry row,
  `errors.Join` of the duty errors). Check-side, the `health/`
  domains split per product once a family is self-contained:
  `health/datastore/{dragonfly,kafka,nats,percona,postgres,rabbitmq,scylla}`,
  `health/gitops/olm`, `health/nethealth/{cilium,cloudflared,connectionskew,coredns,gateway,linkerd,liqo,routing,services}`,
  `health/nodehealth/{aiworkload,autoscaler,hang,lifecycle}`,
  `health/storage/{localpv,pvc}`, `health/watchdogs/{apiserver,cronjob,leases,resources,rollout,security,sprawl}`,
  plus the direct `health/ported` domain;
  `health/clusterhealthprobes` is the sweep module itself and
  `health/probetest` is sanctioned test scaffolding shared across
  sibling packages. Each domain subpackage holds its checks
  behind the registry rows, while the parent package keeps any shared helpers
  (downscaler/site-skew/db-operator/masterless in datastore);
  `health/nethealth/linkerd` is the oldest such
  subpackage (the linkerd checks + their shared markers behind one
  facade with `NewX` constructors — registry rows point there, duty
  logic stays out of the nethealth root). The 34 runnable rows (33
  `moduleRows` + `cluster-health-probes`) and 168 health `CheckReg`
  rows (202 total rows) are pinned by `registry_test.go`,
  `TestCheckRegSweepOrder`, and `opscontract.json`.
  Cross-TREE topology identifiers (linkerd control-plane names,
  dragonfly operator namespace) live once, in
  `internal/platform/kube/domains.go` — the platform sharing layer
  both health and integration import; single-package constants stay
  beside their consumer, ops-contract strings never live there.
- `internal/testutil` — shared fakes (StubManager, `PeriodicContract`
  setup assertions) plus re-export shims over `platform/testhelp`
  (probe clientset, CRD-aware dynamic fake, `Unstructured`). Domain
  tests keep importing `testutil`; platform tests use `testhelp`
  directly.
- `internal/envdoc` — test-only package keeping `docs/env.md`
  honest: it drives the shared `libs/hostkit/envdoc` AST scanner
  (`ScanTree` over `cmd/` + `internal/`, `RegistryDir:
  internal/registry` for GateEnv literals, `AllowRawOS: false` so
  raw `os.Getenv` sites land on RawReads and fail) and fails on
  undocumented knobs.
- `internal/releaseglob` — test-only guard pinning the release
  workflow's `paths:` globs to exactly the hostkit/jinja trees
  `./cmd/...` actually imports (plus go.mod/go.sum) — a stale glob
  would fire an empty release or skip one that shipped shared code.

## Layering (enforced by depguard in the root .golangci.yml)

- `internal/platform`, `internal/metrics`, `internal/promq`,
  `internal/probefw` are leaves: they must NEVER import
  shared/registry/testutil or a domain module (push shared logic
  down into platform; `shared.CheckReg.New` is typed as
  `func(*probefw.Deps) probefw.Check`).
- `internal/shared` may use metrics/platform but never a domain
  module or the registry.
- Domain trees are self-contained: `health/*` may not import
  `integration/*`, nothing imports `internal/registry` back, and
  non-test module code may not import `internal/testutil`
  (`health/probetest` is the one sanctioned exception — it IS test
  scaffolding shared across sibling packages).
- `internal/testutil` stays generic; `cmd/manager` may import
  anything.

## Conventions

- Every file opens with a `// file.go — purpose` header; comments
  explain WHY and cite parity with the ported bash hooks / the
  incident a check covers.
- Ops contract is byte-stable: registry `Name`/`Group` strings,
  queue-label values, metric names, and annotation/taint keys may
  never change value — keys live as consts in
  `internal/platform/kube/annos.go`.
- Error accounting: `Periodic.Start`/`CountReconcile` IncError every
  error the run RETURNS, so module code must never IncError an error
  it returns (double-count) — IncError is only for tolerated
  sub-failures the run absorbs (log + continue).
- Deletion is always UID-preconditioned (`kube.UIDDeleteOptions`,
  incl. `policyv1.Eviction{DeleteOptions}`). Destructive action on
  LIVE workloads (pod deletes, restarts, evictions) gates on the
  maintenance mutex via `heal.AllowedV` — fail closed, an
  unverifiable check IncErrors the queue; the verdict memoizes per
  `maintenance.Verdict` field. Garbage collection of terminal/orphan
  objects (evicted pods, failed jobs, orphan CRs/EndpointSlices) is
  exempt — the mutex defers heal/restart churn, not cleanup.
- Sweep loops: janitor-style collect → cap → (Confirm) →
  UID-delete → IncError-and-continue goes through `reap.Sweep`;
  persistence windows go through `state.FirstSeenLedger` (health
  checks: `probefw.Persisted`); emitted-gauge lifecycle through
  `state.GaugeLedger` (`Set`/`Reconcile`+`vec.DeleteLabelValues`) —
  never `map[string]bool` + `SplitN` key reassembly.
- Env: registration gates live ONLY in the registry's `GateEnv`
  column (arrive as `Deps.Disabled`); run knobs are read inside
  `Setup` via `envx.*` — modules with knobs use
  `shared.SetupWithConfig`, modules without use
  `shared.SetupNoConfig`, so parse warnings fire even when gated
  off and no module hand-rolls `if d.Disabled`. Reading env inside
  a run/sweep is a bug — the NINE sanctioned
  exceptions, all deliberately hot-reloaded per sweep as ops levers,
  are, per module: webhookguard's `WEBHOOK_CIRCUIT_BREAKER_ENABLED`
  (`circuitbreaker/circuit_breaker.go`),
  `UNMESHED_POD_REMEDIATION_ENABLED` (`unmeshed/unmeshed_audit.go`),
  `WEBHOOK_CRITICAL_NS_ENFORCE_ENABLED` (`criticalns/criticalns.go`),
  `MEDIK8S_BOOT_FAIL_OPEN_ENABLED` (`bootwebhooks/bootwebhooks.go`),
  `CEL_POLICY_MODE` (`celpolicy/cel_policy.go`),
  `CEL_POLICY_CRITICAL_NS_ENFORCE_ENABLED` (`celpolicy/cel_policy.go`),
  and `CEL_POLICY_CIRCUIT_BREAKER_ENABLED` (`celpolicy/cel_policy.go`),
  deadnodesweeper's `DEAD_NODE_SWEEPER_FENCE_UNFENCED_STATEFUL`
  (`internal/node/deadnodesweeper` — read every cycle by
  `fenceUnfencedStateful`), plus `helmprune`'s `HELM_HEAL_NAMESPACES`
  (`internal/platform/helmprune/helmprune.go` — hoisted once per sweep).
 `os.Getenv`/`os.LookupEnv` is depguard-denied
  under `internal/` (envdoc also scans for it). `docs/env.md` must
  document every knob (envdoc test enforces).
- Test seams: `now shared.Clock` (alias of `libs/hostkit/timex.Clock`;
  zero value = system time),
  `probeFn`/`dnsFn`/`httpClient` fields for paths the fake clientset
  cannot serve; ledgers are zero-value-ready so literal-constructed
  fixtures work.
- Reads go through the direct clientset `d.CS` (RBAC has no watch on
  most types); the informer cache only covers the few types with
  explicit watches — see `buildCacheOptions` in `cmd/manager/options.go`.

## Verify

```sh
cd apps/node-automation-controller
go build ./... && test -z "$(gofmt -l .)" && go vet ./... && \
  go test ./... && golangci-lint run ./... && hadolint Dockerfile
```

Moon equivalents (test/vet/format/lint come from .moon/tasks/all.yml;
lint-dockerfile from .moon/tasks/tag-docker.yml):

```sh
moon run node-automation-controller:test \
  node-automation-controller:vet \
  node-automation-controller:format \
  node-automation-controller:lint \
  node-automation-controller:lint-dockerfile
```

## Commits

Conventional commits scoped to the app —
`refactor(node-automation-controller): ...` (also `feat`/`fix`/...).
git-cliff drives release notes off these messages, so keep the scope
exact.
