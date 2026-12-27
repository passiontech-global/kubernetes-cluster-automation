# node-host-agent

Per-node agent for the kubernetes-node-automation stack. Ships two
ways from one binary: a DaemonSet pod on every cluster node and a
standalone systemd service on out-of-cluster hosts (`--standalone` /
`NODE_HOST_AGENT_STANDALONE=1`, e.g. the units hubsync writes). The
interface contract is Prometheus metrics on `:9115/metrics` plus
`/healthz`+`/readyz` on the probe port — `:8081` in pod mode, `:8091`
on standalone targets (hubsync picks 8091 because liqo-fabric owns
8081 there); the units hubsync writes bind `127.0.0.1:9117` — loopback
only, for the same liqo-fabric reason. All periodic subsystems are
env-gated behind `NODE_HOST_AGENT_ENABLE_*` knobs.

## Directory map

- `cmd/agent` — entrypoint. `main.go` parses flags/env and builds the
  agent config; `cli.go` is the argv[1] subcommand dispatch table
  (the table IS the usage text; runs before `flag.Parse`);
  `wiring.go` is the subsystem registry — one `Descriptor` per
  subsystem, table order IS startup order. `localbin.go`, `sigctx.go`
  hold small seams lifted out of main.
- `internal/agent` — the runtime: shared `prometheus.Registry`,
  metrics/probe HTTP servers, the subsystem supervisor
  (`Subsystem` = `Name() + Run(ctx)`, a blocking loop), and the
  standalone-mode sd_notify self-watchdog (`sdnotify.go`).
- `internal/envnames` — the single source of truth for the
  `NODE_HOST_AGENT_*` env contract: every env var name the binary
  reads is declared once as an `Env*` const (files split per
  subsystem domain, `envnames_<subsystem>.go`; shared/core knobs
  and the `ENABLE_*` gates live in `envnames.go`). Leaf package —
  call sites reference `envnames.EnvX`, never the literal.
- `libs/hostkit` + `libs/jinja` (repo root, separate Go modules
  wired via replace + go.work) — shared leaf libraries that used to
  live here: `envx` (env knobs/Mode/Knob tables), `logx` (named slog
  loggers), `timex` (settable clock seam) in hostkit, and `jinja`
  (the mini-Jinja2 evaluator + ordered-map/YAML values behind
  vars-file resolution) in its own module.
- `internal/latchdefs` — pure-data leaf owning the `state-<name>`
  latch REGISTRY: every `Latch*` name const, the `LatchDefs` table
  (owner subsystem + declared multi-owner ids), the
  `KnownLatchName`/`SharedOwners` lookups, and `CondDefs` — the
  latch→NodeCondition surface registry (type name, OK/problem
  reason+message, alt latches) that nodereporter projects into its
  rendered-condition order. The NodeCondition surface is 102 name
  constants in `libs/hostkit/nodecond` (95 in the latch-backed
  declaration block + 5 monitor/kubelet-owned + `SpotTerminationPending`
  + the nodes/status `CondLocalRemediation`), of which 95 are latch-backed — 94
  `CondDefs` rows plus the `WatchdogStale` probe entry in
  `nodereporter`'s 95-entry `conditionOrder`;
  `TestHeartbeatSweptCoversLatchBackedExactly` pins the same 95
  (plus `ReadonlyFilesystem`, 96 in `HeartbeatSweptNames`).
  `Stdlib+nodecond`-only; both the platform leaf (`hoststate` imports it for
  shared-owner validation) and every producing subsystem import it.
- `internal/platform/*` — leaf libraries: cycle (period loop +
  loop liveness registry), escalate (S4 self-heal webhook client),
  fileconf (content-fingerprint dir watcher), haproxy (admin socket
  drain/enable helpers), hostctx (shared host-side env/Deps
  resolution), hostexec (host command exec with systemd-env scrubbing
  + page-cache eviction helpers), hoststate (`state-*`/`last-*`
  latch files; the latch NAMES' registry lives in
  `internal/latchdefs`), journalwatch (the shared journalctl
  Multiplexer + ClassifyRead), kmsg (/dev/kmsg drain), kubeutil
  (UID-preconditioned delete/evict options — the controller's
  `kube.UIDDeleteOptions` parity — plus `ClusterCensus`), netlinkx
  (netlink sock-diag: TCP states, listener destroy, LinkDel, IPVS/route
  guards), nodecoord (L1↔L3 node coordination: maintenance verdicts,
  coord annotations, StampLocalRemediation), probee
  (http/dns/postgres/unix probes), procfs (/proc + sysfs readers +
  host-root path confinement), promfile (node-exporter textfile
  writer), s3v4 (SigV4 S3 client), sdnotify (sd_notify unixgram
  sender), sshclient (ctx-aware SSH dial/handshake), subframe (the
  shared ordered-check dispatcher — declared check/group order is
  load-bearing — plus shared streak/progress bookkeeping
  `Pending`/`Progress`), systemd (D-Bus client + CLI fallback),
  telegram (Telegram notification client), watchdogconf.
- `internal/subsystem/*` — the 14 periodic subsystems (sweeper,
  concoursecache, apiprober, hostmetrics, workerhygiene, nethealth,
  janitor, nodereporter, controllerhygiene, hostconfig, hubsync,
  kinedb, rebootexec, selffence). Convention: `Config` struct +
  `EnvDeps` (non-env inputs) + `ConfigFromEnv(EnvDeps) Config` +
  `New(cfg, reg)`. Subsystems big enough to have distinct duties split
  into domain subpackages with a shared deps bundle + exported test
  fixture: workerhygiene (`{cilium,ctr,guards,kubelet,pods,runtime}` +
  `wdeps` + `wdepstest`), controllerhygiene
  (`{apiserver,etcd,feeder,oom,pki,storelocal}` + `cdeps` + `cdepstest`
   — `storelocal` owns the kine TTL/pool/storage checks),
  kinedb (`{probe,compact,maint}` + `kdeps` + `kdepstest`),
  nodereporter (`npd` — the NPD monitor ports behind a
  `Monitor`/`Deps`/`Sink` injection boundary; no deps bundle since
  the parent stays the only consumer).
- `internal/domain/*` — importable domain libraries shared by
  subsystems and ops (`concourse`, `drverify`, `etcdmaint`,
  `eventpurge`, `k0sconfig`, `kinebackup`, `nebulapki`, `topology`):
  the `Run(ctx, Config, ...)`-style logic behind a one-shot op that a
  periodic subsystem also drives (`topology` is the inter-DC
  vars-files → derived-topology pass consumed by hostconfig,
  hubsync, workerhygiene, and ops/nebulasign — those consumers
  use libs/jinja directly for the ordered-map/render surface). Domain
  pkgs sit above platform (they may use hostexec/hostkit) and below
  subsystem/ops — they must not import either.
- `internal/ops/*` — one-shot subcommand packages (`concourseinit`,
  `drverify`, `etcdrescue`, `evpurge`, `hostconverge`, `k0sdrift`,
  `kinebackup`, `kinecheckdb`, `nebularotate`, `nebulasign`, `opsx`):
  thin `Cmd(ctx, args) int` wrappers (exit 0 clean / 1 runtime / 2
  usage) over internal/domain libs (`evpurge` -> `domain/eventpurge`,
  `etcdrescue` -> `domain/etcdmaint`, `drverify` -> `domain/drverify`,
  `kinebackup` -> `domain/kinebackup`, `nebularotate` ->
  `domain/nebulapki`) or, for self-contained ops whose domain logic
  nobody else reuses, the logic lives inside the Cmd package itself
  (`concourseinit`, `nebulasign`). Ops MAY import internal/domain and
  internal/subsystem (`ops/kinecheckdb` wraps `subsystem/kinedb`;
  `hostconverge` -> `hostconfig`; `k0sdrift` -> `hostmetrics`) — the
  arrow is one-directional: subsystem must NOT import ops.
- `internal/testutil` — shared fakes/fixture builders for the
  internal test suites.
- `internal/envdoc` — test-only AST scanner + `cmd/genenvdoc` that
  regenerate `ENV.md` from `internal/envnames` and every call site
  (`scripts/gen-envdoc.sh` is the wrapper); `internal/releaseglob`
  is the test-only guard pinning the release workflow's `paths:`
  globs to the hostkit/jinja trees `./cmd/...` actually imports.
- `internal/subsystem/*/depstest` (`wdepstest`, `cdepstest`,
  `kdepstest`) — exported fixture builders (`Fixture` + the generic
  `Check[T]` accessor) so the domain subpackages' external
  `package X_test` files can drive the full subsystem without
  importing the parent package.

## Layering (enforced by depguard in the root .golangci.yml)

- `internal/envnames` is a leaf: it must NEVER import another
  package in this module — the const values ARE the contract.
- `internal/platform` is a leaf: it must NEVER import
  `internal/domain`, `internal/subsystem`, `internal/agent`, or
  `internal/ops` (prefix-denied, so subpackages count).
- `internal/domain` may import platform + libs/hostkit + libs/jinja only — it
  must not import `internal/subsystem`, `internal/ops`,
  `internal/agent`, or `cmd`.
- `internal/agent` must not import `internal/domain`,
  `internal/subsystem`, or `internal/ops` — subsystems get wired in
  `cmd/agent`, not imported by the runtime.
- `internal/subsystem` must not import `internal/ops` (ops are Cmd
  wrappers, not a library layer). `internal/ops` may import
  `internal/domain` + `internal/subsystem` — that direction is the
  only ops<->subsystem edge allowed. `cmd/agent` may import
  anything.

## Conventions

- Every file opens with a `// file.go — purpose` header; comments
  explain WHY and cite parity with the shell modules each package
  ports (e.g. "module 13 owned this latch").
- Env surface: each package declares `envx.Knob` tables applied via
  `envx.Apply`; user-facing vars use the `NODE_HOST_AGENT_*` prefix
  and the NAME is always an `internal/envnames` const
  (`envnames.EnvFoo`), never a literal — the envnames package is
  the env contract. `NODE_HOST_AGENT_ENABLE_*` is tri-state —
  `envx.ModeEnv` + `envx.Mode{On,Off,Auto}`; ModeAuto resolves via
  the Descriptor's `Auto` func (e.g. controllerhygiene iff
  k0scontroller.service exists).
- Check dispatch goes through `platform/subframe` — declared
  check order and group order are LOAD-BEARING (state latch
  producers/consumers assume it). Consecutive-failure streak
  bookkeeping goes through `platform/subframe` (`Pending` for the
  RAM-counter shape, `Progress` for the ` (check n/m)` suffix) —
  never hand-type the suffix; file-backed `consecutive-*` counters
  stay on `hoststate.Store.Incr/ResetCounter` (apiprober's `apibe-*`
  per-backend freeze files are a deliberate exception: they track
  budget freezes, not streaks).
- Watchdog files contract: `state-<name>` latches and `last-*`
  rate-limit budgets live in one dir behind `hoststate.Store`
  (ports lib.sh state_enter/state_exit semantics).
- Every package with logging has `logging.go` exposing
  `logger() *slog.Logger` via `logx.For("<pkg>")` — resolution is
  per call on purpose. Subpackages keep the PARENT's log identity
  (`logx.For("kinedb")` inside `kinedb/probe`,
  `logx.For("nodereporter")` inside `nodereporter/npd`) — the
  subsystem attribute is the external log contract.
- Test seams are LOW-LEVEL transports only: the `wdeps`/`cdeps`
  `Seams` func fields stand in for independent I/O (an HTTP GET, a
  unix-socket dial, a signal, an exec transport). A derived read —
  a field that is just (sibling seam + fixed argv + parse) — is NOT
  a seam: keep it as a method or package function that takes the
  low-level seam (`(*Cilium).ServiceBackends` composes `UnixGet`;
  the `cdeps.Host` named methods compose `HostExecFn`). Tests stub
  the transport, so the parser is exercised for real instead of
  being bypassed.
- Ops subcommands keep flag parsing + dispatch in `Cmd` and reusable
  domain logic in `internal/domain/<name>` so subsystems can share it
  without importing a CLI package (domain/eventpurge vs ops/evpurge
  is the pattern). Ops whose logic nobody else reuses keep it
  self-contained inside their own package (concourseinit,
  nebulasign).

## Host-mutation & shell→Go porting invariants

Lessons from the 2026-12-03 `v0.59.2` outage
(`docs/incidents/2026-12-03-netlinkx-reserved-route-table-flush.md`):

- **Never assume kernel APIs mirror CLI formatting.** When porting `ip` /
  `ss` / `systemctl` pipelines to netlink / D-Bus / sysfs, enumerate
  every implicit filter the shell relied on (e.g. `ip route show`
  prints `local` symbolically and omits `table main`, whereas netlink
  returns numeric `254` and `255`). Enforce those exclusions explicitly
  in Go.
- **Guard destructive primitives at the `internal/platform/netlinkx`
  boundary, not just in callers:**
  - Never flush or overwrite kernel reserved routing tables
    (`netlinkx.IsReservedRouteTable`: `<=0`, `252..255`).
  - Never delete kernel built-in policy rules
    (`netlinkx.IsProtectedKernelRule`: `pref 0/32766/32767`,
    `table local`, or unqualified catch-alls on reserved tables).
  - Never allow `RouteDelHost` on `table local`/`<=0`/`0.0.0.0`/loopback
    or `LinkDel` on `""`/`"lo"`.
- **Test pure filters against realistic kernel dumps.** Do not leave
  host-mutating netlink wrappers untested or rely only on stubs
  returning `nil, nil`. Extract pure filtering helpers out of
  privileged syscall closures and test them with real kernel tables
  (`main=254`, `local=255`, `default=253`, `pref 0/32766/32767`,
  duplicates).
- **Do not swallow netlink mutation errors.** Swallow idempotent
  `EEXIST`/`ENOENT`/`ESRCH` inside `netlinkx`; log unexpected errors
  and safety refusals at `Warn` in callers.
- **Canary high-risk `node-host-agent` releases** (changes to routing,
  firewall, systemd, or `hubsync`) on one cluster and verify
  `hostconfig: cycle done errors=0` before rolling across all clusters.

## Verify

```sh
cd apps/node-host-agent
go build ./... && test -z "$(gofmt -l .)" && go vet ./... && \
  go test -race ./... && golangci-lint run ./... && hadolint Dockerfile
```

Moon equivalents (test/vet/format/lint come from .moon/tasks/all.yml —
test is exactly `go test -race ./...`; lint-dockerfile comes from
.moon/tasks/tag-docker.yml):

```sh
moon run node-host-agent:test node-host-agent:vet \
  node-host-agent:format node-host-agent:lint \
  node-host-agent:lint-dockerfile
```

## Commits

Conventional commits scoped to the app — `refactor(node-host-agent): ...`
(also `feat`/`fix`/...). git-cliff drives release notes off these
messages, so keep the scope exact.
