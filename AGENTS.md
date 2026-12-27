# kubernetes-cluster-automation

Moonrepo monorepo for node lifecycle automation on Kubernetes: five
apps plus two shared leaf libraries, seven independent Go modules wired
by a committed `go.work` (CI sets `GOWORK=off` — deps resolve
per-module there).

## Module map

| Module | Kind | Owns |
|--------|------|------|
| `apps/fence-agents` | Go module | ClusterLabs-compatible fence agents (`fence_contabo`, `fence_datahub`, `fence_redfish`, `fence_virtualizor`) |
| `apps/holmesgpt-bridge` | Go module | Alertmanager/Flux -> HolmesGPT `/api/chat` -> Telegram bridge + `search-runbook` CLI |
| `apps/node-automation-controller` | Go module | controller-runtime operator: 34 modules (33 moduleRows + cluster-health-probes) + 168-check cluster-health sweep |
| `apps/node-host-agent` | Go module | per-node agent (DaemonSet + standalone systemd unit) |
| `apps/webhook-dispatcher` | Go module | GitHub org webhook → Concourse check fan-out |
| `libs/hostkit` | Go module, stdlib-only leaf | `envx` (env knobs), `envdoc` (AST env-coverage scanner), `releaseglob` (workflow/glob drift guard), `concourseauth` (ATC dual-mode auth), `fenceprobe` (shared fence-agent HTTP/retry/redaction helpers), `k8sname` (Kubernetes DNS-1123 name/label helpers), `poolx` (worker-pool/concurrency helpers), `logx`, `timex`, `nodecond`, `fsx` (atomic file IO), `ledger` (cooldown/first-seen/streak/seen ledgers), `httpx` (+`pprofx`) |
| `libs/jinja` | Go module, leaf | mini-Jinja2 evaluator + ordered-map/YAML values (only dep: `go.yaml.in/yaml/v3`) |

Dependency direction is strictly downward: apps → libs/hostkit,
libs/jinja. The leaf modules never import apps or each other
(depguard `hostkit-stdlib-only`/`jinja-allowed-deps` strict
allow-lists in `.golangci.yml`).
Prometheus/k8s types never leak into hostkit — apps inject them
through seams (httpx handlers, timex clocks, envx warn sink).

## Per-module docs

Each module carries its own `AGENTS.md` with the authoritative
directory map, layering rules, conventions, and verify commands —
read it before editing that module:

- `apps/fence-agents/AGENTS.md`
- `apps/holmesgpt-bridge/AGENTS.md`
- `apps/node-automation-controller/AGENTS.md`
- `apps/node-host-agent/AGENTS.md`
- `apps/webhook-dispatcher/AGENTS.md`
- `libs/hostkit/AGENTS.md`
- `libs/jinja/AGENTS.md`

## Ops contracts (never change values)

- Prometheus metric names, label names/values, queue labels.
- Check/subsystem execution ordering (registry/wiring table order IS
  the contract).
- Annotation/taint keys, `UIDDeleteOptions` on deletes, node-watchdog
  latch paths, NPD log formats (`STATE-ENTER:`/`STATE-EXIT:`/`ACTION`).
- Env var names are contracts — documented in each app's `docs/env.md`
  (or `apps/node-host-agent/ENV.md` for `node-host-agent`; envdoc tests
  enforce coverage).
- Host-networking mutations (`netlinkx`, `hostconfig`, `nethealth`) must
  never touch kernel reserved routing tables (`0`, `252..255`), built-in
  policy rules (`pref 0/32766/32767`), or `lo`, and every shell→kernel
  API port must ship realistic-fixture unit tests (see
  `apps/node-host-agent/AGENTS.md` and
  `docs/incidents/2026-12-03-netlinkx-reserved-route-table-flush.md`).

## Verify

```sh
# per module (moon equivalents: moon run <project>:test :vet :format :lint)
for m in libs/hostkit libs/jinja apps/fence-agents apps/holmesgpt-bridge \
         apps/webhook-dispatcher apps/node-automation-controller apps/node-host-agent; do
  (cd "$m" && \
    GOWORK=off gofmt -l . && \
    GOWORK=off go vet ./... && \
    GOWORK=off go test -race ./... && \
    GOWORK=off golangci-lint run ./...)
done
hadolint apps/*/Dockerfile
moon run :format :vet :lint :lint-dockerfile :test :test-repo-guards :build
```

`lefthook.yml` runs the same seven targets as `pre-commit`/`pre-push` hooks
through `mise exec --`, plus `scripts/ci-local.sh` for what moon cannot
express: `pre-commit` adds shellcheck + `go.work` sync drift on the staged
files; `pre-push` adds shellcheck, `go.work` sync drift, `ko build`,
`govulncheck`, and Dockerfile `buildx` builds over
`merge-base(origin/main)..HEAD`. Affected targets come from
`libs/hostkit/releaseglob/cmd/cidetect`, the resolver `ci.yml`'s `detect`
job uses. `post-merge` reinstalls the mise toolchain, each module's Go
deps, and the hooks themselves. Reproduce a full run with
`CI_LOCAL_SCOPE=push mise exec -- scripts/ci-local.sh all`; a single gate
can be skipped with `CI_LOCAL_SKIP=<gate> …` (the skip prints itself).

Release: per-app, tag `<app>/vX.Y.Z`; workflows under
`.github/workflows/release-<app>.yml` fire on `apps/<app>/**` (plus
the `libs/hostkit` subpackages each app actually imports — keep those
globs in sync when adding hostkit imports).
