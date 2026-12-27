# kubernetes-node-automation

[Moon](https://moonrepo.dev) monorepo for node lifecycle automation on
Kubernetes. Formerly `node-automation-controller` — the operator is now
one app in this workspace, alongside the per-node host agent.

## Apps

- [fence-agents](apps/fence-agents/README.md) — ClusterLabs-compatible Go fence agents (`fence_contabo`, `fence_datahub`, `fence_redfish`, `fence_virtualizor`) for `FenceAgentsRemediation`.
- [holmesgpt-bridge](apps/holmesgpt-bridge/README.md) — closed-loop Alertmanager/Flux -> HolmesGPT `/api/chat` -> Telegram bridge and bounded `search-runbook` CLI.
- [node-automation-controller](apps/node-automation-controller/README.md) — controller-runtime operator replacing the shell-operator Deployment + bash hooks for node lifecycle automation.
- [node-host-agent](apps/node-host-agent/README.md) — per-node agent (DaemonSet) for the kubernetes-node-automation stack.
- [webhook-dispatcher](apps/webhook-dispatcher/README.md) — GitHub org webhook fan-out to Concourse resource check webhooks (push/release/tag-create -> git, pull_request -> github-pr).

| App                               | Moon project                 | Kind                                                  | Image                                                   |
| --------------------------------- | ---------------------------- | ----------------------------------------------------- | ------------------------------------------------------- |
| `apps/fence-agents`               | `fence-agents`               | InitContainer binary bundle (`FenceAgentsRemediation`) | `ghcr.io/passiontech-global/fence-agents`              |
| `apps/holmesgpt-bridge`           | `holmesgpt-bridge`           | Deployment + InitContainer (`search-runbook`)         | `ghcr.io/passiontech-global/holmesgpt-bridge`           |
| `apps/node-automation-controller` | `node-automation-controller` | Deployment (controller-runtime operator)              | `ghcr.io/passiontech-global/node-automation-controller` |
| `apps/node-host-agent`            | `node-host-agent`            | DaemonSet (per-node agent)                            | `ghcr.io/passiontech-global/node-host-agent`            |
| `apps/webhook-dispatcher`         | `webhook-dispatcher`         | Deployment (GitHub webhook → Concourse check fan-out) | `ghcr.io/passiontech-global/webhook-dispatcher`         |

## Repository layout

```
.moon/                       moon workspace config + shared tasks
apps/
  fence-agents/                moon project (own go.mod, Dockerfile)
  holmesgpt-bridge/            moon project (own go.mod, Dockerfile)
  node-automation-controller/  moon project (own go.mod, .ko.yaml, Dockerfile)
  node-host-agent/             moon project (own go.mod, Dockerfile)
  webhook-dispatcher/          moon project (own go.mod, .ko.yaml, Dockerfile)
libs/
  hostkit/                   shared leaf module (stdlib-only): concourseauth,
                             envdoc, envx, fenceprobe, fsx, httpx (+pprofx),
                             k8sname, ledger, logx, nodecond, poolx,
                             releaseglob, timex
  jinja/                     shared leaf module: mini-jinja2 evaluator +
                             ordered-map/YAML values (node-host-agent)
.github/workflows/
  ci.yml                         PR gate — moon ci on affected projects +
                                 weekly `fuzz-smoke` schedule job
  release-app.yml                reusable release pipeline
  release-<app>.yml              per-app release triggers
mise.toml                      tool pins: go, git-cliff, ko, golangci-lint,
                               hadolint, shellcheck, jq, moon, govulncheck
renovate.json                  Renovate dependency & digest update config
                               (Go modules/toolchain, Actions, Docker, mise, ko)
SECURITY.md                    vulnerability reporting policy
scripts/ci-local.sh            CI gates moon cannot express, driven by the
                               git hooks (shellcheck, go.work sync, ko,
                               govulncheck, Dockerfile buildx builds)
```

Each app is an independent Go module with its own dependencies, image
build (`ko` for `node-automation-controller` and `webhook-dispatcher`;
Docker `buildx` via `Dockerfile` for `fence-agents`, `holmesgpt-bridge`,
and `node-host-agent`), and release cadence.

## Development

```sh
mise install                 # all tools pinned in mise.toml

moon query projects          # list workspace projects
moon run :format :vet :lint :test  # shared tasks across all projects
moon run :lint-dockerfile    # hadolint — apps tagged `docker` only
moon run node-host-agent:build
moon run node-automation-controller:image   # ko build (needs KO_DOCKER_REPO)
moon run node-host-agent:image              # docker buildx push (needs KO_DOCKER_REPO)
```

Common tasks (`test`, `vet`, `format`, `lint`) are defined once in
`.moon/tasks/all.yml` and inherited by every project;
`.moon/tasks/tag-docker.yml` adds `lint-dockerfile` (hadolint) to the
apps tagged `docker`; `build`/`image` live in each app's `moon.yml`. All
binaries come from mise — moon tasks run on the `system` toolchain.

A committed `go.work` covers all seven modules (the five apps plus
`libs/hostkit` and `libs/jinja`), so `go` and gopls work
from the repo root. CI sets `GOWORK=off`, keeping release builds on
per-module dependency resolution.

## Git hooks

`lefthook` (pinned in `mise.toml`) enforces the same gate as CI locally:

```sh
mise install                 # also runs `lefthook install` (mise postinstall hook)
mise run setup               # re-install .git/hooks after cloning/upgrading
```

| Hook         | Runs                                                           |
| ------------ | -------------------------------------------------------------- |
| `pre-commit` | `:format`, `:lint`, `:lint-dockerfile`, `:vet`, `:build`, `:test`, `:test-repo-guards` + `scripts/ci-local.sh shell go-work` |
| `pre-push`   | the same moon targets + `scripts/ci-local.sh all` (shellcheck, `go.work` sync drift, `ko build`, `govulncheck`, Dockerfile `buildx` build) |
| `post-merge` | `mise install` + `GOWORK=off go mod download` in each module + `lefthook install` |

moon's task cache keeps a clean run near-instant and re-executes only
affected projects after an edit (a full cold six-target pass is ~2 min).
The extra CI gates run through `mise exec --` on the pinned toolchain and
are resolved by the same `cidetect` graph CI's `detect` job uses:
`pre-commit` covers the staged files, `pre-push` the
`merge-base(origin/main)..HEAD` range, so nothing a push delivers is
checked locally for the first time in CI. Skip everything once with
`LEFTHOOK=0 git commit …`, or a single gate with
`CI_LOCAL_SKIP="docker ko" git push`; reproduce the whole set with
`CI_LOCAL_SCOPE=push mise exec -- scripts/ci-local.sh all`.

## Releases

Per-app, independent of each other. Tag scheme: `<app>/vX.Y.Z`.

- Push to `main` under `apps/<app>/**` (or the `libs/hostkit/**`
  subpackages and `libs/jinja/**` that `<app>` actually imports,
  enforced by `releaseglob`) → `release-<app>.yml` runs automatically
  (other apps untouched).
- Manual: `gh workflow run release-node-host-agent.yml` — optional
  `-f version=v0.1.0`, `-f prerelease=true`.
- Pipeline (`release-app.yml`): `git-cliff` semver bump over
  conventional commits scoped to `apps/<app>` (plus `lib_paths`) →
  `moon` lint/vet/test/build + `govulncheck` + repo guards → `ko` (or
  `docker buildx` for `fence-agents`, `holmesgpt-bridge`, and
  `node-host-agent`) pushes
  `ghcr.io/passiontech-global/<app>:{version,latest}` with SBOM + build
  provenance attestations → GitHub Release `<app>/vX.Y.Z`.

Note: `node-automation-controller`'s pre-monorepo `vX.Y.Z` tags remain
valid for changelog history; new tags carry the app prefix.
