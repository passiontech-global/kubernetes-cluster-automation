# webhook-dispatcher

GitHub org webhook fan-out to the Concourse ATC: receives
`POST /webhook` deliveries, verifies `X-Hub-Signature-256`
(HMAC-SHA256 over the raw body), resolves the delivery's repo against
a cached pipeline/resource index, answers 202, and POSTs each
matching resource's check webhook on a detached, bounded fan-out
(`push`/published-`release`/tag-`create`/`merge_group` → `git` resources,
`pull_request` → `github-pr` resources; other events are acknowledged
without touching the index). A single resource failure never fails
the delivery — GitHub redelivery would re-trigger every resource, not
just the failed one.

## Interface contract

Two listeners, deliberately split:

- PUBLIC (`LISTEN_ADDR`, default `:8080`): only what GitHub needs —
  `POST /webhook`, `GET /healthz` (liveness), `GET /readyz`
  (readiness). The public server carries the hostile-peer posture:
  `MaxHeaderBytes: 64<<10`, body capped by `MaxBytesReader` at 8 MiB,
  ReadTimeout 10s / ReadHeaderTimeout 5s / WriteTimeout 45s (covers
  the 7s synchronous request-path index-wait budget; the index fetch
  itself is detached on the client's 30s flight budget, and the
  fan-out is async — the response is a fast 202), IdleTimeout 60s.
  No metrics, no pprof.
- INTERNAL (`METRICS_ADDR`, default `:9115`, via `httpx.New`):
  `GET /metrics` — served from a DEDICATED `prometheus.Registry`
  (`handler.RegisterMetrics` + `concourse.RegisterMetrics`; never
  `prometheus.DefaultRegisterer`, so index/fan-out internals cannot
  leak to GitHub's side). Caps reads at 10s (`ReadTimeout`), header
  reads at 5s / 8 KiB.
- PPROF (`PPROF_ADDR`, default `127.0.0.1:9116`, validated via
  `httpx.ValidateLoopbackAddr`; empty disables): loopback-only
  `/debug/pprof/*` wired through hostkit's `httpx/pprofx`
  (`pprofx.NewMux` in `cmd/dispatcher/main.go`; the only importer of
  `net/http/pprof`, so there is no DefaultServeMux side effect).
  `ReadTimeout` is 10s; `WriteTimeout` stays 0 because
  `/debug/pprof/profile` streams until the client disconnects.

Shutdown contract: on SIGINT/SIGTERM listeners drain (10s public, 5s
internal/pprof), then `Handler.Wait` waits for in-flight fan-outs with
`WaitBudget` (15s) — ~25s worst case, under the pod's 30s SIGKILL
grace, so the process exits on its own terms. All listeners bind
BEFORE the signal loop: a port collision aborts boot, not readiness.

Env surface: `GITHUB_WEBHOOK_SECRET`, `CI_WEBHOOK_TOKEN`,
`LOCAL_USERS` required (missing vars abort boot with a logged list);
`CONCOURSE_URL`, `CONCOURSE_TEAMS`, `CONCOURSE_TEAM`, `LISTEN_ADDR`, `METRICS_ADDR`,
`PPROF_ADDR`, `TRUSTED_PROXY_CIDRS`, `WEBHOOK_MAX_PREAUTH_PER_IP`,
`WEBHOOK_DEDUP_TTL` optional via `envx`. Env is read in exactly one
place — `cmd/dispatcher/config.go`; the full operator-facing catalog
lives in `docs/env.md` (hand-maintained; update it when adding a knob).

## Directory map

- `cmd/dispatcher` — entrypoint: required-env check, `LOCAL_USERS`
  split (first valid comma-entry, first colon), transport tuning
  (idle conns sized for 16 fan-out + 8 index workers sharing one
  client), both muxes, bind-then-serve, the signal select, and the
  ordered shutdown (drain → `wh.Wait(waitCtx)` →
  `CloseIdleConnections`). `config.go` is the only file that reads env.
- `internal/verify` — the HMAC check: constant-time `sha256=` digest
  compare, empty-secret fails closed, `HasValidSignatureFormat` lets
  the handler reject malformed signatures before allocating for the
  body.
- `internal/handler` — `POST /webhook`: verification, event →
  resource-type mapping and payload filtering (non-actionable
  pull_request actions, branch deletions, non-published releases are
  skipped before the index lookup — they would only burn forced-
  refresh slots), request admission (`maxInflightRequests`, 503 when
  saturated or draining), the detached fan-out, and `Wait`. Metrics
  live in `metrics.go` (`webhook_dispatcher_deliveries_total{event,status}`,
  `webhook_dispatcher_deliveries_deduplicated_total`,
  `webhook_dispatcher_fanout_total{result}`,
  `webhook_dispatcher_fanout_duration_seconds`,
  `webhook_dispatcher_fanout_retries_total`,
  `webhook_dispatcher_preauth_refusals_total{reason}`).
- `internal/concourse` — the small ATC API slice: pipeline/resource
  listing → repo index, `CheckWebhook` POSTs, `NormalizeRepo`
  (scp-like SSH / SSH / HTTPS / bare `org/repo` → lowercase
  `org/repo`; the `github.com` host prefix strips only where github.com
  can actually be the host). `auth.go` owns dual-mode credentials:
  bearer JWT minted at `/sky/issuer/token` (fallback `/sky/token`,
  singleflight refresh 60s early, one re-mint on a 401) latching to
  HTTP basic permanently when both token endpoints 404/405.
  Archived pipelines are skipped; instanced pipelines carry
  `instance_vars` flattened to ATC dot-notation
  (`Resource.InstanceVarsQuery`) into both the `/config` fetch
  and the check-webhook POST — one `vars.<key>=<json>` param per
  leaf, nested maps flattened to dot paths, separator chars in a
  segment %q-quoted (mirrors `atc/pipeline.go` `QueryParams` over
  `vars.Flatten`; the ATC does NOT accept a single `?vars=<json>`).
  Metrics in `metrics.go`
  (`webhook_dispatcher_concourse_index_last_refresh_timestamp_seconds`,
  `webhook_dispatcher_concourse_index_fetch_errors_total`,
  `webhook_dispatcher_index_teams_failed`).
- `internal/envdoc` — test-only package keeping `docs/env.md`
  honest: it walks `cmd/dispatcher` + `internal/` for every env var
  the code can read (envx helpers, `os.Getenv`-family, range-bound
  `[]string` key lists, package string consts) and fails on
  undocumented knobs.
- `internal/releaseglob` — test-only package keeping the CI/release
  path contract honest: compares the `paths:` globs of
  `release-webhook-dispatcher.yml` (plus its `lib_paths` git-cliff
  include) and `ci.yml` (`cidetect`)
  against `go list -deps ./cmd/...`, so a changed hostkit/jinja
  subtree never silently skips — nor over-fires — a release or image
  build.

## Conventions

- Every file opens with a `// file.go — purpose` header; comments
  explain WHY. Logging identity is `logx.For("<pkg>")` per package
  (`logging.go` in cmd/handler/concourse) — resolution is per call on
  purpose.
- Prometheus metrics register ONLY through each package's
  `RegisterMetrics(reg)` onto the dedicated internal-listener
  registry built in main. Metric names, labels and label-value sets
  are an ops contract — never rename or add label cardinality without
  checking the scrape side.
- Pre-verification inputs are attacker-controlled: the delivery GUID
  goes through `handler.logSafe` (hex+hyphen UUID alphabet, length
  cap) before ANY logging; the signature header is never logged; the
  event header is normalized onto the fixed
  `push|pull_request|release|create|merge_group|none|other` label set
  (`metricEventLabel`) before it feeds `deliveriesTotal` or logs —
  raw header values must not be echoed (logs or metric series) ahead
  of the HMAC check. Post-verification logs may carry raw values.
- `CI_WEBHOOK_TOKEN` is the only credential on the check-webhook
  endpoint (query param, no basic auth); the client strips it out of
  transport-error strings so it cannot leak into logs.
- The Concourse resource `Source` decodes into the two-key `source`
  struct (`uri` wins over `repository`, the map decode's precedence) —
  never a `map[string]any` Source; the decode must tolerate every
  other key a resource carries.
- Index reads return COPIES (`slices.Clone` out of `Resources`/
  `Refresh`/publish paths; `Match` copies map values out) — callers
  cannot reach the client's snapshot, and the fetch's `prev` must not
  alias the cache the fetch replaces.
- Per-delivery matching is the O(1) `(resource type, repo)` lookup
  `Client.Match` runs over the map `newLookup` rebuilt on every index
  publish — not a linear scan of the team's resources.
- In-flight fetches are JOINED, not duplicated: `fetchFlight` (done
  channel + settled error) lets cold-start `Resources` callers and
  forced `Refresh` callers share the running fetch instead of
  stampeding the ATC; the mutex is never held across the network
  fetch. Failure handling: last-known index is served stale inside
  the TTL window (`lastAttemptAt` backoff = negative cache),
  forced refreshes throttle on their own `MinRefreshInterval` clock
  (30s), cold-start failures negative-cache for 3s, and the index
  freshness gauges move only on a successful publish.
- Fan-out shape: `fanoutStart` (WaitGroup register) MUST run before
  the index fetch (see `Handler.Wait` for the race this closes);
  per-dispatch worker pool (16 slots on a Handler-wide semaphore),
  per-target 15s timeout starting only once a slot is taken, whole
  dispatch bounded by `fanoutBudget` (30s); shutdown drain is bounded
  by `WaitBudget` — the budget constants are the shutdown contract,
  keep `main.go` deriving its wait ctx from `handler.WaitBudget`.
- Test seams are transport-level: `handler_test`/`concourse_test`
  stub HTTP with httptest ATC stubs and drive the real parsers and
  the real fan-out machinery.

## Layering (enforced by depguard in the root .golangci.yml)

- This module must NOT import `libs/jinja` (`whd-no-jinja` rule:
  template rendering is a node-host-agent concern).
- Internal deps point outward only: `internal/handler` imports
  `internal/concourse` + `internal/verify` (and `libs/hostkit`'s
  `logx`); `internal/concourse` and `internal/verify` import no
  internal packages — `verify` is stdlib-only, `concourse` uses only
  the shared `logx`. No cycle is possible: the concourse → handler
  edge must never appear.

## Verify

```sh
cd apps/webhook-dispatcher
GOWORK=off go build ./... && test -z "$(gofmt -l .)" && \
  GOWORK=off go vet ./... && GOWORK=off go test -race ./... && \
  GOWORK=off golangci-lint run ./... && hadolint Dockerfile
```

Moon equivalents (test/vet/format/lint come from `.moon/tasks/all.yml` —
test is `go test -race ./...`; `lint-dockerfile` from
`.moon/tasks/tag-docker.yml`):

```sh
moon run webhook-dispatcher:test webhook-dispatcher:vet \
  webhook-dispatcher:format webhook-dispatcher:lint \
  webhook-dispatcher:lint-dockerfile
```

## Commits

Conventional commits scoped to the app —
`refactor(webhook-dispatcher): ...` (also `feat`/`fix`/...).
git-cliff drives release notes off these messages, so keep the scope
exact.
