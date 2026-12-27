# Environment variables & CLI flags

Operator-facing catalog of every env var the dispatcher reads. Hand-maintained
and verified against `cmd/dispatcher/config.go` (the only place env is read —
`envx.String` for the optional knobs, `os.Getenv` + the required-var check for
the rest). Update this file when adding a knob.

The dispatcher has no config file and no hot-reload: every value is read once
at boot. Missing required vars abort boot with a logged list (exit 1) instead
of guaranteeing 401s/502s at request time.

## Required

| Env var                | Default | Notes |
|---|---|---|
| `GITHUB_WEBHOOK_SECRET` | — | HMAC-SHA256 key configured on the GitHub org webhook. Verification flow: a malformed `X-Hub-Signature-256` (missing `sha256=` prefix or non-64-hex) is rejected 401 before the body is touched; a well-formed header is then verified against the body — streamed through the HMAC for event types the dispatcher never parses (acknowledged 202 on the signature alone, no 8 MiB buffer), buffered for the five handled events (`push`/`pull_request`/`release`/`create`/`merge_group`). The compare is constant-time and an empty secret fails closed. |
| `CI_WEBHOOK_TOKEN` | — | Concourse check-webhook token, sent as the `webhook_token` query parameter on every fan-out POST. It is the only credential on that endpoint (no basic auth); the client strips it out of transport-error strings so it can't leak into logs. |
| `LOCAL_USERS` | — | Concourse credentials as `user:password`, split on the FIRST colon so passwords containing colons (e.g. bcrypt hashes) survive intact. The Concourse web node's comma-separated multi-user form is accepted — the FIRST entry that parses wins and the rest are ignored with a boot warning. Empty user or password parts are rejected at boot. Auth is dual-mode: the client prefers a bearer token minted at `/sky/issuer/token` (falling back to `/sky/token`, then permanently to HTTP basic when both endpoints 404/405). |

## Optional

| Env var | Default | Notes |
|---|---|---|
| `CONCOURSE_URL` | `http://concourse-web:8080` | Base URL of the Concourse ATC (web/landing endpoint, not a worker). All index fetches and check-webhook POSTs go here. |
| `CONCOURSE_TEAMS` | `""` (falls back to `CONCOURSE_TEAM`) | Comma-separated list of Concourse teams whose pipelines form the resource index and receive webhook fan-out (e.g. `main,gsw`). Whitespace around entries is trimmed, empty entries are skipped, and duplicates are removed preserving order; each team name is path-escaped into ATC API paths. When non-empty after parsing, takes precedence over `CONCOURSE_TEAM`. Partial-team failures (e.g., a team not created yet or returning 403/404/5xx transiently) are logged and preserve last-known resources for that team while healthy teams continue refreshing; the refresh fails as a whole only when all configured teams fail. |
| `CONCOURSE_TEAM` | `main` | Backward-compatible fallback used when `CONCOURSE_TEAMS` is unset or parses to empty. Accepts a single team name or a comma-separated list (trimmed, empty entries skipped, deduplicated preserving order), defaulting to `main`. Path-escaped into every ATC API path. |
| `LISTEN_ADDR` | `:8080` | PUBLIC listener: `POST /webhook`, `GET /healthz` (liveness), `GET /readyz` (readiness — `ok` once both listeners are serving). Keep this as what the GitHub-facing service/ingress exposes; `/metrics` was deliberately moved off it. |
| `METRICS_ADDR` | `:9115` | INTERNAL listener: `GET /metrics` (Prometheus, served from a dedicated `prometheus.Registry` — never the default one). Operational surface for the cluster's scrape tooling; must not be reachable from GitHub's side (pipeline topology and ATC error rates leak through it). |
| `PPROF_ADDR` | `127.0.0.1:9116` | LOOPBACK-ONLY diagnostic listener: `net/http/pprof` under `/debug/pprof/` (validated via `httpx.ValidateLoopbackAddr` — wildcard or non-loopback binds fail boot; empty string disables the listener). |
| `TRUSTED_PROXY_CIDRS` | `""` (empty) | Optional comma-separated list of trusted proxy CIDRs (e.g. `10.0.0.0/8,172.16.0.0/12`). When empty (the default), pre-auth rate limiting trusts `r.RemoteAddr` only to prevent header spoofing. When set and the TCP peer matches a trusted CIDR, the real client IP is extracted via right-to-left hop walking over `X-Forwarded-For` (falling back to `CF-Connecting-IP`). |
| `WEBHOOK_MAX_PREAUTH_PER_IP` | `32` | Positive integer capping concurrent unauthenticated pre-auth body reads per client IP (`<= 0` or invalid values warn and fall back to `32`). Per-IP pre-auth buffered bytes are capped at `16 MiB` (half of the global `32 MiB` budget). |
| `WEBHOOK_DEDUP_TTL` | `0` (disabled) | Optional post-HMAC `X-GitHub-Delivery` GUID deduplication TTL (Go duration such as `5m` or bare integer seconds). Disabled (`0`) by default; when enabled (`> 0`), authenticated redeliveries sharing the same delivery GUID within the TTL are suppressed idempotently (`200 OK` `{"matched":0,"skipped":"duplicate"}`) before index lookup or fan-out, bounded to 10,000 entries. Explicit `0`/`0s` silently disables deduplication; unparseable or `< 0` values warn and fall back to `0` (disabled). |

## Not env-tunable (for completeness)

- **Index TTL (60s), forced-refresh throttle (30s), cold-start negative cache
  (3s), request-path index-wait budget (7s — deliberately under GitHub's ~10s
  webhook timeout; the shared fetch itself runs on a 30s detached budget),
  fan-out budget/target timeout (30s/15s), body cap (8 MiB)** — constants
  in the source (`internal/concourse`, `internal/handler`), not knobs: the
  webhook path is latency-critical and every value is either dictated by
  GitHub's ~10s webhook timeout or by the pod's 30s SIGKILL grace period, so
  per-deployment overrides would only add ways to misconfigure the shutdown
  contract.
- **HTTP server timeouts** (public: read 10s / read-header 5s / write 45s /
  idle 60s; internal: read-header 5s with an 8 KiB header cap, 5s shutdown
  budget) — likewise constants; the write timeout safely covers the 7s
  request-path index-wait budget (and 30s detached fetch).

## CLI flags

| Flag | Default | Meaning |
|---|---|---|
| `-version` | `false` | Print the version (`main.version`, stamped at build time via ko ldflag) and exit. |
