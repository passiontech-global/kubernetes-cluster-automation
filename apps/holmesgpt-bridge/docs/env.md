# Environment variables (`holmesgpt-bridge`)

| Variable | Default | Description |
| --- | --- | --- |
| `HOST` | `0.0.0.0` | HTTP bind host for the webhook/metrics server. |
| `PORT` | `8080` | HTTP listen port for `/webhook/alertmanager`, `/webhook/flux`, `/webhook/selfheal`, `/healthz`, `/readyz`, and `/metrics` (when `METRICS_PORT` is empty). |
| `METRICS_HOST` | _(empty)_ | Optional bind host for the dedicated `METRICS_PORT` `/metrics` listener (falls back to `HOST` when empty). |
| `METRICS_PORT` | _(empty)_ | Optional dedicated listen port on `METRICS_HOST` (or `HOST`) for `/metrics`; when non-empty, `/metrics` is removed from `PORT`. |
| `WEBHOOK_AUTH_TOKEN` | _(empty)_ | Shared secret for `/webhook/*` (`Authorization: Bearer <token>` or `X-Webhook-Signature-256: sha256=<hmac>`); required unless `ALLOW_UNAUTHENTICATED_WEBHOOKS=true` (when unset, `/readyz` returns `503` and unauthenticated `/webhook/*` requests fail closed with `401 Unauthorized`). |
| `SELFHEAL_WEBHOOK_AUTH_TOKEN` | _(empty)_ | Optional dedicated shared secret for `/webhook/selfheal` (Bearer or `X-Webhook-Signature-256` HMAC); falls back to `WEBHOOK_AUTH_TOKEN` when unset. |
| `ALLOW_UNAUTHENTICATED_WEBHOOKS` | `false` | Explicit opt-in allowing `/webhook/*` to accept unauthenticated requests when `WEBHOOK_AUTH_TOKEN` is unset (for local/dev only). Case-sensitive (`envx.Bool`: only exact `"true"` enables it). |
| `TRUSTED_PROXY_CIDRS` | _(empty)_ | Optional comma-separated list of trusted proxy CIDRs (e.g. `10.0.0.0/8,172.16.0.0/12`). When empty (default), pre-auth rate limiting uses `r.RemoteAddr` only to prevent header spoofing. When set and the TCP peer matches a trusted CIDR, the client IP is extracted via right-to-left `X-Forwarded-For` hop walking (falling back to `CF-Connecting-IP`). Invalid CIDRs fail boot in `Run`. |
| `CLUSTER_NAME` | `nonprod` | Cluster label included in HolmesGPT prompts and Telegram RCA headers. |
| `TELEGRAM_CHAT_ID` | _(empty)_ | Target Telegram supergroup/chat ID; required for `/readyz` and message delivery. |
| `TELEGRAM_THREAD_ID` | _(empty)_ | Optional Telegram forum topic (`message_thread_id`) when numeric; leave empty to disable topic routing. Non-numeric values warn and are omitted. |
| `TELEGRAM_BOT_TOKEN` | _(empty)_ | Telegram Bot API token; required for `/readyz` and message delivery. |
| `TELEGRAM_API_BASE` | `https://api.telegram.org` | Telegram Bot API base URL (overridable for tests/proxies). |
| `HOLMES_URL` | `http://holmesgpt-holmes.holmesgpt.svc.cluster.local/api/chat` | HolmesGPT `/api/chat` endpoint URL; required for `/readyz`. |
| `HOLMES_TIMEOUT_SEC` | `90` | Per-investigation HolmesGPT HTTP timeout in seconds (minimum `5`). |
| `DEDUP_TTL_SEC` | `1800` | Alert/Flux deduplication TTL in seconds (`0` disables dedup). |
| `QUEUE_MAXSIZE` | `100` | Bounded investigation worker queue capacity (minimum `1`). When `>= 2`, reserves 25% (at least `1` slot) exclusively for the `high` priority lane (`/webhook/selfheal`, `critical`/`p0`, control-plane). |
| `QUEUE_FULL_HTTP_503` | `false` | Optional opt-in (`envx.Bool`, case-sensitive) to return HTTP `503 Service Unavailable` with `Retry-After: 5` instead of default HTTP `202` when the queue is full (`dropped_queue_full`). |
| `MIN_INVESTIGATION_INTERVAL_SEC` | `0` | Minimum pacing interval in seconds between HolmesGPT calls. |
| `RATE_LIMIT_COOLDOWN_SEC` | `120` | Default cooldown duration in seconds after HolmesGPT HTTP 429. |
| `TELEGRAM_MIN_INTERVAL_SEC` | `0` | Minimum interval in seconds between Telegram `sendMessage` requests. |
| `TELEGRAM_MAX_RETRY_AFTER_SEC` | `30` | Cap in seconds for obeying Telegram HTTP 429 `retry_after` (minimum `1`). |
| `IGNORED_ALERTNAMES` | `Watchdog,InfoInhibitor` | Comma-separated extra alert names to suppress (`Watchdog` and `InfoInhibitor` are always ignored). |
| `MIN_SEVERITY` | _(empty)_ | Optional minimum Alertmanager/Flux/SelfHeal severity filter (`info`, `warning`, `error`, `critical`, `p0`). |
| `STORM_WINDOW_SEC` | `120` | Sliding window duration in seconds for tracking non-deduped incoming alerts toward storm mode (minimum `1`). |
| `STORM_THRESHOLD` | `8` | Minimum non-deduped alerts within `STORM_WINDOW_SEC` required to activate storm-mode coalescing (minimum `1`). |
| `STORM_MAX_BUFFER` | `50` | Maximum alerts buffered per storm-mode batch before forcing an immediate flush (minimum `1`). |
| `STORM_FLUSH_WINDOW_SEC` | `180` | Maximum bounded flush window in seconds before an active storm buffer flushes automatically (minimum `1`). |
| `HOLMES_RUNBOOK_PATH` | `/etc/holmes/runbook/runbook.md` | Default runbook Markdown path for `search-runbook` / `search_runbook` and bounded offline Telegram fallback snippets when HolmesGPT is unavailable. |
| `CLUSTER_STATE_URL` | _(empty)_ | Optional read-only HTTP(S) base URL (query strings are rejected by `httpx.ParseHTTPBaseURL`) queried (`<=1.5s`, `<=4 KiB`, same-origin redirects only) before calling HolmesGPT to attach active maintenance-hold / partition-freeze context (`<cluster_state_context>`) to prompts; empty disables enrichment. |
