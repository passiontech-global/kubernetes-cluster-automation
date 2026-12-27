# holmesgpt-bridge

Read-only closed-loop Alertmanager/Flux -> HolmesGPT `/api/chat` -> Telegram HTML bridge and bounded runbook search CLI (`ghcr.io/passiontech-global/holmesgpt-bridge`).

## Features

- HTTP server on `HOST:PORT` serving `/webhook/alertmanager`, `/webhook/flux`, `/webhook/selfheal`, `/healthz`, `/readyz`, and Prometheus `/metrics` (or dedicated `METRICS_HOST:METRICS_PORT` when `METRICS_PORT` is set).
- Two-lane priority queue (`high` reserved for `/webhook/selfheal`, `critical`/`p0`, and control-plane alerts vs `normal` workload lane), storm-mode coalescing (`STORM_*`), optional `QUEUE_FULL_HTTP_503`, TTL dedup, pre-auth concurrency/IP/byte limits on HMAC webhooks, Holmes 429 cooldown + `Retry-After` + `>2m` LLM outage bypass on `high` events, optional `CLUSTER_STATE_URL` enrichment, cached bounded offline runbook fallback, Telegram 429 retry + plain-text fallback, and compound-key credential redaction before sending prompts to HolmesGPT or Telegram.
- Multi-call CLI `search-runbook` / `search_runbook` (`alert <name>` <= 6000 chars, `search <query> --max-sections=N` <= 8000 chars) and `install --dir=/tools` for initContainer binary injection.
