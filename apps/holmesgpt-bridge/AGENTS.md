# holmesgpt-bridge

Closed-loop Alertmanager/Flux/SelfHeal webhook bridge to HolmesGPT and Telegram, plus the `search-runbook` / `search_runbook` CLI.

## Surface & Architecture

- Endpoints: `POST /webhook/alertmanager`, `POST /webhook/flux`, `POST /webhook/selfheal` (optional dedicated `SELFHEAL_WEBHOOK_AUTH_TOKEN` falling back to `WEBHOOK_AUTH_TOKEN`; critical self-heal alerts also trigger a bounded fast-path immediate Telegram alert), `GET /healthz`, `GET /readyz`, and `GET /metrics` (on `METRICS_PORT` when set, otherwise `PORT`).
- Pre-auth rate limiting: bounded concurrency, per-IP slot/byte budgets, and incremental chunked reservations in `preauth_limiter.go`. Optional `TRUSTED_PROXY_CIDRS` (default empty = `r.RemoteAddr` only; invalid CIDRs fail boot in `Run`) enables trusted-proxy client IP extraction via `libs/hostkit/httpx` (`ClientIPResolver`).
- Storm & priority queue: `storm.go` coalesces alert bursts into cascade investigations; `queue.go` runs a bounded 2-tier FIFO priority queue (`high` reserves 25% / at least 1 slot when `QUEUE_MAXSIZE >= 2` for `/webhook/selfheal`, `critical`/`p0`, and control-plane alerts).
- Metrics (Prometheus exposition in `metrics.go`): includes `holmes_bridge_*` plus `holmesgpt_bridge_watchdog_last_received_timestamp_seconds`, `holmesgpt_bridge_delivery_failure_streak_seconds`, and `holmesgpt_bridge_dropped_total{priority="high|normal"}`.

## Directory map

- `cmd/holmesgpt-bridge` — multi-call entrypoint (HTTP bridge default, `search-runbook` / `search_runbook`, `install --dir=...`).
- `internal/bridge` — webhook filters, dedup, storm coalescing, 2-tier priority queue, pre-auth limiter, redaction, HolmesGPT client, Telegram HTML formatter/sender, `/metrics`.
- `internal/runbook` — Markdown runbook section/table parser and bounded `alert` / `search` queries.
- `internal/envdoc`, `internal/releaseglob` — test-only env doc coverage & release workflow guards.

## Verify

```sh
cd apps/holmesgpt-bridge
GOWORK=off go build ./... && test -z "$(gofmt -l .)" && \
  GOWORK=off go vet ./... && GOWORK=off go test -race ./... && \
  GOWORK=off golangci-lint run ./... && hadolint Dockerfile
```
