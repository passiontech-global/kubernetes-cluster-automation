# holmesgpt-bridge

Closed-loop Alertmanager/Flux webhook bridge to HolmesGPT and Telegram, plus the `search-runbook` / `search_runbook` CLI.

## Directory map

- `cmd/holmesgpt-bridge` — multi-call entrypoint (HTTP bridge default, `search-runbook` / `search_runbook`, `install --dir=...`).
- `internal/bridge` — webhook filters, dedup, redaction, HolmesGPT client, Telegram HTML formatter/sender, `/metrics`.
- `internal/runbook` — Markdown runbook section/table parser and bounded `alert` / `search` queries.
- `internal/envdoc`, `internal/releaseglob` — test-only env doc coverage & release workflow guards.

## Verify

```sh
cd apps/holmesgpt-bridge
GOWORK=off go build ./... && test -z "$(gofmt -l .)" && \
  GOWORK=off go vet ./... && GOWORK=off go test -race ./... && \
  GOWORK=off golangci-lint run ./... && hadolint Dockerfile
```
