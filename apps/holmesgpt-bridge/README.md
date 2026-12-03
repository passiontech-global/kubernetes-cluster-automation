# holmesgpt-bridge

Read-only closed-loop Alertmanager/Flux -> HolmesGPT `/api/chat` -> Telegram HTML bridge and bounded runbook search CLI (`ghcr.io/passiontech-global/holmesgpt-bridge`).

## Features

- HTTP server on `HOST:PORT` serving `/webhook/alertmanager`, `/webhook/flux`, `/healthz`, `/readyz`, and Prometheus `/metrics`.
- Bounded queue, TTL dedup, Holmes 429 cooldown + `Retry-After`, Telegram 429 retry + plain-text fallback, and credential redaction before sending prompts to HolmesGPT.
- Multi-call CLI `search-runbook` / `search_runbook` (`alert <name>` <= 6000 chars, `search <query> --max-sections=N` <= 8000 chars) and `install --dir=/tools` for initContainer binary injection.
