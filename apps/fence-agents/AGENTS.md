# fence-agents

Go implementation of `fence_contabo`, `fence_datahub`, `fence_virtualizor`, and `fence_redfish` matching ClusterLabs `fencing.py`.

## Directory map

- `cmd/fence-agents` — multi-call entrypoint (`argv[0]` or `argv[1]` + `install --dir=...`).
- `internal/fencing` — ClusterLabs CLI/stdin parser, XML metadata renderer, action loop, exit codes (`0` OK / `1` error / `2` status OFF).
- `internal/providers` — Contabo OAuth2+REST v1, TMC Datahub REST v1, Virtualizor Enduser API, DMTF Redfish REST API.
- `internal/envdoc`, `internal/releaseglob` — test-only coverage & release workflow guards.

## Verify

```sh
cd apps/fence-agents
GOWORK=off go build ./... && test -z "$(gofmt -l .)" && \
  GOWORK=off go vet ./... && GOWORK=off go test -race ./... && \
  GOWORK=off golangci-lint run ./... && hadolint Dockerfile
```
