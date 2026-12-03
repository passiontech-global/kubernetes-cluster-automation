# Environment variables (`fence-agents`)

| Variable | Default | Description |
| --- | --- | --- |
| `FENCE_AGENTS_INSTALL_DIR` | `/fence-bin` | Default `--dir` destination for `fence-agents install`, which materializes `fence_contabo`, `fence_datahub`, and `fence_virtualizor` binaries (mode `0755`) for initContainer mounting into `fence-agents-remediation`. |
