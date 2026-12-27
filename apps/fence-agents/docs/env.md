# Environment variables (`fence-agents`)

| Variable | Default | Description |
| --- | --- | --- |
| `FENCE_AGENTS_INSTALL_DIR` | `/fence-bin` | Default `--dir` destination for `fence-agents install`, which materializes `fence_contabo`, `fence_datahub`, `fence_virtualizor`, and `fence_redfish` binaries (mode `0755`) for initContainer mounting into `fence-agents-remediation`. |
