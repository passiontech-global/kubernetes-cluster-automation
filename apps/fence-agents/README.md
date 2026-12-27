# fence-agents

ClusterLabs-compatible Go fence agents (`fence_contabo`, `fence_datahub`, `fence_virtualizor`, `fence_redfish`) for medik8s `FenceAgentsRemediation` (`ghcr.io/passiontech-global/fence-agents`).

## Features

- Multi-call static binary (`CGO_ENABLED=0`, `distroless/static:nonroot`) with `/usr/sbin/fence_contabo`, `/usr/sbin/fence_datahub`, `/usr/sbin/fence_virtualizor`, `/usr/sbin/fence_redfish`, plus `fence-agents install --dir=/fence-bin` for initContainer injection.
- Full ClusterLabs `fencing.py` CLI (`-o`/`--action`, `-n`/`--plug`, `-o metadata`, `list`, `status`, `monitor`, `validate-all`, `on`, `off`, `reboot`) + stdin `key=value` parameter input.
- Clean `net/http` per-request construction — zero `pycurl` sticky-POST state bugs.

## Hardening recommendations

- **Confirm power-off:** CLI defaults keep ClusterLabs parity (`--off-confirm-count=1`, `--reboot-off-dwell=0`). In production `FenceAgentsRemediation` templates, prefer `--off-confirm-count=2` (or higher) and a non-zero `--reboot-off-dwell` (e.g. `5`) so transient `off` reads cannot prematurely confirm fencing or trigger immediate power-on.
- **Pass credentials via stdin:** Prefer stdin `key=value` input over CLI flags (`--password`, `--client-secret`, `--api-key`, `--api-pass`) so secrets do not appear in `/proc/<pid>/cmdline`.
- **Use HTTPS:** Always use `https://` for `api-url` and `auth-url` (with `--ca-file` rather than `--insecure=true` for self-signed BMC/panel certificates).
- **Redfish session exhaustion:** During emergency `off`/`reboot` actions, `fence_redfish` automatically falls back to stateless HTTP Basic Auth (with a stderr warning) if `POST /redfish/v1/SessionService/Sessions` fails with session-table exhaustion (`429`/`503` or `400 SessionLimitExceeded`).
