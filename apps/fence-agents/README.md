# fence-agents

ClusterLabs-compatible Go fence agents (`fence_contabo`, `fence_datahub`, `fence_virtualizor`, `fence_redfish`) for medik8s `FenceAgentsRemediation` (`ghcr.io/passiontech-global/fence-agents`).

## Features

- Multi-call static binary (`CGO_ENABLED=0`, `distroless/static:nonroot`) with `/usr/sbin/fence_contabo`, `/usr/sbin/fence_datahub`, `/usr/sbin/fence_virtualizor`, `/usr/sbin/fence_redfish`, plus `fence-agents install --dir=/fence-bin` for initContainer injection.
- Full ClusterLabs `fencing.py` CLI (`-o`/`--action`, `-n`/`--plug`, `-o metadata`, `list`, `status`, `monitor`, `validate-all`, `on`, `off`, `reboot`) + stdin `key=value` parameter input.
- Clean `net/http` per-request construction — zero `pycurl` sticky-POST state bugs.
