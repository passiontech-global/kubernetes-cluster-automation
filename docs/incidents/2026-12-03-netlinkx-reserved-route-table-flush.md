# Incident Postmortem: `node-host-agent` v0.59.2 Kernel Routing Table Flush (`main` / `local`)

- **Date:** 2026-12-03
- **Affected component:** `apps/node-host-agent` (`internal/platform/netlinkx`, `internal/subsystem/hostconfig`)
- **Introducing commit:** `9c7d4927` (`refactor(node-host-agent): unify kernelfail/hostconfig dispatch onto subframe and eliminate systemctl/shell leaks`, released in `v0.59.1` / `v0.59.2`)
- **Fix commits:** `9b6cbf73` (`v0.59.3` / `v0.59.4`) + follow-up defense-in-depth hardening
- **Impact:** Fleet-wide network outage across all three clusters (`passiontech-k0s-cicd`, `passiontech-k0s-production`, `passiontech-k0s-nonprod`). Every controller running Nebula (`neb1`) plus the first rolling-update worker on `production` (`lanit-02`) and `nonprod` (`lanit-06`) lost `table main` (`254`) and `table local` (`255`), cutting off SSH, default gateway, K8s API server, and local IP/ARP replies.

---

## 1. Root Cause

### Primary bug: Implicit CLI text-format filtering lost during shell → netlink port

Before `9c7d4927`, `hostconfig` flushed stale Nebula policy routing tables via shell:

```sh
ip -o route show table all dev "$DEV" 2>/dev/null \
  | sed -n "s|.* table \([0-9]*\) .*|\1|p" \
  | sort -u \
  | while read -r t; do
      [ "$t" = "$PUB" ] || [ "$t" = "$MARK" ] || ip route flush table "$t" 2>/dev/null
    done
```

That shell pipeline **only spared `main` (`254`) and `local` (`255`) by accident of `iproute2` formatting**:
- `ip -o route show table all dev neb1` omits `table main` completely and prints `table local` symbolically (using `/etc/iproute2/rt_tables`), so the regex `table \([0-9]*\)` never matched `254` or `255`.
- Custom overlay tables (`100`, `101`, `102`, ...) have no symbolic name and printed as `table 102`, matching `[0-9]*`.

When `9c7d4927` ported this logic to `vishvananda/netlink` (`netlinkx.RouteTablesForDev` + `netlinkx.RouteFlushTable`):
1. `h.RouteListFiltered(FAMILY_V4, &Route{Table: RT_TABLE_UNSPEC, LinkIndex: neb1}, RT_FILTER_TABLE|RT_FILTER_OIF)` returns **raw integer table IDs** from the kernel, including `254` (`RT_TABLE_MAIN`, because `172.29.0.0/24 dev neb1` lives in `main`) and `255` (`RT_TABLE_LOCAL`, because `local 172.29.0.X dev neb1` lives in `local`).
2. `RouteTablesForDev` returned `[100, 101, 254, 255]`.
3. `convergeNebulaPolicyRules` saw `254 != pubID && 254 != markID` (and same for `255`), and called `RouteFlushTable(254)` and `RouteFlushTable(255)`.
4. `RouteFlushTable` flushed **every IPv4 route** in `table main` (default gateway + connected `/24` subnets) and `table local` (host IP + loopback delivery), severing the node from the network within ~1 second of `node-host-agent` starting.

### Secondary factors that amplified blast radius and complicated recovery

1. **Test blind spots in `9c7d4927`:**
   - `apps/node-host-agent/internal/platform/netlinkx/route_ops_linux.go` shipped with **zero unit tests**.
   - `newFakeNebulaNetlink` in `group_nebula_test.go` stubbed `RouteTablesForDev: func(string) ([]int, error) { return nil, nil }`, so the foreign-table flush path was never exercised with realistic kernel data.
   - The filtering loop lived inline inside the privileged netlink syscall closure, making non-root unit testing impossible.
   - Errors from `RouteFlushTable`, `RouteReplaceDefault`, `RuleAdd`, and `RuleDel` were silently discarded (`_ = ...`).
2. **Simultaneous multi-cluster rollout without canary:**
   - `v0.59.2` was bumped across `cicd`, `nonprod`, and `production` at once.
   - `DaemonSet` rolling update (`maxUnavailable: 1`) paused after bricking 1 worker per cluster, but `deploy/node-host-agent-hubsync` updated immediately and pushed `v0.59.2` over SSH to every controller in the cluster.
3. **Recovery re-infection loop:**
   - Rebooting a bricked controller restored routes only long enough for the still-running `node-host-agent-hubsync:v0.59.2` pod on a surviving worker to SSH back in and re-push/restart `v0.59.2`.
   - On controllers where `/etc/systemd/system/node-host-agent.service` exists as a regular file, bare `systemctl mask node-host-agent` exits non-zero (`File ... already exists`); recovery scripts must use `systemctl disable --now` and/or `systemctl mask --runtime`.

---

## 2. Safeguards Implemented

1. **Boundary guards in `internal/platform/netlinkx`:**
   - `IsReservedRouteTable(table)` guards `<= 0` (`unspec`), `252` (`compat`), `253` (`default`), `254` (`main`), `255` (`local`).
   - `RouteFlushTable` and `RouteReplaceDefault` refuse reserved tables before opening any netlink handle.
   - `RouteTablesForDev` delegates filtering to pure helper `filterCustomDevTables(routes []netlink.Route) []int`, excluding reserved tables and enabling direct non-root unit testing against realistic kernel dumps.
   - `IsProtectedKernelRule(rule)` + `RuleDel` refuse deleting built-in kernel rules (`pref 0` local, `pref 32766` main, `pref 32767` default, any rule targeting `RT_TABLE_LOCAL`, or unqualified catch-all rules targeting reserved tables).
   - `RouteDelHost` refuses `RT_TABLE_LOCAL` (`255`), non-positive/unspec tables, `0.0.0.0`, and loopback (`127.0.0.0/8`).
   - `LinkDel` refuses empty names and `"lo"`.
2. **Caller-side parity & observability (`hostconfig`, `nethealth`, templates):**
   - `group_nebula_routing.go`: `parseRouteTableID`, foreign-table flush, and pref-1500/pref-1490 stale rule cleanup all check `!netlinkx.IsReservedRouteTable(...)`; `sameTCPRule` checks `Table` equality; netlink mutation errors now log `Warn` instead of being discarded.
   - `templates/nebula-up.sh.j2`: explicitly skips `0|252|253|254|255` in the foreign-table flush loop (protects even if `/etc/iproute2/rt_tables` is missing).
   - `nethealth/overlay_egress.go`: `ruleTablesFor` excludes reserved kernel tables.
3. **Regression test coverage:**
   - `netlinkx/route_ops_linux_test.go`: tests reserved table refusal, `filterCustomDevTables` with realistic `main`/`local`/custom dumps, `IsProtectedKernelRule` + `RuleDel` refusal (and allowed targeted rules), `RouteDelHost` guards, and `LinkDel` loopback refusal.
   - `hostconfig/group_nebula_test.go`: tests foreign-table flush with reserved IDs, reserved configured `pub`/`marker` table refusal, stale rule cleanup preserving built-in & `lookup main`/`local` rules, `nebula-up.sh` reserved-table guard, and `sameTCPRule` table check.
   - `nethealth/overlay_egress_test.go`: tests `ruleTablesFor` excluding reserved kernel tables.

---

## 3. Lessons Learned & Mandatory Checklist

Before merging any change that touches host networking (`netlinkx`, `hostconfig`, `nethealth`, `iptables`/`nft`), systemd units, or `hubsync`:

1. **Audit implicit CLI behavior when porting shell → kernel APIs (netlink / D-Bus / sysfs).**
   Shell tools (`ip`, `ss`, `systemctl`) format, omit, or filter kernel state in ways raw syscalls do not (e.g. symbolic table names `main`/`local`, omitted `table main`, non-zero exits on missing units). Write down every implicit filter the shell pipeline relied on and enforce it explicitly in Go.
2. **Enforce destructive-operation invariants at the platform leaf, not only in callers.**
   Every host-mutating primitive (`RouteFlushTable`, `RouteReplaceDefault`, `RuleDel`, `RouteDelHost`, `LinkDel`) must refuse kernel-critical targets (`table 0/252..255`, `pref 0/32766/32767`, `lo`, `0.0.0.0`, `127.0.0.0/8`) *before* issuing any syscall.
3. **Never ship a new host-mutating primitive without realistic-fixture unit tests.**
   Extract pure filter/classification helpers out of privileged syscall closures and test them with **real kernel output shapes** (always include `main=254`, `local=255`, `pref 0/32766/32767`, `lo`, duplicates) — never rely solely on mocks returning `nil, nil`.
4. **Never swallow mutation errors silently.**
   Idempotent errors (`EEXIST`, `ENOENT`, `ESRCH`) belong in the netlinkx wrapper; callers must log unexpected errors or safety refusals at `Warn` or higher.
5. **Canary high-blast-radius `node-host-agent` releases on one non-critical cluster first.**
   Avoid bumping `cicd`, `nonprod`, and `production` in the same commit for changes touching host routing, firewall, systemd, or `hubsync`. Verify `hostconfig: cycle done errors=0` and `hubsync` convergence on a single cluster before promoting to `production`.
6. **Controller recovery runbook note:**
   If a bad `node-host-agent` binary is ever pushed by `hubsync`, stop the bad `hubsync` Deployment/pod (or lock `/usr/local/bin/node-host-agent` with `chattr +i` + `systemctl disable --now` / `systemctl mask --runtime`) **before** re-enabling the local service, otherwise `hubsync` will overwrite the fixed binary on its next cycle.
