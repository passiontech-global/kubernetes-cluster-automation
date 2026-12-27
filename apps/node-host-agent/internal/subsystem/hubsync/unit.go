// unit.go — the remote node-host-agent.service rendering (systemdUnit)
// and its unit-name helper.
package hubsync

import (
	"fmt"
	"path"
	"strings"
)

// systemdUnit renders the remote node-host-agent.service for target
// t — the standalone-mode unit hub_converge installed:
//
//	ExecStart <remote bin> --standalone --node-name=<name>
//	    --health-probe-bind-address=127.0.0.1:9117
//
// with the host-root / vars / nebula-certs env wiring the pod's
// DaemonSet env provides in-cluster. The probe bind mirrors the
// Loopback-only :9117 — nothing off-host probes a standalone
// target (systemd watchdog rides sd_notify, not HTTP), and the
// port sits clear of both the :9115 metrics listener and the
// :8081/:8091 probe convention the DaemonSet uses.
// systemdEsc renders s for interpolation inside a double-quoted
// systemd config value: backslash and double-quote escape, and every
// % doubles — systemd expands % specifiers (%s hostname, %i instance,
// …) lexically on the whole line BEFORE unquoting, so an unescaped %
// in a vars dir or binary path would silently rewrite the unit (or
// fail it: "invalid specifier").
func systemdEsc(s string) string {
	s = strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(s)
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return strings.ReplaceAll(s, "%", "%%")
}

func validateUnitValue(field, val string) error {
	if strings.ContainsAny(val, "\r\n\x00") {
		return fmt.Errorf("hubsync: %s contains invalid control characters", field)
	}
	return nil
}

// node-name is shell-quoted: systemd strips the quotes when splitting
// ExecStart argv, so a config-derived name with spaces stays one
// argument instead of smuggling extra flags. % still doubles inside
// the quotes — specifier expansion precedes unquoting.
func systemdUnit(t Target, remoteBinary, remoteVarsDir, remoteCertsDir string) (string, error) {
	return systemdUnitWithOptions(t, remoteBinary, remoteVarsDir, remoteCertsDir, "node-host-agent.service", true)
}

func systemdUnitWithOptions(t Target, remoteBinary, remoteVarsDir, remoteCertsDir, svc string, rollback bool) (string, error) {
	for _, chk := range []struct {
		field string
		val   string
	}{
		{"target.Name", t.Name},
		{"remoteBinary", remoteBinary},
		{"remoteVarsDir", remoteVarsDir},
		{"remoteCertsDir", remoteCertsDir},
	} {
		if err := validateUnitValue(chk.field, chk.val); err != nil {
			return "", err
		}
	}
	if svc == "" {
		svc = "node-host-agent.service"
	}
	name := systemdEsc(t.Name)
	rollbackBlock := ""
	if rollback {
		runtimeDir := strings.TrimSuffix(svc, ".service")
		if runtimeDir == "" || strings.ContainsAny(runtimeDir, "/ \t\r\n\x00") {
			runtimeDir = "node-host-agent"
		}
		escBin := systemdEsc(remoteBinary)
		escRunDir := systemdEsc(runtimeDir)
		// Type=simple runs ExecStart and ExecStartPost concurrently:
		// ExecStartPre clears the runtime readiness stamp; ExecStartPost
		// polls loopback :9117/readyz with --max-time 1 up to a 45s
		// wall-clock deadline (bounded by iteration cap for fast mocked
		// sleeps) for initial HTTP 200, then runs a 30s health soak
		// (6 checks × (5s sleep + <=1s curl) <= 36s; <=81s worst-case total,
		// strictly inside ssh.go's 90s fallback and TimeoutStartSec=150s)
		// before creating $stamp and disarming ${bin}.rollback-armed (H-03).
		// If ExecStart crashes or /readyz fails either initial startup or
		// the 30s soak, ExecStopPost sees SERVICE_RESULT != "success" and no
		// stamp, atomically restores .prev (when present and different from
		// $bin), and exits 0 so Restart=always restarts cleanly once into .prev.
		rollbackBlock = fmt.Sprintf(`RuntimeDirectory=%s
ExecStartPre=/bin/sh -c 'rm -f "${HUBSYNC_READY_STAMP:-/run/${1}/ready}"' _ "%s"
TimeoutStartSec=150s
ExecStartPost=/bin/sh -c 'probe_readyz() { if command -v curl >/dev/null 2>&1; then curl -sf --max-time 1 http://127.0.0.1:9117/readyz >/dev/null 2>&1; elif command -v wget >/dev/null 2>&1; then wget -q -T 1 -O /dev/null http://127.0.0.1:9117/readyz >/dev/null 2>&1; else t=""; command -v timeout >/dev/null 2>&1 && t="timeout 1"; $t bash -c "exec 3<>/dev/tcp/127.0.0.1/9117 && printf \\"GET /readyz HTTP/1.0\\r\\nHost: 127.0.0.1\\r\\n\\r\\n\\" >&3 && IFS= read -r -t 1 line <&3 && case \\"\\$line\\" in *\\" 200 \\"*) true;; *) false;; esac" >/dev/null 2>&1; fi; }; stamp="${HUBSYNC_READY_STAMP:-/run/${1}/ready}"; bin="$2"; start=$(date -u +%%%%s 2>/dev/null || echo 0); deadline=$((start + 44)); i=0; ready=0; while [ "$i" -lt 45 ]; do if probe_readyz; then ready=1; break; fi; if [ "$start" -gt 0 ]; then now=$(date -u +%%%%s 2>/dev/null || echo 0); if [ "$now" -ge "$deadline" ]; then break; fi; fi; sleep 1; i=$((i+1)); done; if [ "$ready" -ne 1 ]; then exit 1; fi; s=0; while [ "$s" -lt 6 ]; do sleep 5; if ! probe_readyz; then exit 1; fi; s=$((s+1)); done; : > "$stamp" && rm -f "${bin}.rollback-armed" && exit 0' _ "%s" "%s"
ExecStopPost=/bin/sh -c 'bin="$1"; stamp="${HUBSYNC_READY_STAMP:-/run/${2}/ready}"; prev="${bin}.prev"; marker="${bin}.rollback-armed"; if [ "${SERVICE_RESULT:-}" != "success" ] && [ ! -f "$stamp" ] && [ -x "$prev" ] && [ -f "$marker" ] && ! cmp -s "$bin" "$prev"; then ts=$(cat "$marker" 2>/dev/null || true); now=$(date -u +%%%%s 2>/dev/null || echo 0); case "$ts" in ""|*[!0-9]*) exit 0 ;; esac; age=$((now - ts)); if [ "$age" -ge 0 ] && [ "$age" -le 900 ]; then if cp -pf "$prev" "${bin}.rollback.tmp" && mv -f "${bin}.rollback.tmp" "$bin"; then rm -f "$marker"; else rm -f "${bin}.rollback.tmp"; fi; fi; fi' _ "%s" "%s"
`, escRunDir, escRunDir, escRunDir, escBin, escBin, escRunDir)
	}
	return fmt.Sprintf(`[Unit]
Description=node-host-agent (standalone host converge agent)
Documentation=https://github.com/passiontech-global/kubernetes-cluster-automation
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment="NODE_HOST_AGENT_HOST_ROOT=/"
Environment="NODE_HOST_AGENT_HOSTCONFIG_VARS_DIR=%s"
Environment="NODE_HOST_AGENT_NEBULA_CERTS_DIR=%s"
ExecStart="%s" --standalone --node-name="%s" --health-probe-bind-address=127.0.0.1:9117
%sRestart=always
RestartSec=5s
# sd-watchdog self-watchdog: the agent sd_notifies READY=1 + WATCHDOG=1
# while its probe mux answers — a wedged process stops feeding and
# systemd restarts it after 120s. MemoryMax + GOMEMLIMIT bound the
# agent's own footprint on the infra VMs it guards (no kubelet QoS
# outside the cluster).
WatchdogSec=120s
MemoryMax=512M
Environment="GOMEMLIMIT=400MiB"

[Install]
WantedBy=multi-user.target
`, systemdEsc(remoteVarsDir), systemdEsc(remoteCertsDir),
		systemdEsc(remoteBinary), name, rollbackBlock), nil
}

// unitName derives the systemd unit name from UnitPath.
func unitName(unitPath string) string {
	return path.Base(strings.TrimSpace(unitPath))
}
