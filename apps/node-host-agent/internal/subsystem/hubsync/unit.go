// unit.go — the remote node-host-agent.service rendering (systemdUnit)
// and its unit-name helper.
package hubsync

import (
	"fmt"
	"path"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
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
	name := fsx.ShellQuote(strings.ReplaceAll(t.Name, "%", "%%"))
	rollbackBlock := ""
	if rollback {
		escBin := systemdEsc(remoteBinary)
		escSvc := systemdEsc(svc)
		rollbackBlock = fmt.Sprintf(`TimeoutStartSec=90s
ExecStartPost=/bin/sh -c 'i=0; while [ "$i" -lt 60 ]; do if curl -sf http://127.0.0.1:9117/readyz >/dev/null 2>&1 || curl -sf http://127.0.0.1:8091/readyz >/dev/null 2>&1; then exit 0; fi; sleep 1; i=$((i+1)); done; bin="$1"; svc="$2"; prev="${bin}.prev"; if [ -x "$prev" ] && ! cmp -s "$bin" "$prev"; then cp -pf "$prev" "${bin}.rollback.tmp" && mv -f "${bin}.rollback.tmp" "$bin" && systemctl restart --no-block "$svc"; fi; exit 1' _ "%s" "%s"
`, escBin, escSvc)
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
ExecStart="%s" --standalone --node-name=%s --health-probe-bind-address=127.0.0.1:9117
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
