// textfile.go — node-exporter textfile channel helpers shared
// by the control-plane checks that export node_agent_* gauges.
//
// metrics note: the subsystem prometheus registry is owned by
// the parent's New() (outside this file), so the
// node_agent_* gauges are emitted through the node-exporter
// textfile channel — the DaemonSet bind-mounts
// /host/var/lib/node-exporter rw for exactly this (kinedb/hostconfig
// parity). The .prom rendering + atomic install machinery lives in
// platform/promfile.
package cdeps

import (
	"fmt"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/promfile"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
)

// textfilePromDir resolves the node-exporter textfile drop dir:
// NODE_HOST_AGENT_TEXTFILE_DIR (wired into Config.TextfileDir from
// hostctx) when set; else K0sDir is <hostRoot>/var/lib/k0s, so the
// dir is its sibling <hostRoot>/var/lib/node-exporter/textfile
// (DaemonSet: /host/var/lib/..., standalone: /var/lib/...).
func (d *Deps) textfilePromDir() string {
	return subframe.TextfilePromDir(d.Cfg.TextfileDir, d.Cfg.K0sDir)
}

// WriteTextfileProm atomically installs content as <dir>/<name>
// (promfile.Write: tmp+rename — node_exporter only reads complete
// .prom files). Failures go through suspectLog — a broken/missing
// mount must not spam the watchdog tail every cycle.
func (d *Deps) WriteTextfileProm(name, content string) {
	dir := d.textfilePromDir()
	_ = promfile.WriteLogged(dir, name, []byte(content),
		func(dir, name string, err error) {
			d.State.SuspectLog("textfile-prom", fmt.Sprintf(
				"textfile prom %s unwritable (dir=%s): %v", name, dir, err),
				d.Cfg.SuspectLogCadence)
		})
}
