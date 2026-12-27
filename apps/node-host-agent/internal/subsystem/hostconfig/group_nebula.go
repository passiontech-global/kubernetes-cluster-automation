// group_nebula.go — T5b nebula mesh: binary, certs, config, unit and
// the live ip rule/route/nft policy-routing converge.
package hostconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

const nebulaReloadCooldown = 15 * time.Minute

// writeStagedTempFile writes data into a temporary file under dir with mode
// permissions and returns the created file's host path. Callers own cleanup.
func writeStagedTempFile(dir, pattern string, data []byte, mode os.FileMode) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	hostPath := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(hostPath)
		return "", err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		_ = os.Remove(hostPath)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(hostPath)
		return "", err
	}
	return hostPath, nil
}

func fileSHA256Hex(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func nebulaApplySHA256(paths ...string) string {
	h := sha256.New()
	anyRead := false
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		anyRead = true
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(b)
		_, _ = h.Write([]byte{0})
	}
	if !anyRead {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ---------- T5b nebula mesh ----------

func (c *cyc) groupNebula() {
	r, ctx, t := c.r, c.ctx, c.t
	_ = ctx
	enabled := c.vb("interdc_nebula_enabled")
	net := c.t.Vars.StrDef("interdc_nebula_net", "interdc")
	// interdc_nebula_dev is resolved where it's consumed (tplCtx,
	// nebulaRouting) — no local resolution needed here.
	unit := "nebula@" + net + ".service"

	if !enabled || !t.Found {
		// disable path — ansible: stop+disable then sweep the
		// nebula-owned ip rules, TCPMSS mangle clamps, and flush
		// BOTH policy tables. The systemctl cleanup interpolates
		// nothing, so it runs even when a vars value would fail
		// the charset gate below.
		_ = r.sysd().DisableNow(ctx, "nebula-route-guard.service")
		_ = r.sysd().DisableNow(ctx, unit)
		pub, mark, dev := c.tablePub(), c.tableMark(), c.nebDev()
		// Vars are validated before sweeping rules/tables/nft.
		if !(c.shToken("interdc_nebula_dev", dev) &&
			c.shToken("interdc_nebula_table_pub", pub) &&
			c.shToken("interdc_nebula_table_marker", mark) &&
			c.shMarkerBase("interdc_marker_base", c.markerBase())) {
			return
		}
		c.sweepDisabledNebulaNetlink(pub, mark, c.markerBase())
		c.sweepDisabledNebulaTCPMSS(dev)
		_, _ = r.run(ctx, "nft", "delete", "table", "ip", "nebnat")
		return
	}
	// Validate shell tokens and policy route table IDs BEFORE rendering
	// nebula-{up,down}.sh or starting/restarting nebula@<net>.service
	// (prevents ExecStartPost/ExecStopPost flushing reserved kernel tables
	// 0/252..255 or executing injected tokens).
	if !c.shToken("interdc_nebula_net", net) {
		return
	}
	if _, _, _, _, _, _, _, _, _, ok := c.validateNebulaRoutingVars(); !ok {
		return
	}
	// T5b: kernel TUN device required (ansible assert) — stat through
	// HostRoot: the pod's own /dev/net/tun says nothing about the
	// host kernel module the nebula daemon actually needs.
	if fi, err := os.Stat(r.hp("/dev/net/tun")); err != nil {
		c.err("T5b: /dev/net/tun stat failed — modprobe tun before nebula",
			"error", err)
		return
	} else if fi.Mode()&os.ModeCharDevice == 0 {
		c.err("T5b: /dev/net/tun is not a char device — modprobe tun before nebula")
		return
	}
	binChanged := c.nebulaInstallBinary()
	_ = c.r.ensureDir("/etc/nebula/"+net, 0o755)

	// certs from CM mounts (NebulaCertsDir, fallback VarsDir).
	certFile := func(name string) (string, bool) {
		if name == "" || strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") || strings.ContainsRune(name, 0) {
			return "", false
		}
		for _, d := range []string{r.cfg.NebulaCertsDir, r.cfg.VarsDir} {
			p := filepath.Join(d, name)
			if _, err := os.Stat(p); err != nil {
				continue
			}
			b, err := os.ReadFile(p)
			if err != nil {
				// An unreadable hit must NOT shadow the VarsDir
				// fallback — keep looking; if nothing reads, the
				// missing-cert error below counts the group.
				logger().Warn("T5b: cert file unreadable — trying fallback dir",
					"path", p, "error", err)
				continue
			}
			return string(b), true
		}
		return "", false
	}
	caCert, _ := certFile("nebula-ca.crt")
	hostCert, certOK := certFile("nebula-" + t.MeshName + ".crt")

	var certChanged, cfgChanged bool
	// keypair on node when missing (key never leaves the node).
	keyPath := "/etc/nebula/" + net + "/host.key"
	if !r.fileExists(keyPath) {
		if _, err := r.run(ctx, "nebula-cert", "keygen", "-out-key", keyPath,
			"-out-pub", "/etc/nebula/"+net+"/host.pub"); err != nil {
			c.err("T5b: nebula-cert keygen failed — nebula will not start without a key",
				"key", keyPath, "error", err)
		}
	}
	if !certOK {
		c.err("T5b: signed cert not in vars CM — nebula will not start",
			"cert", "nebula-"+t.MeshName+".crt")
	}

	// render config.yaml
	rendered, err := c.nebulaConfig()
	if err != nil {
		c.err("T5b: render nebula config", "error", err)
		return
	}
	if certOK {
		// Stage CA cert, host cert, and rendered config to temporary paths
		// in the live host directory and run `nebula -test` against the
		// staged cert references BEFORE promoting live ca.crt, host.crt, or
		// config.yaml, so an invalid cert or config never replaces live files.
		liveDir := r.hp("/etc/nebula/" + net)
		testCfgStr := string(rendered)
		if caCert != "" {
			tmpCAHost, tmpErr := writeStagedTempFile(liveDir, ".ca.crt.tmp-*", []byte(caCert), 0o644)
			if tmpErr != nil {
				c.err("T5b: create temp nebula CA cert for -test",
					"dir", "/etc/nebula/"+net, "error", tmpErr)
				return
			}
			defer func() { _ = os.Remove(tmpCAHost) }()
			tmpCATarget := "/etc/nebula/" + net + "/" + filepath.Base(tmpCAHost)
			testCfgStr = strings.ReplaceAll(testCfgStr,
				"ca: /etc/nebula/"+net+"/ca.crt", "ca: "+tmpCATarget)
		}
		tmpCertHost, tmpErr := writeStagedTempFile(liveDir, ".host.crt.tmp-*", []byte(hostCert), 0o644)
		if tmpErr != nil {
			c.err("T5b: create temp nebula host cert for -test",
				"dir", "/etc/nebula/"+net, "error", tmpErr)
			return
		}
		defer func() { _ = os.Remove(tmpCertHost) }()
		tmpCertTarget := "/etc/nebula/" + net + "/" + filepath.Base(tmpCertHost)
		testCfgStr = strings.ReplaceAll(testCfgStr,
			"cert: /etc/nebula/"+net+"/host.crt", "cert: "+tmpCertTarget)

		tmpCfgHost, tmpErr := writeStagedTempFile(liveDir, ".config.yaml.tmp-*", []byte(testCfgStr), 0o644)
		if tmpErr != nil {
			c.err("T5b: create temp nebula config for -test",
				"dir", "/etc/nebula/"+net, "error", tmpErr)
			return
		}
		defer func() { _ = os.Remove(tmpCfgHost) }()
		tmpCfgTarget := "/etc/nebula/" + net + "/" + filepath.Base(tmpCfgHost)
		if out, terr := r.run(ctx, "nebula", "-config", tmpCfgTarget, "-test"); terr != nil {
			c.err("T5b: nebula -test failed — not writing config or starting/reloading",
				"config", "/etc/nebula/"+net+"/config.yaml", "unit", unit,
				"out", out, "error", terr)
			return
		}
	}
	if caCert != "" {
		ch, _ := r.writeManaged("/etc/nebula/"+net+"/ca.crt", []byte(caCert), 0o644)
		certChanged = certChanged || ch
	}
	if certOK {
		ch, _ := r.writeManaged("/etc/nebula/"+net+"/host.crt", []byte(hostCert), 0o644)
		certChanged = certChanged || ch
	}
	oldCfg, _ := os.ReadFile(r.hp("/etc/nebula/" + net + "/config.yaml"))
	ch, _ := r.writeManaged("/etc/nebula/"+net+"/config.yaml", rendered, 0o644)
	cfgChanged = ch
	needRestart := cfgChanged && c.nebulaNeedsRestart(oldCfg, rendered)

	// overlay state file + hook scripts + units. The route-guard
	// script+unit are NOT rendered here anymore — the whole resident
	// watchdog stack is retired (pruneLegacyWatchdog sweeps it; the
	// agent's own converge heals rules/routes every cycle).
	_, _ = r.writeManaged("/etc/nebula/"+net+"/overlay", []byte(t.Overlay+"\n"), 0o644)
	tctx := c.tplCtx()
	for _, name := range []string{"nebula-up.sh", "nebula-down.sh"} {
		b, err := c.r.render(name+".j2", tctx)
		if err != nil {
			c.err("T5b render", "tpl", name, "error", err)
			continue
		}
		_, _ = r.writeManaged("/etc/nebula/"+net+"/"+name, b, 0o755)
	}
	uch, _ := r.writeManaged("/etc/systemd/system/"+unit,
		[]byte(`# Managed by node-config-agent
[Unit]
Description=Nebula overlay network (%i)
Wants=network-online.target
After=network-online.target
# Marker IP (k8s --node-ip) lives on neb1 — k0sworker waits for the
# addr via the T8 drop-in. Nebula must come up BEFORE k0sworker.
Before=k0sworker.service

[Service]
Type=notify
ExecStart=/usr/local/bin/nebula -config /etc/nebula/%i/config.yaml
# ExecReload=SIGHUP: nebula >=1.9 hot-reloads pki creds,
# lighthouse.*, firewall, punchy, tun.unsafe_routes, logging,
# preferred_ranges — tunnels do not drop.
ExecReload=/bin/kill -HUP $MAINPID
ExecStartPost=/etc/nebula/%i/nebula-up.sh
ExecStopPost=/etc/nebula/%i/nebula-down.sh
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`), 0o644)
	if uch {
		r.daemonReload(ctx)
	}

	if !certOK {
		return
	}
	certSHA := fileSHA256Hex(r.hp("/etc/nebula/" + net + "/host.crt"))
	applySHA := nebulaApplySHA256(
		r.hp("/etc/nebula/"+net+"/ca.crt"),
		r.hp("/etc/nebula/"+net+"/host.crt"),
		r.hp("/etc/nebula/"+net+"/config.yaml"),
	)
	certStateKey := "nebula-cert-sha256-" + net
	applyStateKey := "nebula-apply-sha256-" + net
	restartStateKey := "nebula-restart-pending-" + net
	reloadCooldownKey := "last-nebula-reload-" + net

	stampApplied := func() {
		if certSHA != "" {
			_ = r.state.WriteString(certStateKey, certSHA)
		}
		if applySHA != "" {
			_ = r.state.WriteString(applyStateKey, applySHA)
		}
		_ = r.state.WriteString(restartStateKey, "")
	}

	wasActive := r.isActive(ctx, unit)
	startErr := r.ensureServiceErr(ctx, unit, true, true)
	if !wasActive && startErr == nil {
		stampApplied()
	}
	// binStale catches skew onInstalled cannot see: a binary written
	// by an earlier converge that never restarted the unit
	// (pre-onInstalled builds installed nebula 1.12.0 while the
	// daemon kept running 1.11.2). Only probed while the unit was
	// already active — a fresh start execs the on-disk binary anyway.
	binStale := wasActive && c.binaryNewerThanService("/usr/local/bin/nebula", unit)
	certMismatch := certSHA != "" && r.state.ReadString(certStateKey) != certSHA
	applyMismatch := applySHA != "" && r.state.ReadString(applyStateKey) != applySHA
	restartPending := r.state.ReadString(restartStateKey) == "1"
	switch {
	case wasActive && (certChanged || cfgChanged || binChanged || binStale):
		if r.holdEmergencyHeal(ctx) {
			logger().Warn("T5b: nebula restart/reload held — cluster maintenance in progress", "unit", unit)
			if needRestart || binChanged || binStale || restartPending {
				_ = r.state.WriteString(restartStateKey, "1")
			}
		} else {
			r.daemonReload(ctx)
			if needRestart || binChanged || binStale || restartPending {
				// A swapped binary only takes effect on exec — SIGHUP
				// reloads config inside the OLD image, so a version-pin
				// install must force a real restart even when the
				// rendered config diff says reload suffices.
				if err := r.restartServiceErr(ctx, unit); err == nil {
					stampApplied()
				} else {
					_ = r.state.WriteString(restartStateKey, "1")
					_ = r.state.RateTrySpend(reloadCooldownKey, nebulaReloadCooldown)
				}
			} else if err := r.reloadServiceErr(ctx, unit); err == nil {
				stampApplied()
			} else {
				// Reload failed on this change cycle: arm the 15m cooldown
				// so watch bursts do not hammer systemctl reload.
				_ = r.state.RateTrySpend(reloadCooldownKey, nebulaReloadCooldown)
			}
		}
	case wasActive && (certMismatch || applyMismatch || restartPending):
		if r.holdEmergencyHeal(ctx) {
			logger().Warn("T5b: nebula reload retry held — cluster maintenance in progress", "unit", unit)
		} else if r.state.RateTrySpend(reloadCooldownKey, nebulaReloadCooldown) {
			r.daemonReload(ctx)
			var err error
			if restartPending {
				err = r.restartServiceErr(ctx, unit)
			} else {
				err = r.reloadServiceErr(ctx, unit)
			}
			if err == nil {
				stampApplied()
			}
		}
	}

	// policy routing converge (live, no daemon restart needed).
	c.nebulaRouting()
}

// nebulaInstallBinary ports the version-check + tarball install path
// through installManagedBinary: <bin> -version probe → sha256-pinned
// tarball (staged or downloaded) → untarInstall of nebula plus the
// best-effort nebula-cert companion (tmp+rename). Returns true when
// the nebula binary file was actually replaced this cycle — the
// caller folds it into the service restart decision (a running
// daemon keeps the OLD image until exec; cert/config diffs alone
// never noticed a pure version bump).
func (c *cyc) nebulaInstallBinary() bool {
	ver := c.t.Vars.StrDef("interdc_nebula_version", "")
	if ver == "" {
		// An empty pin is NOT a match — strings.Contains(out, "") is
		// vacuously true (would pin any installed version forever)
		// and download("") is a counted bogus fetch. Not pinned =
		// not installed.
		c.err("T5b: interdc_nebula_version not pinned — nebula not installed")
		return false
	}
	tgzFile := c.v("interdc_nebula_tgz_file")
	if !validStagedBasename(tgzFile) {
		c.err("T5b: unsafe nebula tgz filename — refusing install", "file", tgzFile)
		return false
	}
	sum := c.v("interdc_nebula_tgz_sha256")
	url := c.v("interdc_nebula_tgz_url")
	installed := false
	c.installManagedBinary(managedBinarySpec{
		name:     "T5b",
		artifact: "nebula tarball",
		probe: func(c *cyc) bool {
			out, err := c.r.run(c.ctx, "/usr/local/bin/nebula", "-version")
			return err == nil && strings.Contains(out, ver)
		},
		url:            url,
		sum:            sum,
		staged:         filepath.Join(c.r.downloadDir(), tgzFile),
		stagingDirMode: 0o700,
		// ansible: sha256sum -c on the STAGED file every run — a
		// corrupted/operator-swapped tarball must not install.
		refuseBadStaged: true,
		downloadLine:    "T5b: nebula tarball download",
		member:          "nebula",
		dest:            "/usr/local/bin/nebula",
		mode:            0o755,
		installErr: func(c *cyc, local string, err error) {
			c.err("T5b: nebula install", "file", local, "error", err)
		},
		companionMember:   "nebula-cert",
		companionDest:     "/usr/local/bin/nebula-cert",
		companionFailLine: "T5b: nebula-cert install failed — keygen unavailable",
		onInstalled: func(c *cyc, _ string) {
			installed = true
		},
	})
	return installed
}

// nebulaConfig renders nebula.yaml.j2 via the shared ctx.
func (c *cyc) nebulaConfig() ([]byte, error) {
	return c.r.render("nebula.yaml.j2", c.tplCtx())
}

// nebulaNeedsRestart ports the reloadable-vs-restart key diff:
// SIGHUP covers pki creds content, lighthouse.hosts/allow lists,
// firewall, punchy, tun.unsafe_routes, logging, preferred_ranges.
// Non-reloadable: static_host_map, routines, cipher, stats, relay,
// handshakes, listen, pki PATHS, lighthouse.am_lighthouse, tun minus
// unsafe_routes.
func (c *cyc) nebulaNeedsRestart(old, new []byte) bool {
	oldV, err1 := jinja.DecodeYAML(old)
	newV, err2 := jinja.DecodeYAML(new)
	if err1 != nil || err2 != nil {
		return true // unparseable → restart (safe default)
	}
	diff := func(key string) bool {
		a, _ := oldV.(*jinja.OMap)
		b, _ := newV.(*jinja.OMap)
		var av, bv any
		if a != nil {
			av, _ = a.Get(key)
		}
		if b != nil {
			bv, _ = b.Get(key)
		}
		return !deepEqJ(av, bv)
	}
	for _, k := range []string{"pki", "static_host_map", "static_map", "routines",
		"cipher", "stats", "relay", "handshakes", "listen"} {
		if diff(k) {
			return true
		}
	}
	sub := func(root any, keys ...string) any {
		cur := root
		for _, k := range keys {
			om, _ := cur.(*jinja.OMap)
			if om == nil {
				return nil
			}
			cur, _ = om.Get(k)
		}
		return cur
	}
	if !deepEqJ(sub(oldV, "lighthouse", "am_lighthouse"), sub(newV, "lighthouse", "am_lighthouse")) {
		return true
	}
	// tun minus unsafe_routes
	strip := func(root any) map[string]any {
		out := map[string]any{}
		if om, ok := root.(*jinja.OMap); ok {
			for _, k := range om.Keys() {
				if k == "unsafe_routes" {
					continue
				}
				vv, _ := om.Get(k)
				out[k] = topologyPlain(vv)
			}
		}
		return out
	}
	ot := strip(sub(oldV, "tun"))
	nt := strip(sub(newV, "tun"))
	return !reflect.DeepEqual(ot, nt)
}

func deepEqJ(a, b any) bool {
	return reflect.DeepEqual(topologyPlain(a), topologyPlain(b))
}

func (c *cyc) tablePub() string {
	return c.t.Vars.StrDef("interdc_nebula_table_pub", "100")
}

func (c *cyc) tableMark() string {
	return c.t.Vars.StrDef("interdc_nebula_table_marker", "101")
}

// hairpinViaRe extracts the first `via <ipv4>` next-hop from
// `ip -o route get` output.
var hairpinViaRe = regexp.MustCompile(`\bvia\s+([0-9.]+)`)

// nebulaDirectTCPPorts is the pref-1499 Direct-Underlay TCP bypass
// list (nebula_direct_tcp_ports var; default the management/CP
// ports). Only numeric 1-65535 entries survive — they land inside
// `ip rule` shell strings below.
func (c *cyc) nebulaDirectTCPPorts() []string {
	ports := c.vs("nebula_direct_tcp_ports")
	if len(ports) == 0 {
		ports = []string{"22", "6443", "8132", "9443", "39901"}
	}
	var out []string
	for _, p := range ports {
		if c.shPort("nebula_direct_tcp_ports", p) {
			out = append(out, p)
		}
	}
	return out
}
