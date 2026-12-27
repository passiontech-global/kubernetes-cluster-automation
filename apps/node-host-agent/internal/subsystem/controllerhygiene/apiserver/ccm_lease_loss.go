// ccm_lease_loss.go — k0scontroller embedded CCM leader-lease loss
// restart-loop detector and optional local HAProxy drain.
//
// Background: k0scontroller supervises kube-controller-manager and
// cloud-controller-manager as child processes. When CCM loses its
// kube-system/cloud-controller-manager Lease due to transient apiserver
// congestion, CCM exits and k0s enters a restart loop; meanwhile,
// external traffic routed through local HAProxy (api-local-lb) keeps
// hammering this controller. This ungated check:
//   - tails k0scontroller journal over Window (default 30m),
//   - counts lines matching both "Failed to renew lease" and
//     "cloud-controller-manager",
//   - latches StateCCMLeaseLoss + sets node_host_agent_controllerhygiene_ccm_lease_loss=1
//     when hits >= MaxFailures (default 3),
//   - in enforce mode (default is observe-only), drains the local
//     controller backend + companion backends (:6443/:8132/:9443) via
//     the shared HAProxy admin socket Client, guarded by a
//     last-standing safety fence (never drains if no other UP peer
//     backend exists or on a single-controller node),
//   - recovers after RecoverCycles (default 2) clean cycles,
//     re-enabling ONLY the server recorded in FileCCMLeaseDrained.
//
// It NEVER restarts k0scontroller and NEVER deletes Lease objects.
package apiserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/haproxy"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

const (
	ccmLeaseRenewFailSubstr = "Failed to renew lease"
	ccmComponentSubstr      = "cloud-controller-manager"
	haproxyDiagTimeout      = 5 * time.Second
)

// CCMLeaseLossCheck detects repeated embedded CCM lease-renewal failures
// in k0scontroller logs and optionally drains local HAProxy traffic.
type CCMLeaseLossCheck struct {
	d           *cdeps.Deps
	cleanCycles int
	missingSock bool
}

// NewCCMLeaseLoss constructs the ungated CCM lease-loss detector.
func NewCCMLeaseLoss(d *cdeps.Deps) *CCMLeaseLossCheck {
	return &CCMLeaseLossCheck{d: d}
}

// Name returns the check label / log context.
func (c *CCMLeaseLossCheck) Name() string { return cdeps.CheckCCMLeaseLoss }

// Run executes one CCM lease-loss detection + optional drain/recovery cycle.
func (c *CCMLeaseLossCheck) Run(ctx context.Context) {
	cfg := c.d.Cfg.CCMLeaseLoss
	if !cfg.Enabled || cfg.Mode == cdeps.ModeOff {
		c.cleanCycles = 0
		if c.d.State.ReadString(cdeps.FileCCMLeaseDrained) != "" || len(c.ledgerOwnedTargets(cfg)) > 0 {
			c.maybeRecoverDrain(ctx, cfg)
		}
		c.d.StateExit(cdeps.StateCCMLeaseLoss)
		c.setGauge(0)
		c.d.Cycles.WithLabelValues(cdeps.CheckCCMLeaseLoss, "disabled").Inc()
		return
	}

	now := c.d.Cfg.Clock.Now()
	text, err := c.d.JournalTextGrep(ctx, now.Add(-cfg.Window), ccmLeaseRenewFailSubstr)
	if err != nil {
		// Unreadable journal is inconclusive — fail closed (do not clear
		// an active latch or re-enable a drained backend blindly).
		c.d.Cycles.WithLabelValues(cdeps.CheckCCMLeaseLoss, "aborted").Inc()
		return
	}

	hits := countCCMLeaseLossLines(text)
	maxFails := cfg.MaxFailures
	if maxFails <= 0 {
		maxFails = 3
	}
	if hits < maxFails {
		c.handleCleanCycle(ctx, cfg)
		return
	}

	// Triggered: reset clean recovery streak, enter latch, publish metric.
	c.cleanCycles = 0
	detail := fmt.Sprintf("hits=%d window=%s", hits, cfg.Window)
	c.d.State.Enter(cdeps.StateCCMLeaseLoss, detail)
	c.d.State.SuspectLog(cdeps.StateCCMLeaseLoss,
		fmt.Sprintf("suspect: ccm-lease-loss %s mode=%s", detail, cfg.Mode),
		c.d.Cfg.SuspectLogCadence)
	c.setGauge(1)

	switch cfg.Mode {
	case cdeps.ModeEnforce:
		c.enforceDrain(ctx, cfg)
	case cdeps.ModeDryRun:
		c.d.State.SuspectLog(cdeps.StateCCMLeaseLoss+"-dryrun",
			"dry-run: ccm-lease-loss would drain local HAProxy backend "+cfg.BackendName,
			c.d.Cfg.SuspectLogCadence)
		c.d.Actions.WithLabelValues(cdeps.CheckCCMLeaseLoss, "dry_run_drain").Inc()
	default:
		// ModeObserve (or unknown non-enforce value): latch + metric + Event only.
	}
	c.d.Cycles.WithLabelValues(cdeps.CheckCCMLeaseLoss, "triggered").Inc()
}

func (c *CCMLeaseLossCheck) handleCleanCycle(ctx context.Context, cfg cdeps.CCMLeaseLossConfig) {
	latched := c.d.State.Exists(cdeps.StateCCMLeaseLoss)
	drained := c.d.State.ReadString(cdeps.FileCCMLeaseDrained) != "" || len(c.ledgerOwnedTargets(cfg)) > 0
	if !latched && !drained {
		c.cleanCycles = 0
		c.setGauge(0)
		c.d.Cycles.WithLabelValues(cdeps.CheckCCMLeaseLoss, "ok").Inc()
		return
	}

	c.cleanCycles++
	needed := cfg.RecoverCycles
	if needed <= 0 {
		needed = 2
	}
	if c.cleanCycles < needed {
		if latched {
			c.setGauge(1)
		}
		c.d.Cycles.WithLabelValues(cdeps.CheckCCMLeaseLoss, "recovering").Inc()
		return
	}

	if !c.maybeRecoverDrain(ctx, cfg) {
		c.cleanCycles = 0
		c.setGauge(1)
		c.d.Cycles.WithLabelValues(cdeps.CheckCCMLeaseLoss, "drain_recover_fail").Inc()
		return
	}
	c.cleanCycles = 0
	c.d.StateExit(cdeps.StateCCMLeaseLoss)
	c.setGauge(0)
	c.d.Cycles.WithLabelValues(cdeps.CheckCCMLeaseLoss, "ok").Inc()
}

func (c *CCMLeaseLossCheck) haproxyClient(cfg cdeps.CCMLeaseLossConfig) haproxy.Client {
	return haproxy.Client{
		SocketPath: cfg.SocketPath,
		Timeout:    haproxyDiagTimeout,
		DialSocket: c.d.Cfg.HAProxyDialFn,
	}
}

func (c *CCMLeaseLossCheck) enforceDrain(ctx context.Context, cfg cdeps.CCMLeaseLossConfig) {
	if target := c.d.State.ReadString(cdeps.FileCCMLeaseDrained); target != "" {
		// Verify live HAProxy state before short-circuiting or reseeding:
		// post-reboot FileCCMLeaseDrained or an HAProxy restart leaves the
		// server UP, so we must not record phantom MAINT claims or skip drain.
		statOut, err := c.haproxyClient(cfg).SocketCmd(ctx, "show stat")
		if err != nil {
			if isSocketAbsent(err) {
				if !c.missingSock {
					c.missingSock = true
					c.d.State.AppendLog(fmt.Sprintf(
						"ccm-lease-loss: HAProxy admin socket %s absent — keeping drain state", cfg.SocketPath))
				}
				return
			}
			c.d.State.SuspectLog(cdeps.StateCCMLeaseLoss+"-sockerr",
				fmt.Sprintf("suspect: ccm-lease-loss HAProxy show stat failed (%s): %v", cfg.SocketPath, err),
				c.d.Cfg.SuspectLogCadence)
			return
		}
		c.missingSock = false
		rows, perr := haproxy.ParseShowStat(statOut, cfg.BackendName, nil, true, nil)
		if perr != nil {
			c.d.State.SuspectLog(cdeps.StateCCMLeaseLoss+"-sockerr",
				fmt.Sprintf("suspect: ccm-lease-loss HAProxy parse stat failed (%s): %v", cfg.SocketPath, perr),
				c.d.Cfg.SuspectLogCadence)
			return
		}
		if isHAProxyServerMaint(rows, target) {
			if !cfg.DrainArbitration() || c.d.DrainLedger == nil {
				return
			}
			primaryOwned := slices.Contains(c.d.DrainLedger.Owners(cfg.BackendName, target), hoststate.HAProxyOwnerCCMLeaseLoss)
			if primaryOwned {
				return
			}
			if !c.hasOwnedCompanion(cfg, target) {
				c.reseedUpgradeDrainClaims(cfg, target, statOut)
				return
			}
			// Partial recovery released primary while a companion remained
			// owned — fall through to normal fence + ArbitrateDrain so primary
			// is actually re-disabled in HAProxy.
		} else {
			c.d.State.ClearFile(cdeps.FileCCMLeaseDrained)
			if cfg.DrainArbitration() && c.d.DrainLedger != nil {
				c.clearAllDrainClaims(cfg, target)
			}
		}
	}
	if c.d.HoldEmergencyHeal(ctx) {
		c.d.State.SuspectLog(cdeps.StateCCMLeaseLoss+"-hold",
			"suspect: ccm-lease-loss but cluster maintenance in progress — holding HAProxy drain",
			c.d.Cfg.SuspectLogCadence)
		return
	}
	if c.d.SingleController() {
		c.d.State.SuspectLog(cdeps.StateCCMLeaseLoss+"-fence",
			"suspect: ccm-lease-loss drain fenced — single-controller topology",
			c.d.Cfg.SuspectLogCadence)
		c.d.Actions.WithLabelValues(cdeps.CheckCCMLeaseLoss, "fence_skip").Inc()
		return
	}

	client := c.haproxyClient(cfg)
	serverMap := make(map[string]string, len(cfg.Servers))
	for _, s := range cfg.Servers {
		serverMap[s.Name] = s.Addr
	}
	resolveAddr := func(svname string) string { return serverMap[svname] }

	rows, err := client.Discover(ctx, cfg.BackendName, resolveAddr, true)
	if err != nil {
		if isSocketAbsent(err) {
			if !c.missingSock {
				c.missingSock = true
				c.d.State.AppendLog(fmt.Sprintf(
					"ccm-lease-loss: HAProxy admin socket %s absent — skipping drain", cfg.SocketPath))
			}
			return
		}
		c.d.State.SuspectLog(cdeps.StateCCMLeaseLoss+"-sockerr",
			fmt.Sprintf("suspect: ccm-lease-loss HAProxy discover failed (%s): %v", cfg.SocketPath, err),
			c.d.Cfg.SuspectLogCadence)
		return
	}
	c.missingSock = false

	target := c.pickLocalServer(cfg, rows)
	if target == "" {
		c.d.State.SuspectLog(cdeps.StateCCMLeaseLoss+"-notarget",
			fmt.Sprintf("suspect: ccm-lease-loss could not resolve local server in %s — skipping drain", cfg.BackendName),
			c.d.Cfg.SuspectLogCadence)
		c.d.Actions.WithLabelValues(cdeps.CheckCCMLeaseLoss, "fence_skip").Inc()
		return
	}

	otherUP := 0
	for _, r := range rows {
		if r.Name == target || strings.HasSuffix(r.Name, "_lb") {
			continue
		}
		if strings.HasPrefix(r.Status, "UP") {
			otherUP++
		}
	}
	if otherUP < 1 {
		c.d.State.SuspectLog(cdeps.StateCCMLeaseLoss+"-fence",
			fmt.Sprintf("suspect: ccm-lease-loss drain fenced — %s has no other UP peer backend", cfg.BackendName),
			c.d.Cfg.SuspectLogCadence)
		c.d.Actions.WithLabelValues(cdeps.CheckCCMLeaseLoss, "fence_skip").Inc()
		return
	}

	if cfg.DrainArbitration() && c.d.DrainLedger != nil {
		disablePrimary := func() (bool, error) {
			return client.ServerActionBackend(ctx, cfg.BackendName, "disable", target, false)
		}
		if _, err := c.d.DrainLedger.ArbitrateDrain(cfg.BackendName, target, hoststate.HAProxyOwnerCCMLeaseLoss, disablePrimary); err != nil {
			c.d.State.AppendLogWarn(fmt.Sprintf(
				"suspect: ccm-lease-loss HAProxy drain %s/%s failed: %v", cfg.BackendName, target, err))
			return
		}
		for _, be := range cfg.CompanionBackends {
			if be == "" {
				continue
			}
			disableComp := func() (bool, error) {
				return client.ServerActionBackend(ctx, be, "disable", target, true)
			}
			if _, cerr := c.d.DrainLedger.ArbitrateDrain(be, target, hoststate.HAProxyOwnerCCMLeaseLoss, disableComp); cerr != nil {
				c.d.State.AppendLogWarn(fmt.Sprintf(
					"suspect: ccm-lease-loss HAProxy companion drain %s/%s failed — tolerated: %v", be, target, cerr))
			}
		}
	} else {
		if _, err := client.ServerActionApplied(ctx, cfg.BackendName, cfg.CompanionBackends, "disable", target, false); err != nil {
			c.d.State.AppendLogWarn(fmt.Sprintf(
				"suspect: ccm-lease-loss HAProxy drain %s/%s failed: %v", cfg.BackendName, target, err))
			return
		}
	}
	if err := c.d.State.WriteString(cdeps.FileCCMLeaseDrained, target); err != nil {
		c.d.State.AppendLogWarn(fmt.Sprintf(
			"suspect: ccm-lease-loss failed to persist drain marker %s: %v — rolling back HAProxy drain for %s",
			cdeps.FileCCMLeaseDrained, err, target))
		c.recoverDrainTarget(ctx, cfg, target)
		return
	}
	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION: ccm-lease-loss drained HAProxy server %s in %s (+%d companion backends)",
		target, cfg.BackendName, len(cfg.CompanionBackends)))
	c.d.Actions.WithLabelValues(cdeps.CheckCCMLeaseLoss, "drain").Inc()
}

func (c *CCMLeaseLossCheck) hasOwnedCompanion(cfg cdeps.CCMLeaseLossConfig, target string) bool {
	if c.d.DrainLedger == nil {
		return false
	}
	for _, be := range cfg.CompanionBackends {
		if be != "" && slices.Contains(c.d.DrainLedger.Owners(be, target), hoststate.HAProxyOwnerCCMLeaseLoss) {
			return true
		}
	}
	return false
}

func isHAProxyServerMaint(rows []haproxy.StatRow, target string) bool {
	for _, r := range rows {
		if r.Name == target {
			return strings.HasPrefix(r.Status, "MAINT")
		}
	}
	return false
}

func (c *CCMLeaseLossCheck) reseedUpgradeDrainClaims(cfg cdeps.CCMLeaseLossConfig, target, statOut string) {
	if c.d.DrainLedger == nil {
		return
	}
	_ = c.d.DrainLedger.EnterFrom(cfg.BackendName, target, hoststate.HAProxyOwnerCCMLeaseLoss)
	for _, be := range cfg.CompanionBackends {
		if be == "" {
			continue
		}
		rows, perr := haproxy.ParseShowStat(statOut, be, nil, true, nil)
		if perr != nil {
			continue
		}
		if isHAProxyServerMaint(rows, target) {
			_ = c.d.DrainLedger.EnterFrom(be, target, hoststate.HAProxyOwnerCCMLeaseLoss)
		}
	}
}

// ledgerOwnedTargets returns any HAProxy server names still owned by
// HAProxyOwnerCCMLeaseLoss in DrainLedger so recovery succeeds even when
// FileCCMLeaseDrained is absent (e.g. crash/ENOSPC between drain and marker write).
func (c *CCMLeaseLossCheck) ledgerOwnedTargets(cfg cdeps.CCMLeaseLossConfig) []string {
	if !cfg.DrainArbitration() || c.d.DrainLedger == nil {
		return nil
	}
	snap := c.d.DrainLedger.Snapshot()
	if len(snap) == 0 {
		return nil
	}
	backends := make(map[string]struct{}, 1+len(cfg.CompanionBackends))
	backends[cfg.BackendName] = struct{}{}
	for _, be := range cfg.CompanionBackends {
		if be != "" {
			backends[be] = struct{}{}
		}
	}
	seen := make(map[string]struct{})
	var targets []string
	for be, srvs := range snap {
		if _, match := backends[be]; !match {
			continue
		}
		for srv, owners := range srvs {
			if srv == "" || !slices.Contains(owners, hoststate.HAProxyOwnerCCMLeaseLoss) {
				continue
			}
			if _, dup := seen[srv]; !dup {
				seen[srv] = struct{}{}
				targets = append(targets, srv)
			}
		}
	}
	slices.Sort(targets)
	return targets
}

func (c *CCMLeaseLossCheck) maybeRecoverDrain(ctx context.Context, cfg cdeps.CCMLeaseLossConfig) bool {
	markerTarget := c.d.State.ReadString(cdeps.FileCCMLeaseDrained)
	seen := make(map[string]struct{})
	var targets []string
	if markerTarget != "" {
		seen[markerTarget] = struct{}{}
		targets = append(targets, markerTarget)
	}
	for _, srv := range c.ledgerOwnedTargets(cfg) {
		if _, dup := seen[srv]; !dup {
			seen[srv] = struct{}{}
			targets = append(targets, srv)
		}
	}
	if len(targets) == 0 {
		return true
	}
	allOK := true
	for _, target := range targets {
		if !c.recoverDrainTarget(ctx, cfg, target) {
			allOK = false
		}
	}
	if allOK && markerTarget != "" {
		c.d.State.ClearFile(cdeps.FileCCMLeaseDrained)
	}
	return allOK
}

func (c *CCMLeaseLossCheck) recoverDrainTarget(ctx context.Context, cfg cdeps.CCMLeaseLossConfig, target string) bool {
	client := c.haproxyClient(cfg)
	if !cfg.DrainArbitration() || c.d.DrainLedger == nil {
		if err := client.ServerAction(ctx, cfg.BackendName, cfg.CompanionBackends, "enable", target, false); err != nil {
			if isSocketAbsent(err) {
				c.d.State.ClearFile(cdeps.FileCCMLeaseDrained)
				return true
			}
			c.d.State.AppendLogWarn(fmt.Sprintf(
				"suspect: ccm-lease-loss HAProxy re-enable %s/%s failed: %v", cfg.BackendName, target, err))
			return false
		}
		c.d.State.ClearFile(cdeps.FileCCMLeaseDrained)
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: ccm-lease-loss re-enabled HAProxy server %s in %s", target, cfg.BackendName))
		c.d.Actions.WithLabelValues(cdeps.CheckCCMLeaseLoss, "enable").Inc()
		return true
	}

	primaryOwned := slices.Contains(c.d.DrainLedger.Owners(cfg.BackendName, target), hoststate.HAProxyOwnerCCMLeaseLoss)
	retryCompanionsOnly := !primaryOwned && c.hasOwnedCompanion(cfg, target)
	var heldPrimary []string
	if !retryCompanionsOnly {
		enablePrimary := func() (bool, error) {
			return client.ServerActionBackend(ctx, cfg.BackendName, "enable", target, false)
		}
		res, err := c.d.DrainLedger.ArbitrateEnable(cfg.BackendName, target, hoststate.HAProxyOwnerCCMLeaseLoss, enablePrimary)
		if err != nil {
			if isSocketAbsent(err) {
				c.clearAllDrainClaims(cfg, target)
				c.d.State.ClearFile(cdeps.FileCCMLeaseDrained)
				return true
			}
			c.d.State.AppendLogWarn(fmt.Sprintf(
				"suspect: ccm-lease-loss HAProxy re-enable %s/%s failed: %v", cfg.BackendName, target, err))
			return false
		}
		heldPrimary = res.RemainingOwners
	}

	if len(heldPrimary) > 0 {
		// Atomically release companion claims shared with a foreign owner
		// (closing the Snapshot->ExitFrom TOCTOU race), and immediately
		// re-enable any sole-owned companion so it does not linger in MAINT
		// for an extra RecoverCycles window.
		companionFailed := false
		var enabledCompanions []string
		for _, be := range cfg.CompanionBackends {
			if be == "" {
				continue
			}
			released, rerr := c.d.DrainLedger.ReleaseIfForeignHeld(be, target, hoststate.HAProxyOwnerCCMLeaseLoss)
			if rerr != nil {
				c.d.State.AppendLogWarn(fmt.Sprintf(
					"suspect: ccm-lease-loss HAProxy companion ledger release %s/%s failed: %v", be, target, rerr))
				companionFailed = true
				continue
			}
			if released {
				continue
			}
			if !slices.Contains(c.d.DrainLedger.Owners(be, target), hoststate.HAProxyOwnerCCMLeaseLoss) {
				continue
			}
			enableComp := func() (bool, error) {
				return client.ServerActionBackend(ctx, be, "enable", target, true)
			}
			res, cerr := c.d.DrainLedger.ArbitrateEnable(be, target, hoststate.HAProxyOwnerCCMLeaseLoss, enableComp)
			if cerr != nil {
				if isSocketAbsent(cerr) {
					_, _, _ = c.d.DrainLedger.ExitFrom(be, target, hoststate.HAProxyOwnerCCMLeaseLoss)
					continue
				}
				c.d.State.AppendLogWarn(fmt.Sprintf(
					"suspect: ccm-lease-loss HAProxy companion re-enable %s/%s failed: %v", be, target, cerr))
				if res.HadOwner {
					companionFailed = true
				}
				continue
			}
			if res.Enabled {
				enabledCompanions = append(enabledCompanions, be)
			}
		}
		if len(enabledCompanions) > 0 {
			c.d.State.AppendLog(fmt.Sprintf(
				"ACTION: ccm-lease-loss re-enabled sole-owned HAProxy companion backends for server %s (%s)",
				target, strings.Join(enabledCompanions, ",")))
		}
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: ccm-lease-loss released drain ownership on %s/%s — remaining owners keep server MAINT (%v)",
			cfg.BackendName, target, heldPrimary))
		return !companionFailed
	}

	companionFailed := false
	var enabledCompanions []string
	for _, be := range cfg.CompanionBackends {
		if be == "" {
			continue
		}
		if retryCompanionsOnly && !slices.Contains(c.d.DrainLedger.Owners(be, target), hoststate.HAProxyOwnerCCMLeaseLoss) {
			continue
		}
		enableComp := func() (bool, error) {
			return client.ServerActionBackend(ctx, be, "enable", target, true)
		}
		res, cerr := c.d.DrainLedger.ArbitrateEnable(be, target, hoststate.HAProxyOwnerCCMLeaseLoss, enableComp)
		if cerr != nil {
			if isSocketAbsent(cerr) {
				_, _, _ = c.d.DrainLedger.ExitFrom(be, target, hoststate.HAProxyOwnerCCMLeaseLoss)
				continue
			}
			c.d.State.AppendLogWarn(fmt.Sprintf(
				"suspect: ccm-lease-loss HAProxy companion re-enable %s/%s failed: %v", be, target, cerr))
			if res.HadOwner {
				companionFailed = true
			}
			continue
		}
		if res.Enabled {
			enabledCompanions = append(enabledCompanions, be)
		}
	}
	if companionFailed {
		return false
	}

	if retryCompanionsOnly {
		if len(enabledCompanions) > 0 {
			c.d.State.AppendLog(fmt.Sprintf(
				"ACTION: ccm-lease-loss re-enabled HAProxy companion backends for server %s (%s)",
				target, strings.Join(enabledCompanions, ",")))
		}
		return true
	}

	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION: ccm-lease-loss re-enabled HAProxy server %s in %s", target, cfg.BackendName))
	c.d.Actions.WithLabelValues(cdeps.CheckCCMLeaseLoss, "enable").Inc()
	return true
}

func (c *CCMLeaseLossCheck) clearAllDrainClaims(cfg cdeps.CCMLeaseLossConfig, target string) {
	if c.d.DrainLedger == nil {
		return
	}
	_, _, _ = c.d.DrainLedger.ExitFrom(cfg.BackendName, target, hoststate.HAProxyOwnerCCMLeaseLoss)
	for _, be := range cfg.CompanionBackends {
		if be != "" {
			_, _, _ = c.d.DrainLedger.ExitFrom(be, target, hoststate.HAProxyOwnerCCMLeaseLoss)
		}
	}
}

func (c *CCMLeaseLossCheck) pickLocalServer(cfg cdeps.CCMLeaseLossConfig, rows []haproxy.StatRow) string {
	if cfg.ServerName != "" {
		for _, r := range rows {
			if r.Name == cfg.ServerName {
				return r.Name
			}
		}
		return ""
	}

	selfHost := hostOfAddr(c.d.HubConf().SelfAPI)
	if selfHost != "" {
		for _, r := range rows {
			if strings.HasSuffix(r.Name, "_lb") {
				continue
			}
			if hostOfAddr(r.Addr) == selfHost {
				return r.Name
			}
		}
		for _, s := range cfg.Servers {
			if strings.HasSuffix(s.Name, "_lb") {
				continue
			}
			if hostOfAddr(s.Addr) == selfHost {
				for _, r := range rows {
					if r.Name == s.Name {
						return r.Name
					}
				}
			}
		}
	}

	if host, err := os.Hostname(); err == nil && host != "" {
		for _, r := range rows {
			if r.Name == host {
				return r.Name
			}
		}
	}
	return ""
}

func (c *CCMLeaseLossCheck) setGauge(v float64) {
	if c.d.CCMLeaseLoss != nil {
		c.d.CCMLeaseLoss.Set(v)
	}
}

func countCCMLeaseLossLines(text string) int {
	hits := 0
	for rest := text; rest != ""; {
		line, after, _ := strings.Cut(rest, "\n")
		rest = after
		if strings.Contains(line, ccmLeaseRenewFailSubstr) &&
			strings.Contains(line, ccmComponentSubstr) {
			hits++
		}
	}
	return hits
}

func hostOfAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func isSocketAbsent(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT)
}
