// snapshotter_wedge.go — 12A.1 external containerd proxy snapshotter
// deadlock detector (wdeps.CheckCtrSnapshotter).
//
// Presence-gated on external proxy snapshotter sockets (e.g.
// /run/*-snapshotter*.sock, soci-snapshotter, stargz-snapshotter,
// nydus-snapshotter). On nodes with no proxy snapshotter socket, it
// immediately no-ops with zero gRPC dials or subprocesses. When present,
// probes each socket with a hard 5s deadline; 3 consecutive hangs latch
// state-containerd-snapshotter-wedged and auto-restart the wedged
// snapshotter systemd unit behind L1 HoldLocalAction + 30m cooldown.
package ctr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	snapshotterProbeTimeout    = 5 * time.Second
	snapshotterConsecNeeded    = 3
	snapshotterRestartCooldown = 30 * time.Minute
)

type snapshotterTarget struct {
	socket      string
	snapshotter string
	units       []string
}

// SnapshotterWedgeCheck probes external proxy snapshotter sockets.
type SnapshotterWedgeCheck struct {
	d           *wdeps.Deps
	failsBySock map[string]int
}

// NewSnapshotterWedge builds the 12A.1 proxy snapshotter wedge check.
func NewSnapshotterWedge(d *wdeps.Deps) *SnapshotterWedgeCheck {
	return &SnapshotterWedgeCheck{
		d:           d,
		failsBySock: map[string]int{},
	}
}

// Name returns the check label / WD_SIG key.
func (c *SnapshotterWedgeCheck) Name() string { return wdeps.CheckCtrSnapshotter }

// Run executes one presence-gated proxy snapshotter health pass.
func (c *SnapshotterWedgeCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCtrSnapshotter) {
		return
	}
	sockDir := c.sockDir()
	targets, readErr := discoverProxySnapshotterSockets(sockDir)
	if readErr != nil {
		if os.IsNotExist(readErr) {
			c.clearAll()
			c.d.CycleResult(wdeps.CheckCtrSnapshotter, "ok")
			return
		}
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: containerd-snapshotter-wedged read %s failed: %v",
			sockDir, readErr))
		c.d.CycleResult(wdeps.CheckCtrSnapshotter, "abort")
		return
	}
	// Presence gate: zero proxy snapshotter sockets -> immediate no-op.
	if len(targets) == 0 {
		c.clearAll()
		c.d.CycleResult(wdeps.CheckCtrSnapshotter, "ok")
		return
	}
	if c.d.Cfg.Seams.Probe.SnapshotterProbeFn == nil {
		c.d.CycleResult(wdeps.CheckCtrSnapshotter, "abort")
		return
	}

	seen := make(map[string]bool, len(targets))
	var confirmedTargets []snapshotterTarget
	var confirmedErrs []error
	aborted := false

	for _, t := range targets {
		seen[t.socket] = true
		err := c.d.Cfg.Seams.Probe.SnapshotterProbeFn(ctx, t.socket, t.snapshotter, snapshotterProbeTimeout)
		if err == nil {
			delete(c.failsBySock, t.socket)
			continue
		}
		// Distinguish parent context cancellation (graceful shutdown) from a
		// per-socket gRPC timeout/wedge even when gRPC wraps the error as a
		// status error that does not match errors.Is(err, context.Canceled).
		if errors.Is(ctx.Err(), context.Canceled) || (ctx.Err() != nil && errors.Is(err, ctx.Err())) {
			aborted = true
			continue
		}
		fails := c.failsBySock[t.socket]
		pending := subframe.Pending(snapshotterConsecNeeded, &fails, fmt.Sprintf(
			"suspect: containerd-snapshotter-wedged probe %s (%s) failed: %v",
			t.socket, t.snapshotter, err), c.d.State.AppendLog)
		c.failsBySock[t.socket] = fails
		if !pending {
			confirmedTargets = append(confirmedTargets, t)
			confirmedErrs = append(confirmedErrs, err)
		}
	}

	for k := range c.failsBySock {
		if !seen[k] {
			delete(c.failsBySock, k)
		}
	}

	if aborted && len(confirmedTargets) == 0 {
		c.d.CycleResult(wdeps.CheckCtrSnapshotter, "abort")
		return
	}
	if len(confirmedTargets) == 0 {
		if len(c.failsBySock) == 0 {
			c.d.State.Exit(latchdefs.LatchContainerdSnapshotterWedged, nil)
		}
		c.d.CycleResult(wdeps.CheckCtrSnapshotter, "ok")
		return
	}

	first := confirmedTargets[0]
	unit := resolveSnapshotterUnit(c.d, first)
	c.d.State.Enter(latchdefs.LatchContainerdSnapshotterWedged, fmt.Sprintf(
		"socket=%s snapshotter=%s unit=%s err=%v",
		first.socket, first.snapshotter, unit, confirmedErrs[0]))

	for i, t := range confirmedTargets {
		u := resolveSnapshotterUnit(c.d, t)
		if u == "" {
			continue
		}
		if c.d.CycleHoldLocalAction(ctx, e) {
			c.d.State.AppendLog(fmt.Sprintf(
				"cleanup: containerd-snapshotter-wedged restart %s held — cluster maintenance in progress",
				u))
			break
		}
		if c.d.Cfg.Systemd == nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: containerd-snapshotter-wedged %s confirmed but systemd client nil",
				u))
			continue
		}
		budgetKey := "last-snapshotter-restart-" + u
		if !c.d.State.RateTrySpend(budgetKey, snapshotterRestartCooldown) {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: containerd-snapshotter-wedged %s in restart cooldown (<30m), skip",
				u))
			continue
		}
		c.d.StampLocalRemediation(ctx)
		if rerr := c.d.Cfg.Systemd.Restart(ctx, u); rerr != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: containerd-snapshotter-wedged restart %s failed: %v",
				u, rerr))
			continue
		}
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: containerd-snapshotter-wedged restarted %s (socket=%s err=%v)",
			u, t.socket, confirmedErrs[i]))
		c.d.Actions.WithLabelValues(wdeps.CheckCtrSnapshotter, "restart").Inc()
		c.failsBySock[t.socket] = 0
	}
	c.d.CycleResult(wdeps.CheckCtrSnapshotter, "ok")
}

func (c *SnapshotterWedgeCheck) sockDir() string {
	if c.d.Cfg.Ctr.SnapshotterSockDir != "" {
		return c.d.Cfg.Ctr.SnapshotterSockDir
	}
	if c.d.Cfg.Disk.HostRunDir != "" {
		return c.d.Cfg.Disk.HostRunDir
	}
	return "/run"
}

func (c *SnapshotterWedgeCheck) clearAll() {
	clear(c.failsBySock)
	c.d.State.Exit(latchdefs.LatchContainerdSnapshotterWedged, nil)
}

func discoverProxySnapshotterSockets(sockDir string) ([]snapshotterTarget, error) {
	if sockDir == "" {
		return nil, os.ErrNotExist
	}
	entries, err := os.ReadDir(sockDir)
	if err != nil {
		return nil, err
	}
	var targets []snapshotterTarget
	addSock := func(sockPath, hint string) {
		if !isSafeSnapshotterHint(filepath.Base(sockPath)) {
			return
		}
		snap, units := classifyProxySnapshotter(hint)
		targets = append(targets, snapshotterTarget{
			socket:      sockPath,
			snapshotter: snap,
			units:       units,
		})
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.Type()&os.ModeSymlink != 0 {
			continue
		}
		lower := strings.ToLower(name)
		if !ent.IsDir() {
			if isProxySnapshotterSockName(lower) {
				addSock(filepath.Join(sockDir, name), lower)
			}
			continue
		}
		if !isProxySnapshotterDirName(lower) {
			continue
		}
		subDir := filepath.Join(sockDir, name)
		subEnts, serr := os.ReadDir(subDir)
		if serr != nil {
			continue
		}
		for _, se := range subEnts {
			if se.IsDir() || se.Type()&os.ModeSymlink != 0 {
				continue
			}
			if strings.HasSuffix(strings.ToLower(se.Name()), ".sock") {
				addSock(filepath.Join(subDir, se.Name()), lower+"/"+strings.ToLower(se.Name()))
			}
		}
	}
	slices.SortFunc(targets, func(a, b snapshotterTarget) int {
		return strings.Compare(a.socket, b.socket)
	})
	return targets, nil
}

func hasDelimitedToken(s, tok string) bool {
	isSep := func(b byte) bool {
		return b == '-' || b == '_' || b == '.' || b == '/'
	}
	for off := 0; ; {
		idx := strings.Index(s[off:], tok)
		if idx < 0 {
			return false
		}
		start := off + idx
		end := start + len(tok)
		leftOK := start == 0 || isSep(s[start-1])
		rightOK := end == len(s) || isSep(s[end])
		if leftOK && rightOK {
			return true
		}
		off = start + 1
	}
}

func isSociSnapshotterHint(lower string) bool {
	return hasDelimitedToken(lower, "soci-snapshotter") ||
		hasDelimitedToken(lower, "containerd-soci")
}

func isProxySnapshotterSockName(lower string) bool {
	return strings.HasSuffix(lower, ".sock") &&
		(strings.Contains(lower, "snapshotter") ||
			strings.Contains(lower, "stargz") ||
			strings.Contains(lower, "nydus") ||
			isSociSnapshotterHint(lower))
}

func isProxySnapshotterDirName(lower string) bool {
	return strings.Contains(lower, "snapshotter") ||
		strings.Contains(lower, "stargz") ||
		strings.Contains(lower, "nydus") ||
		isSociSnapshotterHint(lower)
}

func isSafeSnapshotterHint(base string) bool {
	return base != "" && !strings.ContainsAny(base, "/\\\x00") && !strings.Contains(base, "..")
}

func classifyProxySnapshotter(hint string) (snapshotter string, units []string) {
	switch {
	case isSociSnapshotterHint(hint):
		return "soci", []string{"soci-snapshotter.service", "soci-snapshotter-grpc.service"}
	case strings.Contains(hint, "stargz"):
		return "stargz", []string{"stargz-snapshotter.service", "containerd-stargz-grpc.service"}
	case strings.Contains(hint, "nydus"):
		return "nydus", []string{"nydus-snapshotter.service", "containerd-nydus-grpc.service"}
	default:
		base := strings.TrimSuffix(filepath.Base(hint), ".sock")
		base = strings.TrimSuffix(base, "-grpc")
		name := strings.TrimSuffix(base, "-snapshotter")
		if name == "" {
			name = base
		}
		svc := base + ".service"
		if !strings.HasSuffix(base, "-snapshotter") {
			svc = name + "-snapshotter.service"
		}
		return name, []string{svc}
	}
}

func resolveSnapshotterUnit(d *wdeps.Deps, t snapshotterTarget) string {
	if len(t.units) == 0 {
		return ""
	}
	if d.Cfg.Systemd != nil {
		for _, u := range t.units {
			if d.Cfg.Systemd.UnitExists(u) {
				return u
			}
		}
		return ""
	}
	return t.units[0]
}
