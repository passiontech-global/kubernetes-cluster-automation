// clock_step.go — shared INC-1.1 slew-vs-step safety policy and
// unified adjtimex/host-role helpers consumed by both hostmetrics/kernelfail
// and nethealth so NTP restarts/steps obey identical control-plane/DB,
// maintenance-hold, direction/bound, and cordon guards.
package nodecoord

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Shared INC-1.1 clock-step bounds and cordon taint key.
const (
	ClockSkewStepOffset        = 0.5
	ClockSkewBackwardMaxOffset = 1.0
	ClockSkewForwardMaxOffset  = 10.0
	TaintNodeUnschedulable     = "node.kubernetes.io/unschedulable"
)

// EffectiveHostRoot normalizes hostRoot matching hostexec.DefaultHostRoot
// ("" -> "/host", "/" -> "/").
func EffectiveHostRoot(hostRoot string) string {
	if hostRoot == "/" {
		return "/"
	}
	root := strings.TrimRight(hostRoot, "/")
	if root == "" {
		return "/host"
	}
	return root
}

// TimexOffsetSeconds converts unix.Timex.Offset to seconds using the unified
// clockskew sign convention:
//   - off > 0: local clock is FAST (ahead of NTP → requires backward step)
//   - off < 0: local clock is SLOW (behind NTP → requires forward step)
//
// Linux adjtimex(2) reports Offset = T_ntp - T_local (positive when local is
// slow, negative when local is fast) in nanoseconds when STA_NANO is set and
// microseconds otherwise, so the raw kernel offset is negated.
func TimexOffsetSeconds(tx *unix.Timex) float64 {
	var v float64
	if tx.Status&unix.STA_NANO != 0 {
		v = float64(tx.Offset) / 1e9
	} else {
		v = float64(tx.Offset) / 1e6
	}
	if v == 0 {
		return 0
	}
	return -v
}

// ClockSlewOnlyRole identifies control-plane / etcd / Kine DB hosts where
// abrupt clock steps (chronyc makestep / NTP daemon restarts) are strictly
// forbidden (INC-1.1). Returns "" for ordinary worker nodes.
func ClockSlewOnlyRole(hostRoot string) string {
	root := EffectiveHostRoot(hostRoot)
	systemdDirs := []string{
		filepath.Join("etc", "systemd", "system"),
		filepath.Join("lib", "systemd", "system"),
		filepath.Join("usr", "lib", "systemd", "system"),
	}
	unitRoles := []struct {
		unit string
		role string
	}{
		{"k0scontroller.service", "k0scontroller"},
		{"kine.service", "kine"},
		{"etcd.service", "etcd"},
	}
	for _, dir := range systemdDirs {
		for _, u := range unitRoles {
			if fi, err := os.Stat(filepath.Join(root, dir, u.unit)); err == nil && !fi.IsDir() {
				return u.role
			}
		}
	}
	if fi, err := os.Stat(filepath.Join(root, "opt", "apps", "postgres", ".env")); err == nil && !fi.IsDir() {
		return "kinedb"
	}
	return ""
}

// NodeCordoned checks whether the local Kubernetes Node is already cordoned
// (carries node.kubernetes.io/unschedulable taint or Spec.Unschedulable) via
// Coord's cached Maintenance read. Fails closed (false) whenever Coord or
// GetNode is unavailable or returns an error.
func NodeCordoned(ctx context.Context, coord *Coord) bool {
	if coord == nil {
		return false
	}
	ok, err := coord.HasTaint(ctx, TaintNodeUnschedulable)
	return err == nil && ok
}

// ShouldStepClock enforces the INC-1.1 slew-vs-step safety policy using the
// unified sign convention (off > 0 = clock fast/backward step, off < 0 = clock
// slow/forward step):
//   - Control-plane / etcd / Kine DB hosts: strictly slew-only (never step).
//   - Active maintenance hold (HoldLocalAction): strictly slew-only even on
//     already-cordoned workers (draining nodes are cordoned first).
//   - Uncordoned workers (and fail-closed Coord == nil / API errors): forbid
//     backward steps (off > 1.0s), forward steps > 10.0s, and unverified
//     unsynced/near-zero offsets (!synced && |off| <= 0.5s).
func ShouldStepClock(ctx context.Context, coord *Coord, hostRoot string, off float64, synced bool) (allow bool, role string, reason string) {
	if role = ClockSlewOnlyRole(hostRoot); role != "" {
		return false, role, "control-plane-or-db-slew-only"
	}
	if coord != nil && coord.HoldLocalAction(ctx) {
		return false, "", "maintenance-hold"
	}
	if off > ClockSkewBackwardMaxOffset {
		if !NodeCordoned(ctx, coord) {
			return false, "", "backward-step-uncordoned"
		}
		return true, "", ""
	}
	if -off > ClockSkewForwardMaxOffset {
		if !NodeCordoned(ctx, coord) {
			return false, "", "forward-step-exceeds-bound"
		}
		return true, "", ""
	}
	if !synced && math.Abs(off) <= ClockSkewStepOffset {
		if !NodeCordoned(ctx, coord) {
			return false, "", "unsynced-offset-unknown"
		}
		return true, "", ""
	}
	return true, "", ""
}
