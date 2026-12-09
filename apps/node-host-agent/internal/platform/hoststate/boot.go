// boot.go — host OS reboot detection via /proc/sys/kernel/random/boot_id
// and cleanup of boot-scoped latches + stale pre-reboot markers.
package hoststate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	// bootIDFile records the host kernel's /proc/sys/kernel/random/boot_id
	// inside WatchdogStateDir so cross-boot restarts can be distinguished
	// from same-boot agent/container restarts. It has no state- prefix,
	// so janitor's latch reaper never touches it.
	bootIDFile = "boot-id"

	// rebootPendingFile records currentBootID when a cross-boot reboot is
	// detected so nodereporter skips seeding pre-reboot permanent
	// conditions (KernelDeadlock, ReadonlyFilesystem) from Node status
	// until the first post-reboot condition sync succeeds — even if the
	// agent restarts or the apiserver is transiently unreachable on boot.
	rebootPendingFile = "npd-reboot-pending"

	// kmsgFsErrorFile mirrors kernelfail's kmsg-fs-error evidence marker
	// (30m TTL) so a pre-reboot kernel fs-error cannot keep
	// state-fs-readonly latched after an OS reboot.
	kmsgFsErrorFile = "kmsg-fs-error"

	// hwEvidenceFile mirrors kernelfail's hw-evidence file (1h acute
	// kmsg TTL) so pre-reboot Xid 63 / fatal Xid / MCE kmsg evidence
	// cannot re-latch state-gpu-row-remap-pending or
	// state-gpu-hardware-error after a clean OS reboot.
	hwEvidenceFile = "hw-evidence"
)

// BootReconcileResult summarizes one ReconcileBoot check.
type BootReconcileResult struct {
	Rebooted       bool
	PreviousBootID string
	CurrentBootID  string
	ClearedLatches []string
}

// ReconcileBoot compares currentBootID against WatchdogStateDir/boot-id
// and clears boot-scoped latches when the host OS actually rebooted:
//
//   - Empty currentBootID (missing/unreadable ProcRoot boot_id): no-op.
//   - Missing or empty boot-id marker (first run / rolling upgrade):
//     records currentBootID without wiping live latches or suppressing
//     SeedConditions so an upgrade mid-boot preserves active signals.
//   - Same boot_id (agent/container restart on the same OS boot): no-op,
//     preserving all latches and NPD permanent-condition parity.
//   - Changed boot_id (savedBootID != "" && savedBootID != currentBootID):
//     records npd-reboot-pending, clears every latchdefs.BootScopedLatches()
//     entry plus kmsg-fs-error and hw-evidence, updates boot-id, and logs ACTION lines.
func (s *Store) ReconcileBoot(currentBootID string) BootReconcileResult {
	currentBootID = strings.TrimSpace(currentBootID)
	if s == nil || s.Dir == "" || currentBootID == "" {
		return BootReconcileResult{CurrentBootID: currentBootID}
	}

	var (
		res     BootReconcileResult
		cleared []string
	)
	res.CurrentBootID = currentBootID

	s.shared.mu.Lock()
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		s.log().Debug("watchdog state dir create failed", "dir", s.Dir, "error", err)
		s.shared.mu.Unlock()
		return res
	}
	bootIDPath := filepath.Join(s.Dir, bootIDFile)
	raw, err := os.ReadFile(bootIDPath)
	if err != nil {
		if os.IsNotExist(err) {
			if werr := fsx.WriteFileAtomicBytes(bootIDPath, []byte(currentBootID+"\n")); werr != nil {
				s.log().Debug("boot-id marker write failed", "path", bootIDPath, "error", werr)
			}
			s.shared.mu.Unlock()
			return res
		}
		s.log().Debug("boot-id marker read failed", "path", bootIDPath, "error", err)
		s.shared.mu.Unlock()
		return res
	}
	savedBootID := strings.TrimSpace(string(raw))
	if savedBootID == "" {
		if werr := fsx.WriteFileAtomicBytes(bootIDPath, []byte(currentBootID+"\n")); werr != nil {
			s.log().Debug("boot-id marker write failed", "path", bootIDPath, "error", werr)
		}
		s.shared.mu.Unlock()
		return res
	}
	res.PreviousBootID = savedBootID
	if savedBootID == currentBootID {
		s.shared.reconciledBootID = currentBootID
		s.shared.mu.Unlock()
		return res
	}

	pendingPath := filepath.Join(s.Dir, rebootPendingFile)
	if s.shared.reconciledBootID == currentBootID {
		// One-time boot-latch wipe already completed for this boot in this
		// process; on-disk boot-id only lagged because a previous write hit
		// ENOSPC/EROFS. Retry persisting markers without re-wiping live
		// post-reboot latches or RAM fallbacks.
		pendingOK := true
		if s.shared.rebootPendingBootID == currentBootID {
			if pendingErr := fsx.WriteFileAtomicBytes(pendingPath, []byte(currentBootID+"\n")); pendingErr != nil {
				pendingOK = false
				s.log().Warn("npd-reboot-pending marker write retry failed", "path", pendingPath, "error", pendingErr)
			}
		} else if rerr := os.Remove(pendingPath); rerr != nil && !os.IsNotExist(rerr) {
			pendingOK = false
			s.log().Debug("npd-reboot-pending stale cleanup failed", "path", pendingPath, "error", rerr)
		}
		if pendingOK {
			if werr := fsx.WriteFileAtomicBytes(bootIDPath, []byte(currentBootID+"\n")); werr != nil {
				s.log().Warn("boot-id marker update retry failed", "path", bootIDPath, "error", werr)
			}
		}
		s.shared.mu.Unlock()
		return res
	}

	// Cross-boot reboot confirmed: record RAM fallback AND persist
	// npd-reboot-pending BEFORE advancing boot-id so neither a disk
	// write error (ENOSPC/EROFS) nor a crash before nodereporter's
	// first sync loses the signal to skip pre-reboot KernelDeadlock
	// seeding.
	s.shared.rebootPendingBootID = currentBootID
	pendingErr := fsx.WriteFileAtomicBytes(pendingPath, []byte(currentBootID+"\n"))
	if pendingErr != nil {
		s.log().Warn("npd-reboot-pending marker write failed", "path", pendingPath, "error", pendingErr)
	}
	for _, name := range latchdefs.BootScopedLatches() {
		if s.shared.owners != nil {
			delete(s.shared.owners, name)
		}
		if s.exitLocked(name) {
			cleared = append(cleared, name)
		}
	}
	fsErrPath := filepath.Join(s.Dir, kmsgFsErrorFile)
	if rerr := os.Remove(fsErrPath); rerr != nil && !os.IsNotExist(rerr) {
		s.log().Debug("pre-reboot kmsg-fs-error remove failed", "path", fsErrPath, "error", rerr)
	}
	hwEvPath := filepath.Join(s.Dir, hwEvidenceFile)
	if rerr := os.Remove(hwEvPath); rerr != nil && !os.IsNotExist(rerr) {
		s.log().Debug("pre-reboot hw-evidence remove failed", "path", hwEvPath, "error", rerr)
	}
	// Only advance boot-id once npd-reboot-pending is safely persisted on
	// disk: if pendingPath failed to write, keep the old boot-id on disk
	// so a crash before nodereporter syncs still re-detects the reboot.
	if pendingErr == nil {
		if werr := fsx.WriteFileAtomicBytes(bootIDPath, []byte(currentBootID+"\n")); werr != nil {
			s.log().Warn("boot-id marker update failed", "path", bootIDPath, "error", werr)
		}
	}
	s.shared.reconciledBootID = currentBootID
	res.Rebooted = true
	res.ClearedLatches = cleared
	s.shared.mu.Unlock()

	if l := lookupSharedHAProxyDrainLedger(s.Dir); l != nil {
		if rerr := l.ResetForBoot(currentBootID); rerr != nil {
			s.log().Debug("pre-reboot haproxy-drain-ledger remove failed", "path", filepath.Join(s.Dir, haproxyDrainLedgerFile), "error", rerr)
		}
	} else if rerr := removeDrainLedgerLocked(s.Dir); rerr != nil {
		s.log().Debug("pre-reboot haproxy-drain-ledger remove failed", "path", filepath.Join(s.Dir, haproxyDrainLedgerFile), "error", rerr)
	}

	// AppendLog re-enters s.shared.mu for rotation checks — must stay outside mu.
	for _, name := range cleared {
		s.AppendLog(fmt.Sprintf(
			"ACTION: cleared pre-reboot latch %s%s (old_boot=%s new_boot=%s)",
			latchdefs.LatchFilePrefix, name, savedBootID, currentBootID))
	}
	return res
}

// IsRebootPending reports whether a cross-boot reboot marker is pending
// for currentBootID so nodereporter skips seeding pre-reboot conditions.
func (s *Store) IsRebootPending(currentBootID string) bool {
	currentBootID = strings.TrimSpace(currentBootID)
	if s == nil || s.Dir == "" || currentBootID == "" {
		return false
	}
	s.shared.mu.Lock()
	defer s.shared.mu.Unlock()
	if s.shared.rebootPendingBootID == currentBootID {
		return true
	}
	raw, err := os.ReadFile(filepath.Join(s.Dir, rebootPendingFile))
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(raw)) == currentBootID
}

// ClearRebootPending removes the post-reboot condition-seed suppression
// marker after nodereporter completes its first post-reboot condition sync.
func (s *Store) ClearRebootPending() {
	if s == nil || s.Dir == "" {
		return
	}
	s.shared.mu.Lock()
	defer s.shared.mu.Unlock()
	s.shared.rebootPendingBootID = ""
	p := filepath.Join(s.Dir, rebootPendingFile)
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		s.log().Debug("npd-reboot-pending remove failed", "path", p, "error", err)
	}
}
