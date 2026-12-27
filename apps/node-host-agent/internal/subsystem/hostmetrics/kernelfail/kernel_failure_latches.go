// kernel_failure_latches.go — shared kernel deep-failure latch
// contract: the cross-domain constants and the state-dir latch
// helpers the domain files (kmsg.go, pidfd.go, clockskew.go,
// fsreadonly.go, steal_entropy.go) share. The package-level
// contract overview lives in kernelfail.go; the ticker entry
// (Refresh) it feeds stays in the parent's latches.go.
package kernelfail

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

// --- shared kernel-failure helpers ---

// kmsgFsErrorFile is the cross-domain evidence marker: kmsg.go's
// noteKernelFsError writes it and fsreadonly.go's
// updateFSReadonlyEvidence consumes it. Marker/state file names live
// inside the watchdog state dir — shared with workerhygiene (the
// SystemOOMVictim consumer) by convention.
const kmsgFsErrorFile = "kmsg-fs-error"

func (r *Runner) statePath(name string) string {
	return filepath.Join(r.deps.StateDir, name)
}

func (r *Runner) holdLocalAction(ctx context.Context) bool {
	return r.deps.Coord != nil && r.deps.Coord.HoldLocalAction(ctx)
}

// ensureStateLatch delegates to Store.EnterFresh so latch creation,
// mtime refresh, mutex serialization, and ENOSPC/EROFS ramEpochs
// deduplication share one path. Nil-safe on Store == nil.
func (r *Runner) ensureStateLatch(_, name, evidence string) {
	if r.deps.Store == nil {
		return
	}
	bare := strings.TrimPrefix(name, latchdefs.LatchFilePrefix)
	extra := ""
	if evidence != "" {
		extra = "(" + evidence + ")"
	}
	if !r.deps.Store.EnterFresh(bare, extra) {
		return
	}
	logger().Warn("hostmetrics: "+name+" latch set — "+evidence,
		"path", r.deps.Store.Path(bare))
}

// touchHeldLatch refreshes an existing latch's mtime (if aged past
// LatchTouchMinInterval) so janitor's 24h reap cannot retire an
// active episode during hysteresis/clean-hold ticks. Never creates a
// latch when absent.
func (r *Runner) touchHeldLatch(name string) {
	var p string
	if r.deps.Store != nil {
		p = r.deps.Store.Path(name)
	} else {
		p = r.statePath(latchdefs.LatchFilePrefix + name)
	}
	if fi, err := os.Stat(p); err == nil {
		if cerr := fsx.TouchIfDue(p, fi, r.deps.Clock.Now(),
			latchdefs.LatchTouchMinInterval); cerr != nil {
			logger().Debug("hostmetrics: latch touch failed",
				"path", p, "error", cerr)
		}
	}
}

// --- small shared helpers (uniquely named per file rules) ---
//
// The last-* rate budgets (conntrackBumpBudgetFile,
// clockStepBudgetFile) go through r.deps.Store — the shared
// hoststate rateOK/rateSpend parity (atomic spend, same file
// format).
