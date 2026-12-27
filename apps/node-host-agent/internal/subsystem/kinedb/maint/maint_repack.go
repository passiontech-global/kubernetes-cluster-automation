// maint_repack.go — the maintRun repack executor: builds the
// in-pod pg_repack invocation, streams its combined output and
// folds the result into the maint Result. Split out of maint.go
// — maint.go keeps epoch bookkeeping, size reads and invalid-
// index reaping.

package maint

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdeps"
)

func (m *Maint) maintRun(ctx context.Context, pg, user, pass string,
	res *Result, note func(string), heavy bool) {

	// The epoch stamps only after the FULL heavy block — reindex +
	// freeze AND the repack phase — has run to its end.
	stampEpoch := false
	defer func() {
		if stampEpoch {
			m.stampMaintEpoch()
		}
	}()

	// Wave-3 #1: check/auto-widen narrow sequence before heavy maintenance.
	m.checkAndWidenSequence(ctx, pg, user, pass, res, note)

	// (b) XID wraparound — read MAX(age(datfrozenxid)) first so the
	// FREEZE vacuum can ride the locked session below.
	freeze := m.readXidAge(ctx, pg, user, pass, res, note)

	if !heavy {
		res.okReindex = true
		res.freezeState = "skipped"
		note("heavy block skipped: last-maint-run epoch inside the " +
			"skip window")
		logger().Info("kinedb: maint heavy block skipped — epoch inside the skip window")
		m.readSizes(ctx, pg, user, pass, res, note)
		if !stampEpoch {
			m.d.WithMaintLock(func() {
				m.urgentReindex(ctx, pg, user, pass, res, note)
			})
		} else {
			res.urgentState = "off"
		}
		return
	}

	// Serialize the whole heavy window (invalid-index-reaper → reindex →
	// freeze → sizes → urgent reindex → repack) against the compact guard's
	// advisory-locked session — MaintMu is the local half; the pg
	// advisory lock (and the repack hold session) stays the
	// cross-session arbiter.
	m.d.MaintMu.Lock()
	defer m.d.MaintMu.Unlock()

	// (a0) invalid-index-reaper — inside MaintMu + advisory lock, BEFORE the reindex (H-11).
	m.reapInvalidIndexes(ctx, pg, user, pass, res, note)

	stampEpoch = m.runHeavyReindexAndFreeze(ctx, pg, user, pass, freeze, res, note)

	// (c) sizes + dead-tuple estimate from pg_stat_user_tables.
	cycle.Heartbeat(ctx) // step boundary between the heavy script and the size census
	m.readSizes(ctx, pg, user, pass, res, note)
	if !res.statsOK {
		res.okRepack = false
		res.repackState = "assess-fail"
		return
	}
	if !stampEpoch {
		m.urgentReindex(ctx, pg, user, pass, res, note)
	} else {
		res.urgentState = "off"
	}
	cycle.Heartbeat(ctx) // step boundary before the repack gate

	// (d) pg_repack ONLY when the heap is genuinely bloated.
	m.runRepackIfBloated(ctx, pg, user, pass, res, note)
}

func (m *Maint) runHeavyReindexAndFreeze(
	ctx context.Context,
	pg, user, pass string,
	freeze bool,
	res *Result,
	note func(string),
) (stampEpoch bool) {
	t0 := m.d.Cfg.Clock.Now()
	sout, serr := m.d.PsqlScript(ctx, pg, user, pass, kdeps.AppNameMaint,
		m.buildHeavyScript(freeze))
	if serr != nil && m.d.LongBudgetExceeded(t0, serr) {
		rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), m.d.Cfg.CmdTimeout)
		m.reapOrphanedMaint(rctx, pg, user, pass, note)
		m.dropRepackLeftovers(rctx, pg, user, pass, note)
		rcancel()
	}
	switch {
	case serr != nil:
		res.okReindex = false
		note(fmt.Sprintf("reindex-fail: %v", serr))
		if freeze {
			res.okFreeze = false
			res.freezeState = "fail"
			note(fmt.Sprintf("freeze-vacuum-fail: %v", serr))
		}
		return false
	case strings.Contains(sout, kdeps.LockBusyMarker):
		res.okReindex = true
		logger().Warn("kinedb: maint heavy block skipped — compact-guard advisory lock busy")
		note("heavy block skipped: compact-guard advisory lock busy")
		if freeze {
			note(fmt.Sprintf("freeze skipped: lock busy (xid-age=%d)", res.xidAge))
		}
		return false
	default:
		res.okReindex = true
		if freeze {
			res.freezeState = "done"
		}
		return true
	}
}

func (m *Maint) runRepackIfBloated(
	ctx context.Context,
	pg, user, pass string,
	res *Result,
	note func(string),
) {
	if res.deadPct <= m.d.Cfg.RepackDeadPct ||
		res.heapBytes <= m.d.Cfg.RepackMinHeapBytes {
		return
	}
	free, wal, headroom := m.repackHeadroom(ctx, pg, user, pass,
		res.heapBytes, note)
	if !headroom {
		note(fmt.Sprintf("repack-skipped-insufficient-headroom (free=%dB heap=%dB wal=%dB)",
			free, res.heapBytes, wal))
		logger().Warn("kinedb: pg_repack skipped — insufficient disk headroom, VACUUM only",
			"free", free, "heap", res.heapBytes, "wal", wal)
		res.repackState = "skipped-headroom"
		// Run fallback VACUUM under the shared advisory lock 20260921
		// (MaintMu is already held by maintRun) with orphan reap on
		// long-budget timeout so it never collides with compact/probe.
		vacScript := kdeps.WrapAdvisoryLockScript(m.d.Cfg.AdvisoryLockID, "km_vac_locked",
			fmt.Sprintf("VACUUM (ANALYZE) %s;\n", kdeps.SQLIdent(m.d.Cfg.Table)))
		vt0 := m.d.Cfg.Clock.Now()
		vsout, err := m.d.PsqlScript(ctx, pg, user, pass, kdeps.AppNameMaint, vacScript)
		if err != nil {
			if m.d.LongBudgetExceeded(vt0, err) {
				rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), m.d.Cfg.CmdTimeout)
				m.reapOrphanedMaint(rctx, pg, user, pass, note)
				rcancel()
			}
			note(fmt.Sprintf("fallback-vacuum-fail: %v", err))
		} else if strings.Contains(vsout, kdeps.LockBusyMarker) {
			note("fallback-vacuum-skipped: compact-guard advisory lock busy")
		}
		return
	}
	repackBin, rerr := repackBinPath(ctx, m.d, pg)
	if rerr != nil {
		note(fmt.Sprintf("repack-lookup-fail: %v", rerr))
	}
	repackBin = strings.TrimSpace(repackBin)
	if repackBin == "" {
		res.repackState = "no-binary"
		note(fmt.Sprintf(
			"repack-needed-no-binary (heap=%dB dead=%d%%)", res.heapBytes, res.deadPct))
		return
	}
	// pg_repack is a separate binary — it cannot carry the advisory
	// lock inside a psql script, so a dedicated session holds
	// pg_advisory_lock(20260921) for the whole repack window. The
	// probe above already proved the lock free; a hold failure here
	// means the compact guard won the race in between — skip rather
	// than run unguarded alongside it.
	release, held, herr := m.d.HoldAdvisoryLock(ctx, pg, user, pass,
		kdeps.AppNameMaint, 30*time.Second)
	if herr != nil {
		res.okRepack = false
		res.repackState = "fail"
		note(fmt.Sprintf("repack-lock-hold-fail: %v", herr))
		return
	}
	if !held {
		res.repackState = "skipped-lock-busy"
		note("repack skipped: compact-guard advisory lock busy")
		return
	}
	defer release()
	// Clear leftovers only after acquiring advisory lock 20260921 and
	// before recreating the extension, so a concurrent pg_repack or
	// lock holder is never disrupted.
	m.dropRepackLeftovers(ctx, pg, user, pass, note)
	if _, err := m.d.ExecEnv(ctx, m.d.PsqlQueryEnv(pass, kdeps.AppNameMaint), m.d.PsqlMaintArgs(pg, user, false,
		"-qc", "CREATE EXTENSION IF NOT EXISTS pg_repack"), ""); err != nil {
		res.okRepack = false
		res.repackState = "fail"
		note(fmt.Sprintf("repack-ext-fail: %v", err))
		return
	}
	rt0 := m.d.Cfg.Clock.Now()
	repackEnv := kdeps.WithPGSSLMode(m.d.PsqlMaintEnv(pass, kdeps.AppNameMaint), m.d.DirectSSLMode())
	repackFwd := []string{"PGSSLMODE", "PGPASSWORD", "PGOPTIONS"}
	if rc := m.d.ExplicitPGSSLRootCert(); rc != "" {
		repackEnv = kdeps.WithPGSSLRootCert(repackEnv, rc)
		repackFwd = append(repackFwd, "PGSSLROOTCERT")
	}
	if _, err := m.d.ExecLongEnv(ctx, repackEnv, m.d.ExecEnvArgs(pg, false,
		repackFwd, repackBin,
		"-h", "127.0.0.1", "-U", user, "-d", "postgres",
		"-t", "public."+m.d.Cfg.Table,
		"--no-superuser-check", "--no-order",
		"--wait-timeout=10", "--no-kill-backend"), ""); err == nil {
		res.repackState = "done"
		return
	} else {
		if m.d.LongBudgetExceeded(rt0, err) {
			rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), m.d.Cfg.CmdTimeout)
			m.reapOrphanedMaint(rctx, pg, user, pass, note)
			m.dropRepackLeftovers(rctx, pg, user, pass, note)
			rcancel()
		}
		res.okRepack = false
		res.repackState = "fail"
		note(fmt.Sprintf("repack-fail: %v", err))
	}
}

// dropRepackLeftovers clears the debris a killed pg_repack leaves
// behind: the repack_trigger on the target table plus the
// repack.log_<oid> / repack.table_<oid> shadow tables. DROP
// EXTENSION ... CASCADE removes the extension and everything its
// scripts created. lock_timeout caps each lock wait at 5s so a
// table under live write traffic fails the cleanup fast instead of
// queueing behind it for the maint budget. Best-effort: a failure
// only notes — the repack attempt below recreates the extension
// (CREATE EXTENSION IF NOT EXISTS) anyway.
func (m *Maint) dropRepackLeftovers(ctx context.Context, pg, user, pass string,
	note func(string)) {
	// Orphan repack extension/schema: a killed pg_repack can leave the
	// extension triggers and `repack` schema (log/table shadow objects)
	// behind — drop BOTH ONLY when no pg_repack backend is live (a
	// concurrent repack on another table owns that extension and schema
	// legitimately).
	// Route over direct PG (bypassing PgBouncer) inside a single
	// transaction so SET LOCAL lock_timeout never leaks on pooled
	// direct connections and PgBouncer transaction pooling cannot
	// interfere with extension/schema cleanup.
	script := "BEGIN;\nSET LOCAL lock_timeout = '5s';\n" +
		"DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_stat_activity " +
		"WHERE application_name = 'pg_repack' AND pid <> pg_backend_pid()) " +
		"THEN EXECUTE 'DROP EXTENSION IF EXISTS pg_repack CASCADE'; " +
		"EXECUTE 'DROP SCHEMA IF EXISTS repack CASCADE'; END IF; END $$;\n" +
		"COMMIT;"
	if _, err := m.d.PsqlDirectQuery(ctx, pg, user, pass, kdeps.AppNameMaint, script); err != nil {
		note(fmt.Sprintf("repack-leftover-cleanup-fail: %v", err))
		return
	}
	note("repack leftovers cleared (DROP EXTENSION pg_repack CASCADE + orphan repack schema)")
}
