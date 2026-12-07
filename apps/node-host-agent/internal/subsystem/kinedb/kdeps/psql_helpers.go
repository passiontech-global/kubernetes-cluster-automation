// psql_helpers.go — shared advisory-lock script framing and XID age query.
package kdeps

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// GuardRateTrySpend ensures GuardStateDir exists before RateTrySpend.
func (d *Deps) GuardRateTrySpend(name string, interval time.Duration) bool {
	_ = os.MkdirAll(d.Cfg.GuardStateDir, 0o755)
	return d.State.RateTrySpend(name, interval)
}

// GuardRateSpend ensures GuardStateDir exists before RateSpend.
func (d *Deps) GuardRateSpend(name string) {
	_ = os.MkdirAll(d.Cfg.GuardStateDir, 0o755)
	d.State.RateSpend(name)
}

// WrapAdvisoryLockScript wraps a psql script body in a non-blocking
// pg_try_advisory_lock(lockID) / pg_advisory_unlock(lockID) guard, echoing
// LockBusyMarker when another session holds the lock.
func WrapAdvisoryLockScript(lockID int64, varName, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b,
		"SELECT CASE WHEN pg_try_advisory_lock(%d) THEN 'on' ELSE 'off' END AS %s\n",
		lockID, varName)
	fmt.Fprintf(&b, "\\gset\n\\if :%s\n", varName)
	b.WriteString(body)
	fmt.Fprintf(&b, "SELECT pg_advisory_unlock(%d);\n", lockID)
	b.WriteString("\\else\n\\echo '" + LockBusyMarker + "'\n\\endif\n")
	return b.String()
}

// WithMaintLock runs fn while holding MaintMu, always releasing via defer.
func (d *Deps) WithMaintLock(fn func()) {
	d.MaintMu.Lock()
	defer d.MaintMu.Unlock()
	fn()
}

// WithAdvisoryLock acquires MaintMu and HoldAdvisoryLock, invokes fn while
// both are held, and guarantees release() + MaintMu.Unlock() via defer even
// on early return or panic.
func (d *Deps) WithAdvisoryLock(ctx context.Context, pg, user, pass, appName string,
	holdTimeout time.Duration, fn func() error) (held bool, lockErr error, fnErr error) {
	d.MaintMu.Lock()
	defer d.MaintMu.Unlock()
	release, ok, herr := d.HoldAdvisoryLock(ctx, pg, user, pass, appName, holdTimeout)
	if herr != nil {
		return false, herr, nil
	}
	if !ok {
		return false, nil, nil
	}
	defer release()
	return true, nil, fn()
}

// QueryXidAge reads COALESCE(MAX(age(datfrozenxid)), 0) across pg_database.
func (d *Deps) QueryXidAge(ctx context.Context, pg, user, pass, appName string) (int64, error) {
	out, err := d.PsqlQuery(ctx, pg, user, pass, appName,
		"SELECT COALESCE(MAX(age(datfrozenxid)),0) FROM pg_database")
	if err != nil {
		return 0, fmt.Errorf("xid-age-fail: %w", err)
	}
	v, perr := strconv.ParseInt(FirstLine(out), 10, 64)
	if perr != nil {
		return 0, fmt.Errorf("xid-age-unparsed: %w", perr)
	}
	return v, nil
}

// SeqNameExpr returns the SQL expression resolving table's id sequence name
// via pg_get_serial_sequence OID lookup with a <table>_id_seq fallback.
// kine.id frequently has no OWNED BY link, so pg_get_serial_sequence() returns
// NULL; both SELECT and pg_sequences WHERE clauses share this expression.
func SeqNameExpr(table string) string {
	tblQ := SQLQuote(table)
	seqByOID := "(SELECT c.relname FROM pg_class c WHERE c.oid = " +
		"pg_get_serial_sequence(" + tblQ + ", 'id')::regclass)"
	seqFallbackQ := SQLQuote(table + "_id_seq")
	return "COALESCE(" + seqByOID + ", " + seqFallbackQ + ")"
}
