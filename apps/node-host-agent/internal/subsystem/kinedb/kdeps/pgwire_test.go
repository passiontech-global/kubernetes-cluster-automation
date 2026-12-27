// pgwire_test.go — pure-Go fake PostgreSQL v3 wire-protocol server
// verifying pgx/v5 pool routing, -tAc formatting, WrapAdvisoryLockScript
// execution, HoldAdvisoryLock session pinning, and exec-psql fallback.
package kdeps

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/puddle/v2"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

type fakePGReply struct {
	cols   []string
	rows   [][]string // nil element => SQL NULL
	tag    string
	errMsg string
	delay  time.Duration
}

type fakePGServer struct {
	lis        net.Listener
	stopCh     chan struct{}
	mu         sync.Mutex
	appName    []string
	queries    []string
	conns      atomic.Int64
	cancelReqs atomic.Int64
	tlsConfig  *tls.Config
	requireTL  bool
	handler    func(app, sql string) fakePGReply
	wg         sync.WaitGroup
}

func startFakePG(t *testing.T, handler func(app, sql string) fakePGReply) *fakePGServer {
	return startFakePGWithTLS(t, nil, false, handler)
}

func startFakePGWithTLS(t *testing.T, tlsCfg *tls.Config, requireTLS bool, handler func(app, sql string) fakePGReply) *fakePGServer {
	t.Helper()
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakePGServer{
		lis:       lis,
		stopCh:    make(chan struct{}),
		tlsConfig: tlsCfg,
		requireTL: requireTLS,
		handler:   handler,
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, aerr := lis.Accept()
			if aerr != nil {
				return
			}
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				s.serveConn(c)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		close(s.stopCh)
		_ = lis.Close()
		s.wg.Wait()
	})
	return s
}

func (s *fakePGServer) serveConn(c net.Conn) {
	s.conns.Add(1)
	defer func() { _ = c.Close() }()
	wireConn := c
	r := bufio.NewReader(wireConn)

	// Read startup packet (SSLRequest 80877103 first if pgx sends it, else StartupMessage).
	var appName string
	usingTLS := false
	for {
		var lenBuf [4]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint32(lenBuf[:]))
		if n < 8 || n > 65536 {
			return
		}
		payload := make([]byte, n-4)
		if _, err := io.ReadFull(r, payload); err != nil {
			return
		}
		code := binary.BigEndian.Uint32(payload[:4])
		if code == 80877103 {
			if s.tlsConfig != nil {
				if _, err := wireConn.Write([]byte{'S'}); err != nil {
					return
				}
				tc := tls.Server(wireConn, s.tlsConfig)
				if err := tc.HandshakeContext(context.Background()); err != nil {
					return
				}
				wireConn = tc
				r = bufio.NewReader(wireConn)
				usingTLS = true
				continue
			}
			// SSLRequest -> decline SSL ('N').
			_, _ = wireConn.Write([]byte{'N'})
			continue
		}
		if code == 80877102 {
			// CancelRequest -> server closes connection without response.
			s.cancelReqs.Add(1)
			return
		}
		if s.requireTL && !usingTLS {
			var eb []byte
			eb = append(eb, 'S')
			eb = append(eb, "FATAL\x00"...)
			eb = append(eb, 'C')
			eb = append(eb, "08P01\x00"...)
			eb = append(eb, 'M')
			eb = append(eb, "SSL required\x00"...)
			eb = append(eb, 0)
			_, _ = wireConn.Write(appendPGMsg(nil, 'E', eb))
			return
		}
		params := strings.Split(strings.TrimRight(string(payload[4:]), "\x00"), "\x00")
		for i := 0; i+1 < len(params); i += 2 {
			if params[i] == "application_name" {
				appName = params[i+1]
			}
		}
		break
	}

	s.mu.Lock()
	s.appName = append(s.appName, appName)
	s.mu.Unlock()

	var hello []byte
	hello = appendPGMsg(hello, 'R', []byte{0, 0, 0, 0}) // AuthenticationOk
	hello = appendParamStatus(hello, "server_version", "16.0")
	hello = appendPGMsg(hello, 'Z', []byte{'I'}) // ReadyForQuery Idle
	if _, err := wireConn.Write(hello); err != nil {
		return
	}

	txStatus := byte('I')
	for {
		msgType, err := r.ReadByte()
		if err != nil {
			return
		}
		var lenBuf [4]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint32(lenBuf[:])) - 4
		if n < 0 || n > 1<<20 {
			return
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			return
		}
		if msgType == 'X' {
			return
		}
		if msgType != 'Q' {
			continue
		}
		sql := strings.TrimRight(string(body), "\x00")
		s.mu.Lock()
		s.queries = append(s.queries, sql)
		s.mu.Unlock()

		var resp []byte
		upper := strings.ToUpper(strings.TrimSpace(sql))
		switch {
		case upper == "BEGIN" || strings.HasPrefix(upper, "BEGIN;"):
			txStatus = 'T'
			resp = appendPGMsg(resp, 'C', append([]byte("BEGIN"), 0))
		case upper == "COMMIT":
			txStatus = 'I'
			resp = appendPGMsg(resp, 'C', append([]byte("COMMIT"), 0))
		case upper == "ROLLBACK":
			txStatus = 'I'
			resp = appendPGMsg(resp, 'C', append([]byte("ROLLBACK"), 0))
		case strings.HasPrefix(upper, "SET "):
			resp = appendPGMsg(resp, 'C', append([]byte("SET"), 0))
		default:
			rep := s.handler(appName, sql)
			if rep.delay > 0 {
				t := time.NewTimer(rep.delay)
				select {
				case <-s.stopCh:
					t.Stop()
					return
				case <-t.C:
				}
			}
			if rep.errMsg != "" {
				var eb []byte
				eb = append(eb, 'S')
				eb = append(eb, "ERROR\x00"...)
				eb = append(eb, 'C')
				eb = append(eb, "42000\x00"...)
				eb = append(eb, 'M')
				eb = append(eb, rep.errMsg...)
				eb = append(eb, 0, 0)
				resp = appendPGMsg(resp, 'E', eb)
				if txStatus == 'T' {
					txStatus = 'E'
				}
			} else {
				if len(rep.cols) > 0 {
					resp = appendRowDesc(resp, rep.cols)
					for _, row := range rep.rows {
						resp = appendDataRow(resp, row)
					}
				}
				tag := rep.tag
				if tag == "" {
					tag = "SELECT 1"
				}
				resp = appendPGMsg(resp, 'C', append([]byte(tag), 0))
			}
		}
		resp = appendPGMsg(resp, 'Z', []byte{txStatus})
		if _, err := wireConn.Write(resp); err != nil {
			return
		}
	}
}

func appendPGMsg(dst []byte, typ byte, payload []byte) []byte {
	dst = append(dst, typ)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(len(payload)+4))
	dst = append(dst, b[:]...)
	return append(dst, payload...)
}

func appendParamStatus(dst []byte, k, v string) []byte {
	var p []byte
	p = append(p, k...)
	p = append(p, 0)
	p = append(p, v...)
	p = append(p, 0)
	return appendPGMsg(dst, 'S', p)
}

func appendRowDesc(dst []byte, cols []string) []byte {
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(len(cols)))
	buf := append([]byte(nil), p[:]...)
	for _, col := range cols {
		buf = append(buf, col...)
		buf = append(buf, 0)
		// tableOID(4), colAttr(2), typeOID(4=25 text), typeSize(2=-1), typeMod(4=-1), format(2=0 text)
		buf = append(buf, 0, 0, 0, 0, 0, 0)
		buf = append(buf, 0, 0, 0, 25, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0)
	}
	return appendPGMsg(dst, 'T', buf)
}

func appendDataRow(dst []byte, row []string) []byte {
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(len(row)))
	buf := append([]byte(nil), p[:]...)
	for _, cell := range row {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(cell)))
		buf = append(buf, l[:]...)
		buf = append(buf, cell...)
	}
	return appendPGMsg(dst, 'D', buf)
}

func wireDepsFixture(t *testing.T, addr string, fr *testutil.FakeExec) *Deps {
	t.Helper()
	cfg := Config{
		GuardStateDir: t.TempDir(),
		TextfileDir:   t.TempDir(),
		Runtime:       "docker",
		WireAddr:      addr,
		UseWire:       true,
		Run:           fr.RunStdin,
		CmdTimeout:    2 * time.Second,
	}
	if err := cfg.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}
	d, err := NewDeps(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d
}

func TestPGWireQueryScriptHoldAndFallback(t *testing.T) {
	ctx := context.Background()

	t.Run("pgbouncer_wire_query_and_unlocked_script_use_set_local_never_session_set", func(t *testing.T) {
		srv := startFakePG(t, func(_, sql string) fakePGReply {
			switch {
			case strings.Contains(sql, "SELECT 1, 2"):
				return fakePGReply{cols: []string{"a", "b"}, rows: [][]string{{"100", "200"}}}
			case strings.Contains(sql, "SELECT 'ok'"):
				return fakePGReply{cols: []string{"ok"}, rows: [][]string{{"ok"}}}
			case strings.Contains(sql, "pg_terminate_backend"):
				return fakePGReply{cols: []string{"pg_terminate_backend"}, rows: [][]string{{"t"}, {"t"}}}
			case strings.Contains(sql, "BAD SQL"):
				return fakePGReply{errMsg: "syntax error at BAD"}
			default:
				return fakePGReply{tag: "OK"}
			}
		})

		fr := testutil.NewFakeExec()
		d := wireDepsFixture(t, srv.lis.Addr().String(), fr)

		out, err := d.PsqlQuery(ctx, "pg", "postgres", "pw", AppNameProbe, "SELECT 1, 2")
		if err != nil || out != "100|200\n" {
			t.Fatalf("PsqlQuery = (%q, %v), want ('100|200\\n', nil)", out, err)
		}
		if fr.Count() != 0 {
			t.Fatalf("CLI Run called despite wire server: %v", fr.Cmds())
		}

		// Unlocked script with SET lock_timeout rewrites to SET LOCAL inside tx.
		unlocked := "SET lock_timeout = '5s';\nDO $$ BEGIN NULL; END $$;\nSELECT 'ok';\n"
		sout, serr := d.PsqlScript(ctx, "pg", "postgres", "pw", AppNameMaint, unlocked)
		if serr != nil || sout != "ok\n" {
			t.Fatalf("PsqlScript(unlocked) = (%q, %v)", sout, serr)
		}

		// Non-tx query (ROLLBACK PREPARED) must NEVER route through PgBouncer WireAddr
		// when DirectWireAddr is unset — it falls back to exec psql instead.
		fr.On("-d postgres -tA -v ON_ERROR_STOP=1 -f -", "ROLLBACK PREPARED\n")
		if _, err := d.PsqlQuery(ctx, "pg", "postgres", "pw", AppNameProbe, "ROLLBACK PREPARED 'gid1'"); err != nil {
			t.Fatalf("PsqlQuery(ROLLBACK PREPARED fallback) = %v", err)
		}
		if fr.Count() != 1 || !strings.Contains(fr.LastStdin(), "ROLLBACK PREPARED 'gid1'") {
			t.Fatalf("expected non-tx query to skip WireAddr and fall back to CLI, calls=%d stdin=%q",
				fr.Count(), fr.LastStdin())
		}
		fr.ClearLog()
		fr.Reset()

		// Non-tx unlocked script (VACUUM) must NEVER route over PgBouncer WireAddr
		// when DirectWireAddr is unset (AfterConnect skips session timeouts there) —
		// it falls back to exec psql instead (M-18).
		fr.On("-v ON_ERROR_STOP=1 -f -", "VACUUM\n")
		if _, err := d.PsqlScript(ctx, "pg", "postgres", "pw", AppNameMaint, "VACUUM kine;"); err != nil {
			t.Fatalf("PsqlScript(VACUUM fallback) = %v", err)
		}
		if fr.Count() != 1 || !strings.Contains(fr.LastStdin(), "VACUUM kine;") {
			t.Fatalf("expected non-tx script to skip WireAddr and fall back to CLI, calls=%d stdin=%q",
				fr.Count(), fr.LastStdin())
		}
		fr.ClearLog()
		fr.Reset()

		// ReapOrphanedMaintSessions uses PsqlDirectQuery (bypasses WireAddr).
		fr.On("-tA -v ON_ERROR_STOP=1 -f -", "t\nt\n")
		reaped, rerr := d.ReapOrphanedMaintSessions(ctx, "pg", "postgres", "pw", AppNameMaint)
		if rerr != nil || reaped != 2 {
			t.Fatalf("ReapOrphanedMaintSessions = (%d, %v), want (2, nil)", reaped, rerr)
		}
		if fr.Count() != 1 {
			t.Fatalf("expected ReapOrphanedMaintSessions to bypass WireAddr via direct CLI, got %d calls", fr.Count())
		}
		fr.ClearLog()
		fr.Reset()

		// Server-side SQL error surfaces directly WITHOUT falling back to CLI.
		if _, err := d.PsqlQuery(ctx, "pg", "postgres", "pw", AppNameProbe, "BAD SQL"); err == nil || fr.Count() != 0 {
			t.Fatalf("SQL error fell back or succeeded: err=%v calls=%v", err, fr.Cmds())
		}

		srv.mu.Lock()
		defer srv.mu.Unlock()
		if !slices.Contains(srv.appName, AppNameProbe) || !slices.Contains(srv.appName, AppNameMaint) {
			t.Fatalf("recorded application_names = %v", srv.appName)
		}
		for _, q := range srv.queries {
			up := strings.ToUpper(strings.TrimSpace(q))
			if strings.HasPrefix(up, "SET ") && !strings.HasPrefix(up, "SET LOCAL ") {
				t.Fatalf("session-level SET sent to PgBouncer transaction pool: %q", q)
			}
		}
		if !slices.Contains(srv.queries, "SET LOCAL lock_timeout = '5s'") {
			t.Fatalf("expected SET LOCAL lock_timeout rewrite in queries: %v", srv.queries)
		}
		if slices.Contains(srv.queries, "VACUUM kine") {
			t.Fatalf("non-tx VACUUM script unexpectedly routed over PgBouncer WireAddr: %v", srv.queries)
		}
		if slices.Contains(srv.queries, "ROLLBACK PREPARED 'gid1'") {
			t.Fatalf("non-tx ROLLBACK PREPARED unexpectedly routed over PgBouncer WireAddr: %v", srv.queries)
		}
	})

	t.Run("advisory_locks_skip_pgbouncer_wire_and_fallback_to_exec_psql", func(t *testing.T) {
		srv := startFakePG(t, func(_, sql string) fakePGReply {
			switch {
			case strings.Contains(sql, "pg_locks"):
				return fakePGReply{cols: []string{"count"}, rows: [][]string{{"1"}}}
			case strings.Contains(sql, "pg_terminate_backend"):
				return fakePGReply{cols: []string{"pg_terminate_backend"}, rows: [][]string{{"t"}}}
			default:
				t.Errorf("PgBouncer WireAddr unexpectedly received advisory-locked query: %q", sql)
				return fakePGReply{errMsg: "unexpected wire query"}
			}
		})

		fr := testutil.NewFakeExec(
			testutil.ExecRule{Substr: "ON_ERROR_STOP", Out: "deleted=42\n"},
		)
		d := wireDepsFixture(t, srv.lis.Addr().String(), fr)
		// Block pg_sleep(86400) until context cancel so the hold session stays
		// alive across the pg_locks poll instead of exiting before lockHeld().
		origRun := d.Cfg.Run
		d.Cfg.Run = func(runCtx context.Context, env, argv []string, stdin string) (string, error) {
			out, err := origRun(runCtx, env, argv, stdin)
			if strings.Contains(stdin, "pg_sleep(86400)") {
				<-runCtx.Done()
				return out, runCtx.Err()
			}
			return out, err
		}

		script := WrapAdvisoryLockScript(d.Cfg.AdvisoryLockID, "kcg_locked",
			"SELECT 'deleted=' || 42;\nVACUUM kine;\n")
		sout, serr := d.PsqlScript(ctx, "pg", "postgres", "pw", AppNameCompact, script)
		if serr != nil || sout != "deleted=42\n" {
			t.Fatalf("PsqlScript(locked fallback) = (%q, %v)", sout, serr)
		}

		rel, held, herr := d.HoldAdvisoryLock(ctx, "pg", "postgres", "pw", AppNameMaint, time.Second)
		if herr != nil || !held || rel == nil {
			t.Fatalf("HoldAdvisoryLock(fallback) = (held=%v, err=%v)", held, herr)
		}
		rel()

		srv.mu.Lock()
		for _, q := range srv.queries {
			if strings.Contains(q, "pg_try_advisory_lock") || strings.Contains(q, "pg_sleep") || strings.Contains(q, "deleted=") {
				t.Fatalf("PgBouncer WireAddr received advisory-locked query: %q", q)
			}
		}
		srv.mu.Unlock()
		if !fr.Ran("ON_ERROR_STOP") || !fr.Ran("-d postgres -f -") {
			t.Fatalf("expected exec psql fallback for advisory locks, got: %s", fr.Joined())
		}
	})

	t.Run("explicit_direct_wire_addr_supports_advisory_locks", func(t *testing.T) {
		locked := true
		pgbSrv := startFakePG(t, func(_, sql string) fakePGReply {
			t.Errorf("PgBouncer WireAddr unexpectedly called for advisory lock: %q", sql)
			return fakePGReply{errMsg: "unexpected"}
		})
		directSrv := startFakePG(t, func(_, sql string) fakePGReply {
			switch {
			case strings.Contains(sql, "pg_try_advisory_lock"):
				if locked {
					return fakePGReply{cols: []string{"pg_try_advisory_lock"}, rows: [][]string{{"t"}}}
				}
				return fakePGReply{cols: []string{"pg_try_advisory_lock"}, rows: [][]string{{"f"}}}
			case strings.Contains(sql, "pg_advisory_unlock"):
				return fakePGReply{cols: []string{"pg_advisory_unlock"}, rows: [][]string{{"t"}}}
			case strings.Contains(sql, "SELECT 'deleted='"):
				return fakePGReply{cols: []string{"deleted"}, rows: [][]string{{"deleted=42"}}}
			default:
				return fakePGReply{tag: "OK"}
			}
		})

		fr := testutil.NewFakeExec()
		cfg := Config{
			GuardStateDir:  t.TempDir(),
			TextfileDir:    t.TempDir(),
			Runtime:        "docker",
			WireAddr:       pgbSrv.lis.Addr().String(),
			DirectWireAddr: directSrv.lis.Addr().String(),
			UseWire:        true,
			Run:            fr.RunStdin,
			CmdTimeout:     2 * time.Second,
		}
		if err := cfg.ApplyDefaults(); err != nil {
			t.Fatal(err)
		}
		d, err := NewDeps(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.Close)

		script := WrapAdvisoryLockScript(d.Cfg.AdvisoryLockID, "kcg_locked",
			"CREATE TEMP TABLE t(n int);\nDO $$ BEGIN NULL; END $$;\nSELECT 'deleted=' || 42;\nVACUUM kine;\n")
		sout, serr := d.PsqlScript(ctx, "pg", "postgres", "pw", AppNameCompact, script)
		if serr != nil || sout != "deleted=42\n" {
			t.Fatalf("PsqlScript(direct acquired) = (%q, %v)", sout, serr)
		}

		locked = false
		sout, serr = d.PsqlScript(ctx, "pg", "postgres", "pw", AppNameCompact, script)
		if serr != nil || !strings.Contains(sout, LockBusyMarker) {
			t.Fatalf("PsqlScript(direct busy) = (%q, %v)", sout, serr)
		}

		locked = true
		rel, held, herr := d.HoldAdvisoryLock(ctx, "pg", "postgres", "pw", AppNameMaint, time.Second)
		if herr != nil || !held || rel == nil {
			t.Fatalf("HoldAdvisoryLock(direct) = (held=%v, err=%v)", held, herr)
		}
		rel()

		if fr.Count() != 0 {
			t.Fatalf("unexpected CLI Run calls on direct wire path: %v", fr.Cmds())
		}
	})

	t.Run("unreachable_wire_falls_back_to_exec_psql", func(t *testing.T) {
		// Reserve and immediately close an ephemeral port so dial fails fast.
		var lc net.ListenConfig
		l, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closedAddr := l.Addr().String()
		_ = l.Close()

		fr := testutil.NewFakeExec(testutil.ExecRule{Substr: "-tA -v ON_ERROR_STOP=1 -f -", Out: "1\n"})
		d := wireDepsFixture(t, closedAddr, fr)

		out, qerr := d.PsqlQuery(ctx, "pg", "postgres", "pw", AppNameProbe, "SELECT 1")
		if qerr != nil || out != "1\n" {
			t.Fatalf("fallback PsqlQuery = (%q, %v), want ('1\\n', nil)", out, qerr)
		}
		if fr.Count() != 1 || !strings.Contains(fr.LastStdin(), "SELECT 1") {
			t.Fatalf("expected 1 CLI fallback call with SELECT 1 on stdin, got %d (%q)", fr.Count(), fr.LastStdin())
		}
	})

	t.Run("saturated_pgbouncer_acquire_timeout_falls_back_within_budget", func(t *testing.T) {
		// Simulate a stalled PgBouncer handshake (blocks before AuthenticationOk),
		// so pgAcquire times out at CmdTimeout/2 and falls back to exec psql.
		var lc net.ListenConfig
		stallLis, lerr := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		t.Cleanup(func() { _ = stallLis.Close() })
		go func() {
			for {
				c, aerr := stallLis.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					time.Sleep(500 * time.Millisecond)
				}(c)
			}
		}()

		fr := testutil.NewFakeExec(
			testutil.ExecRule{Substr: "-tA -v ON_ERROR_STOP=1 -f -", Out: "1\n"},
			testutil.ExecRule{Substr: "-d postgres -v ON_ERROR_STOP=1", Out: "ok\n"},
		)
		cfg := Config{
			GuardStateDir:  t.TempDir(),
			TextfileDir:    t.TempDir(),
			Runtime:        "docker",
			WireAddr:       stallLis.Addr().String(),
			UseWire:        true,
			Run:            fr.RunStdin,
			CmdTimeout:     250 * time.Millisecond,
			LongCmdTimeout: 250 * time.Millisecond,
		}
		if err := cfg.ApplyDefaults(); err != nil {
			t.Fatal(err)
		}
		d, err := NewDeps(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.Close)

		// Even with a parent deadline equal to CmdTimeout, pgAcquire caps its
		// own attempt below CmdTimeout so fallback exec psql still has budget.
		qctx, qcancel := context.WithTimeout(ctx, cfg.CmdTimeout)
		defer qcancel()
		out, qerr := d.PsqlQuery(qctx, "pg", "postgres", "pw", AppNameProbe, "SELECT 1")
		if qerr != nil || out != "1\n" {
			t.Fatalf("stalled PsqlQuery fallback = (%q, %v), want ('1\\n', nil)", out, qerr)
		}
		if !strings.Contains(fr.LastStdin(), "SELECT 1") {
			t.Fatalf("expected exec psql fallback for stalled PsqlQuery, got: %q", fr.LastStdin())
		}

		// Unlocked PsqlScript also falls back when acquire expires on stalled PgBouncer.
		sctx, scancel := context.WithTimeout(ctx, cfg.LongCmdTimeout)
		defer scancel()
		sout, serr := d.PsqlScript(sctx, "pg", "postgres", "pw", AppNameMaint, "DO $$ BEGIN NULL; END $$;")
		if serr != nil || sout != "ok\n" {
			t.Fatalf("stalled PsqlScript fallback = (%q, %v), want ('ok\\n', nil)", sout, serr)
		}
		if !fr.Ran("ON_ERROR_STOP") {
			t.Fatalf("expected exec psql fallback for stalled PsqlScript, got: %v", fr.Cmds())
		}

		// Parent ctx cancellation still suppresses fallback.
		fr.ClearLog()
		cctx, ccancel := context.WithCancel(ctx)
		ccancel()
		if _, err := d.PsqlQuery(cctx, "pg", "postgres", "pw", AppNameProbe, "SELECT 1"); err == nil || fr.Count() != 0 {
			t.Fatalf("cancelled parent ctx fell back or succeeded: err=%v calls=%v", err, fr.Cmds())
		}

		// M23: Once a statement (e.g. VACUUM over DirectWireAddr) has been transmitted
		// on the wire, a slow execution exceeding budget/2 MUST NOT fall back to CLI psql.
		slowSrv := startFakePG(t, func(_, sql string) fakePGReply {
			if strings.Contains(sql, "VACUUM") {
				return fakePGReply{delay: 180 * time.Millisecond, tag: "VACUUM"}
			}
			return fakePGReply{tag: "OK"}
		})
		fr2 := testutil.NewFakeExec()
		d2 := wireDepsFixture(t, slowSrv.lis.Addr().String(), fr2)
		d2.Cfg.DirectWireAddr = slowSrv.lis.Addr().String()
		d2.Cfg.CmdTimeout = 300 * time.Millisecond
		if _, err := d2.PsqlQuery(ctx, "pg", "postgres", "pw", AppNameMaint, "VACUUM kine"); err != nil {
			t.Fatalf("slow VACUUM > CmdTimeout/2 failed instead of completing without fallback: %v", err)
		}
		if fr2.Count() != 0 {
			t.Fatalf("M23: slow VACUUM triggered duplicate CLI fallback: %v", fr2.Cmds())
		}
	})

	t.Run("pgbouncer_pooler_error_classification", func(t *testing.T) {
		// Ensure isPGBouncerPoolerErr distinguishes pooler errors from Postgres SQL errors
		// and wireShouldFallbackConn allows fallback only on non-direct WireAddr.
		if !wireShouldFallbackConn(ctx, false, errors.New("dial tcp: connection refused")) {
			t.Fatal("expected dial error to allow fallback")
		}
		if !wireShouldFallbackConn(ctx, true, errors.New("dial tcp: connection refused")) {
			t.Fatal("expected dial error to allow fallback on direct path")
		}
		noSuchDB := &pgconn.PgError{Message: "FATAL: no such database: postgres"}
		if !isPGBouncerPoolerErr(noSuchDB) {
			t.Fatal("expected 'no such database' to be classified as PgBouncer pooler error")
		}
		if !wireShouldFallbackConn(ctx, false, noSuchDB) {
			t.Fatal("expected 'no such database' via WireAddr to fall back to CLI")
		}
		if wireShouldFallbackConn(ctx, true, noSuchDB) {
			t.Fatal("expected 'no such database' via DirectWireAddr NOT to fall back")
		}
	})

	t.Run("nonTx_never_uses_WireAddr_and_enforces_statement_timeout_on_direct", func(t *testing.T) {
		pgbSrv := startFakePG(t, func(_, sql string) fakePGReply {
			t.Errorf("PgBouncer WireAddr unexpectedly received query: %q", sql)
			return fakePGReply{errMsg: "unexpected wire query"}
		})
		directSrv := startFakePG(t, func(_, sql string) fakePGReply {
			return fakePGReply{tag: "VACUUM"}
		})

		// Case 1: Only WireAddr set -> nonTx falls back to CLI, never touches WireAddr.
		frOnly := testutil.NewFakeExec(testutil.ExecRule{Substr: "-d kine", Out: "ROLLBACK PREPARED\n"})
		dOnly := wireDepsFixture(t, pgbSrv.lis.Addr().String(), frOnly)
		if _, err := dOnly.PsqlQueryDB(ctx, "pg", "postgres", "pw", "kine", AppNameProbe, "VACUUM kine"); err != nil {
			t.Fatalf("PsqlQueryDB(VACUUM) fallback = %v", err)
		}
		if frOnly.Count() != 1 {
			t.Fatalf("expected 1 CLI fallback when DirectWireAddr unset, got %d", frOnly.Count())
		}
		// PsqlDirectQueryDB also bypasses WireAddr and targets requested db.
		if _, err := dOnly.PsqlDirectQueryDB(ctx, "pg", "postgres", "pw", "kine", AppNameProbe, "ROLLBACK PREPARED 'g1'"); err != nil {
			t.Fatalf("PsqlDirectQueryDB fallback = %v", err)
		}
		if frOnly.Count() != 2 ||
			!strings.Contains(frOnly.Joined(), "-d kine -tA -v ON_ERROR_STOP=1 -f -") ||
			!strings.Contains(frOnly.LastStdin(), "ROLLBACK PREPARED 'g1'") {
			t.Fatalf("expected PsqlDirectQueryDB to run -d kine via CLI, argv=%s stdin=%q", frOnly.Joined(), frOnly.LastStdin())
		}

		// Case 2: DirectWireAddr set -> nonTx routes to DirectWireAddr and explicitly
		// sends SET statement_timeout = '<ms>' before the non-tx query.
		frDirect := testutil.NewFakeExec()
		dDirect := wireDepsFixture(t, pgbSrv.lis.Addr().String(), frDirect)
		dDirect.Cfg.DirectWireAddr = directSrv.lis.Addr().String()
		dDirect.Cfg.CmdTimeout = 30 * time.Second // queryTimeoutMS = 15000

		if _, err := dDirect.PsqlDirectQueryDB(ctx, "pg", "postgres", "pw", "kine", AppNameProbe, "ROLLBACK PREPARED 'g2'"); err != nil {
			t.Fatalf("PsqlDirectQueryDB(direct) = %v", err)
		}
		// Change CmdTimeout on the already-warmed direct pool to verify per-call SET statement_timeout.
		dDirect.Cfg.CmdTimeout = 40 * time.Second // queryTimeoutMS = 25000
		if _, err := dDirect.PsqlQuery(ctx, "pg", "postgres", "pw", AppNameProbe, "VACUUM kine"); err != nil {
			t.Fatalf("PsqlQuery(VACUUM direct) = %v", err)
		}
		if frDirect.Count() != 0 {
			t.Fatalf("unexpected CLI fallback when DirectWireAddr succeeded: %v", frDirect.Cmds())
		}
		directSrv.mu.Lock()
		defer directSrv.mu.Unlock()
		if !slices.Contains(directSrv.queries, "SET statement_timeout = '15000'") {
			t.Fatalf("expected SET statement_timeout = '15000' on nonTx direct query, got: %v", directSrv.queries)
		}
		if !slices.Contains(directSrv.queries, "SET statement_timeout = '25000'") {
			t.Fatalf("expected updated SET statement_timeout = '25000' on nonTx direct query, got: %v", directSrv.queries)
		}
		if !slices.Contains(directSrv.queries, "ROLLBACK PREPARED 'g2'") {
			t.Fatalf("expected ROLLBACK PREPARED on DirectWireAddr, got: %v", directSrv.queries)
		}
		if !slices.Contains(directSrv.queries, "VACUUM kine") {
			t.Fatalf("expected VACUUM kine on DirectWireAddr, got: %v", directSrv.queries)
		}
	})
}

func TestSplitSQLStatements(t *testing.T) {
	sql := `
-- comment with ; inside
CREATE TEMP TABLE k(n int);
DO $$
DECLARE n int;
BEGIN
  /* nested /* comment ; */ */
  INSERT INTO k VALUES (1);
  RAISE NOTICE 'semi;colon''quoted';
END $$;
DO $tag$
BEGIN
  PERFORM 1;
END $tag$;
VACUUM (ANALYZE) kine;
`
	got := splitSQLStatements(sql)
	if len(got) != 4 {
		t.Fatalf("splitSQLStatements count = %d (%q), want 4", len(got), got)
	}
	if !strings.HasPrefix(got[1], "DO $$") || !strings.HasSuffix(got[1], "END $$") {
		t.Fatalf("stmt[1] broken: %q", got[1])
	}
	if !strings.HasPrefix(got[2], "DO $tag$") || !strings.HasSuffix(got[2], "END $tag$") {
		t.Fatalf("stmt[2] broken: %q", got[2])
	}
	if got[3] != "VACUUM (ANALYZE) kine" {
		t.Fatalf("stmt[3] = %q", got[3])
	}
}

func TestPGPoolEvictsAndClosesOnPasswordRotationAndDirectNonTxTimeout(t *testing.T) {
	ctx := context.Background()
	srv := startFakePG(t, func(_, sql string) fakePGReply {
		return fakePGReply{cols: []string{"ok"}, rows: [][]string{{"1"}}}
	})

	fr := testutil.NewFakeExec()
	cfg := Config{
		GuardStateDir:  t.TempDir(),
		TextfileDir:    t.TempDir(),
		Runtime:        "docker",
		WireAddr:       srv.lis.Addr().String(),
		DirectWireAddr: srv.lis.Addr().String(),
		UseWire:        true,
		Run:            fr.RunStdin,
		CmdTimeout:     2 * time.Second,
	}
	if err := cfg.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}
	d, err := NewDeps(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)

	p1, err := d.pgPool(cfg.WireAddr, "postgres", "pass-1", AppNameProbe, false, false)
	if err != nil {
		t.Fatal(err)
	}
	// Rotating password for same (addr, user, db, appName) must evict and close p1.
	p2, err := d.pgPool(cfg.WireAddr, "postgres", "pass-2", AppNameProbe, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if p1 == p2 {
		t.Fatal("expected new pool after password rotation")
	}
	d.pgMu.Lock()
	poolCount := len(d.pgPools)
	d.pgMu.Unlock()
	if poolCount != 1 {
		t.Fatalf("pgPools len = %d, want 1 after superseded pool eviction", poolCount)
	}
	deadline := time.Now().Add(time.Second)
	for {
		c, aerr := p1.Acquire(ctx)
		if c != nil {
			c.Release()
		}
		if errors.Is(aerr, puddle.ErrClosedPool) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("superseded pool p1 was not closed asynchronously (last err=%v)", aerr)
		}
		time.Sleep(time.Millisecond)
	}

	// Non-tx query over DirectWireAddr routes to direct pool with AfterConnect statement_timeout.
	if _, err := d.PsqlQuery(ctx, "pg", "postgres", "pass-2", AppNameProbe, "VACUUM kine"); err != nil {
		t.Fatalf("PsqlQuery(VACUUM direct) = %v", err)
	}
	srv.mu.Lock()
	sawStmtTimeout := false
	for _, q := range srv.queries {
		if strings.Contains(q, "SET statement_timeout") {
			sawStmtTimeout = true
			break
		}
	}
	srv.mu.Unlock()
	if !sawStmtTimeout {
		t.Fatalf("expected AfterConnect SET statement_timeout for direct non-tx query, got queries=%v", srv.queries)
	}
}

func TestPGPoolRotationDoesNotBlockSlowQueryAndRetriesErrClosedPool(t *testing.T) {
	ctx := context.Background()

	slowEntered := make(chan struct{})
	releaseSlow := make(chan struct{})
	var slowOnce sync.Once
	srv := startFakePG(t, func(_, sql string) fakePGReply {
		if strings.Contains(sql, "SLOW_QUERY") {
			slowOnce.Do(func() { close(slowEntered) })
			<-releaseSlow
			return fakePGReply{cols: []string{"ok"}, rows: [][]string{{"slow"}}}
		}
		return fakePGReply{cols: []string{"ok"}, rows: [][]string{{"fast"}}}
	})

	fr := testutil.NewFakeExec()
	cfg := Config{
		GuardStateDir:  t.TempDir(),
		TextfileDir:    t.TempDir(),
		Runtime:        "docker",
		WireAddr:       srv.lis.Addr().String(),
		DirectWireAddr: srv.lis.Addr().String(),
		UseWire:        true,
		Run:            fr.RunStdin,
		CmdTimeout:     10 * time.Second,
	}
	if err := cfg.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}
	d, err := NewDeps(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)

	// 1. Start a slow query holding a connection on the pass-1 pool.
	slowDone := make(chan error, 1)
	go func() {
		_, qerr := d.PsqlQuery(ctx, "pg", "postgres", "pass-1", AppNameMaint, "SELECT 'SLOW_QUERY'")
		slowDone <- qerr
	}()

	select {
	case <-slowEntered:
	case <-time.After(3 * time.Second):
		close(releaseSlow)
		t.Fatal("timed out waiting for slow query to enter server")
	}

	// 2. Rotate password to pass-2 while slow query is STILL in-flight on pass-1.
	//    Must NOT block waiting for pass-1's pool to drain.
	rotDone := make(chan error, 1)
	go func() {
		out, qerr := d.PsqlQuery(ctx, "pg", "postgres", "pass-2", AppNameMaint, "SELECT 1")
		if qerr == nil && out != "fast\n" {
			qerr = errors.New("unexpected output: " + out)
		}
		rotDone <- qerr
	}()

	select {
	case rerr := <-rotDone:
		if rerr != nil {
			close(releaseSlow)
			t.Fatalf("password rotation query failed while slow query held old pool: %v", rerr)
		}
	case <-time.After(2 * time.Second):
		close(releaseSlow)
		t.Fatal("password rotation blocked on synchronous superseded.Close()")
	}

	close(releaseSlow)
	if serr := <-slowDone; serr != nil {
		t.Fatalf("slow query failed: %v", serr)
	}

	// 3. Direct unit check of pgAcquireWith retry on puddle.ErrClosedPool.
	closedPool, err := d.pgPool(cfg.WireAddr, "postgres", "closed-test", AppNameProbe, false, false)
	if err != nil {
		t.Fatal(err)
	}
	openPool, err := d.pgPool(cfg.WireAddr, "postgres", "open-test", AppNameProbe, false, false)
	if err != nil {
		t.Fatal(err)
	}
	closedPool.Close()
	var calls atomic.Int32
	conn, err := pgAcquireWith(ctx, func() (*pgxpool.Pool, error) {
		if calls.Add(1) == 1 {
			return closedPool, nil
		}
		return openPool, nil
	})
	if err != nil {
		t.Fatalf("pgAcquireWith did not retry puddle.ErrClosedPool: %v", err)
	}
	conn.Release()
	if calls.Load() != 2 {
		t.Fatalf("pgAcquireWith calls = %d, want 2", calls.Load())
	}

	// 4. Concurrent PsqlQuery + password rotation sharing AppNameMaint must not fall back.
	if _, qerr := d.PsqlQuery(ctx, "pg", "postgres", "rot-a", AppNameMaint, "SELECT 1"); qerr != nil {
		t.Fatalf("warm rot-a query failed: %v", qerr)
	}
	var wg sync.WaitGroup
	var failCount atomic.Int32
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			pw := "rot-b"
			if id == 0 {
				pw = "rot-b"
			}
			for range 5 {
				if _, qerr := d.PsqlQuery(ctx, "pg", "postgres", pw, AppNameMaint, "SELECT 1"); qerr != nil {
					failCount.Add(1)
				}
			}
		}(i)
	}
	wg.Wait()
	if failCount.Load() != 0 || fr.Count() != 0 {
		t.Fatalf("concurrent rotation failures=%d cliFallbacks=%d", failCount.Load(), fr.Count())
	}
}

func TestPGWireTLSNegotiationAndPlaintextFallback(t *testing.T) {
	ctx := context.Background()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pgbouncer-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}

	// 1. Server requiring TLS ('S' + TLSv1.3/self-signed cert) works both with default
	//    sslmode=prefer AND with PGBOUNCER_CLIENT_TLS_SSLMODE=require in .env.
	tlsSrv := startFakePGWithTLS(t, tlsCfg, true, func(_, sql string) fakePGReply {
		return fakePGReply{cols: []string{"ok"}, rows: [][]string{{"tls-ok"}}}
	})

	fr := testutil.NewFakeExec()
	d := wireDepsFixture(t, tlsSrv.lis.Addr().String(), fr)

	out, err := d.PsqlQuery(ctx, "pg", "postgres", "pw", AppNameProbe, "SELECT 1")
	if err != nil || out != "tls-ok\n" {
		t.Fatalf("default prefer over TLS server = (%q, %v), want ('tls-ok\\n', nil)", out, err)
	}
	if fr.Count() != 0 {
		t.Fatalf("unexpected CLI fallback over TLS server: %v", fr.Cmds())
	}

	// Now point EnvFile to one declaring PGBOUNCER_CLIENT_TLS_SSLMODE=require (like .160).
	envPath := filepath.Join(t.TempDir(), ".env")
	if werr := os.WriteFile(envPath, []byte("POSTGRES_USER=postgres\nPOSTGRES_PASSWORD=pw\nPGBOUNCER_CLIENT_TLS_SSLMODE=require\n"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	d.Cfg.EnvFile = envPath
	out, err = d.PsqlQuery(ctx, "pg", "postgres", "pw", AppNameProbe, "SELECT 1")
	if err != nil || out != "tls-ok\n" {
		t.Fatalf("require mode over TLS server = (%q, %v)", out, err)
	}
	if fr.Count() != 0 {
		t.Fatalf("unexpected CLI fallback in require mode: %v", fr.Cmds())
	}

	// 2. Plaintext server ('N') works under default "prefer", and triggers fallback
	//    without plaintext wire query when EnvFile demands "require".
	plainSrv := startFakePG(t, func(_, sql string) fakePGReply {
		return fakePGReply{cols: []string{"ok"}, rows: [][]string{{"plain-ok"}}}
	})
	frPlain := testutil.NewFakeExec(testutil.ExecRule{Substr: "-tA -v ON_ERROR_STOP=1 -f -", Out: "cli-fallback\n"})
	dPlain := wireDepsFixture(t, plainSrv.lis.Addr().String(), frPlain)
	out, err = dPlain.PsqlQuery(ctx, "pg", "postgres", "pw", AppNameProbe, "SELECT 1")
	if err != nil || out != "plain-ok\n" || frPlain.Count() != 0 {
		t.Fatalf("prefer mode over plaintext server = (%q, %v) cli=%d", out, err, frPlain.Count())
	}

	// Switch EnvFile to require -> pool evicts and refuses plaintext 'N'.
	dPlain.Cfg.EnvFile = envPath
	pReq, err := dPlain.pgPool(dPlain.Cfg.WireAddr, "postgres", "pw", AppNameProbe, false, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = pReq
	out, err = dPlain.PsqlQuery(ctx, "pg", "postgres", "pw", AppNameProbe, "SELECT 1")
	if err != nil || out != "cli-fallback\n" || frPlain.Count() != 1 {
		t.Fatalf("require mode over plaintext server should reject wire and fallback: out=%q err=%v cli=%d", out, err, frPlain.Count())
	}
}

func TestWirePoolQueryPGbouncerNoPingAndStaleConnRetry(t *testing.T) {
	ctx := context.Background()
	var lc net.ListenConfig
	lis, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	var accepts atomic.Int32
	var mu sync.Mutex
	var queries []string
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, aerr := lis.Accept()
			if aerr != nil {
				return
			}
			connIdx := accepts.Add(1)
			wg.Add(1)
			go func(conn net.Conn, idx int32) {
				defer wg.Done()
				defer func() { _ = conn.Close() }()
				r := bufio.NewReader(conn)
				for {
					var lb [4]byte
					if _, rerr := io.ReadFull(r, lb[:]); rerr != nil {
						return
					}
					n := int(binary.BigEndian.Uint32(lb[:])) - 4
					if n < 4 || n > 65536 {
						return
					}
					pay := make([]byte, n)
					if _, rerr := io.ReadFull(r, pay); rerr != nil {
						return
					}
					if binary.BigEndian.Uint32(pay[:4]) == 80877103 {
						_, _ = conn.Write([]byte{'N'})
						continue
					}
					break
				}
				var hello []byte
				hello = appendPGMsg(hello, 'R', []byte{0, 0, 0, 0})
				hello = appendPGMsg(hello, 'Z', []byte{'I'})
				if _, werr := conn.Write(hello); werr != nil {
					return
				}
				qNum := 0
				for {
					mt, rerr := r.ReadByte()
					if rerr != nil {
						return
					}
					var lb [4]byte
					if _, rerr := io.ReadFull(r, lb[:]); rerr != nil {
						return
					}
					n := int(binary.BigEndian.Uint32(lb[:])) - 4
					if n < 0 || n > 65536 {
						return
					}
					pay := make([]byte, n)
					if n > 0 {
						if _, rerr := io.ReadFull(r, pay); rerr != nil {
							return
						}
					}
					if mt == 'X' {
						return
					}
					if mt != 'Q' {
						continue
					}
					qNum++
					sql := strings.TrimRight(string(pay), "\x00")
					mu.Lock()
					queries = append(queries, sql)
					mu.Unlock()
					// Simulate PgBouncer closing an idle pooled conn right when conn 1 receives query 2.
					if idx == 1 && qNum == 2 {
						return
					}
					var resp []byte
					resp = appendRowDesc(resp, []string{"database", "cl_active"})
					resp = appendDataRow(resp, []string{"postgres", "1"})
					resp = appendPGMsg(resp, 'C', []byte("SHOW\x00"))
					resp = appendPGMsg(resp, 'Z', []byte{'I'})
					if _, werr := conn.Write(resp); werr != nil {
						return
					}
				}
			}(c, connIdx)
		}
	}()

	fr := testutil.NewFakeExec()
	d := wireDepsFixture(t, lis.Addr().String(), fr)
	t.Cleanup(func() {
		d.Close()
		_ = lis.Close()
		wg.Wait()
	})

	out, used, qerr := d.WirePoolQuery(ctx, "pgbouncer", "postgres", "pw", AppNameProbe, "SHOW POOLS", true)
	if qerr != nil || !used || !strings.Contains(out, "database|cl_active\npostgres|1\n") {
		t.Fatalf("call 1 WirePoolQuery = (%q, %v, %v)", out, used, qerr)
	}

	// Exceed pgxpool's 1s default ShouldPing idle threshold; pgbouncer DB must skip "-- ping".
	time.Sleep(1100 * time.Millisecond)

	// Call 2 hits EOF on idle conn 1 and must retry once on fresh conn 2 without psql fallback.
	out, used, qerr = d.WirePoolQuery(ctx, "pgbouncer", "postgres", "pw", AppNameProbe, "SHOW POOLS", true)
	if qerr != nil || !used || !strings.Contains(out, "postgres|1\n") {
		t.Fatalf("call 2 stale-conn retry WirePoolQuery = (%q, %v, %v)", out, used, qerr)
	}
	// Call 3 reuses conn 2 without dialing a 3rd connection.
	out, used, qerr = d.WirePoolQuery(ctx, "pgbouncer", "postgres", "pw", AppNameProbe, "SHOW POOLS", true)
	if qerr != nil || !used || !strings.Contains(out, "postgres|1\n") {
		t.Fatalf("call 3 reuse WirePoolQuery = (%q, %v, %v)", out, used, qerr)
	}
	if fr.Count() != 0 {
		t.Fatalf("unexpected CLI fallback calls: %v", fr.Cmds())
	}
	if got := accepts.Load(); got != 2 {
		t.Fatalf("accepts = %d, want 2 (1 initial + 1 retry/reused)", got)
	}
	mu.Lock()
	gotQ := slices.Clone(queries)
	mu.Unlock()
	for _, q := range gotQ {
		if strings.Contains(q, "-- ping") {
			t.Fatalf("pgbouncer admin pool sent forbidden ping query: %v", gotQ)
		}
	}
}

type stallingTerminateConn struct {
	net.Conn
	claimStall       func() bool
	stallTerminate   atomic.Bool
	sawQuery         atomic.Bool
	once             sync.Once
	unblock          chan struct{}
	deadlineCanceled atomic.Bool
}

func newStallingTerminateConn(raw net.Conn, claimStall func() bool) *stallingTerminateConn {
	return &stallingTerminateConn{
		Conn:       raw,
		claimStall: claimStall,
		unblock:    make(chan struct{}),
	}
}

func (c *stallingTerminateConn) release() {
	c.once.Do(func() { close(c.unblock) })
}

func (c *stallingTerminateConn) Write(p []byte) (int, error) {
	if len(p) > 0 && p[0] == 'Q' && c.sawQuery.CompareAndSwap(false, true) {
		if c.claimStall != nil && c.claimStall() {
			c.stallTerminate.Store(true)
		}
	}
	if c.stallTerminate.Load() && len(p) > 0 && p[0] == 'X' {
		<-c.unblock
		return 0, os.ErrDeadlineExceeded
	}
	return c.Conn.Write(p)
}

func (c *stallingTerminateConn) SetWriteDeadline(t time.Time) error {
	if c.stallTerminate.Load() && !t.IsZero() {
		c.deadlineCanceled.Store(true)
		c.release()
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *stallingTerminateConn) SetDeadline(t time.Time) error {
	if c.stallTerminate.Load() && !t.IsZero() {
		c.deadlineCanceled.Store(true)
		c.release()
	}
	return c.Conn.SetDeadline(t)
}

func (c *stallingTerminateConn) Close() error {
	c.release()
	return c.Conn.Close()
}

func TestWirePoolQueryStaleConnRetryBoundsCloseDeadline(t *testing.T) {
	prevTimeout := wireStaleCloseTimeout
	wireStaleCloseTimeout = 50 * time.Millisecond
	t.Cleanup(func() { wireStaleCloseTimeout = prevTimeout })

	ctx := context.Background()
	var qConns atomic.Int32
	var lc net.ListenConfig
	lis, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, aerr := lis.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() { _ = conn.Close() }()
				r := bufio.NewReader(conn)
				for {
					var lb [4]byte
					if _, rerr := io.ReadFull(r, lb[:]); rerr != nil {
						return
					}
					n := int(binary.BigEndian.Uint32(lb[:])) - 4
					if n < 4 || n > 65536 {
						return
					}
					pay := make([]byte, n)
					if _, rerr := io.ReadFull(r, pay); rerr != nil {
						return
					}
					if binary.BigEndian.Uint32(pay[:4]) == 80877103 {
						_, _ = conn.Write([]byte{'N'})
						continue
					}
					break
				}
				var hello []byte
				hello = appendPGMsg(hello, 'R', []byte{0, 0, 0, 0})
				hello = appendPGMsg(hello, 'Z', []byte{'I'})
				if _, werr := conn.Write(hello); werr != nil {
					return
				}
				var myQConn int32
				qNum := 0
				for {
					mt, rerr := r.ReadByte()
					if rerr != nil {
						return
					}
					var lb [4]byte
					if _, rerr := io.ReadFull(r, lb[:]); rerr != nil {
						return
					}
					n := int(binary.BigEndian.Uint32(lb[:])) - 4
					if n < 0 || n > 65536 {
						return
					}
					pay := make([]byte, n)
					if n > 0 {
						if _, rerr := io.ReadFull(r, pay); rerr != nil {
							return
						}
					}
					if mt == 'X' {
						return
					}
					if mt != 'Q' {
						continue
					}
					if myQConn == 0 {
						myQConn = qConns.Add(1)
					}
					qNum++
					if myQConn == 1 && qNum == 2 {
						// Emit an unexpected DataRow + ReadyForQuery so Exec().ReadAll()
						// returns a non-PgError while the connection stays open, forcing
						// WirePoolQuery's stale-conn retry path to invoke conn.Close(closeCtx).
						var badResp []byte
						badResp = appendDataRow(badResp, []string{"unexpected"})
						badResp = appendPGMsg(badResp, 'Z', []byte{'I'})
						if _, werr := conn.Write(badResp); werr != nil {
							return
						}
						continue
					}
					var resp []byte
					resp = appendRowDesc(resp, []string{"database"})
					resp = appendDataRow(resp, []string{"postgres"})
					resp = appendPGMsg(resp, 'C', []byte("SHOW\x00"))
					resp = appendPGMsg(resp, 'Z', []byte{'I'})
					if _, werr := conn.Write(resp); werr != nil {
						return
					}
				}
			}(c)
		}
	}()

	fr := testutil.NewFakeExec()
	d := wireDepsFixture(t, lis.Addr().String(), fr)
	t.Cleanup(func() {
		d.Close()
		_ = lis.Close()
		wg.Wait()
	})

	poolCfg, err := pgxpool.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	connCfg, err := d.buildConnConfigDB(lis.Addr().String(), "pgbouncer", "postgres", "pw", AppNameProbe, false)
	if err != nil {
		t.Fatal(err)
	}
	var stalledFirst atomic.Bool
	var mu sync.Mutex
	var conns []*stallingTerminateConn
	dialFn := func(dctx context.Context, network, addr string) (net.Conn, error) {
		raw, derr := (&net.Dialer{}).DialContext(dctx, network, addr)
		if derr != nil {
			return nil, derr
		}
		sc := newStallingTerminateConn(raw, func() bool {
			return stalledFirst.CompareAndSwap(false, true)
		})
		mu.Lock()
		conns = append(conns, sc)
		mu.Unlock()
		return sc, nil
	}
	connCfg.DialFunc = dialFn
	poolCfg.ConnConfig = connCfg
	poolCfg.MaxConns = pgWireMaxConns
	poolCfg.ShouldPing = func(context.Context, pgxpool.ShouldPingParams) bool { return false }
	pool, err := pgxpool.NewWithConfig(context.Background(), poolCfg)
	if err != nil {
		t.Fatal(err)
	}
	key := pgPoolKey{
		addr:     lis.Addr().String(),
		user:     "postgres",
		db:       "pgbouncer",
		appName:  AppNameProbe,
		isMaint:  false,
		isDirect: false,
	}
	d.pgMu.Lock()
	if d.pgPools == nil {
		d.pgPools = make(map[pgPoolKey]pgPoolEntry)
	}
	d.pgPools[key] = pgPoolEntry{pass: "pw", sslMode: d.sslMode(false), pool: pool}
	d.pgMu.Unlock()

	if _, used, qerr := d.WirePoolQuery(ctx, "pgbouncer", "postgres", "pw", AppNameProbe, "SHOW POOLS", true); qerr != nil || !used {
		t.Fatalf("call 1 WirePoolQuery=(%v,%v)", used, qerr)
	}

	out, used, qerr := d.WirePoolQuery(ctx, "pgbouncer", "postgres", "pw", AppNameProbe, "SHOW POOLS", true)
	if qerr != nil || !used || !strings.Contains(out, "postgres\n") {
		t.Fatalf("call 2 WirePoolQuery=(%q,%v,%v)", out, used, qerr)
	}
	mu.Lock()
	snapshot := slices.Clone(conns)
	mu.Unlock()
	var canceled bool
	for _, sc := range snapshot {
		if sc.deadlineCanceled.Load() {
			canceled = true
			break
		}
	}
	if !canceled {
		t.Fatalf("expected closeCtx timeout to cancel stalled Close(Terminate) write (conns=%d)", len(snapshot))
	}
}

// H-10: WireDirectLockedScript opens a fresh dedicated direct pgx
// connection and closes it on return so TEMP tables, SET timeouts, and
// advisory locks never leak back into a shared pool.
func TestWireDirectLockedScriptDedicatedConnIsolation(t *testing.T) {
	ctx := context.Background()
	srv := startFakePG(t, func(_, _ string) fakePGReply {
		return fakePGReply{tag: "OK"}
	})
	fr := testutil.NewFakeExec()
	cfg := Config{
		GuardStateDir:  t.TempDir(),
		TextfileDir:    t.TempDir(),
		Runtime:        "docker",
		WireAddr:       srv.lis.Addr().String(),
		DirectWireAddr: srv.lis.Addr().String(),
		UseWire:        true,
		Run:            fr.RunStdin,
		CmdTimeout:     2 * time.Second,
		LongCmdTimeout: 2 * time.Second,
	}
	if err := cfg.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}
	d, err := NewDeps(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)

	locked := WrapAdvisoryLockScript(20260921, "kcg_locked", "CREATE TEMP TABLE kcg_deleted(n int);\nSELECT 1;\n")
	if _, serr := d.PsqlScript(ctx, "pg", "postgres", "pw", AppNameCompact, locked); serr != nil {
		t.Fatalf("first PsqlScript failed: %v", serr)
	}
	if _, serr := d.PsqlScript(ctx, "pg", "postgres", "pw", AppNameCompact, locked); serr != nil {
		t.Fatalf("second PsqlScript failed: %v", serr)
	}
	if fr.Count() != 0 {
		t.Fatalf("expected direct wire without CLI fallback, got %v", fr.Cmds())
	}
	// Each locked script call must dial and close its own dedicated connection (>= 2 connections).
	if got := srv.conns.Load(); got < 2 {
		t.Fatalf("conns=%d want >= 2 (each locked script must use a dedicated conn, never reuse pooled session)", got)
	}
}

// M-30: splitSQLStatements treats SQL double-quoted identifiers and
// "" escapes atomically so embedded ;, --, /*, $, or ' never split.
func TestSplitSQLStatementsDoubleQuotedIdentifier(t *testing.T) {
	sql := `SELECT "my;weird""--/*$'ident" FROM "kine"; SELECT 2;`
	stmts := splitSQLStatements(sql)
	if len(stmts) != 2 {
		t.Fatalf("got %d statements %q, want 2", len(stmts), stmts)
	}
	if stmts[0] != `SELECT "my;weird""--/*$'ident" FROM "kine"` || stmts[1] != "SELECT 2" {
		t.Fatalf("stmts = %q", stmts)
	}
}

func TestWireDirectLockedScriptSendsCancelRequestOnTimeout(t *testing.T) {
	ctx := context.Background()
	srv := startFakePG(t, func(_, sql string) fakePGReply {
		if strings.Contains(sql, "pg_try_advisory_lock") {
			return fakePGReply{cols: []string{"pg_try_advisory_lock"}, rows: [][]string{{"t"}}}
		}
		if strings.Contains(sql, "VACUUM") {
			return fakePGReply{tag: "VACUUM", delay: 250 * time.Millisecond}
		}
		return fakePGReply{tag: "OK"}
	})
	fr := testutil.NewFakeExec()
	cfg := Config{
		GuardStateDir:  t.TempDir(),
		TextfileDir:    t.TempDir(),
		Runtime:        "docker",
		WireAddr:       srv.lis.Addr().String(),
		DirectWireAddr: srv.lis.Addr().String(),
		UseWire:        true,
		Run:            fr.RunStdin,
		CmdTimeout:     100 * time.Millisecond,
		LongCmdTimeout: 60 * time.Millisecond,
	}
	if err := cfg.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}
	d, err := NewDeps(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)

	_, used, err := d.wireDirectLockedScript(ctx, "postgres", "pw", AppNameMaint, 20260921, "VACUUM kine;")
	if !used || err == nil {
		t.Fatalf("expected timeout error from wireDirectLockedScript, got used=%v err=%v", used, err)
	}
	if got := srv.cancelReqs.Load(); got < 1 {
		t.Fatalf("expected PostgreSQL CancelRequest on timeout, got cancelReqs=%d", got)
	}
}

func TestWireScriptDirectNonTxAndHeartbeat(t *testing.T) {
	ctx := context.Background()
	pgbSrv := startFakePG(t, func(_, sql string) fakePGReply {
		t.Errorf("PgBouncer WireAddr unexpectedly received non-tx script: %q", sql)
		return fakePGReply{errMsg: "unexpected wire query"}
	})
	directSrv := startFakePG(t, func(_, sql string) fakePGReply {
		if strings.Contains(sql, "VACUUM") {
			return fakePGReply{tag: "VACUUM"}
		}
		return fakePGReply{tag: "OK"}
	})

	// When DirectWireAddr IS set, unlocked non-tx script routes via DirectWireAddr
	// (with AfterConnect SET statement_timeout/lock_timeout), never PgBouncer WireAddr.
	fr := testutil.NewFakeExec()
	cfg := Config{
		GuardStateDir:  t.TempDir(),
		TextfileDir:    t.TempDir(),
		Runtime:        "docker",
		WireAddr:       pgbSrv.lis.Addr().String(),
		DirectWireAddr: directSrv.lis.Addr().String(),
		UseWire:        true,
		Run:            fr.RunStdin,
		CmdTimeout:     2 * time.Second,
		LongCmdTimeout: 2 * time.Second,
	}
	if err := cfg.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}
	d, err := NewDeps(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)

	if _, err := d.PsqlScript(ctx, "pg", "postgres", "pw", AppNameMaint, "VACUUM kine;"); err != nil {
		t.Fatalf("PsqlScript(VACUUM direct) = %v", err)
	}
	if fr.Count() != 0 {
		t.Fatalf("unexpected CLI fallback when DirectWireAddr set: %v", fr.Cmds())
	}
	directSrv.mu.Lock()
	sawTimeout := false
	for _, q := range directSrv.queries {
		if strings.Contains(q, "SET statement_timeout") {
			sawTimeout = true
			break
		}
	}
	hasVacuum := slices.Contains(directSrv.queries, "VACUUM kine")
	directSrv.mu.Unlock()
	if !sawTimeout || !hasVacuum {
		t.Fatalf("directSrv queries=%v want SET statement_timeout and VACUUM kine", directSrv.queries)
	}
}

func TestHoldAdvisoryLockWireBoundedCloseOnQueryTimeout(t *testing.T) {
	unblock := make(chan struct{})
	srv := startFakePG(t, func(_, sql string) fakePGReply {
		if strings.Contains(sql, "pg_try_advisory_lock") {
			<-unblock
		}
		return fakePGReply{cols: []string{"pg_try_advisory_lock"}, rows: [][]string{{"f"}}}
	})
	// Register AFTER startFakePG so LIFO cleanup closes unblock BEFORE srv waits on handlers.
	t.Cleanup(func() { close(unblock) })

	fr := testutil.NewFakeExec()
	cfg := Config{
		GuardStateDir:  t.TempDir(),
		TextfileDir:    t.TempDir(),
		Runtime:        "docker",
		DirectWireAddr: srv.lis.Addr().String(),
		UseWire:        true,
		Run:            fr.RunStdin,
		CmdTimeout:     150 * time.Millisecond,
		LongCmdTimeout: 500 * time.Millisecond,
	}
	if err := cfg.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}
	d, err := NewDeps(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)

	start := time.Now()
	rel, held, handled, err := d.wireHoldAdvisoryLock(context.Background(), "postgres", "pw", AppNameMaint)
	elapsed := time.Since(start)
	if rel != nil || held || !handled || err == nil {
		t.Fatalf("holdAdvisoryLockWire = (rel=%v, held=%v, handled=%v, err=%v), want (nil, false, true, err)",
			rel != nil, held, handled, err)
	}
	if elapsed > pgWireDialTimeout+2*time.Second {
		t.Fatalf("holdAdvisoryLockWire took %v — conn.Close was not bounded", elapsed)
	}
}

// P2: pgPoolDB racing Close() must not install/leak a stale pool built before
// Close() incremented pgGen, while still allowing a clean restart after Close().
func TestPGPoolDBClosedDoesNotLeakPool(t *testing.T) {
	srv := startFakePG(t, func(_, _ string) fakePGReply {
		return fakePGReply{cols: []string{"ok"}, rows: [][]string{{"1"}}}
	})
	fr := testutil.NewFakeExec()
	d := wireDepsFixture(t, srv.lis.Addr().String(), fr)

	if _, err := d.pgPoolDB(srv.lis.Addr().String(), pgWireDatabase, "postgres", "pw", AppNameProbe, false, false); err != nil {
		t.Fatal(err)
	}

	// Race pgPoolDB calls against Close() under -race; final Close() must leave 0 pools.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				_, _ = d.pgPoolDB(srv.lis.Addr().String(), pgWireDatabase, "postgres", "pw-race", AppNameProbe, false, false)
			}
		}()
	}
	for range 5 {
		d.Close()
		time.Sleep(time.Millisecond)
	}
	wg.Wait()
	d.Close()

	d.pgMu.Lock()
	leaked := len(d.pgPools)
	genAfterClose := d.pgGen
	d.pgMu.Unlock()
	if leaked != 0 || genAfterClose == 0 {
		t.Fatalf("after Close(): pgGen=%d leakedPools=%d want (>0, 0)", genAfterClose, leaked)
	}

	// Clean restart after Close() still works and installs a fresh pool.
	if p, err := d.pgPoolDB(srv.lis.Addr().String(), pgWireDatabase, "postgres", "pw-restart", AppNameProbe, false, false); err != nil || p == nil {
		t.Fatalf("pgPoolDB after Close() clean restart failed: pool=%v err=%v", p, err)
	}
	d.Close()
}

// P2: PGSSLROOTCERT set in stack .env (not process env) must be passed to
// pgx.ParseConfig (verifying server TLS certs against the CA), evict cached
// pools on change, and propagate to CLI psql env/argv helpers.
func TestPGWireHonorsEnvFilePGSSLRootCert(t *testing.T) {
	ctx := context.Background()
	makeSelfSigned := func(cn string) (*tls.Config, string) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		caPath := filepath.Join(t.TempDir(), cn+".crt")
		if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		}, caPath
	}

	tlsCfg, goodCA := makeSelfSigned("pg-good-ca")
	_, wrongCA := makeSelfSigned("pg-wrong-ca")

	tlsSrv := startFakePGWithTLS(t, tlsCfg, true, func(_, _ string) fakePGReply {
		return fakePGReply{cols: []string{"ok"}, rows: [][]string{{"verified-ok"}}}
	})

	envPath := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(envPath, []byte(
		"POSTGRES_USER=postgres\nPOSTGRES_PASSWORD=pw\n"+
			"PGSSLMODE=verify-ca\nPGSSLROOTCERT="+goodCA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fr := testutil.NewFakeExec(testutil.ExecRule{Substr: "-tA -v ON_ERROR_STOP=1 -f -", Out: "cli-fallback\n"})
	d := wireDepsFixture(t, tlsSrv.lis.Addr().String(), fr)
	d.Cfg.EnvFile = envPath

	// Good CA in .env -> verify-ca succeeds over pgwire without CLI fallback.
	out, err := d.PsqlQuery(ctx, "pg", "postgres", "pw", AppNameProbe, "SELECT 1")
	if err != nil || out != "verified-ok\n" || fr.Count() != 0 {
		t.Fatalf("verify-ca with matching .env PGSSLROOTCERT = (%q, %v) cli=%d", out, err, fr.Count())
	}

	// CLI helpers forward PGSSLROOTCERT too.
	args := strings.Join(d.PsqlMaintArgs("pg", "postgres", false, "-qc", "select 1"), " ")
	if !strings.Contains(args, "-e PGSSLROOTCERT") {
		t.Fatalf("PsqlMaintArgs missing -e PGSSLROOTCERT: %s", args)
	}
	if !slices.Contains(d.PsqlQueryEnv("pw", AppNameProbe), "PGSSLROOTCERT="+goodCA) {
		t.Fatalf("PsqlQueryEnv missing PGSSLROOTCERT=%s: %v", goodCA, d.PsqlQueryEnv("pw", AppNameProbe))
	}

	// Switch .env PGSSLROOTCERT to wrong CA -> pool evicts and TLS verification rejects cert.
	if err := os.WriteFile(envPath, []byte(
		"POSTGRES_USER=postgres\nPOSTGRES_PASSWORD=pw\n"+
			"PGSSLMODE=verify-ca\nPGSSLROOTCERT="+wrongCA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Ensure mtime/inode changes for FileStatKey cache invalidation.
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(envPath, future, future)

	out, err = d.PsqlQuery(ctx, "pg", "postgres", "pw", AppNameProbe, "SELECT 1")
	if err != nil || out != "cli-fallback\n" || fr.Count() != 1 {
		t.Fatalf("verify-ca with wrong .env PGSSLROOTCERT should reject TLS and fall back: out=%q err=%v cli=%d", out, err, fr.Count())
	}
}
