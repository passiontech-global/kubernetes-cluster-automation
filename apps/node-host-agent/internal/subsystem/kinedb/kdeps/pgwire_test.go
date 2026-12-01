// pgwire_test.go — pure-Go fake PostgreSQL v3 wire-protocol server
// verifying pgx/v5 pool routing, -tAc formatting, WrapAdvisoryLockScript
// execution, HoldAdvisoryLock session pinning, and exec-psql fallback.
package kdeps

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

type fakePGReply struct {
	cols   []string
	rows   [][]string // nil element => SQL NULL
	tag    string
	errMsg string
}

type fakePGServer struct {
	lis     net.Listener
	mu      sync.Mutex
	appName []string
	queries []string
	handler func(app, sql string) fakePGReply
	wg      sync.WaitGroup
}

func startFakePG(t *testing.T, handler func(app, sql string) fakePGReply) *fakePGServer {
	t.Helper()
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakePGServer{lis: lis, handler: handler}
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
		_ = lis.Close()
		s.wg.Wait()
	})
	return s
}

func (s *fakePGServer) serveConn(c net.Conn) {
	defer func() { _ = c.Close() }()
	r := bufio.NewReader(c)

	// Read startup packet (SSLRequest 80877103 first if pgx sends it, else StartupMessage).
	var appName string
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
			// SSLRequest -> decline SSL ('N').
			_, _ = c.Write([]byte{'N'})
			continue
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
	if _, err := c.Write(hello); err != nil {
		return
	}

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
		if strings.HasPrefix(sql, "SET ") {
			resp = appendPGMsg(resp, 'C', append([]byte("SET"), 0))
		} else {
			rep := s.handler(appName, sql)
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
		resp = appendPGMsg(resp, 'Z', []byte{'I'})
		if _, err := c.Write(resp); err != nil {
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

	t.Run("query_script_hold_and_server_error", func(t *testing.T) {
		locked := true
		srv := startFakePG(t, func(_, sql string) fakePGReply {
			switch {
			case strings.Contains(sql, "SELECT 1, 2"):
				return fakePGReply{cols: []string{"a", "b"}, rows: [][]string{{"100", "200"}}}
			case strings.Contains(sql, "pg_try_advisory_lock"):
				if locked {
					return fakePGReply{cols: []string{"pg_try_advisory_lock"}, rows: [][]string{{"t"}}}
				}
				return fakePGReply{cols: []string{"pg_try_advisory_lock"}, rows: [][]string{{"f"}}}
			case strings.Contains(sql, "pg_advisory_unlock"):
				return fakePGReply{cols: []string{"pg_advisory_unlock"}, rows: [][]string{{"t"}}}
			case strings.Contains(sql, "SELECT 'deleted='"):
				return fakePGReply{cols: []string{"deleted"}, rows: [][]string{{"deleted=42"}}}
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

		// WrapAdvisoryLockScript acquired -> executes statements and collects rows.
		script := WrapAdvisoryLockScript(d.Cfg.AdvisoryLockID, "kcg_locked",
			"CREATE TEMP TABLE t(n int);\nDO $$ BEGIN NULL; END $$;\nSELECT 'deleted=' || 42;\nVACUUM kine;\n")
		sout, serr := d.PsqlScript(ctx, "pg", "postgres", "pw", AppNameCompact, script)
		if serr != nil || sout != "deleted=42\n" {
			t.Fatalf("PsqlScript(acquired) = (%q, %v)", sout, serr)
		}

		// Busy lock returns LockBusyMarker without executing body statements.
		locked = false
		sout, serr = d.PsqlScript(ctx, "pg", "postgres", "pw", AppNameCompact, script)
		if serr != nil || !strings.Contains(sout, LockBusyMarker) {
			t.Fatalf("PsqlScript(busy) = (%q, %v)", sout, serr)
		}

		// HoldAdvisoryLock dedicated session.
		locked = true
		rel, held, herr := d.HoldAdvisoryLock(ctx, "pg", "postgres", "pw", AppNameMaint, time.Second)
		if herr != nil || !held || rel == nil {
			t.Fatalf("HoldAdvisoryLock = (held=%v, err=%v)", held, herr)
		}
		rel()

		// ReapOrphanedMaintSessions routes through PsqlQuery over wire.
		reaped, rerr := d.ReapOrphanedMaintSessions(ctx, "pg", "postgres", "pw", AppNameMaint)
		if rerr != nil || reaped != 2 {
			t.Fatalf("ReapOrphanedMaintSessions = (%d, %v), want (2, nil)", reaped, rerr)
		}

		// Server-side SQL error surfaces directly WITHOUT falling back to CLI.
		if _, err := d.PsqlQuery(ctx, "pg", "postgres", "pw", AppNameProbe, "BAD SQL"); err == nil || fr.Count() != 0 {
			t.Fatalf("SQL error fell back or succeeded: err=%v calls=%v", err, fr.Cmds())
		}

		srv.mu.Lock()
		defer srv.mu.Unlock()
		if !slices.Contains(srv.appName, AppNameProbe) || !slices.Contains(srv.appName, AppNameCompact) {
			t.Fatalf("recorded application_names = %v", srv.appName)
		}
		if !slices.Contains(srv.queries, "VACUUM kine") {
			t.Fatalf("VACUUM statement missing from queries: %v", srv.queries)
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

		fr := testutil.NewFakeExec(testutil.ExecRule{Substr: "SELECT 1", Out: "1\n"})
		d := wireDepsFixture(t, closedAddr, fr)

		out, qerr := d.PsqlQuery(ctx, "pg", "postgres", "pw", AppNameProbe, "SELECT 1")
		if qerr != nil || out != "1\n" {
			t.Fatalf("fallback PsqlQuery = (%q, %v), want ('1\\n', nil)", out, qerr)
		}
		if fr.Count() != 1 {
			t.Fatalf("expected 1 CLI fallback call, got %d", fr.Count())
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
