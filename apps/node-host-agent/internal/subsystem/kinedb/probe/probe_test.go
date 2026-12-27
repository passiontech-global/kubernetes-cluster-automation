package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/probee"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestPGStartupMessage(t *testing.T) {
	pkt := probee.PGStartupMessage("postgres", "postgres")
	// Length prefix covers itself + the whole packet.
	if got := binary.BigEndian.Uint32(pkt[:4]); int(got) != len(pkt) {
		t.Fatalf("length prefix=%d packet=%d", got, len(pkt))
	}
	// Protocol 3.0 = 196608 = \x00\x03\x00\x00.
	if got := binary.BigEndian.Uint32(pkt[4:8]); got != 196608 {
		t.Fatalf("protocol=%d", got)
	}
	want := "user\x00postgres\x00database\x00postgres\x00\x00"
	if string(pkt[8:]) != want {
		t.Fatalf("params=%q", pkt[8:])
	}
}

func TestPGFirstByteOK(t *testing.T) {
	for _, b := range []byte{'R', 'S', 'N', 'K'} {
		if !probee.PGFirstByteOK(b) {
			t.Fatalf("byte %c should be ok", b)
		}
	}
	for _, b := range []byte{'E', 'F', 0} {
		if probee.PGFirstByteOK(b) {
			t.Fatalf("byte %c should fail", b)
		}
	}
}

// wireListener answers every conn with resp after handling SSLRequest ('N')
// and reading the StartupMessage.
func wireListener(t *testing.T, resp byte) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback")
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				for {
					var lenBuf [4]byte
					if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
						return
					}
					n := int(binary.BigEndian.Uint32(lenBuf[:]))
					if n < 8 || n > 4096 {
						return
					}
					payload := make([]byte, n-4)
					if _, err := io.ReadFull(c, payload); err != nil {
						return
					}
					if bytes.Equal(payload, []byte{0x04, 0xd2, 0x16, 0x2f}) {
						_, _ = c.Write([]byte{'N'})
						continue
					}
					_, _ = c.Write([]byte{resp})
					return
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestPGWireProbe(t *testing.T) {
	if !pgWireProbe(context.Background(), wireListener(t, 'R'), 2*testWireTO) {
		t.Fatal("rejected an R response")
	}
	if pgWireProbe(context.Background(), wireListener(t, 'E'), 2*testWireTO) {
		t.Fatal("accepted an E response")
	}
	// Closed port → dial refused → fail.
	if pgWireProbe(context.Background(), "127.0.0.1:1", testWireTO) {
		t.Fatal("accepted a refused connection")
	}
}

func TestProbeWireFnRespectsEnvFileSSLMode(t *testing.T) {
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

	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback")
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				var lenBuf [4]byte
				if _, rerr := io.ReadFull(conn, lenBuf[:]); rerr != nil {
					return
				}
				n := int(binary.BigEndian.Uint32(lenBuf[:]))
				if n < 8 || n > 4096 {
					return
				}
				payload := make([]byte, n-4)
				if _, rerr := io.ReadFull(conn, payload); rerr != nil {
					return
				}
				if !bytes.Equal(payload, []byte{0x04, 0xd2, 0x16, 0x2f}) {
					return
				}
				_, _ = conn.Write([]byte{'S'})
				tc := tls.Server(conn, tlsCfg)
				if herr := tc.HandshakeContext(t.Context()); herr != nil {
					return
				}
				defer func() { _ = tc.Close() }()
				if _, rerr := io.ReadFull(tc, lenBuf[:]); rerr != nil {
					return
				}
				sn := int(binary.BigEndian.Uint32(lenBuf[:]))
				if sn < 8 || sn > 4096 {
					return
				}
				spayload := make([]byte, sn-4)
				if _, rerr := io.ReadFull(tc, spayload); rerr != nil {
					return
				}
				_, _ = tc.Write([]byte{'R'})
			}(c)
		}
	}()

	cfg, fr, _ := kdepstest.Config(t, kdepstest.ProbeOKRules)
	cfg.WireFn = nil
	if werr := os.WriteFile(cfg.EnvFile, []byte("POSTGRES_USER=postgres\nPOSTGRES_PASSWORD=secret\nPGBOUNCER_CLIENT_TLS_SSLMODE=require\n"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	p := New(kdepstest.Deps(t, cfg))
	if !p.d.Cfg.WireFn(context.Background(), ln.Addr().String()) {
		t.Fatal("WireFn failed TLS 'S' handshake with PGBOUNCER_CLIENT_TLS_SSLMODE=require")
	}
	// Plaintext 'N' must be rejected when PGBOUNCER_CLIENT_TLS_SSLMODE=require.
	if p.d.Cfg.WireFn(context.Background(), wireListener(t, 'R')) {
		t.Fatal("WireFn accepted plaintext 'N' when PGBOUNCER_CLIENT_TLS_SSLMODE=require")
	}

	// Probe cycle also forwards PGSSLMODE=require to e2e_auth & pools psql execs.
	p.d.Cfg.WireAddr = ln.Addr().String()
	res := p.Cycle(context.Background())
	if res.Checks[CheckWire] != 1 || res.Checks[CheckE2EAuth] != 1 || res.Checks[CheckPools] != 1 {
		t.Fatalf("checks=%v notes=%v", res.Checks, res.notes)
	}
	if !strings.Contains(fr.Joined(), "-e PGSSLMODE -e PGPASSWORD") {
		t.Fatalf("expected -e PGSSLMODE in probe pooler psql argv:\n%s", fr.Joined())
	}
	sawRequire := false
	for _, env := range fr.Envs() {
		for _, kv := range env {
			if kv == "PGSSLMODE=require" {
				sawRequire = true
			}
		}
	}
	if !sawRequire {
		t.Fatalf("expected PGSSLMODE=require in probe pooler psql env: %v", fr.Envs())
	}
}

const testWireTO = 2 * 1e9 // 2s in ns — time.Duration

func TestParseShowPools(t *testing.T) {
	st, ok := parseShowPools(kdepstest.ShowPoolsOut, "postgres")
	if !ok {
		t.Fatal("postgres row not found")
	}
	if st.svActive != 3 || st.svIdle != 7 {
		t.Fatalf("sv_active=%d sv_idle=%d", st.svActive, st.svIdle)
	}
	if st.serverConns != 10 {
		t.Fatalf("serverConns=%d", st.serverConns)
	}
	if st.clWaiting != 0 {
		t.Fatalf("clWaiting=%d", st.clWaiting)
	}
	// Column order independence — cl_waiting moved to the end.
	shuffled := "database|cl_waiting|sv_active|sv_idle\npostgres|9|1|2\n"
	st, ok = parseShowPools(shuffled, "postgres")
	if !ok || st.clWaiting != 9 || st.serverConns != 3 {
		t.Fatalf("shuffled=%+v ok=%v", st, ok)
	}
	if _, ok := parseShowPools("ERROR: boom\n", "postgres"); ok {
		t.Fatal("parsed garbage")
	}
	// SHOW POOLS emits one row per (database,user) — sv_* sum and
	// cl_waiting takes the max across the postgres pool's rows.
	multi := "database|user|sv_active|sv_idle|cl_waiting\n" +
		"postgres|postgres|3|7|2\n" +
		"postgres|kine|1|4|9\n" +
		"pgbouncer|pgbouncer|0|0|50\n"
	st, ok = parseShowPools(multi, "postgres")
	if !ok || st.svActive != 4 || st.svIdle != 11 ||
		st.serverConns != 15 || st.clWaiting != 9 {
		t.Fatalf("multi=%+v ok=%v", st, ok)
	}
	// A pool literally named "database" must not be eaten by the
	// header case — the header row carries sv_*/cl_* column names.
	named := "database|user|sv_active|cl_waiting\n" +
		"database|postgres|5|1\n"
	st, ok = parseShowPools(named, "database")
	if !ok || st.svActive != 5 || st.clWaiting != 1 {
		t.Fatalf("db-named pool=%+v ok=%v", st, ok)
	}
}

func TestProbeCycleAllOK(t *testing.T) {
	k, fr, dir := fixture(t, kdepstest.ProbeOKRules)
	res := k.Cycle(context.Background())
	for _, c := range probeChecks {
		if res.Checks[c] != 1 {
			t.Fatalf("check %s=%d notes=%v", c, res.Checks[c], res.notes)
		}
	}
	if !res.succeeded {
		t.Fatalf("probe did not succeed: %v", res.notes)
	}
	j := fr.Joined()
	// e2e goes through the pooler from inside the postgres container
	// — in-container port 5432 on the podman network (6432 is only
	// the published host port).
	if !strings.Contains(j, "exec -e PGPASSWORD -e PGAPPNAME kine-postgres psql -h kine-pgbouncer -p 5432") {
		t.Fatalf("e2e argv missing pooler path:\n%s", j)
	}
	if strings.Contains(j, "PGPASSWORD=secret") {
		t.Fatalf("password leaked onto argv:\n%s", j)
	}
	// The pgbouncer log scan uses the bash's 301s window (5m plus
	// the boundary second).
	if !strings.Contains(j, "logs --since 301s") {
		t.Fatalf("log scan window wrong:\n%s", j)
	}
	// No COUNT(*) anywhere in the 2-minute probe — the row count
	// seq-scan belongs to the 10-min guard.
	if strings.Contains(j, "COUNT(*)") {
		t.Fatalf("probe ran a full COUNT(*):\n%s", j)
	}
	content := kdepstest.ReadText(t, dir, "kine-db.prom")
	for _, want := range []string{
		`kine_db_probe_ok{check="containers"} 1`,
		`kine_db_probe_ok{check="wire"} 1`,
		`kine_db_probe_ok{check="e2e_auth"} 1`,
		`kine_db_probe_ok{check="pools"} 1`,
		`kine_db_probe_ok{check="backend_env"} 1`,
		`kine_db_probe_ok{check="log_errors"} 1`,
		`kine_db_probe_ok{check="revision_horizon"} 1`,
		`kine_db_pgbouncer_server_conns{state="active"} 3`,
		`kine_db_pgbouncer_server_conns{state="idle"} 7`,
		`kine_db_pgbouncer_clients_waiting 0`,
		`kine_db_head_revision 1000`,
		`kine_db_compact_revision 200`,
		`kine_db_retained_revisions 800`,
		`kine_db_probe_last_run_timestamp_seconds 1700000000`,
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("textfile missing %q:\n%s", want, content)
		}
	}
	// kine_db_rows must NOT be in the probe textfile — the guard
	// owns that series in kine-compact-guard.prom (duplicate series
	// across textfiles fail the scrape).
	if strings.Contains(content, "kine_db_rows") {
		t.Fatalf("probe textfile must not carry kine_db_rows:\n%s", content)
	}
	for _, fam := range []string{"kine_db_probe_ok", "kine_db_pgbouncer_server_conns"} {
		if n := strings.Count(content, "# HELP "+fam+" "); n != 1 {
			t.Fatalf("duplicate HELP for %s (count=%d):\n%s", fam, n, content)
		}
		if n := strings.Count(content, "# TYPE "+fam+" "); n != 1 {
			t.Fatalf("duplicate TYPE for %s (count=%d):\n%s", fam, n, content)
		}
	}
}

func TestProbeCycleFailures(t *testing.T) {
	k, _, dir := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true\ntrue\ntrue\ntrue\n"},
		{Substr: "SHOW POOLS", Out: "database|sv_active|sv_idle|cl_waiting\npostgres|0|0|300\n"},
		{Substr: "logs --since", Out: "server_login_retry\npassword authentication failed\n"},
		{Substr: "MAX(id)", Out: "1000|200|290\n"},
		{Substr: "select 1", Out: "1\n"},
	})
	k.d.Cfg.WireFn = func(context.Context, string) bool { return false }
	res := k.Cycle(context.Background())
	if res.Checks[CheckWire] != 0 {
		t.Fatal("wire should fail")
	}
	if res.Checks[CheckPools] != 0 {
		t.Fatal("pools should fail (no server conns + deep queue)")
	}
	if res.Checks[CheckLogErrors] != 0 {
		t.Fatal("log_errors should fail")
	}
	if res.succeeded {
		t.Fatal("probe reported success")
	}
	if res.pool.clWaiting != 300 {
		t.Fatalf("clWaiting=%d", res.pool.clWaiting)
	}
	content := kdepstest.ReadText(t, dir, "kine-db.prom")
	if !strings.Contains(content, `kine_db_probe_ok{check="wire"} 0`) ||
		!strings.Contains(content, `kine_db_pgbouncer_clients_waiting 300`) {
		t.Fatalf("textfile:\n%s", content)
	}
}

// The pgbouncer log scan needs no .env creds — the bash ran it at
// containers==1. With the env file missing, log_errors must still
// evaluate while every cred-needing check stays 0.
func TestProbeCycleLogScanWithoutCreds(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true\ntrue\ntrue\ntrue\n"},
		{Substr: "logs --since", Out: "all quiet"},
	})
	if err := os.Remove(k.d.Cfg.EnvFile); err != nil {
		t.Fatal(err)
	}
	res := k.Cycle(context.Background())
	if res.Checks[CheckLogErrors] != 1 {
		t.Fatalf("log_errors must run without .env creds: %+v", res.Checks)
	}
	for _, c := range []string{CheckE2EAuth, CheckPools, CheckBackendEnv, CheckRevision} {
		if res.Checks[c] != 0 {
			t.Fatalf("check %s must stay 0 without creds", c)
		}
	}
	if !strings.Contains(fr.Joined(), "logs --since 301s") {
		t.Fatalf("log scan did not run:\n%s", fr.Joined())
	}
}

func TestProbeCycleContainersDown(t *testing.T) {
	k, _, _ := fixture(t, []testutil.ExecRule{
		// inspect of the named containers fails AND no match in ps →
		// discovery keeps the preferred names, then -f inspect fails.
		{Substr: "inspect", Err: errors.New("down")},
		{Substr: "ps --format", Out: ""},
	})
	res := k.Cycle(context.Background())
	if res.Checks[CheckContainers] != 0 {
		t.Fatal("containers should fail")
	}
	// Wire still runs unconditionally.
	if res.Checks[CheckWire] != 1 {
		t.Fatal("wire check must run even with containers down")
	}
	if res.Checks[CheckE2EAuth] != 0 {
		t.Fatal("e2e must stay 0 with containers down")
	}
}

// TestProbeLogScanArgv: the log scan runs `logs` argv-direct through
// the combined seam — no sh -c means the configured runtime and
// container names reach the exec verbatim, metachars and all (the
// quoting hazard the old shell string carried is gone by
// construction).
func TestProbeLogScanArgv(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true\ntrue\ntrue\ntrue\n"},
		{Substr: "logs --since", Out: "all quiet"},
	})
	k.Cycle(context.Background())
	if !strings.Contains(fr.Joined(),
		"podman logs --since 301s kine-pgbouncer") {
		t.Fatalf("log scan argv not direct:\n%s", fr.Joined())
	}
	if strings.Contains(fr.Joined(), "2>&1") ||
		strings.Contains(fr.Joined(), "sh -c") {
		t.Fatalf("log scan still shells out:\n%s", fr.Joined())
	}
}

// A failed `logs` read is inconclusive: log_errors stays 0, the
// check is excluded from the success verdict (logScanned false), and
// the failure is noted — a scan failure must not read as a clean log.
func TestProbeLogScanFailure(t *testing.T) {
	k, _, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true\ntrue\ntrue\ntrue\n"},
		{Substr: "logs --since", Err: errors.New("container gone")},
	})
	res := k.Cycle(context.Background())
	if res.logScanned {
		t.Fatal("failed scan must not read scanned")
	}
	if res.Checks[CheckLogErrors] != 0 {
		t.Fatalf("log errors=%d want 0", res.Checks[CheckLogErrors])
	}
	found := false
	for _, n := range res.notes {
		if strings.Contains(n, "log-scan-fail") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no log-scan-fail note: %v", res.notes)
	}
}

// New fills the wire seam with the real Go v3 StartupMessage probe
// when the config left it unset — and the default seam answers false
// on a refused dial.
func TestProbeNewDefaultsWireFn(t *testing.T) {
	cfg, _, _ := kdepstest.Config(t, nil)
	cfg.WireFn = nil
	p := New(kdepstest.Deps(t, cfg))
	if p.d.Cfg.WireFn == nil {
		t.Fatal("New did not install the default wire seam")
	}
	if p.d.Cfg.WireFn(context.Background(), "127.0.0.1:1") {
		t.Fatal("refused dial reported alive")
	}
}

// A pooler that takes the StartupMessage and hangs up without a
// reply is broken — the probe's one-byte read must fail.
func TestPGWireProbeReadFail(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		// Handle SSLRequest ('N'), then drain the exact StartupMessage
		// (41 bytes for postgres/postgres), then close with no answer.
		sslBuf := make([]byte, len(probee.PGSSLRequest()))
		if _, err := io.ReadFull(conn, sslBuf); err != nil {
			return
		}
		if _, err := conn.Write([]byte{'N'}); err != nil {
			return
		}
		buf := make([]byte, len(probee.PGStartupMessage("postgres", "postgres")))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
	}()
	if pgWireProbe(context.Background(), ln.Addr().String(), 2*time.Second) {
		t.Fatal("connection closed without a reply reported alive")
	}
	<-done
}

// A pooler that resets right after the dial (RST before the write)
// must also read as broken. The exact failure point is racy — write
// error vs read error — so only the false verdict is asserted.
func TestPGWireProbeReset(t *testing.T) {
	for range 3 {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetLinger(0) // close → RST, no FIN
			}
			_ = conn.Close()
		}()
		alive := pgWireProbe(context.Background(), ln.Addr().String(), 2*time.Second)
		_ = ln.Close()
		if alive {
			t.Fatal("RST connection reported alive")
		}
	}
}

// A failed SHOW POOLS read (primary AND in-container fallback) and
// a failed revision query each note their own inconclusive shape and
// zero their checks — the probe reads failed, not clean.
func TestProbeCyclePoolAndRevisionQueryFail(t *testing.T) {
	k, _, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true\ntrue\ntrue\ntrue\n"},
		{Substr: "SHOW POOLS", Err: errors.New("console unreachable")},
		// The fallback psql (stats_users from pgbouncer.ini) fails too.
		{Substr: "userlist.txt", Err: errors.New("no such file")},
		{Substr: "COALESCE((SELECT n_live_tup", Err: errors.New("connection reset")},
		{Substr: "select 1", Out: "1\n"},
	})
	res := k.Cycle(context.Background())
	if res.Checks[CheckPools] != 0 || res.Checks[CheckRevision] != 0 {
		t.Fatalf("checks=%v want pools+revision zeroed", res.Checks)
	}
	if res.succeeded {
		t.Fatal("probe must fail with pools+revision inconclusive")
	}
	joined := strings.Join(res.notes, "\n")
	if !strings.Contains(joined, "show-pools-fail") {
		t.Fatalf("notes=%v want show-pools-fail", res.notes)
	}
	if !strings.Contains(joined, "revision-query-fail") {
		t.Fatalf("notes=%v want revision-query-fail", res.notes)
	}
}

// parseShowPools skips malformed rows (too few fields for the
// header, non-numeric cells) but still aggregates the good ones.
func TestParseShowPoolsSkipsMalformedRows(t *testing.T) {
	out := "database|user|cl_active|cl_waiting|sv_active|sv_idle|sv_used|sv_tested|sv_login|maxwait|maxwait_us|pool_mode\n" +
		"postgres|truncated|3\n" + // short row → skipped
		"postgres|postgres|x|0|1|1|0|0|0|0|0|transaction\n" + // bad int → cell skipped
		"postgres|postgres|4|0|1|2|0|0|0|0|0|transaction\n"
	st, ok := parseShowPools(out, "postgres")
	if !ok {
		t.Fatal("a valid row among malformed ones must parse")
	}
	if st.serverConns != 5 { // 1+1 from row 2, 1+2 from row 3
		t.Fatalf("serverConns=%d want 5", st.serverConns)
	}
}

func TestUserlistPassword(t *testing.T) {
	ul := "\"postgres_extra\" \"wrong\"\r\n" +
		"\"postgres\" \"md5abc123\"\r\n" +
		"\"noquote\" bare\n" +
		"\"unterminated\" \"tailval\n"

	if got := userlistPassword(ul, "postgres"); got != "md5abc123" {
		t.Fatalf("postgres=%q want md5abc123", got)
	}
	if got := userlistPassword(ul, "noquote"); got != "" {
		t.Fatalf("noquote=%q want empty", got)
	}
	if got := userlistPassword(ul, "unterminated"); got != "tailval" {
		t.Fatalf("unterminated=%q want tailval", got)
	}
	if got := userlistPassword(ul, "absent"); got != "" {
		t.Fatalf("absent=%q want empty", got)
	}
}

func countDirectReadOnlyPsqlCalls(cmds [][]string) int {
	n := 0
	for _, argv := range cmds {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "psql -h 127.0.0.1 -U postgres -d postgres -tA -v ON_ERROR_STOP=1 -f -") &&
			!strings.Contains(joined, "pg_terminate_backend") &&
			!strings.Contains(joined, "FROM pg_stat_activity WHERE datname IN ('postgres', 'kine') AND ((application_name") &&
			!strings.Contains(joined, "FROM pg_stat_activity WHERE datname IN ('postgres', 'kine') AND (((") {
			n++
		}
	}
	return n
}

func TestProbeCycleBatchesReadOnlyPsqlCalls(t *testing.T) {
	t.Run("steady_state_daemon", func(t *testing.T) {
		k, fr, _ := fixture(t, hygieneRules)
		// Round 1 seeds the 5m churn watermark and 15m large-keys budget.
		res1 := k.Cycle(context.Background())
		if !res1.succeeded {
			t.Fatalf("round 1 failed: %v", res1.notes)
		}
		fr.ClearLog()

		// Round 2 is steady-state: exactly 2 direct read-only PsqlQuery calls
		// (`select 1` + `probeBatchSQL`).
		res := k.Cycle(context.Background())
		if !res.succeeded {
			t.Fatalf("steady-state cycle failed: %v", res.notes)
		}
		if got := countDirectReadOnlyPsqlCalls(fr.Cmds()); got != 2 {
			t.Fatalf("steady-state direct read-only PsqlQuery calls=%d want 2:\n%s", got, fr.Joined())
		}
		if strings.Contains(fr.Joined(), "COUNT(*)") {
			t.Fatalf("2m probe unexpectedly ran COUNT(*):\n%s", fr.Joined())
		}
		h := res.hyg
		if !res.RevSeen || res.Head != 1000 || res.Compact != 200 || res.LiveTup != 290 ||
			!h.idleSeen || !h.deadSeen || !h.xidSeen || !h.walSeen || !h.archiveSeen ||
			!h.slotSeen || !h.mxidSeen || !h.invalidSeen || !h.seqSeen || !h.seqCliffSeen ||
			!h.preparedSeen || !h.xminSeen {
			t.Fatalf("expected all batched fields seen, got rev=%v hyg=%+v", res.RevSeen, h)
		}
	})

	t.Run("read_only_cli", func(t *testing.T) {
		k, fr, _ := fixture(t, hygieneRules)
		k.d.Cfg.ReadOnly = true
		res := k.Cycle(context.Background())
		if !res.succeeded {
			t.Fatalf("read-only cycle failed: %v", res.notes)
		}
		if got := countDirectReadOnlyPsqlCalls(fr.Cmds()); got != 2 {
			t.Fatalf("read-only direct read-only PsqlQuery calls=%d want 2:\n%s", got, fr.Joined())
		}
	})
}

func TestProbeBatchPartialFailureFallbackAndNoBackendEnvRetry(t *testing.T) {
	t.Run("partial_failure_falls_back_when_backend_env_ok", func(t *testing.T) {
		rules := append(append([]testutil.ExecRule{}, kdepstest.ProbeOKRules...),
			testutil.ExecRule{Substr: "pg_ls_waldir", Err: errors.New("permission denied")},
			testutil.ExecRule{Substr: "pg_sequences", Out: "100000\n0\n0|0\n20\n1000|9223372036854775807|bigint\n"},
			testutil.ExecRule{Substr: "pg_stat_replication", Out: "activity|10\nreplication|0\n"},
		)
		k, fr, _ := fixture(t, rules)
		k.d.Cfg.ReadOnly = true
		res := k.Cycle(context.Background())
		if !res.succeeded {
			t.Fatalf("probe failed on partial hygiene error: %v", res.notes)
		}
		// Batch failed -> lazy per-section fallback kept healthy sections seen while
		// degrading only scalar stats (which includes pg_ls_waldir).
		if !res.RevSeen || !res.hyg.slotSeen || !res.hyg.mxidSeen ||
			!res.hyg.invalidSeen || !res.hyg.seqSeen || !res.hyg.seqCliffSeen ||
			!res.hyg.preparedSeen || !res.hyg.xminSeen {
			t.Fatalf("healthy fallback sections missing: rev=%v hyg=%+v", res.RevSeen, res.hyg)
		}
		if res.hyg.walSeen || res.hyg.archiveSeen || res.hyg.idleSeen {
			t.Fatalf("failing scalar section unexpectedly seen: %+v", res.hyg)
		}
		if got := countDirectReadOnlyPsqlCalls(fr.Cmds()); got <= 2 {
			t.Fatalf("expected per-section fallback calls > 2, got %d", got)
		}
	})

	t.Run("no_fallback_when_backend_env_zero", func(t *testing.T) {
		k, fr, _ := fixture(t, hygieneRules)
		fr.FailOn("select 1", errors.New("auth failed"))
		fr.FailOn(kdepstest.ProbeBatchSubstr, errors.New("auth failed"))
		k.d.Cfg.ReadOnly = true
		res := k.Cycle(context.Background())
		if res.Checks[CheckBackendEnv] != 0 {
			t.Fatalf("expected backend_env=0, got %d", res.Checks[CheckBackendEnv])
		}
		// Must not spawn 6 doomed retries when backend_env failed.
		if got := countDirectReadOnlyPsqlCalls(fr.Cmds()); got != 2 {
			t.Fatalf("expected exactly 2 calls (select 1 + batch) with no fallback retries, got %d:\n%s",
				got, fr.Joined())
		}
		if res.RevSeen || res.hyg.idleSeen || res.hyg.slotSeen || res.hyg.mxidSeen ||
			res.hyg.preparedSeen || res.hyg.xminSeen {
			t.Fatalf("unexpectedly saw sections on failed batch: rev=%v hyg=%+v", res.RevSeen, res.hyg)
		}
	})

	t.Run("no_fallback_on_deadline_exceeded", func(t *testing.T) {
		k, fr, _ := fixture(t, hygieneRules)
		fr.FailOn(kdepstest.ProbeBatchSubstr, context.DeadlineExceeded)
		k.d.Cfg.ReadOnly = true
		res := k.Cycle(context.Background())
		if res.Checks[CheckBackendEnv] != 1 {
			t.Fatalf("expected backend_env=1, got %d", res.Checks[CheckBackendEnv])
		}
		if got := countDirectReadOnlyPsqlCalls(fr.Cmds()); got != 2 {
			t.Fatalf("expected no fallback retries on DeadlineExceeded, got %d:\n%s", got, fr.Joined())
		}
	})
}

func TestParseProbeBatchEdgeCases(t *testing.T) {
	b := parseProbeBatch("rev|100|50|90\npx|postgres|gid|with|pipes\nxmin|activity|1\n")
	if !b.hasTags || !b.slotsSeen || !b.pxSeen {
		t.Fatalf("expected tagged empty-slot/px flags set: %+v", b)
	}
	if len(b.pxLines) != 1 || b.pxLines[0] != "postgres|gid|with|pipes" {
		t.Fatalf("Strings.Cut failed to preserve pipe in GID: %v", b.pxLines)
	}
	// C3: xmin-only output (simulating truncated psql -c last-statement output)
	// must NOT mark zero-row sections (slotsSeen, pxSeen) as seen.
	xminOnly := parseProbeBatch("xmin|activity|10\nxmin|replication|0\n")
	if !xminOnly.xminSeen || xminOnly.slotsSeen || xminOnly.pxSeen || xminOnly.revSeen {
		t.Fatalf("xmin-only output falsely marked zero-row sections seen: %+v", xminOnly)
	}
	untagged := parseProbeBatch("1000|200|290\n")
	if untagged.hasTags || untagged.revSeen || untagged.slotsSeen || untagged.pxSeen {
		t.Fatalf("untagged output falsely marked tagged: %+v", untagged)
	}
}

func TestIniListValue(t *testing.T) {
	ini := "admin_users_extra = wrong\r\n" +
		"stats_users =  stats_ro , admin_user \r\n" +
		"auth_user = pgb_auth\n"

	cases := []struct {
		key  string
		want string
	}{
		{"stats_users", "stats_ro"},
		{"auth_user", "pgb_auth"},
		{"admin_users", ""},
		{"missing", ""},
	}
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			if got := iniListValue(ini, tc.key); got != tc.want {
				t.Fatalf("iniListValue(%q) = %q, want %q", tc.key, got, tc.want)
			}
		})
	}
}

func TestPgbouncerCreds(t *testing.T) {
	ctx := context.Background()
	newProbe := func(run func(context.Context, []string, []string, string) (string, error)) *Probe {
		return &Probe{d: &kdeps.Deps{
			Cfg: kdeps.Config{
				CmdTimeout: time.Second,
				Runtime:    "ctr",
				Run:        run,
			},
		}}
	}

	t.Run("ini_exec_error", func(t *testing.T) {
		p := newProbe(func(context.Context, []string, []string, string) (string, error) {
			return "", errors.New("exec failed")
		})
		if _, _, ok := p.pgbouncerCreds(ctx, "pgb-0", "stats_users"); ok {
			t.Fatal("expected ok=false on ini exec error")
		}
	})

	t.Run("no_matching_key", func(t *testing.T) {
		p := newProbe(func(context.Context, []string, []string, string) (string, error) {
			return "listen_port = 6432\n", nil
		})
		if _, _, ok := p.pgbouncerCreds(ctx, "pgb-0", "stats_users", "admin_users"); ok {
			t.Fatal("expected ok=false when no key matches")
		}
	})

	t.Run("userlist_error_returns_empty_pass", func(t *testing.T) {
		p := newProbe(func(_ context.Context, _, argv []string, _ string) (string, error) {
			cmd := strings.Join(argv, " ")
			if strings.Contains(cmd, "pgbouncer.ini") {
				return "stats_users = pgb_stats\n", nil
			}
			return "", errors.New("no userlist")
		})
		u, pass, ok := p.pgbouncerCreds(ctx, "pgb-0", "stats_users")
		if !ok || u != "pgb_stats" || pass != "" {
			t.Fatalf("got (%q, %q, %v), want (pgb_stats, '', true)", u, pass, ok)
		}
	})

	t.Run("full_match", func(t *testing.T) {
		p := newProbe(func(_ context.Context, _, argv []string, _ string) (string, error) {
			cmd := strings.Join(argv, " ")
			if strings.Contains(cmd, "pgbouncer.ini") {
				return "stats_users = pgb_stats, other\n", nil
			}
			return "\"pgb_stats\" \"secret123\"\n", nil
		})
		u, pass, ok := p.pgbouncerCreds(ctx, "pgb-0", "stats_users")
		if !ok || u != "pgb_stats" || pass != "secret123" {
			t.Fatalf("got (%q, %q, %v), want (pgb_stats, secret123, true)", u, pass, ok)
		}
	})
}

// H15: When PgBouncer (WireAddr) returns a *pgconn.PgError (e.g. query_wait_timeout),
// CheckBackendEnv must bypass WireAddr via PsqlDirectQuery so direct Postgres health
// still reports 1 and self-heal triggers (saturated, authWedge, starved) remain armed.
func TestCheckBackendEnvDirectBypassPgBouncer(t *testing.T) {
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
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
				// AuthOK + ReadyForQuery, then fail every query with PgBouncer PgError.
				writeMsg := func(typ byte, body []byte) {
					var hdr [5]byte
					hdr[0] = typ
					binary.BigEndian.PutUint32(hdr[1:], uint32(len(body)+4))
					_, _ = conn.Write(hdr[:])
					_, _ = conn.Write(body)
				}
				writeMsg('R', []byte{0, 0, 0, 0})
				writeMsg('Z', []byte{'I'})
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
					if n > 0 {
						if _, rerr := io.CopyN(io.Discard, r, int64(n)); rerr != nil {
							return
						}
					}
					if mt == 'X' {
						return
					}
					var eb []byte
					eb = append(eb, 'S')
					eb = append(eb, "ERROR\x00"...)
					eb = append(eb, 'C')
					eb = append(eb, "08P01\x00"...)
					eb = append(eb, 'M')
					eb = append(eb, "query_wait_timeout\x00"...)
					eb = append(eb, 0)
					writeMsg('E', eb)
					writeMsg('Z', []byte{'I'})
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = lis.Close()
		wg.Wait()
	})

	cfg, _, _ := kdepstest.Config(t, kdepstest.ProbeOKRules)
	cfg.WireAddr = lis.Addr().String()
	cfg.UseWire = true
	d := kdepstest.Deps(t, cfg)
	t.Cleanup(d.Close)
	p := New(d)

	res := &Result{Checks: map[string]int64{}}
	p.probeAppChecks(context.Background(), "pg", "pgb", "postgres", "secret", res, func(string) {})
	if res.Checks[CheckBackendEnv] != 1 {
		t.Fatalf("expected CheckBackendEnv=1 via PsqlDirectQuery despite PgBouncer query_wait_timeout on WireAddr, got %d",
			res.Checks[CheckBackendEnv])
	}
}

func writePGField(dst *bytes.Buffer, name string) {
	dst.WriteString(name)
	dst.WriteByte(0)
	var tail [18]byte
	binary.BigEndian.PutUint32(tail[6:10], 25) // text OID
	binary.BigEndian.PutUint16(tail[10:12], 0xffff)
	binary.BigEndian.PutUint32(tail[12:16], 0xffffffff)
	dst.Write(tail[:])
}

func writePGRowDesc(conn net.Conn, cols []string) {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, int16(len(cols)))
	for _, c := range cols {
		writePGField(&body, c)
	}
	var hdr [5]byte
	hdr[0] = 'T'
	binary.BigEndian.PutUint32(hdr[1:], uint32(body.Len()+4))
	_, _ = conn.Write(hdr[:])
	_, _ = conn.Write(body.Bytes())
}

func writePGDataRow(conn net.Conn, vals []string) {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, int16(len(vals)))
	for _, v := range vals {
		_ = binary.Write(&body, binary.BigEndian, int32(len(v)))
		body.WriteString(v)
	}
	var hdr [5]byte
	hdr[0] = 'D'
	binary.BigEndian.PutUint32(hdr[1:], uint32(body.Len()+4))
	_, _ = conn.Write(hdr[:])
	_, _ = conn.Write(body.Bytes())
}

func writePGSimpleMsg(conn net.Conn, typ byte, body []byte) {
	var hdr [5]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(body)+4))
	_, _ = conn.Write(hdr[:])
	_, _ = conn.Write(body)
}

func TestProbeAppChecksWirePoolQuery(t *testing.T) {
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	type queryRec struct {
		db  string
		sql string
	}
	var mu sync.Mutex
	var queries []queryRec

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
				var dbName string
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
					kv := strings.Split(string(pay[4:]), "\x00")
					for i := 0; i+1 < len(kv); i += 2 {
						if kv[i] == "database" {
							dbName = kv[i+1]
						}
					}
					break
				}
				writePGSimpleMsg(conn, 'R', []byte{0, 0, 0, 0})
				writePGSimpleMsg(conn, 'Z', []byte{'I'})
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
					sql := strings.TrimRight(string(pay), "\x00")
					mu.Lock()
					queries = append(queries, queryRec{db: dbName, sql: sql})
					mu.Unlock()
					switch {
					case sql == "select 1" && dbName == "postgres":
						writePGRowDesc(conn, []string{"?column?"})
						writePGDataRow(conn, []string{"1"})
						writePGSimpleMsg(conn, 'C', []byte("SELECT 1\x00"))
					case sql == "SHOW POOLS" && dbName == "pgbouncer":
						writePGRowDesc(conn, []string{
							"database", "user", "cl_active", "cl_waiting",
							"sv_active", "sv_idle", "sv_used", "maxwait", "pool_mode",
						})
						writePGDataRow(conn, []string{
							"postgres", "postgres", "2", "0",
							"1", "3", "0", "0", "transaction",
						})
						writePGSimpleMsg(conn, 'C', []byte("SHOW\x00"))
					default:
						writePGSimpleMsg(conn, 'E', []byte("SERROR\x00C42601\x00Munexpected query\x00\x00"))
					}
					writePGSimpleMsg(conn, 'Z', []byte{'I'})
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = lis.Close()
		wg.Wait()
	})

	cfg, fr, _ := kdepstest.Config(t, kdepstest.ProbeOKRules)
	cfg.WireAddr = lis.Addr().String()
	cfg.UseWire = true
	d := kdepstest.Deps(t, cfg)
	t.Cleanup(d.Close)
	p := New(d)

	res := &Result{Checks: map[string]int64{}}
	p.probeAppChecks(context.Background(), "pg", "pgb", "postgres", "secret", res, func(string) {})
	if res.Checks[CheckE2EAuth] != 1 {
		t.Fatalf("CheckE2EAuth = %d, want 1 via WirePoolQuery", res.Checks[CheckE2EAuth])
	}
	if res.Checks[CheckPools] != 1 {
		t.Fatalf("CheckPools = %d, want 1 via WirePoolQuery", res.Checks[CheckPools])
	}
	mu.Lock()
	gotQueries := append([]queryRec(nil), queries...)
	mu.Unlock()
	if len(gotQueries) < 2 ||
		gotQueries[0] != (queryRec{db: "postgres", sql: "select 1"}) ||
		gotQueries[1] != (queryRec{db: "pgbouncer", sql: "SHOW POOLS"}) {
		t.Fatalf("wire queries = %+v, want leading [postgres/select 1, pgbouncer/SHOW POOLS] without BEGIN/SET LOCAL", gotQueries)
	}
	if joined := fr.Joined(); strings.Contains(joined, "-tAc select 1") || strings.Contains(joined, "SHOW POOLS") {
		t.Fatalf("expected pgwire to avoid pooler exec psql for select 1 and SHOW POOLS, got:\n%s", joined)
	}

	// Fallback: when WireAddr is closed/unreachable, probeAppChecks must fall back to psql ExecEnv.
	d.Close()
	_ = lis.Close()
	wg.Wait()
	cfg2, fr2, _ := kdepstest.Config(t, kdepstest.ProbeOKRules)
	cfg2.WireAddr = lis.Addr().String()
	cfg2.UseWire = true
	d2 := kdepstest.Deps(t, cfg2)
	t.Cleanup(d2.Close)
	p2 := New(d2)
	res2 := &Result{Checks: map[string]int64{}}
	p2.probeAppChecks(context.Background(), "pg", "pgb", "postgres", "secret", res2, func(string) {})
	if res2.Checks[CheckE2EAuth] != 1 || res2.Checks[CheckPools] != 1 {
		t.Fatalf("psql fallback checks=(e2e=%d, pools=%d), want (1, 1)",
			res2.Checks[CheckE2EAuth], res2.Checks[CheckPools])
	}
	if joined := fr2.Joined(); !strings.Contains(joined, "-tAc select 1") || !strings.Contains(joined, "SHOW POOLS") {
		t.Fatalf("expected fallback exec psql calls for -tAc select 1 and SHOW POOLS, got:\n%s", joined)
	}
}

// P2: e2e_auth fallback must NEVER substitute admin_users/stats_users from
// pgbouncer.ini/userlist.txt and mask .env POSTGRES_USER / POSTGRES_PASSWORD drift.
func TestProbeE2EAuthDoesNotMaskEnvDriftWithAdminUsers(t *testing.T) {
	t.Run("cli_drift_not_masked_by_pgbouncer_ini", func(t *testing.T) {
		k, fr, _ := fixture(t, []testutil.ExecRule{
			{Substr: "inspect", Out: "true\ntrue\ntrue\ntrue\n"},
			{Substr: "SHOW POOLS", Out: kdepstest.ShowPoolsOut},
			{Substr: "logs --since", Out: "all quiet"},
			{Substr: kdepstest.ProbeBatchSubstr, Out: kdepstest.ProbeBatchOKOut},
			// pgbouncer.ini + userlist.txt hold a different admin user that WOULD succeed if tried.
			{Substr: "pgbouncer.ini", Out: "admin_users = pgb_admin\n"},
			{Substr: "userlist.txt", Out: "\"pgb_admin\" \"adminpass\"\n"},
			{Substr: "-U pgb_admin", Out: "1\n"},
			// .env user fails e2e auth via pooler (both container-net and loopback :5432).
			{Substr: "-tAc select 1", Err: errors.New("FATAL: password authentication failed for user \"kine_drifted\"")},
			{Substr: "select 1", Out: "1\n"},
		})
		if err := os.WriteFile(k.d.Cfg.EnvFile, []byte("POSTGRES_USER=kine_drifted\nPOSTGRES_PASSWORD=badpw\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := k.Cycle(context.Background())
		if res.Checks[CheckE2EAuth] != 0 {
			t.Fatalf("CheckE2EAuth=%d want 0 — .env credential drift was masked", res.Checks[CheckE2EAuth])
		}
		if strings.Contains(fr.Joined(), "-U pgb_admin") {
			t.Fatalf("e2e_auth unexpectedly substituted admin_users from pgbouncer.ini:\n%s", fr.Joined())
		}
	})

	t.Run("cli_loopback_fallback_keeps_env_user", func(t *testing.T) {
		k, fr, _ := fixture(t, []testutil.ExecRule{
			{Substr: "inspect", Out: "true\ntrue\ntrue\ntrue\n"},
			{Substr: "SHOW POOLS", Out: kdepstest.ShowPoolsOut},
			{Substr: "logs --since", Out: "all quiet"},
			{Substr: kdepstest.ProbeBatchSubstr, Out: kdepstest.ProbeBatchOKOut},
			// Container-net -h kine-pgbouncer fails, in-container loopback 127.0.0.1:5432 with .env user succeeds.
			{Substr: "-h kine-pgbouncer -p 5432 -U postgres", Err: errors.New("could not translate host name")},
			{Substr: "-h 127.0.0.1 -p 5432 -U postgres -d postgres -tAc select 1", Out: "1\n"},
			{Substr: "select 1", Out: "1\n"},
		})
		res := k.Cycle(context.Background())
		if res.Checks[CheckE2EAuth] != 1 {
			t.Fatalf("CheckE2EAuth=%d want 1 via loopback :5432 with .env user, notes=%v\ncmds:\n%s",
				res.Checks[CheckE2EAuth], res.notes, fr.Joined())
		}
	})
}

func TestProbeForwardsPGSSLRootCertFromEnvFile(t *testing.T) {
	k, fr, _ := fixture(t, kdepstest.ProbeOKRules)
	if err := os.WriteFile(k.d.Cfg.EnvFile, []byte(
		"POSTGRES_USER=postgres\nPOSTGRES_PASSWORD=secret\n"+
			"PGBOUNCER_CLIENT_TLS_SSLMODE=verify-ca\n"+
			"PGSSLROOTCERT=/etc/kine/pki/ca.crt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := k.Cycle(context.Background())
	if res.Checks[CheckE2EAuth] != 1 {
		t.Fatalf("e2e_auth failed: %v", res.notes)
	}
	if !strings.Contains(fr.Joined(), "-e PGSSLROOTCERT") {
		t.Fatalf("expected -e PGSSLROOTCERT in pooler psql argv:\n%s", fr.Joined())
	}
	sawRootCert := false
	for _, env := range fr.Envs() {
		for _, kv := range env {
			if kv == "PGSSLROOTCERT=/etc/kine/pki/ca.crt" {
				sawRootCert = true
			}
		}
	}
	if !sawRootCert {
		t.Fatalf("expected PGSSLROOTCERT=/etc/kine/pki/ca.crt in pooler psql env: %v", fr.Envs())
	}
}
