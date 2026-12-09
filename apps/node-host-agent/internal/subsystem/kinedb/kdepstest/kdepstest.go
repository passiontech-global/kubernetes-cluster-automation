// Package kdepstest holds the shared kinedb test fixture — the
// tempdir layout, fake exec runner and frozen clock that used to be
// the flat package's private fixture(). It is a NON-test package on
// purpose: the domain packages' internal test files (package
// probe|compact|maint beside the loop) import it, as does the root
// package's own suite.
//
// It deliberately does NOT import kinedb — the parent's own test
// package imports THIS package, so importing back would cycle.
// Config builds a kinedb-ready kdeps.Config (the same fields the
// old fixture injected); Deps wraps it into a *kdeps.Deps the
// domain workers construct directly (probe.New(d) etc.); the root
// suite instead passes the Config to kinedb.New.
package kdepstest

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// TestNow is the frozen-clock instant the fixture binds — the
// epoch the pre-split tests asserted last-run/last-compact
// timestamps against.
const TestNow = 1700000000

// RunWithStdin adapts a *testutil.FakeExec to kdeps.Config.Run so
// FakeExec substring rules and fr.Joined() see SQL sent via stdin.
// Advisory-lock hold sessions (`pg_sleep(86400)`) with no explicit error
// or busy-marker reply stay alive until ctx is cancelled so holdAdvisoryLock's
// H-12 dead-holder check never races the fake runner.
func RunWithStdin(fr *testutil.FakeExec) func(context.Context, []string, []string, string) (string, error) {
	return func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		if stdin != "" {
			argv = append(slices.Clone(argv), stdin)
		}
		out, err := fr.RunStdin(ctx, env, argv, stdin)
		if err == nil && out == "" && strings.Contains(stdin, "pg_sleep(86400)") {
			<-ctx.Done()
			return "", ctx.Err()
		}
		return out, err
	}
}

// Config builds a kinedb-ready kdeps.Config over a fresh tempdir:
// a stack .env with postgres/secret creds, per-dir textfile/guard
// paths, podman runtime, the frozen clock and the fake-exec +
// wire-ok seams. rules answer commands in order (testutil.ExecRule
// substring matching). Returns the config, the FakeExec (for
// On/FailOn/Joined assertions) and the tempdir root.
func Config(t *testing.T, rules []testutil.ExecRule) (kdeps.Config, *testutil.FakeExec, string) {
	t.Helper()
	dir := t.TempDir()
	envFile := filepath.Join(dir, ".env")
	if err := os.WriteFile(envFile,
		[]byte("POSTGRES_USER=postgres\nPOSTGRES_PASSWORD=secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fr := testutil.NewFakeExec(rules...)
	return kdeps.Config{
		EnvFile:         envFile,
		TextfileDir:     filepath.Join(dir, "textfile"),
		GuardStateDir:   filepath.Join(dir, "guard"),
		Runtime:         "podman",
		SeqWidenEnabled: true,
		Clock:           timex.NewCell(func() time.Time { return time.Unix(TestNow, 0) }),
		Run:             RunWithStdin(fr),
		// The combined seam shares the fake: rules match argv either
		// way, and stderr-folding only differs on the real exec.
		RunCombined: fr.RunStdin,
		WireFn:      func(context.Context, string) bool { return true },
	}, fr, dir
}

// Deps wraps Config + kdeps.NewDeps — the *kdeps.Deps a domain
// worker's New consumes (metrics unregistered, the bare-construction
// contract).
func Deps(t *testing.T, cfg kdeps.Config) *kdeps.Deps {
	t.Helper()
	d, err := kdeps.NewDeps(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// ReadText reads <dir>/textfile/<name> — the textfile emission
// every domain test asserts against.
func ReadText(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "textfile", name))
	if err != nil {
		t.Fatalf("read textfile %s: %v", name, err)
	}
	return string(data)
}

// ShowPoolsOut is the full-success SHOW POOLS reply shared by the
// probe-OK rule set.
const ShowPoolsOut = `database|user|cl_active|cl_waiting|sv_active|sv_idle|sv_used|sv_tested|sv_login|maxwait|maxwait_us|pool_mode
postgres|postgres|4|0|3|7|0|0|0|0|0|transaction
pgbouncer|pgbouncer|1|0|0|0|0|0|0|0|0|transaction
`

// ProbeBatchSubstr uniquely matches the batched read-only probe query
// (longer than "MAX(id)" in ProbeOKRules, shorter than all per-section
// error/override substrings in hygiene_test.go).
const ProbeBatchSubstr = "'idtype'"

// ProbeBatchOKOut is the healthy tagged reply for ProbeBatchSubstr.
const ProbeBatchOKOut = "rev|1000|200|290\n" +
	"idle|0\n" +
	"dead|0|290\n" +
	"xid|100000\n" +
	"wal|0\n" +
	"arch|0\n" +
	"mxid|100000\n" +
	"invidx|0\n" +
	"seq|0|0\n" +
	"idtype|20\n" +
	"seqcliff|1000|9223372036854775807|bigint\n" +
	"xmin|activity|10\n" +
	"xmin|replication|0\n" +
	"xact|1000|10\n" +
	"tupins|500\n"

// ProbeOKRules is the full-success command set. The revision query
// answers head|compact_rev|live_tup — no COUNT(*) (the row count is
// the guard's job; a per-2min seq-scan bloats what it measures).
var ProbeOKRules = []testutil.ExecRule{
	{Substr: "inspect", Out: "true\ntrue\ntrue\ntrue\n"},
	{Substr: "SHOW POOLS", Out: ShowPoolsOut},
	{Substr: "logs --since", Out: "all quiet"},
	{Substr: "MAX(id)", Out: "1000|200|290|1\n"},
	{Substr: "churn_head", Out: "1000\n"},
	{Substr: ProbeBatchSubstr, Out: ProbeBatchOKOut},
	{Substr: "select 1", Out: "1\n"},
}
