package concourseinit

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/concourse"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/ops/opsx"
)

// TestCmd: -h is a clean exit, a bad flag is a usage error, and a
// runtime failure (missing --runc-source binary) is opsx.ExitRuntime.
func TestCmd(t *testing.T) {
	ctx := context.Background()
	if code := Cmd(ctx, []string{"-h"}); code != opsx.ExitOK {
		t.Fatalf("-h exit=%d want %d", code, opsx.ExitOK)
	}
	if code := Cmd(ctx, []string{"--bogus"}); code != opsx.ExitUsage {
		t.Fatalf("bad flag exit=%d want %d", code, opsx.ExitUsage)
	}
	work := t.TempDir()
	code := Cmd(ctx, []string{
		"--work-dir", work,
		"--runc-dir", t.TempDir(),
		"--runc-source", filepath.Join(work, "no-such-runc"),
	})
	if code != opsx.ExitRuntime {
		t.Fatalf("missing runc source exit=%d want %d", code, opsx.ExitRuntime)
	}
}

// TestRunRuncWrapper: with the real DefaultRuncReal absent, exec
// fails with ENOENT and the wrapper returns exit 1 — the only
// observable non-exec return.
func TestRunRuncWrapper(t *testing.T) {
	if _, err := os.Stat(concourse.DefaultRuncReal); err == nil {
		t.Skipf("%s exists on this host — exec would replace the image",
			concourse.DefaultRuncReal)
	}
	argv := []string{"runc", "create", "--bundle", "/no/such/bundle"}
	if code := RunRuncWrapper(argv, nil); code != 1 {
		t.Fatalf("RunRuncWrapper=%d want 1 (exec ENOENT)", code)
	}
}
