// oomloop_wave1_test.go — Wave 1 P1 #14 unit tests: bypass procCycleCache,
// verify live identity, and preserve FileOOMShielded when unshield write fails.
package oom_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/oom"
)

func TestOOMLoopBypassesStaleProcCycleCache(t *testing.T) {
	e := fixture(t)
	e.MkProc(t, 2001, "kube-apiserver", []string{"kube-apiserver"}, 5000)
	e.MkProc(t, 2002, "kine", []string{"kine"}, 5000)
	writeEvents(t, e, 0)
	e.H.Cycle(context.Background())

	// Populate procCycleCache BEFORE kine respawns under a new PID.
	e.H.BeginProcCycle()
	defer e.H.EndProcCycle()
	if got := e.H.FindProcByCommInCgroup("kine", cdeps.K0sControllerCgroupSubstr); got != 2002 {
		t.Fatalf("precondition cached kine pid=%d want 2002", got)
	}

	// Simulate storelocal.NewPool killing kine 2002 and supervisor respawning PID 3009
	// while PID 2002 is recycled by an unrelated process outside k0scontroller.
	if err := os.RemoveAll(filepath.Join(e.Proc, "2002")); err != nil {
		t.Fatal(err)
	}
	e.MkProc(t, 2002, "unrelated", []string{"unrelated"}, 10)
	_ = os.WriteFile(filepath.Join(e.Proc, "2002", "cgroup"), []byte("0::/user.slice/user-1000.slice\n"), 0o644)
	e.MkProc(t, 3009, "kine", []string{"kine"}, 5)

	writeEvents(t, e, 3)
	cdepstest.Check[*oom.LoopCheck](e.H, cdeps.CheckOOMLoop).Run(context.Background())

	// Recycled PID 2002 MUST NOT have oom_score_adj written; live PID 3009 MUST get +500.
	if _, err := os.Stat(filepath.Join(e.Proc, "2002", "oom_score_adj")); err == nil {
		t.Fatal("stale procCycleCache wrote oom_score_adj to recycled PID 2002")
	}
	if v := readAdj(t, e, 3009); v != "500" {
		t.Fatalf("live kine pid 3009 adj=%q want 500", v)
	}
}

func TestOOMUnshieldKeepsLatchFileUntilWriteSucceeds(t *testing.T) {
	e := fixture(t)
	e.MkProc(t, 2001, "kube-apiserver", []string{"kube-apiserver"}, 5000)
	e.MkProc(t, 2002, "kine", []string{"kine"}, 5000)
	writeEvents(t, e, 0)
	e.H.Cycle(context.Background())
	writeEvents(t, e, 3)
	e.H.Cycle(context.Background())
	if v := readAdj(t, e, 2001); v != "-800" {
		t.Fatalf("precondition apiserver adj=%q want -800", v)
	}

	// Simulate transient write error on kube-apiserver oom_score_adj by making it a directory.
	adjPath := filepath.Join(e.Proc, "2001", "oom_score_adj")
	if err := os.Remove(adjPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(adjPath, 0o755); err != nil {
		t.Fatal(err)
	}

	// Loop clears -> unshield fails -> FileOOMShielded MUST remain on disk!
	e.Now = e.Now.Add(2 * time.Hour)
	writeEvents(t, e, 3)
	e.H.Cycle(context.Background())
	latchPath := filepath.Join(e.State, cdeps.FileOOMShielded)
	if _, err := os.Stat(latchPath); err != nil {
		t.Fatalf("FileOOMShielded deleted despite failed unshield write: %v", err)
	}

	// Restore writable file -> next cycle retries unshield, sets adj=0, and removes latch.
	if err := os.Remove(adjPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(adjPath, []byte("-800"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.H.Cycle(context.Background())
	if v := readAdj(t, e, 2001); v != "0" {
		t.Fatalf("apiserver not unshielded on retry: adj=%q", v)
	}
	if _, err := os.Stat(latchPath); !os.IsNotExist(err) {
		t.Fatalf("FileOOMShielded not cleared after successful unshield: err=%v", err)
	}
}
