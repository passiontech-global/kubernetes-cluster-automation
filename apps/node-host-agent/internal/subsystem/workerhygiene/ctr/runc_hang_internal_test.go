// runc_hang_internal_test.go — package-internal coverage for the
// cmdline qualification parser: the containerd-shim's real argv
// (`runc --root <dir> --log <file> --log-format json <subcmd>`) must
// resolve to the lifecycle subcommand, not to the flag VALUE. The
// exec/run exclusion, the bracket-comm shortcut and the missing-value
// edge cases stay pinned here too.
package ctr

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestRuncCmdlineQualifiesGlobalFlags(t *testing.T) {
	const (
		root  = "/run/k0s/containerd/runc/k8s.io"
		logFn = "/run/k0s/containerd/runc/k8s.io/abc123/log.json"
	)
	tests := []struct {
		name    string
		comm    string
		cmdline string
		want    bool
	}{
		{
			name: "containerd-shim create with space-separated global flags",
			comm: "runc",
			cmdline: "runc\x00--root\x00" + root + "\x00--log\x00" + logFn +
				"\x00--log-format\x00json\x00create\x00abc123\x00",
			want: true,
		},
		{
			name: "containerd-shim exec is still excluded",
			comm: "runc",
			cmdline: "runc\x00--root\x00" + root + "\x00--log\x00" + logFn +
				"\x00--log-format\x00json\x00exec\x00-t\x00abc123\x00sh\x00",
			want: false,
		},
		{
			name:    "containerd-shim run is still excluded",
			comm:    "runc",
			cmdline: "runc\x00--root\x00" + root + "\x00run\x00abc123\x00",
			want:    false,
		},
		{
			name:    "inline equals flags do not consume the next token",
			comm:    "runc",
			cmdline: "runc\x00--root=" + root + "\x00--log-format=json\x00start\x00abc123\x00",
			want:    true,
		},
		{
			name:    "short -r/-l flags consume their values",
			comm:    "runc",
			cmdline: "runc\x00-r\x00/var/run/runc\x00-l\x00/var/log/runc.log\x00kill\x00abc123\x00SIGKILL\x00",
			want:    true,
		},
		{
			name:    "--criu consumes its value",
			comm:    "runc",
			cmdline: "runc\x00--criu\x00/usr/sbin/criu\x00delete\x00abc123\x00",
			want:    true,
		},
		{
			name:    "missing value at end of cmdline",
			comm:    "runc",
			cmdline: "runc\x00--root\x00" + root + "\x00--log\x00",
			want:    false,
		},
		{
			name:    "bare --root with no subcommand",
			comm:    "runc",
			cmdline: "runc\x00--root\x00",
			want:    false,
		},
		{
			name:    "plain lifecycle subcommand",
			comm:    "runc",
			cmdline: "runc\x00create\x00abc123\x00",
			want:    true,
		},
		{
			name:    "unknown subcommand is not a lifecycle command",
			comm:    "runc",
			cmdline: "runc\x00--root\x00" + root + "\x00version\x00",
			want:    false,
		},
		{
			name:    "crun lifecycle with global flags",
			comm:    "crun",
			cmdline: "crun\x00--root\x00/run/crun\x00start\x00abc123\x00",
			want:    true,
		},
		{
			name:    "crun lifecycle with --cgroup-manager",
			comm:    "crun",
			cmdline: "crun\x00--root\x00/run/crun\x00--cgroup-manager\x00systemd\x00delete\x00abc123\x00",
			want:    true,
		},
		{
			name:    "crun lifecycle with -f config",
			comm:    "crun",
			cmdline: "crun\x00-f\x00/etc/crun.json\x00create\x00abc123\x00",
			want:    true,
		},
		{
			name:    "crun exec with --config is not lifecycle",
			comm:    "crun",
			cmdline: "crun\x00--config\x00/etc/crun.json\x00exec\x00abc123\x00sh\x00",
			want:    false,
		},
		{
			name:    "crun run with --cgroup-manager is not lifecycle",
			comm:    "crun",
			cmdline: "crun\x00--cgroup-manager\x00systemd\x00run\x00abc123\x00",
			want:    false,
		},
		{
			name:    "bracket comm shortcut wins over an exec argv",
			comm:    "runc:[2:INIT]",
			cmdline: "runc\x00exec\x00abc123\x00sh\x00",
			want:    true,
		},
		{
			name:    "empty cmdline fails closed",
			comm:    "runc",
			cmdline: "",
			want:    false,
		},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := wdepstest.New(t)
			d := ctrDeps(t, f)
			pid := 9000 + i
			wdepstest.WriteFile(t,
				filepath.Join(f.ProcDir, fmt.Sprint(pid), "cmdline"), tc.cmdline)
			if got := runcCmdlineQualifies(d, pid, tc.comm); got != tc.want {
				t.Fatalf("runcCmdlineQualifies(%q) = %v, want %v",
					tc.cmdline, got, tc.want)
			}
		})
	}
}

func TestR15RuncCmdlineQualifiesStat0000AndFIFO(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	f := wdepstest.New(t)
	d := ctrDeps(t, f)

	// Case 1: stat 0o000 + FIFO cmdline -> (false, true) without opening FIFO.
	pdir := filepath.Join(f.ProcDir, "9360")
	statPath := filepath.Join(pdir, "stat")
	wdepstest.WriteFile(t, statPath,
		"9360 (runc) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
	cmdFIFO := filepath.Join(pdir, "cmdline")
	if err := unix.Mkfifo(cmdFIFO, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if fp, err := os.OpenFile(cmdFIFO, os.O_RDWR, 0); err == nil {
			_ = fp.Close()
		}
	})
	if err := os.Chmod(statPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(statPath, 0o644) })

	type res struct {
		q   bool
		inc bool
	}
	ch := make(chan res, 1)
	go func() {
		q, inc := runcCmdlineQualifiesChecked(d, 9360, "runc")
		ch <- res{q: q, inc: inc}
	}()
	select {
	case r := <-ch:
		if r.q || !r.inc {
			t.Fatalf("runcCmdlineQualifiesChecked=(%v,%v) want (false,true)", r.q, r.inc)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("runcCmdlineQualifiesChecked blocked opening FIFO cmdline on 0o000 stat")
	}

	// Case 2: X-state stat + FIFO cmdline -> (false, false) without opening FIFO.
	if err := os.Chmod(statPath, 0o644); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, statPath,
		"9360 (runc) X 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
	go func() {
		q, inc := runcCmdlineQualifiesChecked(d, 9360, "runc")
		ch <- res{q: q, inc: inc}
	}()
	select {
	case r := <-ch:
		if r.q || r.inc {
			t.Fatalf("X-state runcCmdlineQualifiesChecked=(%v,%v) want (false,false)", r.q, r.inc)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("X-state runcCmdlineQualifiesChecked blocked opening FIFO cmdline")
	}
}

func TestRuncCmdlineENOENTFailsClosed(t *testing.T) {
	f := wdepstest.New(t)
	d := ctrDeps(t, f)
	wdepstest.WriteFile(t,
		filepath.Join(f.ProcDir, "9361", "stat"),
		"9361 (runc) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
	q, inc := runcCmdlineQualifiesChecked(d, 9361, "runc")
	if q || inc {
		t.Fatalf("ENOENT cmdline returned (%v,%v), want (false,false)", q, inc)
	}
}
