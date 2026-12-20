package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/fencing"
)

func TestCLIDispatchAndInstall(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"fence-agents", "--version"}, nil, &out, &errBuf); code != fencing.ExitOK {
		t.Fatalf("--version exit=%d", code)
	}
	out.Reset()
	if code := runCLI([]string{"fence_contabo", "-o", "metadata"}, nil, &out, &errBuf); code != fencing.ExitOK ||
		!strings.Contains(out.String(), `name="fence_contabo"`) {
		t.Fatalf("argv0 fence_contabo metadata failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	if code := runCLI([]string{"fence-agents", "fence_datahub", "-o", "metadata"}, nil, &out, &errBuf); code != fencing.ExitOK ||
		!strings.Contains(out.String(), `name="fence_datahub"`) {
		t.Fatalf("subcommand fence_datahub metadata failed: code=%d out=%s", code, out.String())
	}
	out.Reset()
	if code := runCLI([]string{"fence-agents", "fence_virtualizor", "-o", "metadata"}, nil, &out, &errBuf); code != fencing.ExitOK ||
		!strings.Contains(out.String(), `name="fence_virtualizor"`) {
		t.Fatalf("subcommand fence_virtualizor metadata failed: code=%d out=%s", code, out.String())
	}
	out.Reset()
	if code := runCLI([]string{"fence-agents", "fence_redfish", "-o", "metadata"}, nil, &out, &errBuf); code != fencing.ExitOK ||
		!strings.Contains(out.String(), `name="fence_redfish"`) ||
		!strings.Contains(out.String(), `default="false"`) {
		t.Fatalf("subcommand fence_redfish metadata failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	if code := runCLI([]string{"fence_redfish", "-o", "metadata"}, nil, &out, &errBuf); code != fencing.ExitOK ||
		!strings.Contains(out.String(), `name="fence_redfish"`) {
		t.Fatalf("argv0 fence_redfish metadata failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	dir := t.TempDir()
	out.Reset()
	if code := runCLI([]string{"fence-agents", "install", "--dir=" + dir}, nil, &out, &errBuf); code != fencing.ExitOK {
		t.Fatalf("install failed: code=%d err=%s", code, errBuf.String())
	}
	primaryInfo, err := os.Lstat(filepath.Join(dir, "fence-agents"))
	if err != nil || !primaryInfo.Mode().IsRegular() || primaryInfo.Size() == 0 {
		t.Fatalf("missing primary binary fence-agents: info=%v err=%v", primaryInfo, err)
	}
	for _, bin := range []string{"fence_contabo", "fence_datahub", "fence_virtualizor", "fence_redfish"} {
		p := filepath.Join(dir, bin)
		linfo, err := os.Lstat(p)
		if err != nil || linfo.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("expected symlink %s, got info=%v err=%v", bin, linfo, err)
		}
		target, err := os.Readlink(p)
		if err != nil || target != "fence-agents" {
			t.Fatalf("expected relative symlink %s -> fence-agents, got %q (%v)", bin, target, err)
		}
		info, err := os.Stat(p)
		if err != nil || info.Size() == 0 {
			t.Fatalf("missing installed binary %s: %v", bin, err)
		}
	}
}
