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
	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"fence_contabo", "-o", "metadata"}, `name="fence_contabo"`},
		{[]string{"fence_datahub", "-o", "metadata"}, `name="fence_datahub"`},
		{[]string{"fence_virtualizor", "-o", "metadata"}, `name="fence_virtualizor"`},
		{[]string{"fence_redfish", "-o", "metadata"}, `name="fence_redfish"`},
		{[]string{"fence-agents", "fence_contabo", "-o", "metadata"}, `name="fence_contabo"`},
		{[]string{"fence-agents", "fence_datahub", "-o", "metadata"}, `name="fence_datahub"`},
		{[]string{"fence-agents", "fence_virtualizor", "-o", "metadata"}, `name="fence_virtualizor"`},
		{[]string{"fence-agents", "fence_redfish", "-o", "metadata"}, `name="fence_redfish"`},
		{[]string{"fence-agents", "contabo", "-o", "metadata"}, `name="fence_contabo"`},
		{[]string{"fence-agents", "datahub", "-o", "metadata"}, `name="fence_datahub"`},
		{[]string{"fence-agents", "virtualizor", "-o", "metadata"}, `name="fence_virtualizor"`},
		{[]string{"fence-agents", "redfish", "-o", "metadata"}, `name="fence_redfish"`},
	} {
		out.Reset()
		errBuf.Reset()
		if code := runCLI(tc.argv, nil, &out, &errBuf); code != fencing.ExitOK || !strings.Contains(out.String(), tc.want) {
			t.Fatalf("%v metadata failed: code=%d out=%s err=%s", tc.argv, code, out.String(), errBuf.String())
		}
		if tc.want == `name="fence_redfish"` && !strings.Contains(out.String(), `default="false"`) {
			t.Fatalf("%v metadata missing insecure default=\"false\": out=%s", tc.argv, out.String())
		}
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"fence-agents", "nonexistent"}, nil, &out, &errBuf); code != fencing.ExitError {
		t.Fatalf("expected ExitError for unknown agent, got %d", code)
	}

	for _, envDir := range []bool{false, true} {
		dir := t.TempDir()
		out.Reset()
		errBuf.Reset()
		args := []string{"fence-agents", "install", "--dir=" + dir}
		if envDir {
			t.Setenv("FENCE_AGENTS_INSTALL_DIR", dir)
			args = []string{"fence-agents", "install"}
		}
		if code := runCLI(args, nil, &out, &errBuf); code != fencing.ExitOK {
			t.Fatalf("install (envDir=%v) failed: code=%d err=%s", envDir, code, errBuf.String())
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
}
