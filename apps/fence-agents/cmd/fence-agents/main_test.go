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

	dir := t.TempDir()
	out.Reset()
	if code := runCLI([]string{"fence-agents", "install", "--dir=" + dir}, nil, &out, &errBuf); code != fencing.ExitOK {
		t.Fatalf("install failed: code=%d err=%s", code, errBuf.String())
	}
	for _, bin := range []string{"fence_contabo", "fence_datahub", "fence_virtualizor"} {
		info, err := os.Stat(filepath.Join(dir, bin))
		if err != nil || info.Size() == 0 {
			t.Fatalf("missing installed binary %s: %v", bin, err)
		}
	}
}
