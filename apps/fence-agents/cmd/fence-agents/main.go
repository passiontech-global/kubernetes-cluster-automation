// main.go — multi-call entrypoint for fence_contabo, fence_datahub,
// fence_virtualizor, and fence_redfish, plus `install --dir=DIR` to materialize
// all four executables into an initContainer shared emptyDir.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/fencing"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/providers"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

var version = "dev"

func agentByName(name string) (fencing.AgentSpec, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "fence_contabo", "contabo":
		return providers.ContaboSpec(), true
	case "fence_datahub", "datahub":
		return providers.DatahubSpec(), true
	case "fence_virtualizor", "virtualizor":
		return providers.VirtualizorSpec(), true
	case "fence_redfish", "redfish":
		return providers.RedfishSpec(), true
	default:
		return fencing.AgentSpec{}, false
	}
}

func installBinaries(dir string, stdout io.Writer) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("--dir is required")
	}
	aliases := []string{"fence_contabo", "fence_datahub", "fence_virtualizor", "fence_redfish"}
	if err := fsx.InstallMultiCall(dir, "fence-agents", aliases, 0o755); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "installed %s\n", filepath.Join(dir, "fence-agents"))
	for _, name := range aliases {
		_, _ = fmt.Fprintf(stdout, "installed %s\n", filepath.Join(dir, name))
	}
	return nil
}

func runCLI(argv []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		return fencing.ExitError
	}
	base := filepath.Base(argv[0])
	if spec, ok := agentByName(base); ok {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		return fencing.Run(ctx, spec, argv[1:], version, stdin, stdout, stderr)
	}

	if len(argv) >= 2 {
		switch argv[1] {
		case "--version", "-V", "version":
			_, _ = fmt.Fprintln(stdout, version)
			return fencing.ExitOK
		case "-h", "--help", "help":
			_, _ = fmt.Fprint(stdout, usageText())
			return fencing.ExitOK
		case "install":
			fs := flag.NewFlagSet("install", flag.ContinueOnError)
			fs.SetOutput(stderr)
			dir := fs.String("dir", envx.String("FENCE_AGENTS_INSTALL_DIR", "/fence-bin"), "target directory for fence_* binaries")
			if err := fs.Parse(argv[2:]); err != nil {
				if errors.Is(err, flag.ErrHelp) {
					return fencing.ExitOK
				}
				return fencing.ExitError
			}
			if err := installBinaries(*dir, stdout); err != nil {
				_, _ = fmt.Fprintf(stderr, "fence-agents install: %v\n", err)
				return fencing.ExitError
			}
			return fencing.ExitOK
		default:
			if spec, ok := agentByName(argv[1]); ok {
				ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
				defer stop()
				return fencing.Run(ctx, spec, argv[2:], version, stdin, stdout, stderr)
			}
		}
	}
	_, _ = fmt.Fprint(stderr, usageText())
	return fencing.ExitError
}

func usageText() string {
	return `usage:
  fence-agents <fence_contabo|fence_datahub|fence_virtualizor|fence_redfish> [agent flags]
  fence-agents install [--dir=/fence-bin]
  fence-agents --version
`
}

func main() {
	os.Exit(runCLI(os.Args, os.Stdin, os.Stdout, os.Stderr))
}
