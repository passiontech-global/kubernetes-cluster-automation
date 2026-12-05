// main.go — entrypoint for holmesgpt-bridge: HTTP webhook->HolmesGPT->Telegram
// bridge (default), `search-runbook` bounded runbook lookup/search CLI, and
// `install --dir=DIR` initContainer materializer.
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

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/holmesgpt-bridge/internal/bridge"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/holmesgpt-bridge/internal/runbook"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
)

var version = "dev"

func runSearchCLI(args []string, stdout, stderr io.Writer) int {
	defPath := envx.String("HOLMES_RUNBOOK_PATH", "/etc/holmes/runbook/runbook.md")
	fs := flag.NewFlagSet("search-runbook", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rbPath := fs.String("runbook", defPath, "path to runbook markdown")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	rest := fs.Args()
	if len(rest) < 2 {
		_, _ = fmt.Fprintln(stderr, "usage: search-runbook [--runbook=PATH] <alert <name> | search <query> [--max-sections=N]>")
		return 2
	}
	switch rest[0] {
	case "alert":
		out, err := runbook.LookupAlert(*rbPath, rest[1])
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "search-runbook alert: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, out)
		return 0
	case "search":
		sfs := flag.NewFlagSet("search", flag.ContinueOnError)
		sfs.SetOutput(stderr)
		maxSec := sfs.Int("max-sections", 3, "maximum sections to return (1..5)")
		// Support flags both before and after query positional arg.
		var positional []string
		var flagArgs []string
		for i := 1; i < len(rest); i++ {
			if rest[i] == "--" {
				positional = append(positional, rest[i+1:]...)
				break
			}
			if len(rest[i]) > 0 && rest[i][0] == '-' {
				flagArgs = append(flagArgs, rest[i])
				if (rest[i] == "--max-sections" || rest[i] == "-max-sections") && i+1 < len(rest) {
					i++
					flagArgs = append(flagArgs, rest[i])
				}
			} else {
				positional = append(positional, rest[i])
			}
		}
		if err := sfs.Parse(flagArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if len(positional) == 0 {
			_, _ = fmt.Fprintln(stderr, "search-runbook search: query required")
			return 2
		}
		out, err := runbook.SearchRunbook(*rbPath, strings.Join(positional, " "), *maxSec)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "search-runbook search: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, out)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "search-runbook: unknown subcommand %q\n", rest[0])
		return 2
	}
}

func installBinary(dir string, stdout io.Writer) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, name := range []string{"holmesgpt-bridge", "search_runbook", "search-runbook"} {
		dst := filepath.Join(dir, name)
		if err := fsx.WriteFile(dst, raw, fsx.Opts{
			Mode: 0o755,
			Stage: func(d string) (*os.File, error) {
				return os.CreateTemp(d, "."+name+"-*.tmp")
			},
		}); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "installed %s\n", dst)
	}
	return nil
}

func runCLI(argv []string, stdout, stderr io.Writer) (int, bool) {
	if len(argv) == 0 {
		return 0, true
	}
	base := filepath.Base(argv[0])
	if base == "search_runbook" || base == "search-runbook" {
		return runSearchCLI(argv[1:], stdout, stderr), false
	}

	if len(argv) >= 2 {
		switch argv[1] {
		case "--version", "-V", "version":
			_, _ = fmt.Fprintln(stdout, version)
			return 0, false
		case "search-runbook", "search_runbook":
			return runSearchCLI(argv[2:], stdout, stderr), false
		case "install":
			fs := flag.NewFlagSet("install", flag.ContinueOnError)
			fs.SetOutput(stderr)
			dir := fs.String("dir", "/tools", "target directory")
			if err := fs.Parse(argv[2:]); err != nil {
				if errors.Is(err, flag.ErrHelp) {
					return 0, false
				}
				return 2, false
			}
			if err := installBinary(*dir, stdout); err != nil {
				_, _ = fmt.Fprintf(stderr, "holmesgpt-bridge install: %v\n", err)
				return 1, false
			}
			return 0, false
		}
	}
	return 0, true
}

func main() {
	_ = logx.For("holmesgpt-bridge")

	code, serve := runCLI(os.Args, os.Stdout, os.Stderr)
	if !serve {
		os.Exit(code)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg := bridge.ConfigFromEnv()
	if err := bridge.Run(ctx, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "holmesgpt-bridge: %v\n", err)
		os.Exit(1)
	}
}
