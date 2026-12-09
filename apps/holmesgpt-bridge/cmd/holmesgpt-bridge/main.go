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
	"log/slog"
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

func resolveAllowedRunbookPath(candidate, defPath string) (string, error) {
	candReal, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("runbook path %q: %w", candidate, err)
	}
	candAbs, err := filepath.Abs(candReal)
	if err != nil {
		return "", fmt.Errorf("runbook path %q: %w", candidate, err)
	}
	if defReal, derr := filepath.EvalSymlinks(defPath); derr == nil {
		if defAbs, aerr := filepath.Abs(defReal); aerr == nil && candAbs == defAbs {
			return candAbs, nil
		}
	}
	baseDir := filepath.Dir(defPath)
	baseReal, err := filepath.EvalSymlinks(baseDir)
	if err != nil {
		return "", fmt.Errorf("runbook allowlist directory %q unavailable: %w", baseDir, err)
	}
	baseAbs, err := filepath.Abs(baseReal)
	if err != nil {
		return "", fmt.Errorf("runbook allowlist directory %q: %w", baseDir, err)
	}
	rel, err := filepath.Rel(baseAbs, candAbs)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("runbook path %q is outside allowlisted directory %q", candidate, baseDir)
	}
	return candAbs, nil
}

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
		allowedPath, err := resolveAllowedRunbookPath(*rbPath, defPath)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "search-runbook alert: %v\n", err)
			return 1
		}
		out, err := runbook.LookupAlert(allowedPath, rest[1])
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
		// Support known sfs flags both before and after query positional args,
		// while preserving leading-dash query tokens (e.g. "kubectl -n kube-system").
		var positional []string
		var flagArgs []string
		for i := 1; i < len(rest); i++ {
			tok := rest[i]
			if tok == "--" {
				positional = append(positional, rest[i+1:]...)
				break
			}
			switch {
			case tok == "--max-sections" || tok == "-max-sections":
				flagArgs = append(flagArgs, tok)
				if i+1 < len(rest) {
					i++
					flagArgs = append(flagArgs, rest[i])
				}
			case strings.HasPrefix(tok, "--max-sections=") || strings.HasPrefix(tok, "-max-sections="):
				flagArgs = append(flagArgs, tok)
			case (tok == "-h" || tok == "--help" || tok == "-help") && len(positional) == 0:
				flagArgs = append(flagArgs, tok)
			default:
				positional = append(positional, tok)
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
		allowedPath, err := resolveAllowedRunbookPath(*rbPath, defPath)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "search-runbook search: %v\n", err)
			return 1
		}
		out, err := runbook.SearchRunbook(allowedPath, strings.Join(positional, " "), *maxSec)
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
	aliases := []string{"search_runbook", "search-runbook"}
	if err := fsx.InstallMultiCall(dir, "holmesgpt-bridge", aliases, 0o755); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "installed %s\n", filepath.Join(dir, "holmesgpt-bridge"))
	for _, alias := range aliases {
		_, _ = fmt.Fprintf(stdout, "installed %s -> %s\n", filepath.Join(dir, alias), "holmesgpt-bridge")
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
	code, serve := runCLI(os.Args, os.Stdout, os.Stderr)
	if !serve {
		os.Exit(code)
	}

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	log := logx.For("holmesgpt-bridge")

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg := bridge.ConfigFromEnv()
	if err := bridge.Run(ctx, cfg); err != nil {
		log.Error("holmesgpt-bridge exited with error", "error", err)
		fmt.Fprintf(os.Stderr, "holmesgpt-bridge: %v\n", err)
		os.Exit(1)
	}
}
