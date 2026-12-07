// cidetect resolves CI-affected targets (ko builds, docker matrix,
// govulncheck modules) from changed paths on stdin using the workspace
// module graph and `GOWORK=off go list -deps ./cmd/...`.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/releaseglob"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cidetect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "repository root path")
	mode := fs.String("mode", "", "output mode: ko, govulncheck, docker, or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	switch *mode {
	case "ko", "govulncheck", "docker", "json":
	default:
		_, _ = fmt.Fprintf(stderr, "cidetect: invalid -mode %q (want ko, govulncheck, docker, or json)\n", *mode)
		return 2
	}

	changed, err := releaseglob.ReadChangedLines(stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "cidetect: %v\n", err)
		return 1
	}

	graph, err := releaseglob.LoadWorkspaceGraph(ctx, *root)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "cidetect: %v\n", err)
		return 1
	}

	res := releaseglob.ResolveAffected(changed, graph)
	switch *mode {
	case "ko":
		if len(res.KoApps) > 0 {
			if _, err := fmt.Fprintln(stdout, strings.Join(res.KoApps, "\n")); err != nil {
				_, _ = fmt.Fprintf(stderr, "cidetect: write output: %v\n", err)
				return 1
			}
		}
	case "govulncheck":
		if len(res.GovulncheckModules) > 0 {
			if _, err := fmt.Fprintln(stdout, strings.Join(res.GovulncheckModules, "\n")); err != nil {
				_, _ = fmt.Fprintf(stderr, "cidetect: write output: %v\n", err)
				return 1
			}
		}
	case "docker":
		matrix, err := res.DockerMatrixJSON()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "cidetect: %v\n", err)
			return 1
		}
		if _, err := fmt.Fprintln(stdout, matrix); err != nil {
			_, _ = fmt.Fprintf(stderr, "cidetect: write output: %v\n", err)
			return 1
		}
	case "json":
		out, err := res.CombinedJSON()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "cidetect: %v\n", err)
			return 1
		}
		if _, err := fmt.Fprintln(stdout, out); err != nil {
			_, _ = fmt.Fprintf(stderr, "cidetect: write output: %v\n", err)
			return 1
		}
	}
	return 0
}
