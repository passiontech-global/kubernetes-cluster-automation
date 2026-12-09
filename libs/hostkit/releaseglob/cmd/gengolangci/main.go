// gengolangci renders the root .golangci.yml from arch-layers.yml.
// Run via `scripts/gen-golangci.sh` or `GOWORK=off go run ./releaseglob/cmd/gengolangci`.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/releaseglob"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("gengolangci", flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("in", "arch-layers.yml", "path to arch-layers.yml")
	write := fs.String("write", "", "write rendered .golangci.yml to this path instead of stdout")
	check := fs.String("check", "", "verify rendered output matches this file byte-for-byte")
	if err := fs.Parse(args); err != nil {
		return err
	}

	rendered, err := releaseglob.RenderGolangciYMLFromFile(*in)
	if err != nil {
		return fmt.Errorf("gengolangci: %w", err)
	}

	if *check != "" {
		existing, err := os.ReadFile(*check)
		if err != nil {
			return fmt.Errorf("gengolangci: read %s: %w", *check, err)
		}
		if !bytes.Equal(existing, rendered) {
			return fmt.Errorf("gengolangci: %s is out of sync with %s (run scripts/gen-golangci.sh)", *check, *in)
		}
		return nil
	}

	if *write != "" {
		if err := os.WriteFile(*write, rendered, 0o644); err != nil {
			return fmt.Errorf("gengolangci: write %s: %w", *write, err)
		}
		return nil
	}

	if _, err := stdout.Write(rendered); err != nil {
		return fmt.Errorf("gengolangci: %w", err)
	}
	return nil
}
