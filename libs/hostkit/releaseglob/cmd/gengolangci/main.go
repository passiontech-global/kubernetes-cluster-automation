// gengolangci renders the root .golangci.yml from arch-layers.yml.
// Run via `scripts/gen-golangci.sh` or `GOWORK=off go run ./releaseglob/cmd/gengolangci`.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/releaseglob"
)

func main() {
	in := flag.String("in", "arch-layers.yml", "path to arch-layers.yml")
	write := flag.String("write", "", "write rendered .golangci.yml to this path instead of stdout")
	check := flag.String("check", "", "verify rendered output matches this file byte-for-byte")
	flag.Parse()

	rendered, err := releaseglob.RenderGolangciYMLFromFile(*in)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gengolangci:", err)
		os.Exit(1)
	}

	if *check != "" {
		existing, err := os.ReadFile(*check)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gengolangci: read %s: %v\n", *check, err)
			os.Exit(1)
		}
		if !bytes.Equal(existing, rendered) {
			fmt.Fprintf(os.Stderr, "gengolangci: %s is out of sync with %s (run scripts/gen-golangci.sh)\n", *check, *in)
			os.Exit(1)
		}
		return
	}

	if *write != "" {
		if err := os.WriteFile(*write, rendered, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "gengolangci: write %s: %v\n", *write, err)
			os.Exit(1)
		}
		return
	}

	if _, err := os.Stdout.Write(rendered); err != nil {
		fmt.Fprintln(os.Stderr, "gengolangci:", err)
		os.Exit(1)
	}
}
