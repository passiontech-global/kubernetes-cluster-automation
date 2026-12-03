#!/bin/sh
# gen-golangci.sh — regenerate root .golangci.yml from arch-layers.yml.
# .golangci.yml is derived, never hand-edited; TestGolangciYMLMatchesArchLayers
# in libs/hostkit/releaseglob fails if the committed file drifts.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT/libs/hostkit"
GOWORK=off go run ./releaseglob/cmd/gengolangci -in "$ROOT/arch-layers.yml" -write "$ROOT/.golangci.yml"
