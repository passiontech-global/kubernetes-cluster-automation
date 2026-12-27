#!/usr/bin/env bash
# ci-local.sh — the CI gates that moon's task set does not cover, so a
# local pre-commit/pre-push run reproduces every check
# .github/workflows/ci.yml performs.
#
#   shell        bash -n, sh -n and shellcheck over scripts/
#   go-work      `go work sync` leaves go.work / go.work.sum and module
#                go.mod / go.sum files unchanged
#   ko           ko build for every affected ko app (.ko.yaml ldflags)
#   govulncheck  govulncheck for every affected module
#   docker       buildx build for every affected Dockerfile (no push)
#   all          every gate above
#
# Affected targets come from libs/hostkit/releaseglob/cmd/cidetect — the
# same resolver ci.yml's `detect` job feeds with the PR diff — scoped by
# CI_LOCAL_SCOPE:
#   staged   (pre-commit) the files in the index, i.e. what the commit
#            delivers
#   push     (pre-push)   merge-base(origin/main, HEAD)..HEAD, i.e. what
#            the PR delivers
#   worktree (default)    staged + unpushed + working-tree changes, a
#            strict superset of both
#
# Every gate runs through the mise-pinned toolchain when invoked under
# `mise exec --`; missing tools are errors, never silent skips.
#
# Escape hatches (each skip prints itself):
#   CI_LOCAL_SKIP="docker ko" scripts/ci-local.sh all
#   LEFTHOOK_EXCLUDE=gates git commit …     # drop the hook job entirely
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

all_gates=(shell go-work ko govulncheck docker)
scope="${CI_LOCAL_SCOPE:-worktree}"

workdir=$(mktemp -d)
gowork_snap=""

list_go_work_files() (
  shopt -s nullglob
  local -a matches=(apps/*/go.mod apps/*/go.sum libs/*/go.mod libs/*/go.sum)
  {
    printf '%s\n' go.work go.work.sum
    if [ "${#matches[@]}" -gt 0 ]; then
      printf '%s\n' "${matches[@]}"
    fi
  } | sort -u
)

restore_go_work() {
  [ -n "$gowork_snap" ] || return 0
  local f
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    if [ -e "$gowork_snap/existed/$f" ]; then
      mkdir -p "$(dirname "$f")"
      cp -p "$gowork_snap/tree/$f" "$f"
    else
      rm -f "$f"
    fi
  done < <(
    {
      if [ -e "$gowork_snap/manifest" ]; then
        cat "$gowork_snap/manifest"
      fi
      list_go_work_files
    } | sort -u
  )
  gowork_snap=""
}

cleanup() {
  restore_go_work
  rm -rf "$workdir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

skip_requested() {
  local needle
  needle=" $1 "
  case " $(printf '%s' "${CI_LOCAL_SKIP:-}" | tr ',' ' ') " in
    *"$needle"*) return 0 ;;
  esac
  return 1
}

push_base() {
  git merge-base origin/main HEAD 2>/dev/null || true
}

changed_paths() {
  case "$scope" in
    staged)
      git diff --name-only --cached
      ;;
    push)
      local base
      base=$(push_base)
      if [ -n "$base" ]; then
        git diff --name-only "$base"..HEAD
      else
        echo "ci-local: no origin/main; falling back to worktree scope" >&2
        git diff --name-only HEAD || true
        git diff --name-only --cached || true
        git ls-files --others --exclude-standard
      fi
      ;;
    worktree)
      git diff --name-only HEAD || true
      git diff --name-only --cached || true
      git ls-files --others --exclude-standard
      ;;
    *)
      echo "ci-local: unknown CI_LOCAL_SCOPE=$scope (want staged, push, worktree)" >&2
      exit 2
      ;;
  esac | sed '/^$/d' | sort -u
}

affected() {
  changed_paths | (cd libs/hostkit && GOWORK=off go run ./releaseglob/cmd/cidetect -root ../.. -mode "$1")
}

require_tool() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ci-local: $1 not in PATH — run under 'mise exec --' (or LEFTHOOK_EXCLUDE=gates)" >&2
    return 1
  fi
}

gate_shell() {
  local f
  require_tool shellcheck
  for f in scripts/*.sh; do
    bash -n "$f"
  done
  for f in scripts/gen-golangci.sh apps/*/scripts/*.sh; do
    sh -n "$f"
  done
  shellcheck scripts/*.sh apps/*/scripts/*.sh
}

gate_go_work() {
  # `go work sync` is a no-op under GOWORK=off, which the hooks export.
  # Snapshot go.work, go.work.sum, and every workspace module's go.mod/
  # go.sum first and restore on return so drift checks never mutate the
  # developer's working tree.
  local snap f existed status=0
  snap=$(mktemp -d "$workdir/gowork.XXXXXX")
  mkdir -p "$snap/tree" "$snap/existed"
  list_go_work_files >"$snap/manifest"
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    if [ -e "$f" ]; then
      mkdir -p "$snap/tree/$(dirname "$f")" "$snap/existed/$(dirname "$f")"
      cp -p "$f" "$snap/tree/$f"
      touch "$snap/existed/$f"
    fi
  done <"$snap/manifest"
  gowork_snap="$snap"

  env -u GOWORK go work sync || status=$?

  while IFS= read -r f; do
    [ -n "$f" ] || continue
    existed=0
    [ -e "$snap/existed/$f" ] && existed=1
    if [ "$existed" -eq 1 ] && [ ! -e "$f" ]; then
      echo "go-work drift: $f would be deleted by 'go work sync'" >&2
      status=1
    elif [ "$existed" -eq 0 ] && [ -e "$f" ]; then
      echo "go-work drift: $f would be created by 'go work sync'" >&2
      status=1
    elif [ "$existed" -eq 1 ] && ! cmp -s "$snap/tree/$f" "$f"; then
      diff -u "$snap/tree/$f" "$f" || true
      status=1
    fi
  done < <(
    {
      cat "$snap/manifest"
      list_go_work_files
    } | sort -u
  )
  restore_go_work
  return "$status"
}

gate_ko() {
  local apps app
  require_tool ko
  apps=$(affected ko)
  if [ -z "$apps" ]; then
    echo "ko: no affected apps"
    return 0
  fi
  while IFS= read -r app; do
    echo "ko: $app"
    ( cd "apps/$app" && KO_DOCKER_REPO=kca-ci.invalid VERSION=ci \
        ko build --bare --platform=linux/amd64 --sbom=none --push=false --tarball "$workdir/$app.tar" ./cmd/... )
  done <<<"$apps"
}

gate_govulncheck() {
  local modules m
  require_tool govulncheck
  modules=$(affected govulncheck)
  if [ -z "$modules" ]; then
    echo "govulncheck: no affected modules"
    return 0
  fi
  while IFS= read -r m; do
    echo "govulncheck: $m"
    ( cd "$m" && GOWORK=off govulncheck ./... )
  done <<<"$modules"
}

gate_docker() {
  local apps app
  require_tool docker
  require_tool jq
  # cidetect -mode docker emits the matrix JSON ci.yml hands to
  # `fromJSON(...).app`.
  apps=$(affected docker | jq -r '.app[]')
  if [ -z "$apps" ]; then
    echo "docker: no affected apps"
    return 0
  fi
  if ! docker buildx version >/dev/null 2>&1; then
    echo "docker: buildx unavailable — CI builds every affected image" >&2
    return 1
  fi
  # --output type=cacheonly requires a docker-container buildx driver
  # (matching CI's docker/setup-buildx-action). Detect the active driver
  # so default `docker` driver setups get a clear error or fallback.
  local driver
  driver=$(docker buildx inspect 2>/dev/null | awk '/^Driver:/{print $2; exit}' || true)
  if [ "$driver" != "docker-container" ]; then
    echo "docker: note — active buildx driver is '${driver:-unknown}'; '--output type=cacheonly' requires a docker-container builder (create one with: docker buildx create --use --driver docker-container)" >&2
  fi
  while IFS= read -r app; do
    echo "docker: $app"
    if [ "$driver" = "docker-container" ]; then
      docker buildx build --output type=cacheonly -f "apps/$app/Dockerfile" .
    else
      docker buildx build --load -t "kca-${app}:ci-local" -f "apps/$app/Dockerfile" .
    fi
  done <<<"$apps"
}

gates=()
for arg in "$@"; do
  case "$arg" in
    all) gates+=("${all_gates[@]}") ;;
    shell | go-work | ko | govulncheck | docker) gates+=("$arg") ;;
    *)
      echo "ci-local: unknown gate $arg (want shell, go-work, ko, govulncheck, docker, all)" >&2
      exit 2
      ;;
  esac
done

for gate in "${gates[@]}"; do
  if skip_requested "$gate"; then
    echo "ci-local: SKIPPED $gate (CI_LOCAL_SKIP)" >&2
    continue
  fi
  echo "==> $gate ($scope)"
  "gate_${gate//-/_}"
done
