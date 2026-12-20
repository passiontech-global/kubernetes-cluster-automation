#!/usr/bin/env bash
set -euo pipefail

scope="${1:?usage: $0 <scope>}"
: "${KO_DOCKER_REPO:?KO_DOCKER_REPO unset}"

tag_args=()
IFS=',' read -ra tag_list <<< "${TAGS:-latest}"
for t in "${tag_list[@]}"; do
  t="${t#"${t%%[![:space:]]*}"}"
  t="${t%"${t##*[![:space:]]}"}"
  if [ -n "$t" ]; then
    tag_args+=(-t "${KO_DOCKER_REPO}:${t}")
  fi
done
if [ "${#tag_args[@]}" -eq 0 ]; then
  echo "error: no valid tags in TAGS=${TAGS:-}" >&2
  exit 1
fi

cache_args=()
if [ -n "${ACTIONS_RUNTIME_TOKEN:-}" ] &&
   { [ -n "${ACTIONS_CACHE_URL:-}" ] || [ -n "${ACTIONS_RESULTS_URL:-}" ]; }; then
  cache_args=(
    --cache-from "type=gha,scope=${scope}"
    --cache-to "type=gha,scope=${scope},mode=max,ignore-error=true"
  )
fi

BUILD_EPOCH="${BUILD_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}"

exec docker buildx build \
  --platform "${PLATFORMS:-linux/amd64}" \
  --push \
  ${cache_args[@]+"${cache_args[@]}"} \
  --build-arg "VERSION=${VERSION:-dev}" \
  --build-arg "BUILD_EPOCH=${BUILD_EPOCH}" \
  "${tag_args[@]}" \
  -f "${PWD}/Dockerfile" \
  "${PWD}/../.."
