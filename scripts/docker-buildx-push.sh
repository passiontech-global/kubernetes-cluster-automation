#!/usr/bin/env bash
set -euo pipefail

scope="${1:?usage: $0 <scope>}"
: "${KO_DOCKER_REPO:?KO_DOCKER_REPO unset}"

repo_root="$(git rev-parse --show-toplevel)"
dockerfile="${repo_root}/apps/${scope}/Dockerfile"
if [ ! -f "$dockerfile" ]; then
  if [ -f "${PWD}/Dockerfile" ]; then
    dockerfile="${PWD}/Dockerfile"
  else
    echo "error: Dockerfile not found at $dockerfile or ${PWD}/Dockerfile" >&2
    exit 1
  fi
fi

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

attest_args=()
if [ "${BUILDX_ATTESTATIONS:-true}" = "true" ]; then
  attest_args=(--sbom=true --provenance=mode=max)
fi

BUILD_EPOCH="${BUILD_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}"
OCI_SOURCE="https://github.com/${GITHUB_REPOSITORY:-passiontech-global/kubernetes-cluster-automation}"
OCI_REVISION="${GITHUB_SHA:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
OCI_VERSION="${VERSION:-dev}"

exec docker buildx build \
  --platform "${PLATFORMS:-linux/amd64}" \
  --push \
  ${attest_args[@]+"${attest_args[@]}"} \
  ${cache_args[@]+"${cache_args[@]}"} \
  --label "org.opencontainers.image.source=${OCI_SOURCE}" \
  --label "org.opencontainers.image.revision=${OCI_REVISION}" \
  --label "org.opencontainers.image.version=${OCI_VERSION}" \
  --build-arg "VERSION=${OCI_VERSION}" \
  --build-arg "BUILD_EPOCH=${BUILD_EPOCH}" \
  "${tag_args[@]}" \
  -f "$dockerfile" \
  "$repo_root"
