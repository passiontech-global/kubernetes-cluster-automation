# syntax=docker/dockerfile:1
# NOTE: CI releases build the image with `ko` (.ko.yaml) — ko runs
# `go build` inside the module and resolves the libs/hostkit replace
# transparently. This Dockerfile remains a valid fallback for
# local/manual builds; its build CONTEXT is the repo ROOT
# (`docker build -f apps/node-automation-controller/Dockerfile .`) so
# the go.mod `replace ../../libs/hostkit` target resolves inside the
# context at /src/libs/hostkit. No go.work is copied, so the build
# runs in plain module mode (the release path).
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
ENV GOWORK=off
WORKDIR /src
# Dep manifests first so `go mod download` is a cacheable layer that only
# busts when go.mod/go.sum (or the hostkit replace target's go.mod) change —
# not on every source edit. libs/hostkit is go.mod-replaced, so `go mod
# download` only needs its go.mod, not its sources.
COPY libs/hostkit/go.* libs/hostkit/
COPY apps/node-automation-controller/go.mod apps/node-automation-controller/go.sum apps/node-automation-controller/
WORKDIR /src/apps/node-automation-controller
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go mod download && go mod verify
# Full source only after deps are cached. ARG VERSION sits just above
# `go build` so bumping it invalidates the link layer, not the downloads.
# Copy only the imported libs/hostkit subpackages so edits to unrelated
# hostkit packages do not invalidate this build layer.
COPY libs/hostkit/concourseauth/ /src/libs/hostkit/concourseauth/
COPY libs/hostkit/envx/ /src/libs/hostkit/envx/
COPY libs/hostkit/fenceprobe/ /src/libs/hostkit/fenceprobe/
COPY libs/hostkit/httpx/ /src/libs/hostkit/httpx/
COPY libs/hostkit/k8sname/ /src/libs/hostkit/k8sname/
COPY libs/hostkit/ledger/ /src/libs/hostkit/ledger/
COPY libs/hostkit/logx/ /src/libs/hostkit/logx/
COPY libs/hostkit/nodecond/ /src/libs/hostkit/nodecond/
COPY libs/hostkit/poolx/ /src/libs/hostkit/poolx/
COPY libs/hostkit/timex/ /src/libs/hostkit/timex/
COPY apps/node-automation-controller/ /src/apps/node-automation-controller/
ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/node-automation-controller ./cmd/manager

FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/node-automation-controller /node-automation-controller
USER 65532:65532
ENTRYPOINT ["/node-automation-controller"]
