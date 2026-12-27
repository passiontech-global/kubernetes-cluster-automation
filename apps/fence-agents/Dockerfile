# syntax=docker/dockerfile:1
# Build context is the workspace root so go.mod's `replace ../../libs/hostkit`
# resolves at /src/libs/hostkit.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
ENV GOWORK=off
WORKDIR /src
COPY libs/hostkit/go.* libs/hostkit/
COPY apps/fence-agents/go.* apps/fence-agents/
WORKDIR /src/apps/fence-agents
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go mod download && go mod verify
COPY libs/hostkit/envx/ /src/libs/hostkit/envx/
COPY libs/hostkit/fenceprobe/ /src/libs/hostkit/fenceprobe/
COPY libs/hostkit/fsx/ /src/libs/hostkit/fsx/
COPY libs/hostkit/httpx/ /src/libs/hostkit/httpx/
COPY libs/hostkit/logx/ /src/libs/hostkit/logx/
COPY libs/hostkit/timex/ /src/libs/hostkit/timex/
COPY apps/fence-agents/ /src/apps/fence-agents/
ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/fence-agents ./cmd/fence-agents && \
    mkdir -p /out/usr/sbin && \
    ln -s /fence-agents /out/usr/sbin/fence_contabo && \
    ln -s /fence-agents /out/usr/sbin/fence_datahub && \
    ln -s /fence-agents /out/usr/sbin/fence_virtualizor && \
    ln -s /fence-agents /out/usr/sbin/fence_redfish

FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/fence-agents /fence-agents
COPY --from=build /out/usr/sbin/ /usr/sbin/
USER 65532:65532
ENTRYPOINT ["/fence-agents"]
