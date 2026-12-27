# syntax=docker/dockerfile:1
# Build context is the workspace root so go.mod's `replace ../../libs/hostkit`
# resolves at /src/libs/hostkit.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
ENV GOWORK=off
WORKDIR /src
COPY libs/hostkit/go.* libs/hostkit/
COPY apps/holmesgpt-bridge/go.* apps/holmesgpt-bridge/
WORKDIR /src/apps/holmesgpt-bridge
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go mod download && go mod verify
COPY libs/hostkit/envx/ /src/libs/hostkit/envx/
COPY libs/hostkit/fsx/ /src/libs/hostkit/fsx/
COPY libs/hostkit/httpx/ /src/libs/hostkit/httpx/
COPY libs/hostkit/ledger/ /src/libs/hostkit/ledger/
COPY libs/hostkit/logx/ /src/libs/hostkit/logx/
COPY libs/hostkit/timex/ /src/libs/hostkit/timex/
COPY apps/holmesgpt-bridge/ /src/apps/holmesgpt-bridge/
ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/holmesgpt-bridge ./cmd/holmesgpt-bridge && \
    mkdir -p /out/usr/local/bin && \
    ln -s /holmesgpt-bridge /out/usr/local/bin/search_runbook && \
    ln -s /holmesgpt-bridge /out/usr/local/bin/search-runbook

FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/holmesgpt-bridge /holmesgpt-bridge
COPY --from=build /out/usr/local/bin/ /usr/local/bin/
USER 65532:65532
ENTRYPOINT ["/holmesgpt-bridge"]
