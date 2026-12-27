# syntax=docker/dockerfile:1
# NOTE: CI releases build THIS Dockerfile (moon task `image` — plain
# docker build/push from release-app.yml), NOT ko: ko's
# defaultBaseImage is a fixed image ref and cannot install packages,
# while the agent needs real userspace tools IN the container fs (see
# the runtime stage below).
#
# The build CONTEXT is the repo ROOT — the moon task runs
# `docker build -f apps/node-host-agent/Dockerfile <root>` — so the
# go.mod `replace ../../libs/hostkit` target resolves inside the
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
COPY libs/jinja/go.* libs/jinja/
COPY apps/node-host-agent/go.mod apps/node-host-agent/go.sum apps/node-host-agent/
WORKDIR /src/apps/node-host-agent
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go mod download && go mod verify
# Full source only after deps are cached. ARG VERSION sits just above
# `go build` so bumping it invalidates the link layer, not the downloads.
# Destinations are absolute: WORKDIR is already /src/apps/node-host-agent
# here, so a relative dest would nest under it instead of landing at /src.
# Copy only the imported libs/hostkit subpackages so edits to unrelated
# hostkit packages do not invalidate this build layer.
COPY libs/hostkit/envx/ /src/libs/hostkit/envx/
COPY libs/hostkit/fsx/ /src/libs/hostkit/fsx/
COPY libs/hostkit/httpx/ /src/libs/hostkit/httpx/
COPY libs/hostkit/k8sname/ /src/libs/hostkit/k8sname/
COPY libs/hostkit/ledger/ /src/libs/hostkit/ledger/
COPY libs/hostkit/logx/ /src/libs/hostkit/logx/
COPY libs/hostkit/nodecond/ /src/libs/hostkit/nodecond/
COPY libs/hostkit/timex/ /src/libs/hostkit/timex/
COPY libs/jinja/ /src/libs/jinja/
COPY apps/node-host-agent/ /src/apps/node-host-agent/
ARG VERSION=dev
ARG BUILD_EPOCH=
ARG TARGETOS=linux
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION} -X main.buildEpoch=${BUILD_EPOCH}" \
      -o /out/node-host-agent ./cmd/agent

# Runtime: alpine — NOT distroless. The agent execs binaries that must
# resolve in the CONTAINER mount namespace:
#   nsenter (util-linux) — wraps every host-namespace exec
#     (`nsenter -t 1 -m -u -i -n -p --` and nethealth's `-n`-only form)
#   ip (iproute2-minimal) + ss (iproute2-ss) — nethealth runHostCmd
#     `nsenter -t 1 -n --` (net ns only → argv resolves in container fs)
#   conntrack (conntrack-tools) — nethealth runHostCmd `nsenter -t 1 -n --`
#     (netlink over host netns → argv resolves in container fs)
#   ping (iputils-ping)  — reachability probes incl. -m fwmark pinning
#   sh (busybox)         — `sh -c` probe pipelines / fallbacks
#   tzdata               — zoneinfo for systemd timestamps: feeder's
#     ParseSystemdTimestamp resolves ActiveEnterTimestamp abbrevs
#     ("CET"/"CEST") via time.LoadLocation — without /usr/share/
#     zoneinfo that lookup always fails and the fallback reports the
#     wall clock as UTC, skewing k0scontroller.service's age by the
#     host's UTC offset.
#   ca-certificates      — system CA trust store for outbound HTTPS
#     (s3v4 R2 backups, dr-verify, Telegram).
# Host tools (systemctl, journalctl, nft, sshd, apt-get, haproxy, chronyc, ...)
# are exec'd via `nsenter -m` → they resolve in the HOST mount ns and
# intentionally do NOT ship here.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
# apk repos prune old package builds, so pinning exact versions against
# the floating alpine:3.24 tag would break the build whenever upstream
# bumps a package.
# hadolint ignore=DL3018
RUN apk add --no-cache util-linux iproute2-minimal iproute2-ss iputils-ping conntrack-tools tini tzdata ca-certificates
COPY --from=build /out/node-host-agent /node-host-agent
USER 65532:65532
# tini -s: the DaemonSet runs hostPID:true, so tini shares the HOST pid
# namespace and is never PID 1 (host systemd is) — plain tini only reaps
# its direct child and warns at startup. -s registers it as a child
# subreaper instead: orphaned grandchildren (nsenter/psql/ip/ethtool
# exec'd under hostPID) reparent to tini and get reaped rather than
# falling through to host PID 1.
ENTRYPOINT ["/sbin/tini", "-s", "--", "/node-host-agent"]
