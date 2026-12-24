# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
#
# wireguard-simpleUI production image.
#
#   docker build -t wireguard-simpleui .                       # WireGuard
#   docker build --target amneziawg -t wireguard-simpleui:awg . # + AmneziaWG (experimental)
#
# The `binary` target outputs only the static binary attached to releases.
#
# Base images are pinned by digest (Dependabot keeps them current), and so is
# the build frontend above: a rebuild cannot silently pick up another one.

# ---- build the application ----
# Runs on the build host and cross-compiles, so multi-arch builds stay fast.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download && go mod verify
COPY . .
ARG VERSION=dev
ARG TARGETOS TARGETARCH TARGETVARIANT
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} GOARM=${TARGETVARIANT#v} go build -trimpath -buildvcs=false \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/wireguard-simpleui ./cmd/wireguard-simpleui

# ---- standalone binary for the release archives ----
# docker buildx build --target binary --platform linux/amd64,linux/arm64 \
#   --output type=local,dest=dist .
FROM scratch AS binary
COPY --from=build /out/wireguard-simpleui /wireguard-simpleui

# ---- runtime base ----
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS runtime
RUN apk add --no-cache \
      ca-certificates tzdata \
      iproute2 wireguard-tools-wg wireguard-go \
      iptables ip6tables nftables
COPY --from=build /out/wireguard-simpleui /usr/local/bin/wireguard-simpleui
COPY LICENSE /usr/share/licenses/wireguard-simpleui/LICENSE
ENV WGSUI_DATA_DIR=/data \
    WGSUI_LISTEN=:5000
VOLUME ["/data"]
EXPOSE 5000/tcp 51820/udp
# The container must run as root with CAP_NET_ADMIN to manage the WireGuard
# interface and firewall; the web UI never executes user-supplied commands.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/wireguard-simpleui", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/wireguard-simpleui"]

# ---- AmneziaWG userspace implementation and tools (experimental) ----
FROM golang:1.27-alpine@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d AS awg-build
RUN apk add --no-cache git make gcc musl-dev linux-headers bash
# Release tags can be moved, so each clone is checked against the commit the
# tag pointed to when it was pinned.
ARG AWG_GO_REF=v3.1.20261116
ARG AWG_GO_COMMIT=08fe3d33bbb116be09a6183d02609311b8b0c9e8
ARG AWG_TOOLS_REF=v3.1.20260812
ARG AWG_TOOLS_COMMIT=ee0f0a9aa34ff0a0da4b3433b9512781cfe02843
WORKDIR /build
RUN git clone --depth 1 --branch "${AWG_GO_REF}" https://github.com/amnezia-vpn/amneziawg-go.git \
 && test "$(git -C amneziawg-go rev-parse HEAD)" = "${AWG_GO_COMMIT}" \
 && cd amneziawg-go && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/amneziawg-go .
RUN git clone --depth 1 --branch "${AWG_TOOLS_REF}" https://github.com/amnezia-vpn/amneziawg-tools.git \
 && test "$(git -C amneziawg-tools rev-parse HEAD)" = "${AWG_TOOLS_COMMIT}" \
 && make -C amneziawg-tools/src -j"$(nproc)" \
 && if [ -x amneziawg-tools/src/awg ]; then bin=awg; else bin=wg; fi \
 && install -m 0755 "amneziawg-tools/src/${bin}" /out/awg

FROM runtime AS amneziawg
COPY --from=awg-build /out/amneziawg-go /usr/local/bin/amneziawg-go
COPY --from=awg-build /out/awg /usr/local/bin/awg
ENV WGSUI_WG_IMPLEMENTATION=amneziawg

# ---- default target ----
FROM runtime AS final
