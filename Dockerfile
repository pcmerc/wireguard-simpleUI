# syntax=docker/dockerfile:1.7
#
# wireguard-simpleUI production image.
#
#   docker build -t wireguard-simpleui .                       # WireGuard
#   docker build --target amneziawg -t wireguard-simpleui:awg . # + AmneziaWG (experimental)
#
ARG GO_VERSION=1.26
ARG ALPINE_VERSION=3.22

# ---- build the application ----
# Runs on the build host and cross-compiles, so multi-arch builds stay fast.
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS build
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

# ---- runtime base ----
FROM alpine:${ALPINE_VERSION} AS runtime
RUN apk add --no-cache \
      ca-certificates tzdata \
      iproute2 wireguard-tools-wg wireguard-go \
      iptables ip6tables nftables
COPY --from=build /out/wireguard-simpleui /usr/local/bin/wireguard-simpleui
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
FROM golang:${GO_VERSION}-alpine AS awg-build
RUN apk add --no-cache git make gcc musl-dev linux-headers bash
ARG AWG_GO_REF=v3.1.20261116
ARG AWG_TOOLS_REF=v3.1.20260812
WORKDIR /build
RUN git clone --depth 1 --branch "${AWG_GO_REF}" https://github.com/amnezia-vpn/amneziawg-go.git \
 && cd amneziawg-go && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/amneziawg-go .
RUN git clone --depth 1 --branch "${AWG_TOOLS_REF}" https://github.com/amnezia-vpn/amneziawg-tools.git \
 && make -C amneziawg-tools/src -j"$(nproc)" \
 && if [ -x amneziawg-tools/src/awg ]; then bin=awg; else bin=wg; fi \
 && install -m 0755 "amneziawg-tools/src/${bin}" /out/awg

FROM runtime AS amneziawg
COPY --from=awg-build /out/amneziawg-go /usr/local/bin/amneziawg-go
COPY --from=awg-build /out/awg /usr/local/bin/awg
ENV WGSUI_WG_IMPLEMENTATION=amneziawg

# ---- default target ----
FROM runtime AS final
