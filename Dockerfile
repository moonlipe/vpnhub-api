# =============================================================
# vpnhub-api — standalone REST API (Go + SQLite, Alpine)
# =============================================================
# podman build -t vpnhub-api:local .
# =============================================================

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/vpnhub-api ./cmd/vpnhub-api

# Runs as UID 0 inside the container so rootless Podman maps it to the host
# user owning podman.sock.
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
LABEL org.opencontainers.image.description="Standalone REST API for VPN Hub"
LABEL vpnhub.role="api"

COPY --from=build /out/vpnhub-api /usr/local/bin/vpnhub-api

ENV VPNHUB_PORT=8080 \
    VPNHUB_DATA_DIR=/data \
    PODMAN_SOCKET=/run/podman/podman.sock

EXPOSE 8080
VOLUME /data

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/vpnhub-api", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/vpnhub-api"]
CMD ["serve"]
