# Spec Delta

## Purpose

Defines the standalone Alpine container image compatible with rootless/rootful Podman socket orchestration and the GitHub Actions CI/CD pipeline for testing, OpenAPI validation, and multi-architecture container publishing.

## ADDED Requirements

### Requirement: Podman-compatible multi-arch Alpine container image
The project SHALL build a static CGO-free Go binary (`CGO_ENABLED=0`) packaged in a minimal Alpine image (`linux/amd64` and `linux/arm64`) containing `ca-certificates` and `tzdata`, configured with persistent `/data` storage and compatible with mounting the local Podman socket.

#### Scenario: Container runs independently against mounted Podman socket
- **WHEN** the Alpine container starts with `/data` mounted and `PODMAN_SOCKET` mounted into the container
- **THEN** `vpnhub-api` initializes `/data/vpnhub.db` and serves HTTP traffic without requiring any frontend assets or auxiliary runtime dependencies

### Requirement: Automated CI validation and GHCR release pipeline
A GitHub Actions workflow SHALL run unit tests, Go vet/lint checks, OpenAPI specification export validation, and build/push multi-architecture container images to GHCR on `main` and version tags (`v*`).

#### Scenario: Pull request or push triggers verification and release
- **WHEN** code is pushed to `main` or a `v*` tag is created
- **THEN** CI runs `go test`, `go vet`, verifies `openapi.yaml` generation, and publishes `linux/amd64` + `linux/arm64` images to `ghcr.io/<owner>/vpnhub-api`
