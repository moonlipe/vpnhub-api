# Proposal

## Why

The current `vpn-hub` implementation in `vpners` couples the Go backend, an embedded React SPA (`web/dist`), and cookie-based same-origin session auth inside a single panel process. Extracting and evolving the backend into `vpnhub-api` as a standalone, API-first REST service lets the API and future frontend panel deploy independently, provides strong machine-friendly `api_key + api_secret` authentication for VPN control, enforces SMTP-verified user onboarding, and publishes a live OpenAPI 3.1 contract.

## What Changes

- **BREAKING** Remove embedded static frontend serving (`web/embed.go`), `SameSite=Strict` cookie sessions, and `sameOrigin` CSRF restrictions; replace with configurable CORS and an OpenAPI 3.1 API built on Go and Huma v2 (`/docs`, `/openapi.json`, and CLI `openapi.yaml` export).
- Introduce **two-zone authentication**:
  - **Account Zone** (`user + password` -> configurable, revocable `account_sessions` Bearer tokens) exclusively for account profile/password management and creating/listing/revoking API keys.
  - **Operational Zone** (`X-API-Key` + `X-API-Secret`) for all VPN, tunnel, monitoring, RBAC, user, and settings operations, inheriting the owning user's RBAC profiles and attributing audit events to both user and key.
  - Enforce a rigid limit of 3 active rotatable API keys per user, with `api_secret` displayed once on creation and persisted only as a SHA-256 hash.
- Replace direct user/password creation with **SMTP-verified onboarding**:
  - Self-signup (`pending_registrations` + email verification token) is permitted only when a superadmin-editable `allowed_email_domains` whitelist is configured and non-empty; otherwise user creation requires an admin/manager invitation (`invite`) with email verification.
  - Create a disposable bootstrap superadmin automatically only when `users` is empty, printing initial credentials once to stdout and exposing `bootstrap_warning: true` until a verified non-bootstrap superadmin is active and the bootstrap account is removed.
- Evolve the `modernc.org/sqlite` store (`vpnhub.db`) with WAL mode, separated writer/reader pools, and tables for `pending_registrations`, `account_sessions`, `api_keys`, RBAC `profiles`, `vpns`, `samples`, `events`, and `settings`.
- Port the `vpners` local Podman VPN orchestration domain (`podman`, `inventory`, `monitor`, `tunnels`, `bootstate`), adding API-first batch tunnel import (`POST /api/v1/tunnels/import`) and SMTP test delivery (`POST /api/v1/settings/smtp-test`).
- Package `vpnhub-api` as a multi-arch (`linux/amd64`, `linux/arm64`) Alpine container compatible with rootless Podman socket orchestration and add a GitHub Actions CI/CD workflow publishing to GHCR.

## Capabilities

### New Capabilities
- `api-core`: Standalone Go REST API server using Huma v2 (OpenAPI 3.1, Swagger/Scalar UI, RFC 9457 errors, `openapi.yaml` export), configurable CORS, and `/healthz` diagnostics with zero embedded UI.
- `identity-onboarding`: Disposable bootstrap superadmin lifecycle, SMTP-verified email onboarding (`pending_registrations`), superadmin-managed domain whitelist gating self-signup vs. admin invitation, and RBAC profiles/permissions.
- `two-zone-auth`: Strict isolation between Account Zone (`user + password` with configurable `account_sessions`) and Operational Zone (`X-API-Key` + `X-API-Secret`), enforcing up to 3 active rotatable keys per user with SHA-256 secret hashing and audit attribution.
- `sqlite-store`: Pure-Go `modernc.org/sqlite` persistence layer (`vpnhub.db`) using WAL mode, serialized writer and concurrent read-only pools, versioned migrations, and retention purging.
- `vpn-orchestration`: Local Podman VPN lifecycle, inventory adoption, tunnel/secret management, host-reboot `bootstate` recovery, monitoring/SLA/webhooks, Forti SAML MFA capture, SSE log streaming, and API-first batch tunnel import/export.
- `container-ci`: Podman-compatible multi-stage Alpine container build (`CGO_ENABLED=0`) and GitHub Actions workflow for automated tests, OpenAPI export checks, and multi-arch GHCR releases.

### Modified Capabilities
<!-- No existing specs in openspec/specs/ yet (greenfield repository). -->

## Impact

- **Repository**: Initializes the Go module, packages (`cmd/vpnhub-api`, `internal/{api,auth,bootstate,config,inventory,mailer,monitor,podman,store,tunnels}`), container build files, and CI workflows in `vpnhub-api`.
- **Reference codebase**: Ports and adapts backend packages from `/home/fomm/projetos/neog/vpners` while eliminating `web/` embedding and cookie/CSRF assumptions.
- **Downstream consumers**: External frontend repository and automation clients consume the generated OpenAPI 3.1 spec, authenticate operational calls with `X-API-Key`/`X-API-Secret`, and stream SSE logs via `fetch()` + `ReadableStream`.
