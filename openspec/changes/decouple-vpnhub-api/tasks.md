# Tasks

## 1. Project & Configuration Bootstrap

- [x] 1.1 Initialize Go module (`go.mod` targeting Go 1.26) and directory layout (`cmd/vpnhub-api`, `internal/{api,auth,bootstate,config,inventory,mailer,monitor,podman,store,tunnels}`) and verify `go version` and `go list ./...` succeed
- [x] 1.2 Implement environment configuration (`internal/config`) for HTTP listen address, data directory, Podman socket, CORS allowed origins, SMTP settings, initial domain whitelist seed, session TTL defaults, sync/metrics intervals, and VPN image/bind IP, with unit tests verifying validation errors and defaults via `go test ./internal/config`

## 2. SQLite Persistence Layer (`vpnhub.db`)

- [x] 2.1 Implement `internal/store` database opener with `modernc.org/sqlite`, WAL mode, `foreign_keys(1)`, `busy_timeout(5000)`, separated serialized `writer` (`MaxOpenConns(1)`) and concurrent `reader` (`query_only(1)`) pools, and V1 migration DDL covering `users`, `pending_registrations`, `account_sessions`, `api_keys`, `profiles`, `profile_vpns`, `profile_members`, `vpns`, `samples`, `events`, and `settings`, verified by unit tests in `internal/store`
- [x] 2.2 Implement `users`, `pending_registrations`, `account_sessions`, and `api_keys` store repositories including atomic active-key limit check (`<= 3`), SHA-256 secret lookup, throttled `last_used_at` updates, soft-revoke, and partial unique email constraint, with concurrent write/race tests passing `go test ./internal/store`
- [x] 2.3 Port and extend `profiles`, `vpns`, `samples`, `events` (with `actor_user_id` and `actor_key_id`), `settings` (`allowed_email_domains`, `account_session_ttl_hours`, `account_session_sliding`), and retention purge methods, verified by unit tests covering RBAC aggregation and purging

## 3. Two-Zone Authentication, Mailer & Onboarding

- [x] 3.1 Implement `internal/mailer` supporting SMTP (`STARTTLS`/TLS/auth) email verification templates (`signup`, `invite`, `email_change`) and diagnostic test delivery, verified with mock SMTP unit tests (`go test ./internal/mailer`)
- [x] 3.2 Implement `internal/auth` password hashing (bcrypt), rate limiter, disposable bootstrap superadmin initialization (`is_bootstrap=1`, stdout one-time credential logging, `bootstrap_warning` computation), configurable `account_sessions` lifecycle, and `X-API-Key` + `X-API-Secret` constant-time verification, verified with unit tests (`go test ./internal/auth`)
- [x] 3.3 Implement onboarding and two-zone HTTP handlers/middlewares in `internal/api` (`/api/v1/onboarding/{config,signup,verify,resend}`, `/api/v1/account/*`, and strict rejection when credentials are used in the wrong zone), verified with HTTP integration tests covering whitelist gating, invite profile pre-assignment, and the 3-key limit

## 4. Podman & VPN Domain Port

- [x] 4.1 Port `internal/podman` and `internal/inventory` from `vpners`, updating `IsVPN` to ignore both `vpnhub.role="api"` and `vpnhub.role="panel"` plus `"vpnhub-api"` image matches, and verify discovery/filtering tests pass (`go test ./internal/inventory ./internal/podman`)
- [x] 4.2 Port `internal/tunnels`, `internal/bootstate`, and `internal/monitor` (including Podman secrets, `restart=on-failure`, `bootstate` reboot reconciliation, 1-minute sample collection, SLA evaluation, webhooks, and Forti SAML MFA capture), verified by unit tests (`go test ./internal/tunnels ./internal/bootstate ./internal/monitor`)

## 5. Huma v2 REST API, SSE Logs & Batch Tunnel Import

- [x] 5.1 Wire `internal/api` using Huma v2 on `net/http` with OpenAPI 3.1 metadata, dual security schemes (`AccountBearer`, `ApiKeyAuth` + `ApiSecretAuth`), configurable CORS middleware, RFC 9457 error formatting, `/healthz`, `/docs`, and `/openapi.json`, verified via HTTP handler tests
- [x] 5.2 Implement Operational Zone `/api/v1/*` handlers for `/whoami`, `/vpns` (CRUD, power actions, secrets, inventory sync), `/tunnels` (CRUD, export, single import, and server-side batch `POST /api/v1/tunnels/import` for `vpnhub-tunnels` v1 bundles), `/mfa`, `/dashboard`, `/events`, `/profiles`, `/users` (invite/manage/revoke keys), and `/settings` (whitelist/session TTL superadmin guards, webhook test, SMTP test, session revocation), verified with end-to-end API tests ensuring `Config.Env` is never exposed and RBAC rules hold
- [x] 5.3 Implement `/api/v1/vpns/{id}/logs/sources` and SSE `GET /api/v1/vpns/{id}/logs` via Huma streaming response with context-cancellation tests confirming `tail` processes terminate when clients disconnect
- [x] 5.4 Implement `cmd/vpnhub-api` subcommands (`serve`, `healthcheck`, and `openapi -o <path>`) and verify offline `openapi.yaml` export produces a valid OpenAPI 3.1 schema without DB or Podman running

## 6. Container Packaging, Documentation & CI/CD

- [x] 6.1 Author multi-stage `Dockerfile` (`golang:1.26-alpine` -> `alpine`, `CGO_ENABLED=0`, `ca-certificates`, `tzdata`, `LABEL vpnhub.role="api"`, `/data` volume, `HEALTHCHECK` using `vpnhub-api healthcheck`), `compose.example.yaml`, and `.env.example`, and verify `podman build` (or `docker build`) produces a runnable image
- [x] 6.2 Add `README.md` documenting standalone startup, rootless Podman socket mapping, bootstrap replacement workflow, two-zone auth headers, and client OpenAPI codegen usage, verifying all documented commands match `cmd/vpnhub-api`
- [x] 6.3 Add `.github/workflows/ci-release.yml` running `go test ./...`, `go vet ./...`, OpenAPI YAML export verification, and multi-arch (`linux/amd64`, `linux/arm64`) build/push to `ghcr.io/<owner>/vpnhub-api` on `main` and `v*` tags

## 7. Full Integration Verification

- [x] 7.1 Run full `go vet ./...` and `go test ./...`, export `openapi.yaml` via `go run ./cmd/vpnhub-api openapi -o /tmp/openapi.yaml`, and validate the OpenAPI output against Huma/OpenAPI 3.1 schema rules
