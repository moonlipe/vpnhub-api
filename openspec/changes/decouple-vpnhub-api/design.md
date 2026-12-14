# Design

## Context

`vpnhub-api` extracts the backend from `/home/fomm/projetos/neog/vpners` into an independent Go REST API repository targeting single-host local Podman orchestration, SQLite storage, OpenAPI 3.1 contracts, two-zone auth, and SMTP-verified onboarding. See [proposal.md](./proposal.md) for motivation and capability boundaries, and `specs/*/spec.md` for behavioral contracts.

Constraints inherited from `vpners`:
- Rootless Podman socket ownership requires the API container to run as UID 0 internally (mapping to the host user owning `podman.sock`).
- `Config.Env` in Podman container inspection holds VPN secrets and must never leave the backend.
- Managed tunnels rely on Podman secrets (`vpnhub.<container>.{store,password,wgconf,snxconf}`) and `restart=on-failure`, with `bootstate` reconciling host reboots via `meta.boot_id` and `desired_state`.
- File log streaming (`podman exec tail -F`) must cancel cleanly on client disconnect to avoid orphan processes.

## Goals / Non-Goals

**Goals:**
- Decouple the HTTP/API surface completely from any frontend bundle, cookies, or CSRF origin hacks.
- Generate an authoritative OpenAPI 3.1 contract directly from typed Go handlers using Huma v2 (`humachi` or `huma` on `net/http` `ServeMux`) and export `openapi.yaml` via CLI.
- Enforce strict separation between Account Zone (`Bearer` account sessions from `user + password`) and Operational Zone (`X-API-Key` + `X-API-Secret`).
- Guarantee atomic enforcement of the 3-active-API-key limit and concurrent-safe SQLite reads/writes.
- Preserve all local Podman VPN management capabilities from `vpners` while promoting batch tunnel import and SMTP verification testing to first-class API endpoints.

**Non-Goals:**
- Multi-host or remote agent/message-bus orchestration (1 API instance = 1 local Podman host in v1).
- Frontend panel implementation (lives in a separate repository consuming `openapi.yaml`).
- Postgres runtime driver or active-active clustering (store interfaces keep future portability open without adding Postgres complexity now).
- Additional post-migration product features (deferred until after this decoupling baseline).

## Decisions

### 1. Huma v2 over `net/http` (`ServeMux`) for Code-First OpenAPI 3.1
- **Choice**: Use `danielgtaylor/huma/v2` with Go 1.26 standard `net/http` (`humago`) adapter.
- **Alternatives**:
  - `swaggo/swag`: rejected because it emits Swagger 2.0 (not native OpenAPI 3.1) and relies on drift-prone comments.
  - `oapi-codegen`: rejected because maintaining a separate hand-written YAML spec slows down iteration compared to typed Go structs.
- **Details**:
  - Register two distinct security schemes in OpenAPI: `AccountBearer` (HTTP Bearer) for `/api/v1/account/*`, and `ApiKeyAuth` + `ApiSecretAuth` (`X-API-Key` + `X-API-Secret` headers) for `/api/v1/*` operational endpoints.
  - Use Huma `huma.StreamResponse` for `GET /api/v1/vpns/{id}/logs` (`text/event-stream`) so SSE remains documented in OpenAPI while flushing per-line chunks over `http.Flusher` and canceling on `r.Context().Done()`.
  - CLI subcommands in `cmd/vpnhub-api`: default `serve`, `healthcheck` (calls `/healthz` locally for Alpine `HEALTHCHECK`), and `openapi -o <path>` (builds router without DB/Podman startup to dump `openapi.yaml`).

### 2. Two-Zone Authentication & Rigid 3-Key Limit
- **Choice**:
  - **Zone 0 (Public)**: `/healthz`, `/docs`, `/openapi.json`, `/api/v1/onboarding/{config,signup,verify,resend}`, `/api/v1/account/login`.
  - **Zone 1 (Account Zone — `Authorization: Bearer <token>`)**: `/api/v1/account/{logout,me,password,keys,keys/{id}}`. Token is backed by `account_sessions` (SHA-256 token hash PK) with superadmin-configurable TTL (`account_session_ttl_hours`) and sliding refresh (`account_session_sliding`).
  - **Zone 2 (Operational Zone — `X-API-Key` + `X-API-Secret`)**: `/api/v1/whoami` and all domain routes (`/vpns`, `/tunnels`, `/mfa`, `/dashboard`, `/events`, `/profiles`, `/users`, `/settings`, `/inventory`, `/sessions`).
- **Rationale**: Keeping key creation and password management solely behind `user + password` prevents a leaked operational API key from minting new keys or hijacking the account. Using DB-backed `account_sessions` instead of stateless JWT enables immediate revocation on password change, user disablement, or admin global revoke.
- **API Key Format & Storage**:
  - Public `key_id` prefix (`vhk_...`, `UNIQUE`) + secret (`vhs_...`).
  - Secret shown once on `POST /api/v1/account/keys`; only `SHA-256(secret)` and a short `secret_hint` (last 4 chars) are stored; verified with `subtle.ConstantTimeCompare`.
  - `last_used_at` updates are throttled (e.g. skip DB write if updated within the last 60s) to avoid write amplification on read-heavy endpoints.
  - Creation runs inside a serialized `writer` transaction counting `WHERE user_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now)`; returns `409 Conflict` if count >= 3. Revocation sets `revoked_at` (soft-revoke) to free a slot immediately while preserving `events.actor_key_id` foreign key history.

### 3. Onboarding, SMTP Mailer & Disposable Bootstrap Admin
- **Choice**:
  - Add `internal/mailer` (`net/smtp` with STARTTLS/TLS support configured via env/settings) and `pending_registrations` table (`kind IN ('signup', 'invite', 'email_change')`).
  - `allowed_email_domains` stored in `settings` (`global` JSON), editable only by `is_admin = true` (optional env var `VPNHUB_ALLOWED_EMAIL_DOMAINS` seeds initial boot if `settings` is unset).
  - Self-signup is rejected (`403`) whenever `allowed_email_domains` is empty; when populated, verified self-signups create non-admin users with zero profiles.
  - Admin invitations (`POST /api/v1/users/invite`) bypass the whitelist, pre-store `is_admin` (only if caller is `is_admin`) and `profile_ids_json`, and commit user + `profile_members` atomically upon `POST /api/v1/onboarding/verify`.
  - On empty `users`, startup generates a disposable bootstrap user (`is_admin=1, is_bootstrap=1`), logs initial credentials once to stdout, and surfaces `bootstrap_warning: true` until another active non-bootstrap `is_admin=1` user exists and deletes the bootstrap user.
  - Bootstrap does **not** set `must_change_password=1` so the operator can log into Zone 1, create an initial `api_key`, invite the permanent verified superadmin in Zone 2, and then delete the bootstrap account cleanly.

### 4. SQLite Persistence with Dual Writer/Reader Pools
- **Choice**: `modernc.org/sqlite` (`CGO_ENABLED=0`) opening `vpnhub.db` with `journal_mode(WAL)`, `foreign_keys(1)`, `busy_timeout(5000)`, `synchronous(NORMAL)`:
  - `writer *sql.DB` (`MaxOpenConns(1)`) for all writes/migrations/transactions.
  - `reader *sql.DB` (`MaxOpenConns(4)`, `query_only(1)`) for concurrent read queries (in-memory tests fall back to sharing the writer DB).
- **Schema Highlights**:
  - `users`: adds `email_verified_at`, `is_bootstrap`, partial unique index `idx_users_email_unique ON users(email) WHERE email <> ''`.
  - `pending_registrations`: `token_hash` unique SHA-256, `kind`, `email`, `username`, `display_name`, `password_hash`, `is_admin`, `profile_ids_json`, `target_user_id`, `invited_by_user_id`, `expires_at`, `consumed_at`.
  - `account_sessions`: replaces cookie `sessions`.
  - `api_keys`: `user_id`, `name`, `key_id`, `secret_hash`, `secret_hint`, `created_at`, `last_used_at`, `expires_at`, `revoked_at`, partial unique active name index `(user_id, name) WHERE revoked_at IS NULL`.
  - `events`: adds nullable `actor_user_id` and `actor_key_id` (`ON DELETE SET NULL`) alongside textual `actor`.
  - `profiles`, `profile_vpns`, `profile_members`, `vpns`, `samples` (`WITHOUT ROWID`), `settings`: ported directly from `vpners`.
- **Portability**: Expose store behavior behind cohesive package methods/interfaces so a future Postgres backend only swaps `internal/store` without touching `api`, `auth`, or `monitor`.

### 5. Domain Port (`vpners` -> `vpnhub-api`) & Container Packaging
- Port `internal/{podman,inventory,monitor,tunnels,bootstate}` from `vpners`:
  - Update `inventory.IsVPN` to exclude both `vpnhub.role == "api"` and `"panel"`, plus image substrings `"vpnhub-api"` and `"vpn-hub-panel"`.
  - Move `TunnelImport.tsx` validation/sanitization logic into `POST /api/v1/tunnels/import` accepting `vpnhub-tunnels` version `1` JSON payloads (1 MB cap, strict field filtering, conflict reporting).
  - Replace `sameOrigin` CSRF middleware with explicit CORS middleware driven by `VPNHUB_CORS_ORIGINS`.
- Container & CI:
  - Multi-stage `Dockerfile`: `golang:1.26-alpine` builder (`CGO_ENABLED=0`) -> `alpine:3.21` runtime with `ca-certificates`, `tzdata`, `LABEL vpnhub.role="api"`, `/data` volume, `HEALTHCHECK` invoking `vpnhub-api healthcheck`.
  - GitHub Actions workflow: `go test -race ./...` (or standard `go test ./...` without CGO race if `CGO_ENABLED=0`), `go vet ./...`, OpenAPI export smoke check, and `docker/build-push-action` multi-arch (`linux/amd64`, `linux/arm64`) to GHCR.

## Risks / Trade-offs

- **Browser SSE headers**: Native `EventSource` cannot send `X-API-Key`/`X-API-Secret` headers -> Mitigated by documenting and testing `fetch()` + `ReadableStream` consumption in the OpenAPI spec and CORS `Allow-Headers`, avoiding insecure query-string secrets.
- **SMTP unavailable on initial boot**: If SMTP is misconfigured before the first invite, real admins cannot verify email yet -> Mitigated by the disposable bootstrap admin flow + `POST /api/v1/settings/smtp-test` diagnostic endpoint and env/DB SMTP configuration.
- **Throttled `last_used_at` write vs read pool**: High API traffic could generate periodic single-row updates on `api_keys` -> Mitigated by only writing `last_used_at` when older than 60s via async/non-blocking writer call or bounded timeout.
- **Rootless Podman UID 0 inside Alpine**: Running as root in container maps to host UID owning rootless `podman.sock` -> Documented explicitly in `Dockerfile` and compose examples (mirroring `vpners/Dockerfile.panel`).

## Migration Plan

1. Greenfield implementation in `vpnhub-api` with `go.mod` initialized cleanly on Go 1.26 (`huma/v2`, `modernc.org/sqlite`, `golang.org/x/crypto`).
2. Existing `vpners` SQLite databases (`panel.db`) are outside v1 automatic migration scope unless an explicit data migration script is requested post-v1; managed tunnel export (`GET /api/v1/tunnels/export` -> `POST /api/v1/tunnels/import`) provides clean tunnel portability between `vpners` and `vpnhub-api`.
