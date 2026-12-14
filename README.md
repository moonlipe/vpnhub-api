# vpnhub-api

Standalone, API-first Go REST backend for orchestrating local Podman VPN containers, built with **Huma v2** (OpenAPI 3.1) and **SQLite** (`modernc.org/sqlite` in WAL mode).

## Features

- **OpenAPI 3.1 First**: Interactive docs at `/docs`, raw spec at `/openapi.json`, and offline export via `vpnhub-api openapi -o openapi.yaml`.
- **Two-Zone Authentication**:
  - **Zone 1 (Account)**: `POST /api/v1/account/login` (`user + password`) issues a configurable, revocable `Authorization: Bearer <token>` session restricted to `/api/v1/account/*` (profile, password, and API keys).
  - **Zone 2 (Operational)**: `X-API-Key` + `X-API-Secret` headers authenticate all domain routes (`/api/v1/vpns`, `/tunnels`, `/mfa`, `/dashboard`, `/events`, `/profiles`, `/users`, `/settings`), inheriting the owner's RBAC profiles.
  - **Rigid 3-Key Limit**: Up to 3 active rotatable keys per user; `api_secret` is shown once at creation and stored as a SHA-256 hash.
- **SMTP-Verified Onboarding**: Users are created only after confirming email via SMTP. Self-signup is gated by a superadmin-editable domain whitelist (`allowed_email_domains`); when empty, onboarding is invitation-only (`POST /api/v1/users/invite`).
- **Disposable Bootstrap Admin**: Created automatically only on an empty database, printing one-time credentials to stdout and exposing `bootstrap_warning: true` until a verified superadmin is created and removes the bootstrap account.

## Running Locally

```bash
go run ./cmd/vpnhub-api serve
```

Export the OpenAPI 3.1 contract for frontend TypeScript client generation:

```bash
go run ./cmd/vpnhub-api openapi -o openapi.yaml
```

## Container Deployment (Podman)

Build and run with rootless Podman socket mapping (the container runs as UID 0 internally so rootless Podman maps it to the host user owning `podman.sock`):

```bash
podman build -t vpnhub-api:local .
cp .env.example .env
podman compose -f compose.example.yaml up -d
```

## First-Boot Bootstrap Replacement Flow

1. Start `vpnhub-api` and copy the one-time bootstrap `username` and `password` printed to stdout.
2. Call `POST /api/v1/account/login` to obtain a Zone 1 `Bearer` token.
3. Call `POST /api/v1/account/keys` to generate a temporary `api_key` + `api_secret`.
4. Using those headers in Zone 2, invite your permanent superadmin via `POST /api/v1/users/invite` (`is_admin: true`).
5. Verify the email link via `POST /api/v1/onboarding/verify`, log in as the new superadmin, mint your own API key, and delete the disposable bootstrap account via `DELETE /api/v1/users/{bootstrap_id}` (`bootstrap_warning` becomes `false`).
