# Spec Delta

## Purpose

Enforces strict two-zone authentication separating human account sessions (`user + password`) from operational API access (`X-API-Key` + `X-API-Secret`), with a rigid limit of 3 active rotatable keys per user.

## ADDED Requirements

### Requirement: Strict separation between Account Zone and Operational Zone
Account management routes (`/api/v1/account/*`) SHALL authenticate exclusively via `Authorization: Bearer <account_session>` issued by `POST /api/v1/account/login` (`username/email + password`). Operational domain routes (`/api/v1/*` outside `/api/v1/onboarding/*` and `/api/v1/account/*`) SHALL authenticate exclusively via `X-API-Key` and `X-API-Secret` headers.

#### Scenario: API key rejected on Account Zone
- **WHEN** a client sends `X-API-Key` and `X-API-Secret` without an account session token to `POST /api/v1/account/keys` or `POST /api/v1/account/password`
- **THEN** the server rejects the request with HTTP 401

#### Scenario: Account session token rejected on Operational Zone
- **WHEN** a client sends only `Authorization: Bearer <account_session>` to `GET /api/v1/vpns` or `POST /api/v1/vpns/{id}/start`
- **THEN** the server rejects the request with HTTP 401

### Requirement: Configurable and revocable account sessions
Account sessions SHALL persist with a superadmin-configurable TTL (`account_session_ttl_hours`) and sliding expiration setting (`account_session_sliding`), and SHALL be immediately invalidated upon logout, password change, user disablement, or administrative session revocation.

#### Scenario: Session duration follows configured TTL
- **WHEN** a superadmin configures `account_session_ttl_hours` to 72 hours and a user logs in via `POST /api/v1/account/login`
- **THEN** the issued `account_session` expires 72 hours from issuance (and extends on activity when `account_session_sliding` is enabled)

#### Scenario: Password change invalidates other account sessions
- **WHEN** a user changes their password via `POST /api/v1/account/password`
- **THEN** all other active `account_sessions` for that user are immediately revoked

### Requirement: Rigid limit of 3 active rotatable API keys per user
Each user SHALL be permitted at most 3 concurrently active API keys (`revoked_at IS NULL` and unexpired). Creating a key SHALL return `api_key` and `api_secret` in plaintext exactly once, storing only a cryptographic hash of `api_secret` and validating it in constant time.

#### Scenario: Creating up to 3 API keys succeeds with one-time secret
- **WHEN** an authenticated user with fewer than 3 active keys calls `POST /api/v1/account/keys` with a unique active key name
- **THEN** the server returns HTTP 201 with `api_key` and `api_secret` once, and subsequent `GET /api/v1/account/keys` responses omit `api_secret`

#### Scenario: Fourth active key is rejected
- **WHEN** a user already has 3 active API keys and requests `POST /api/v1/account/keys` (including concurrent requests)
- **THEN** the server rejects the request with HTTP 409 without creating a fourth active key

#### Scenario: Revoking a key frees capacity and preserves audit identity
- **WHEN** a user revokes an active key via `DELETE /api/v1/account/keys/{id}`
- **THEN** requests using that key immediately fail with HTTP 401, the user can create a replacement key within the 3-key limit, and historical audit events retain user and key attribution

### Requirement: Disabled user and pending password change enforcement
Operational API keys belonging to a disabled user or a user flagged with `must_change_password = true` SHALL be denied access on operational routes.

#### Scenario: Disabled user key denied
- **WHEN** an administrator sets `disabled = true` on a user and a client calls an operational route with that user's valid API key
- **THEN** the server responds with HTTP 401 or 403 and blocks the operation

### Requirement: Operational audit attribution for user and API key
Every state-changing or audited operational request authenticated with `X-API-Key` + `X-API-Secret` SHALL record the acting user ID, API key ID, textual actor label, and client IP in the audit event log, and update `last_used_at` on the API key using throttled writes.

#### Scenario: Audited action records both user and key
- **WHEN** a user triggers `POST /api/v1/vpns/{id}/start` using API key `"panel-prod"`
- **THEN** an audit event is persisted referencing both the user and key IDs along with the key name in the actor snapshot
