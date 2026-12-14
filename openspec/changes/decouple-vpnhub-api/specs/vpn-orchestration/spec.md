# Spec Delta

## Purpose

Preserves and evolves local Podman VPN orchestration, managed tunnel provisioning, Podman secrets handling, monitoring/SLA/webhooks, Forti SAML MFA capture, host-reboot recovery, SSE log streaming, and API-first batch tunnel import/export.

## ADDED Requirements

### Requirement: Local Podman VPN inventory and lifecycle control
The system SHALL synchronize local Podman VPN containers, allow authorized users to start, stop, and restart tunnels, reveal permitted secrets, and never expose raw `Config.Env` container environment variables through any API response.

#### Scenario: Container inspection never leaks Config.Env
- **WHEN** an authorized user fetches `GET /api/v1/vpns` or `GET /api/v1/vpns/{id}`
- **THEN** status, metrics, and non-secret parameters are returned without exposing container `Config.Env` variables

#### Scenario: Tunnel power action updates desired state
- **WHEN** a user with `perm_power` triggers `POST /api/v1/vpns/{id}/stop`
- **THEN** the Podman container stops, `desired_state` persists as `stopped`, and an audit event is recorded

### Requirement: Managed tunnel provisioning, Podman secrets, and host reboot recovery
Superadmins (`is_admin = true`) SHALL be able to create, update, inspect, and delete managed tunnels backed by Podman secrets (`vpnhub.<container>.{store,password,wgconf,snxconf}`) using `restart=on-failure` policy, and the server SHALL restore `desired_state = running` containers on host reboot via `bootstate` without altering `desired_state` from spontaneous Podman events.

#### Scenario: Host reboot restores desired running tunnels
- **WHEN** the host reboots (boot ID changes) and `vpnhub-api` starts
- **THEN** tunnels with `desired_state = running` are started while tunnels with `desired_state = stopped` remain stopped

### Requirement: Real-time SSE log streaming with clean cancellation
The system SHALL expose available container log sources (`GET /api/v1/vpns/{id}/logs/sources`) and stream logs via Server-Sent Events (`GET /api/v1/vpns/{id}/logs`) using header-based API authentication compatible with `fetch()` + `ReadableStream`, terminating underlying exec processes when the client disconnects.

#### Scenario: Client disconnects from file log stream
- **WHEN** an authenticated client closes an SSE stream reading a container log file
- **THEN** the server cancels the stream context and terminates the underlying container `tail` process

### Requirement: API-first batch tunnel import, export, and Forti SAML MFA
Superadmins SHALL be able to export individual or all managed tunnels, validate and batch-import `vpnhub-tunnels` v1 bundles directly via `POST /api/v1/tunnels/import`, and retrieve captured Forti SAML MFA URLs via `GET /api/v1/mfa`.

#### Scenario: Batch tunnel import validates and creates tunnels server-side
- **WHEN** a superadmin posts a valid `vpnhub-tunnels` v1 payload to `POST /api/v1/tunnels/import`
- **THEN** the API validates each spec, skips or reports conflicts deterministically, creates tunnels and Podman secrets, and returns per-tunnel results

### Requirement: Monitoring, SLA, webhooks, and SMTP delivery test
The monitor SHALL collect 1-minute traffic/uptime/latency samples, evaluate SLA thresholds, dispatch webhook notifications on tunnel state transitions, and allow authorized administrators to test both webhook (`POST /api/v1/settings/webhook-test`) and SMTP (`POST /api/v1/settings/smtp-test`) delivery via API.

#### Scenario: Administrator verifies SMTP configuration via API
- **WHEN** an administrator calls `POST /api/v1/settings/smtp-test` with a recipient address
- **THEN** the server attempts SMTP delivery using the configured mail settings and returns HTTP 204 on success or HTTP 502 with error detail on failure
