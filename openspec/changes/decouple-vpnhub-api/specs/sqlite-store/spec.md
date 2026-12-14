# Spec Delta

## Purpose

Persists all operational, identity, RBAC, time-series metric, and audit state in a single self-contained SQLite database with safe concurrency, referential integrity, and clean repository boundaries.

## ADDED Requirements

### Requirement: Concurrent-safe SQLite initialization and migrations
The storage layer SHALL initialize `vpnhub.db` with WAL journaling, foreign key enforcement, busy timeout, separated serialized writer and concurrent read-only pools, and idempotent versioned schema migrations covering users, `pending_registrations`, `account_sessions`, `api_keys`, RBAC profiles, `vpns`, `samples`, `events`, and `settings`.

#### Scenario: Concurrent reads and writes execute without SQLITE_BUSY failures
- **WHEN** multiple concurrent API reads (inventory, dashboard metrics, API key lookup) execute simultaneously with background metric writes and API key creation
- **THEN** read queries run concurrently via the read-only pool and writes serialize cleanly via the single-connection writer pool

#### Scenario: Enforce uniqueness of verified user emails while allowing bootstrap
- **WHEN** two non-bootstrap users attempt to register with the same email (case-insensitive)
- **THEN** the uniqueness constraint rejects the duplicate while still permitting the disposable bootstrap account with an empty email

### Requirement: Bounded retention for metrics and events
The storage layer SHALL periodically purge expired `pending_registrations`, expired `account_sessions`, old `samples`, and old `events` according to configured retention policies so database growth remains bounded.

#### Scenario: Expired tokens and stale telemetry are cleaned up
- **WHEN** the retention job runs after tokens expire and telemetry exceeds retention age
- **THEN** expired sessions/pending registrations and stale samples/events are removed without affecting active configuration or user records
