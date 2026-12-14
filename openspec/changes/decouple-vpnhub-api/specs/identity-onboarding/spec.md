# Spec Delta

## Purpose

Manages verified user onboarding via SMTP email confirmation, superadmin-controlled domain whitelisting, disposable first-boot bootstrap administration, and profile-based RBAC authorization.

## ADDED Requirements

### Requirement: Disposable bootstrap superadmin on empty database
When the user store is empty on startup, the system SHALL create a single disposable bootstrap superadmin account, print its one-time credentials once to standard output, and report `bootstrap_warning: true` on onboarding config, login, account, and operational identity responses until a verified non-bootstrap active superadmin exists and the bootstrap account is removed.

#### Scenario: First startup with zero users
- **WHEN** the server starts against a database containing zero users
- **THEN** a disposable superadmin (`is_bootstrap = true`, `is_admin = true`) is created, its username and initial password are printed once to stdout, and `bootstrap_warning` is `true`

#### Scenario: Bootstrap warning clears only after replacement and removal
- **WHEN** a verified non-bootstrap superadmin exists and removes the disposable bootstrap account
- **THEN** subsequent identity responses report `bootstrap_warning: false`

#### Scenario: Refusal to delete the last active superadmin
- **WHEN** an administrator attempts to delete or disable the only active superadmin account
- **THEN** the server rejects the request with HTTP 409

### Requirement: Email verification required prior to user creation
No user account (other than the disposable bootstrap admin) SHALL be created in `users` until its email ownership is confirmed through an unexpired, single-use verification token delivered via SMTP.

#### Scenario: Pending signup does not create an active user before verification
- **WHEN** a user submits signup details via `POST /api/v1/onboarding/signup`
- **THEN** a pending registration with a hashed token and expiration TTL is stored, an email is sent via SMTP, and the user cannot log in until `POST /api/v1/onboarding/verify` succeeds

#### Scenario: Expired or already consumed verification token
- **WHEN** a client submits an expired, unknown, or previously consumed token to `POST /api/v1/onboarding/verify`
- **THEN** the server rejects the request with HTTP 400 or 410 and creates no user record

### Requirement: Domain whitelist controls self-signup versus invitation-only onboarding
The system SHALL maintain an `allowed_email_domains` setting editable exclusively by superadmins (`is_admin = true`). Self-signup SHALL be enabled only when `allowed_email_domains` is non-empty and the submitted email domain matches an allowed domain; when empty, user creation SHALL only occur via administrator invitation (`POST /api/v1/users/invite`).

#### Scenario: Self-signup attempted when whitelist is empty
- **WHEN** `allowed_email_domains` is empty and a client calls `POST /api/v1/onboarding/signup`
- **THEN** the server rejects the request with HTTP 403 indicating self-registration is disabled

#### Scenario: Self-signup with disallowed domain
- **WHEN** `allowed_email_domains` contains `example.com` and a client submits `user@other.org` to `POST /api/v1/onboarding/signup`
- **THEN** the server rejects the request with HTTP 403

#### Scenario: Self-signup with whitelisted domain starts with zero VPN access
- **WHEN** a user completes verification via `signup` for an allowed domain
- **THEN** the created user has `is_admin = false` and zero assigned profiles until an administrator assigns access

#### Scenario: Administrator invites user regardless of whitelist
- **WHEN** an authorized administrator creates an invitation via `POST /api/v1/users/invite` with an email and optional initial profiles
- **THEN** an SMTP verification link is sent, and upon calling `POST /api/v1/onboarding/verify` with the invited user's chosen password, the user is created with verified email and the pre-assigned profiles attached

#### Scenario: Non-superadmin attempts to modify domain whitelist or escalate superadmin
- **WHEN** a user with `perm_settings = true` but `is_admin = false` attempts to modify `allowed_email_domains` or invite/promote an `is_admin = true` user
- **THEN** the server rejects the operation with HTTP 403

### Requirement: Profile-based RBAC access enforcement
The system SHALL evaluate operational permissions as the union of assigned profiles (`perm_power`, `perm_edit`, `perm_reveal`, `perm_settings`, `all_vpns`) per VPN, with `is_admin = true` granting full administrative and tunnel configuration access.

#### Scenario: User access is scoped to assigned profiles
- **WHEN** a non-admin user queries VPNs, dashboard metrics, or events
- **THEN** only VPNs included in the user's assigned profiles (or all VPNs if a profile sets `all_vpns`) are returned, and actions lacking `perm_power`, `perm_edit`, or `perm_reveal` return HTTP 403
