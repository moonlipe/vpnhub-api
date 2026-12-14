# Spec Delta

## Purpose

Provides an independent, API-first REST server with native OpenAPI 3.1 contracts, interactive documentation, structured errors, CORS policy enforcement, and startup/readiness health diagnostics decoupled from any frontend bundle or VPN containers.

## ADDED Requirements

### Requirement: Standalone API execution without embedded frontend
The API server SHALL start and serve requests independently of any frontend static assets or running VPN containers, exposing versioned REST endpoints under `/api/v1/*`.

#### Scenario: API serves without frontend assets or running VPNs
- **WHEN** the server starts with no frontend assets and zero running VPN containers
- **THEN** the HTTP server binds its configured listen address and responds to `/healthz` and `/api/v1/*` requests

#### Scenario: Unknown API route returns structured error
- **WHEN** a client requests an unregistered route under `/api/v1/*`
- **THEN** the server responds with HTTP 404 and an RFC 9457 `application/problem+json` body

### Requirement: OpenAPI 3.1 contract and interactive documentation
The system SHALL generate an OpenAPI 3.1 specification directly from registered API operations, serve interactive Swagger/OpenAPI UI at `/docs` and raw specification at `/openapi.json`, and support exporting the specification to a YAML file via CLI subcommand without starting the HTTP server.

#### Scenario: Client fetches OpenAPI specification and UI
- **WHEN** a client requests `GET /openapi.json` or `GET /docs`
- **THEN** the server responds with HTTP 200 containing the valid OpenAPI 3.1 document or interactive documentation UI

#### Scenario: CI exports OpenAPI YAML offline
- **WHEN** the binary is invoked with the OpenAPI export subcommand targeting an output file path
- **THEN** it writes the complete OpenAPI 3.1 YAML schema including security schemes and schemas without requiring database or Podman connectivity

### Requirement: Configurable Cross-Origin Resource Sharing (CORS)
The server SHALL support configurable allowed origins, methods, and headers (including `Authorization`, `X-API-Key`, `X-API-Secret`, and `Content-Type`) to enable consumption from a separately hosted frontend panel while rejecting disallowed cross-origin browser preflight requests.

#### Scenario: Allowed frontend origin performs preflight request
- **WHEN** a browser sends an `OPTIONS` preflight request from a configured allowed origin requesting `X-API-Key` and `X-API-Secret` headers
- **THEN** the server returns CORS allow headers matching the configured origin and allowed headers

#### Scenario: Unlisted origin is not granted CORS headers
- **WHEN** a request arrives with an `Origin` header not present in the configured allowlist
- **THEN** the server omits `Access-Control-Allow-Origin` for that origin

### Requirement: Health and dependency diagnostics
The system SHALL expose `GET /healthz` reporting database and Podman socket connectivity independently, allowing operators to start the API even when the local Podman socket is temporarily unreachable.

#### Scenario: Database healthy and Podman reachable
- **WHEN** `GET /healthz` runs while SQLite and Podman socket both respond
- **THEN** it returns HTTP 200 with `db: "ok"` and `podman: "ok"`

#### Scenario: Podman socket unreachable
- **WHEN** `GET /healthz` runs while SQLite is healthy but the Podman socket is unavailable
- **THEN** it returns HTTP 503 with `db: "ok"` and the Podman error detail, without crashing the API process
