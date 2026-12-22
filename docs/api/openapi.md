# Sentinel API Specification

## Authentication

- **Ingestion (`apps/ingestion`)**: requires `x-sentinel-api-key: sk_...`.
- **Dashboard & Query API (`apps/api`)**: accepts either:
  - `Authorization: Bearer <sessionToken>` (preferred — issued by `POST /v1/auth/login`, enforces RBAC: `viewer` / `responder` / `admin`), or
  - `x-sentinel-api-key: sk_...` when `ALLOW_API_KEY_READ_FALLBACK` is not set to `false`.

Tenant context (`organizationId`) is always derived from the authenticated credential.

### `POST /v1/auth/login`
Authenticates a configured dashboard user (`SENTINEL_DASHBOARD_USERS`, `scrypt` hashed passwords) and issues an HMAC-SHA256 signed session token (`SENTINEL_AUTH_SECRET`).
- **Body**: `{ "email": string, "password": string }`
- **200**: `{ token, expiresAt, user: { sub, email, role, organizationId }, permissions[] }`
- **401**: invalid email or password
- **503**: dashboard auth env vars not configured

### `GET /v1/auth/me`
Returns the active dashboard session user and granted permissions. Strictly requires `Authorization: Bearer <sessionToken>`.
- **200**: `{ user: { sub, email, role, organizationId }, permissions[] }`
- **401**: missing, invalid, or expired token

---

## Ingestion Service (`apps/ingestion`, default port `8080`)

### `GET /health`
Unauthenticated liveness probe.
- **200**: `{"status": "ok"}`

### `POST /v1/events`
Ingests a single canonical event or a batch array (max `100` events).
- **Headers**: `Content-Type: application/json`, `x-sentinel-api-key`
- **Response headers**: `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `Retry-After` on `429`
- **Status codes**:
  - `202` — single: `{"accepted": true}` or `{"accepted": true, "duplicate": true}`; batch: `{"results": [{id, status, reason?}]}`
  - `400` — invalid event payload (includes offending field in `reason`)
  - `401` — missing or invalid API key
  - `403` — client-supplied `organizationId` mismatches the authenticated key
  - `413` — batch exceeds 100 events
  - `429` — per-key rate limit exceeded (`INGESTION_RATE_LIMIT_PER_MIN`, default `120/min`)

---

## Query & Analysis API (`apps/api`, default port `8081`)

### `GET /health`
Readiness probe verifying Postgres connectivity.
- **200**: `{"status": "ok", "db": "connected"}`
- **503**: `{"status": "error", "error": "..."}`

### `GET /v1/events`
Lists tenant-scoped normalized events (newest first, cursor-paginated).
- **Query params**: `actionType?`, `since?` (ISO), `until?` (ISO), `limit?` (1–100, default 25), `cursor?`
- **200**: `{ "events": Event[], "nextCursor": string | null }`

### `GET /v1/incidents`
Lists non-empty correlated incidents with derived severity, blast radius score, affected domains, and evidence summary.
- **Query params**: `limit?` (1–100, default 25), `cursor?`
- **200**: `{ "incidents": IncidentSummary[], "nextCursor": string | null }`

### `GET /v1/incidents/:id`
Returns full incident reconstruction for the authenticated tenant.
- **200**: `{ id, organizationId, createdAt, detections, links, attackGraph, attackStory, impact }`
- **404**: `{"error": "incident not found"}` (also returned if the incident belongs to another organization)

### `POST /v1/incidents/:id/investigate`
Evidence-grounded incident Q&A. Uses Gemini (`GEMINI_API_KEY` / `SENTINEL_INVESTIGATOR_API_KEY`, default `gemini-3.5-flash-lite`) when configured; strips unverified citations and automatically falls back to deterministic offline mode on error or missing key.
- **Body**: `{ "question": string }` (non-empty, max 500 characters)
- **200**: `{ incidentId, question, mode: "deterministic" | "llm", confidence: "confirmed" | "suspected" | "unknown", answer, claims[], visibilityGaps[], followUpQuestions[], providerNote? }`
- **400**: invalid `id` or `question`
- **404**: incident not found

### `GET /v1/incidents/:id/remediation`
Evaluates post-incident telemetry against incident-specific remediation checks.
- **200**: `{ incidentId, overallStatus: "verified" | "regressed" | "pending" | "unknown", checkedAt, incidentEndedAt, observationWindowMs, postIncidentEventCount, checks[], summary }`
- **404**: incident not found

### `GET /v1/telemetry/gaps`
Reports freshness of telemetry sources and missing active domains (`application`, `cloud`).
- **Query params**: `staleMinutes?` (default `60`)
- **200**: `{ checkedAt, staleThresholdMs, overallStatus: "healthy" | "degraded" | "blind", sources[], staleSources[], missingDomains[], summary }`
