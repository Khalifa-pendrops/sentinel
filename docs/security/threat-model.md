# Sentinel Threat Model

This document captures Sentinel's trust boundaries, implemented controls, and open pre-production risks.

## Trust Boundaries

1. **Client / Sensor → `apps/ingestion`**: Untrusted external HTTP boundary. Events may be malformed, oversized, spoofed with a wrong `organizationId`, or replayed.
2. **`apps/ingestion` → Database & Pub/Sub**: Redacted canonical envelopes persisted before publication.
3. **`apps/workers` → Database**: Mixed-organization batches are rejected outright before detection or persistence.
4. **Browser → `apps/dashboard` → `apps/api`**: API keys never leave the Next.js server process; interactive actions proxy through server-side Route Handlers.
5. **`apps/api` → External LLM (Gemini)**: Only the redacted, incident-scoped `EvidenceBundle` is transmitted. Raw credentials and other tenants' data are never included.

## Controls Implemented

| Threat | Mitigation | Location |
| --- | --- | --- |
| Cross-tenant spoofing | Server derives `organizationId` exclusively from the authenticated API key; mismatched client IDs return `403` and log a warning | `apps/ingestion/src/routes.ts` |
| API-key leakage at rest | Keys hashed with salt (`SENTINEL_INGESTION_API_KEY_SALT`) and compared in constant time | `packages/auth` |
| Secret leakage in telemetry | Recursive key-pattern redaction and query/fragment stripping applied in **both** SDK and ingestion before persistence or queuing | `packages/redaction`, `packages/sdk-node`, `apps/ingestion` |
| Event flooding / DoS | Per-key sliding-window rate limiter (`INGESTION_RATE_LIMIT_PER_MIN`, default `120/min`) returning `429` with `Retry-After`; batch cap of 100 (`413`) | `apps/ingestion/src/rate-limit.ts`, `apps/ingestion/src/routes.ts` |
| Malformed payloads / prototype pollution | Strict hand-written schema validator checks types, enums, lengths, and max nesting depth (8), reconstructing clean objects | `packages/event-schema` |
| Duplicate / partial publish loss | Idempotent `saveEvent` + `publishedAt` / stored `envelope` re-publish (never republishes modified retry bodies) | `packages/db/src/events.ts`, `apps/ingestion/src/routes.ts` |
| Concurrent DB deadlocks | Deterministic sorted ID locking + retry on `40P01`/`P2002`/`P2034` + worker `flowControl.maxMessages: 5` | `packages/db/src/incidents.ts`, `apps/workers/src/consumer.ts` |
| LLM hallucination & citation forgery | Strict `allowedCitations` allowlist validation strips invented IDs and downgrades uncited `evidence` claims to `unknown`; transient failures fall back to deterministic mode | `packages/attack-graph/src/investigator.ts` |
| False sense of security on silent sensors | Telemetry gap detection (`GET /v1/telemetry/gaps`) and remediation status `unknown` when a domain sends zero post-incident events | `apps/api/src/telemetry.ts`, `packages/attack-graph/src/remediation.ts` |
| Open CORS in production | `apps/api` refuses to start in production without explicit `ALLOWED_ORIGINS` | `apps/api/src/server.ts` |
| Separate dashboard user auth & RBAC | HMAC-SHA256 signed session tokens (`SENTINEL_AUTH_SECRET`), `scrypt` salted password hashing, `HttpOnly` SameSite=Lax cookie via Next.js proxy, and role permissions (`viewer` / `responder` / `admin`; `403` on unauthorized actions). Disable API-key read fallback in production via `ALLOW_API_KEY_READ_FALLBACK=false` and enforce login with `SENTINEL_REQUIRE_AUTH=true`. | `packages/auth`, `apps/api/src/routes.ts`, `apps/dashboard/src/lib/session.ts` |
| Over-privileged cloud connector | Read-only GCP roles only: `roles/logging.viewer`, `roles/iam.securityReviewer`, `roles/serviceusage.apiKeysViewer` | `connectors/gcp` |

## Open Pre-Production Risks

1. **Identity provider & DB-backed users**: Dashboard users are currently sourced from `SENTINEL_DASHBOARD_USERS` (`scrypt`-hashed JSON env var). Move to database-backed users/SSO (OIDC/SAML) with session revocation before large-team rollout.
2. **Distributed rate limiting**: `apps/ingestion` rate limits in memory per instance. Move counters to Redis/Memorystore or Cloud Armor before scaling horizontally.
3. **Database Row-Level Security (RLS)**: Tenant isolation is enforced in application queries today. Add Postgres RLS policies as defense-in-depth before multi-tenant production hosting.
4. **Secret management**: Development uses local `.env` files. Production should use GCP Secret Manager and Workload Identity Federation (no long-lived service account key files).
5. **Global event ID namespace**: `Event.id` is globally unique rather than `(organizationId, id)`. Switch to a composite unique constraint before onboarding untrusted external tenants.
6. **Admin audit log & evidence hash chain**: Not yet implemented; required for forensic tamper-evidence in production.
