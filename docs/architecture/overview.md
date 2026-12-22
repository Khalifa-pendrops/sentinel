# Sentinel Architecture Overview

Sentinel correlates independent **application-layer** and **cloud-layer** telemetry into evidence-graded incident narratives, attack graphs, blast-radius assessments, grounded AI investigations, and post-incident remediation checks.

## High-Level Pipeline

```mermaid
flowchart LR
  SDK["Application SDK\n(@sentinel/sdk-node)"] --> ING["apps/ingestion\n(Auth · Rate Limit · Redact · Validate)"]
  GCP["GCP Connector\n(connectors/gcp)"] --> ING
  ING --> DB[("PostgreSQL\n(Prisma / Supabase)")]
  ING --> PS["Pub/Sub Queue\n(sentinel-events-dev)"]
  PS --> WRK["apps/workers\n(Flow Control: 5)"]
  WRK --> DET["Detection Engine\n(Single · History · Baseline)"]
  DET --> COR["Correlation Engine\n(Sliding Window · Cross-Domain)"]
  COR --> AG["Attack Graph · Story · Impact"]
  AG --> DB
  DB --> API["apps/api\n(Tenant-Scoped REST API)"]
  API --> UI["apps/dashboard\n(Next.js App Router SSR)"]
```

## Observation Domains

- **Application domain** (`application`, `express`, `fastify`): HTTP requests (route pattern, method, status, duration), authentication events, authorization decisions, and security events captured by `@sentinel/sdk-node`.
- **Cloud domain** (`gcp`, `cloud`): Read-only GCP Cloud Audit Logs (IAM policy mutations, API key creation, service enablement) normalized into canonical `SentinelEvent` envelopes by `connectors/gcp`.

## Core Principles

1. **Evidence tiers**: Every detection, claim, and remediation check distinguishes `confirmed`, `suspected`, `not_detected`, and `unknown`.
2. **Deterministic reconstruction**: Correlation links (`shared_trace`, `shared_actor`, `shared_resource`, `time_window`, `cross_domain`), attack graphs, stories, and impact scores are derived deterministically from persisted `Incident`, `Detection`, and `Event.envelope` records.
3. **Unknown is a valid conclusion**: Silent sensors report telemetry gaps (`GET /v1/telemetry/gaps`) and remediation status `unknown`, never false `verified` greens.
4. **Grounded AI**: `investigateIncident` builds a strict `EvidenceBundle` with an `allowedCitations` allowlist. Any LLM citation not in the allowlist is stripped, and provider failures fall back honestly to `deterministic` mode.
5. **Simplicity over microservices**: Three backend services (`ingestion`, `workers`, `api`), one Next.js dashboard, and shared internal TypeScript packages in a single Yarn workspace monorepo.

## Package Responsibilities

| Package / App | Responsibility |
| --- | --- |
| `packages/event-schema` | Canonical `SentinelEvent` contract and strict hand-written validator |
| `packages/redaction` | Recursive secret-key redaction and URL query/fragment stripping |
| `packages/auth` | API-key SHA-256 hashing with salt and timing-safe comparison |
| `packages/sdk-node` | Express/Fastify middleware, bounded queue, retries, client-side redaction |
| `connectors/gcp` | Read-only Cloud Logging v2 client, normalizer, polling cursor, `gcloud` token refresh |
| `packages/db` | Prisma client, tenant-scoped queries, deadlock-safe incident persistence |
| `packages/detection-engine` | Deterministic, history-aware, and baseline detection rules |
| `packages/correlation-engine` | Stateful sliding-window and cross-domain correlation |
| `packages/attack-graph` | Attack graph, narrative story, impact analysis, AI investigator, remediation verifier |
| `apps/ingestion` | HTTP ingestion (`POST /v1/events`, `GET /health`), per-key rate limiting, Pub/Sub publisher |
| `apps/workers` | Pub/Sub consumer running the full analysis pipeline |
| `apps/api` | Read & investigation REST API (`GET /v1/events`, `/v1/incidents`, `/v1/telemetry/gaps`, etc.) |
| `apps/dashboard` | Server-rendered Next.js UI keeping `SENTINEL_API_KEY` strictly server-side |
