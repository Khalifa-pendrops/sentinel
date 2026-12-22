# Plan coverage

A comparison of what is built against `Sentinel_Full_Product_Development_Plan.docx`, section by section. Written after the first Phase 4 baseline was verified live. Update it whenever a phase closes.

**Status words.** *Built*: exists and has been verified (unit tests, or run live). *Partial*: exists but misses stated requirements, which are listed in the notes. *Stub*: code exists but does nothing real yet. *Not started*.

## 1. Where we are, by phase (plan section 34)

| Phase | Status | Notes |
|---|---|---|
| 0 Foundation | Built | Monorepo, strict event validation, Docker images, CI workflows, Terraform (unapplied), and architecture/threat-model/API docs under `docs/`. |
| 1 Event Pipeline | Built | Ingestion, API-key auth, queue, database and Event Explorer work end to end. Hand-written strict schema validation and tenant stamping active. |
| 2 SDK | Built | Express and Fastify instrumentation, manual security events, redaction, bounded-memory queue (1000 items), drop-oldest overflow policy, max 5 in-flight batches, 10s request timeout, defensive middleware error handling. |
| 3 GCP | Built | Native REST Cloud Audit Log client, IAM / API key / Audit log listeners, normalizer to canonical `SentinelEvent`, polling service with cursor advancement, permission checks, CLI runner, unit tests. |
| 4 Detection | Built | Unexpected API key creation (app and GCP), repeated auth/authz failures, unseen endpoint baseline, unexpected IAM mutation (`SetIamPolicy`), unused service activation (`EnableService`), and sensitive endpoint access (`/admin`, `/credentials`, `/.env`). |
| 5 Correlation | Built | Stateful sliding-window correlation queries database history to correlate multi-stage attacks across batches, explicit `cross_domain` links between application and cloud, filtering unlinked detections. |
| 6 Attack Graph | Built | Multi-domain graph generation connecting detection, actor, and resource nodes across application and cloud infrastructure. |
| 7 Impact | Built | Deterministic `analyzeImpact` blast radius scoring (0–100), exposed capability classification, affected asset inventory, cross-domain containment check, explicit visibility gaps, and prioritized response actions exposed in pipeline, API, and dashboard. |
| 8 Attack Stories | Built | `generateAttackStory` synthesizes executive summaries, chronological attack progression tables, evidence audit breakdown, and actionable remediation guidance. |
| 9 AI Investigator | Built | Evidence-grounded `investigateIncident` engine with citation allowlist validation, optional Gemini provider (`GEMINI_API_KEY`), automatic deterministic offline fallback, `POST /v1/incidents/:id/investigate`, server-side dashboard proxy, and interactive `InvestigatorPanel` on `/incidents/[id]`. |
| 10 Remediation Verification | Built | Post-incident telemetry verification (`verifyRemediation`) distinguishing `verified`, `regressed`, `pending`, and `unknown` (never falsely verifying silent domains), exposed via `GET /v1/incidents/:id/remediation`, server-side proxy, and live `RemediationPanel` on `/incidents/[id]`. |

## 2. Section by section

### Architecture and model (sections 4 to 7)

| Section | Requirement | Status | Notes |
|---|---|---|---|
| 4 | Application and cloud are separate observation domains | Built | Separate packages (`sdk-node`, `connectors/gcp`); only the application side produces data so far. |
| 5.1 | Application sensor: Node and TypeScript, Express, Fastify, Koa | Partial | Express and Fastify done, Koa not. No OpenTelemetry. |
| 5.2 | Cloud sensor, read-only | Stub | Listeners return empty arrays. |
| 5.3 | Evidence-driven correlation | Partial | See Phase 5. |
| 6 | Canonical event model | Built | Matches the interface. `securitySignals`, `traceId` and `spanId` exist but nothing fills them. |
| 7 | Evidence, derived fact, inference kept distinct | Partial | Detections carry an evidence level. There is no derived-fact or inference layer in the data or the UI. |

### Sensors (sections 8 to 11)

| Section | Requirement | Status | Notes |
|---|---|---|---|
| 8 | HTTP method, route, status, latency, request id | Built | Route is the matched pattern where the framework gives one. Verified live on both demos. |
| 8 | Trace id, actor | Not started | Middleware does not extract either. |
| 8 | Login, logout, failed login, authorization events | Partial | Available as manual calls. Nothing is captured automatically. |
| 8 | Suspicious-request signals (injection, traversal, SSRF, enumeration) | Not started | |
| 9 | No secrets collected by default | Built | Key-pattern redaction in the SDK and again in ingestion; query strings stripped from the target. |
| 9 | Configurable redaction, hashing, pseudonymization, allowlists, sampling | Partial | Only a fixed deny-list of key patterns. The SDK config does not expose it. |
| 10 | Async delivery, batching, bounded-backoff retries | Built | |
| 10 | Timeouts, circuit breaker, bounded memory, local buffering, priority dropping | Built | 10s AbortSignal timeout, bounded 1000-item queue with drop-oldest policy, max 5 in-flight batches. |
| 10 | SDK must never take down the app | Built | Delivery errors caught; middleware finish handler wrapped in defensive try/catch. |
| 11 | GCP connector, least privilege | Built | Querying Cloud Logging v2 entries API with permission check and cursor advancement. |

### Detection and analysis (sections 12 to 23)

| Section | Requirement | Status | Notes |
|---|---|---|---|
| 12.1 | Unexpected API key creation | Built | Fires on application `api_key.create` and GCP `CreateApiKey`. |
| 12.1 | Repeated authorization failures | Built | Verified live. Repeated authentication failures added as well. |
| 12.1 | Unexpected IAM change; previously unused service activation; sensitive endpoint access | Built | All three built: `unexpected-iam-change` (`SetIamPolicy`), `unused-service-activation` (`EnableService`), and `sensitive-endpoint-access` (`/admin`, `/credentials`, `/.env`). |
| 12.2 | Behavioral baselines | Partial | One of five: normal endpoints. Working hours, identities and projects, resource creation, API usage and billing are not started. |
| 12.3 | Sequence detection | Not started | |
| 12.4 | Cross-domain detection | Built | Statefully correlates application and cloud detections across 5-minute sliding window with database history. |
| 13 | AI and agentic classification | Not started | The plan says "eventually". |
| 14 | Incident engine | Built | Incidents created with clustered detections, severity, cross-domain links, and attack stories. |
| 15 | Attack graph | Built | Constructs detection, actor, and resource nodes with evidence-labelled edges across application and cloud domains. |
| 16 | Impact analysis | Built | `analyzeImpact` scores blast radius deterministically from confirmed/suspected capabilities and cross-domain links, surfaces explicit visibility gaps, and powers `/v1/incidents` and `/incidents/[id]`. |
| 17 | AI investigator | Built | Strictly grounded in `EvidenceBundle` (facts, citations, blast radius, visibility gaps). Validates/strips fabricated citations, marks `deterministic` vs `llm` mode explicitly, and returns `unknown` for unsupported claims. |
| 18 | Remediation recommendations and verification | Built | Attack story produces actionable remediation steps; `verifyRemediation` evaluates post-incident telemetry to mark each check `verified`, `regressed`, `pending`, or `unknown` with evidence citations. |
| 19 | Adaptive telemetry | Not started | |
| 20 | Telemetry gaps | Built | `getTelemetryFreshness` + `GET /v1/telemetry/gaps` reports stale integrations and missing active domains (`healthy` / `degraded` / `blind`), surfaced as a banner on `/incidents`. |
| 21 | Self-monitoring | Not started | Structured logs only. |
| 22 | Rule format: versioned, explainable, testable, data-driven | Not started | Rules are TypeScript. They are testable and carry a description; they are not versioned or data-driven. |
| 23 | Baselines and false positives | Partial | Learning lag, minimum sample, and exclusion of already-detected events are built and verified. Missing: marking findings Legitimate, Malicious or Unknown, and expiring exceptions. |

### Platform (sections 24 to 31)

| Section | Requirement | Status | Notes |
|---|---|---|---|
| 24 | Data architecture | Partial | Have: organizations, API keys, events (JSONB payload), detections, incidents. Missing: users, applications, integrations, evidence, identities, detection rules, attack graphs, recommendations, admin audit log, object storage. |
| 25 | Ingestion: authentication, idempotency, queue, async workers | Built | Verified live, including recovery after a queue outage. |
| 25 | Rate limiting, strict schema validation, normalize and enrich stages | Built (In-Memory RL) | Hand-written strict validator, batch cap (100), GCP normalization, and per-key sliding-window rate limiter (`429` + `Retry-After`, default `120/min`) active in `apps/ingestion`. Distributed rate limiter needed for multi-instance scale. |
| 26 | Organization id on every tenant-owned record | Partial | Events, incidents and API keys carry it. Detections do not; it is only reachable through their event. |
| 26 | Derive tenant from authenticated context | Partial | The server rejects a mismatched client-supplied id, but the SDK still has to send one (see deviations). |
| 26 | Isolation at API, database, queue, worker | Partial | API scoping and a worker guard exist. No row-level security. One shared topic. |
| 26 | Roles; separate SDK and dashboard credentials; audit of admin actions | Partial | Separate dashboard authentication (`POST /v1/auth/login`, `GET /v1/auth/me`, `HttpOnly` session cookies), `scrypt` passwords, and RBAC (`viewer` / `responder` / `admin`) built. Admin action audit log remains post-MVP. |
| 27 | Cloud Run, Pub/Sub, managed Postgres, Terraform | Partial | Docker images built. Terraform defined and never applied. Postgres is Supabase. Pub/Sub is the local emulator. Cloud Storage and Secret Manager unused. |
| 28 | Technology stack | Built | Fastify, Next.js, Postgres with Prisma, Pub/Sub, Docker. No OpenTelemetry. |
| 29 | Repository structure | Built | Matches, plus `examples/`. The `docs/` folders hold nothing as far as I know. |
| 30 | Security of Sentinel itself | Partial | Have: hashed keys with timing-safe comparison, redaction before storage, TLS to the database, read-only connector account. Missing: admin audit logs, dependency, SAST, container and secret scanning, SBOM, signed builds, managed secrets (env files today), penetration testing. |
| 31 | Evidence integrity (hash chain) | Not started | |

### Product (sections 32 to 37)

| Section | Requirement | Status | Notes |
|---|---|---|---|
| 32 | Dashboard: overview, incidents, incident page | Built (Basic) | Events explorer (`/`), Incidents overview (`/incidents`), and Incident Detail (`/incidents/[id]`) with timeline, attack graph, impact analysis, remediation, and markdown report. No user auth yet (uses server-side API key). |
| 33 | Flagship scenario | Built | Verified end-to-end in automated integration test with application reconnaissance, API key creation, GCP Cloud Audit Log SetIamPolicy ingestion, cross-domain correlation, attack graph, and critical attack story. |
| 35 | MVP non-goals | Respected | No second cloud, no ML, no extra SDK languages. |
| 37 | Mean Time to Understand | Not started | Nothing measures it. |

### Non-negotiable principles (section 38)

| Principle | Status |
|---|---|
| Application and cloud are separate domains | Holding |
| Correlation is evidence-driven | Holding in the code; thin in practice (see Phase 5) |
| Evidence, derived facts and inference distinguishable | Not yet |
| Never claim an attack without evidence; never claim AI behavior | Holding (conservative evidence tiers) |
| Unknown is a valid conclusion | In the data model only; not visible anywhere |
| Telemetry gaps visible | Not yet |
| SDK never takes down the application | Mostly; see section 10 gaps |
| Secrets not collected by default | Holding |
| Every tenant strongly isolated | Partial |
| AI grounded in structured evidence | Not applicable yet |
| Simplicity over microservices | Holding |
| Destructive remediation needs authorization | Not applicable yet |
| Major decisions documented | Holding (README decision log); `docs/` is empty |

### Instructions for the coding agent (section 39)

| Instruction | Status |
|---|---|
| Every major component has tests | Partial. Tests cover detection rules, history rules, baseline rule, redaction and endpoint naming. Ingestion, workers, auth, db, the SDK client, correlation and the attack graph have none. |
| Every external input validated | Partial (see section 25) |
| Document significant deviations and obtain approval | Partial. See the next section. |

## 3. Deviations from the plan

Section 39 asks for deviations to be documented and approved. These are the ones I found. None is decided until you say so.

| # | Deviation | Plan says | Proposed resolution |
|---|---|---|---|
| 1 | The SDK config and every event carry a client-supplied `organizationId`; the server rejects a mismatch | Section 8's `init` takes no organization; section 26 says derive tenant from authenticated context | Ingestion stamps the organization from the API key, and the SDK drops the config field. Safer and matches the plan. |
| 2 | The dashboard calls the API with an ingestion key | Section 26: separate SDK and dashboard credentials | Introduce dashboard authentication when the incident pages are built; record as a known gap until then. |
| 3 | SDK package and API are `@sentinel/sdk-node` with `expressMiddleware()` and `fastifyPlugin()` | Section 8 shows `@sentinel/node` and one `middleware()` | Accept: the package name matches section 29's `sdk-node`, and the two frameworks need different hooks. Record the decision. |
| 4 | CircleCI and Docker Hub added; GitHub Actions workflow blocked | Section 27: GitHub Actions with Workload Identity Federation | Record both; revisit once the GitHub billing lock clears. |
| 5 | Postgres is hosted on Supabase | Section 27: managed PostgreSQL on Google Cloud | The wording allows it; record the hosting choice and its consequence (no Cloud SQL in Terraform). |
| 6 | Correlation and graph engines were built before Phase 3 | Phases are meant to be sequential | Deliberate, since they only need SDK data. The cost: correlation is wired to single events, so cross-event correlation is still to do. |
| 7 | README said Phase 0 was complete | Phase 0 includes PRD, architecture, threat model, API specification | Corrected. The four documents still need writing. |

## 4. Recommended order from here

The plan's MVP is: application telemetry, Google Cloud telemetry, normalization, deterministic detection, cross-domain correlation, incident timeline, attack graph and an evidence-backed explanation. Today only the application half exists, which is why Phase 3 is the critical path.

1. **Small security fixes first** (each is a few hours at most): strict event validation in `event-schema`, organization derived from the key (deviation 1), an explicit SDK request timeout and a try/catch around the middleware handler, and a bound on in-flight deliveries.
2. **Phase 0 documents:** a threat model and an API specification are the useful two; a short architecture document can reuse the README diagram.
3. **Phase 3 for real:** connector against `testbox-3cc16`: audit logs normalized into `SentinelEvent` with source `gcp`, API-key creation, IAM changes and service enablement, then the credentials decision (impersonation over a key file), then connector health.
4. **Rules that need that data:** unexpected IAM change, previously unused service activation, and the "unexpected" signals on API key creation.
5. **Phase 5 for real:** correlation that reads earlier events and detections from the database, so identity, time and resource links work across events and across the two domains; then full incident fields, a stored attack graph and an incident timeline.
6. **Flagship scenario** (section 33) as the acceptance test, then the incident page, impact analysis, stories, the AI investigator and remediation verification.