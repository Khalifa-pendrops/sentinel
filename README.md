# Sentinel

Attack reconstruction platform: correlates independent application-layer and cloud-layer telemetry into evidence-graded incident narratives. Full spec: `Sentinel_Full_Product_Development_Plan.docx`.

---

## The Story Behind Sentinel

### The Problem: The Visibility & Correlation Chasm
Modern security incidents rarely stay confined to a single layer. An attacker might exploit an application vulnerability, escalate privileges via an authentication token, pivot to a cloud environment (e.g., generating rogue GCP service account keys), and exfiltrate data from cloud storage.

Today, defending against these multi-stage attacks is painful and fragmented:
- **Siloed Telemetry**: Application logs (APMs, web servers), identity providers, and cloud audit logs (GCP Cloud Audit Logs, AWS CloudTrail) live in separate systems with incompatible schemas.
- **Manual, Slow Triage**: Incident responders must manually cross-reference timestamps, IP addresses, trace IDs, and user identities across disparate consoles to piece together what happened.
- **Assumptions vs. Evidence**: Heuristics and automated tools often hallucinate or guess attack paths without providing audit-grade proof, leaving security teams uncertain about the true blast radius.

### The Solution: Evidence-Graded Attack Reconstruction
**Sentinel** solves this by establishing a unified, automated attack reconstruction pipeline. It ingests independent, heterogeneous telemetry from both the application tier (via native SDKs) and cloud providers (via cloud connectors), standardizes them into canonical event envelopes, and automatically pieces together the full incident lifecycle.

---

## Core Pillars & Philosophy

1. **Evidence-Graded Narratives (No Guesswork)**
   Every reconstructed step and event in Sentinel is tagged with an explicit certainty tier:
   - `confirmed`: Supported by hard cryptographic, audit-log, or deterministic trace evidence.
   - `suspected`: High contextual correlation without direct causal proof.
   - `not_detected`: Actively probed or queried, with no corresponding telemetry found.
   - `unknown`: Visibility gaps where telemetry was unavailable or unmonitored.

2. **Deterministic & Pivot-Based Correlation**
   Relationships between events are formed strictly through verifiable links:
   - `shared_trace`: Direct distributed tracing propagation.
   - `shared_actor`: Identity, service account, or token continuity.
   - `shared_resource`: Target infrastructure, database, or API endpoint overlap.
   - `time_window`: Constrained temporal proximity across coordinated actions.

3. **End-to-End Reconstruction Pipeline**
   Telemetry flows through a modular, decoupled event processing architecture:
   ```
   [ Application Sensor (@sentinel/sdk-node) ]    [ Cloud Connector (connectors/gcp) ]
                           │                                      │
                           └──────────────────┬───────────────────┘
                                              ▼
                                   [ apps/ingestion ]
                              (Fastify / Validation / Auth)
                                              │
                                              ▼
                                      [ Pub/Sub Queue ]
                                              │
                                              ▼
                                    [ apps/workers ]
                                              │
                               ┌──────────────┼──────────────┐
                               ▼              ▼              ▼
                          [ Detection ] [ Correlation ] [ Attack Graph ]
                            Engine         Engine          Engine
                               └──────────────┬──────────────┘
                                              ▼
                                       [ packages/db ]
                                    (PostgreSQL + Prisma)
                                              │
                               ┌──────────────┴──────────────┐
                               ▼                             ▼
                        [ apps/api ]                 [ apps/dashboard ]
                        (REST API)                  (Event Explorer UI)
   ```

---

## Status: Phases 1 (Event Pipeline) and 2 (SDK) built with known gaps; Phase 0 (Foundation) partly done; Phase 4 (Detection) in progress; Phase 3 (GCP) not started in code

A section-by-section comparison with the plan, including deviations that still need a decision, lives in `docs/plan-coverage.md`.

### Built and compiling clean (strict TypeScript, yarn workspaces)

- **`packages/event-schema`** — canonical `SentinelEvent` type, evidence-tier enum (`confirmed` / `suspected` / `not_detected` / `unknown`)
- **`packages/shared`** — ID generation, structured JSON logger
- **`packages/auth`** — API-key hashing + timing-safe verification
- **`packages/sdk-node`** — full application-side sensor: `expressMiddleware()` and `fastifyPlugin()` for HTTP instrumentation, `.authenticationEvent()`, `.authorization()`, `.securityEvent()` for manual capture, timer + size-triggered batching, retry delivery with exponential backoff (network/5xx retryable, 4xx fails fast), client-side redaction at enqueue time (defense-in-depth alongside server-side redaction)
- **`connectors/gcp`** — cloud-side sensor stub (audit log / IAM / API-key listeners); no real GCP API calls wired yet
- **`packages/db`** — Prisma/Postgres (Supabase) persistence: organizations, hashed API keys, events (idempotent on duplicate id), detections (via `DetectionEvent` join table for multi-event support), incidents, paginated `listEvents` query, `countRecentEvents` for history-based rules, stored event context (category, target, integration, request id, source IP, user agent), and `publishedAt`/`envelope` tracking so unpublished events can be re-sent
- **`apps/ingestion`** — Fastify service: validate → authenticate → cross-check organization → persist (idempotently) → publish to queue (`POST /v1/events`); auth is real, DB-backed API-key lookup, cross-checked against the authenticated key's actual organization (never trusts client-supplied org ID)
- **`packages/detection-engine`** — three single-event rules (unexpected API key creation, authentication failure, authorization denied) plus history-aware rules for repeated authentication and authorization failures (5 in 10 minutes, placeholder thresholds); one behavioral baseline (previously unseen endpoint, with a learning lag, a minimum sample, and exclusion of already-detected events); sequence detection is not built yet
- **`packages/correlation-engine`** — links detections via `shared_trace`, `shared_actor`, `shared_resource`, and `time_window` (5-minute placeholder window); evidence-driven only, never assumed
- **`packages/attack-graph`** — builds detection/actor/resource nodes with evidence-labeled edges from correlated incidents
- **`packages/redaction`** — recursive key-pattern redaction of event payloads (arrays handled at any depth) plus query-string and fragment stripping on `action.target`, applied in both the SDK and ingestion before anything is stored
- **`apps/workers`** — real Pub/Sub subscriber (Google's local emulator for dev); runs redact → detect (single-event, history-aware and baseline rules) → correlate → attack-graph pipeline per message, acks only after successful persistence, nacks (triggering redelivery) on failure; guards against mixed-organization batches
- **`apps/api`** — Fastify service: `GET /v1/events`, paginated and scoped to the authenticated key's organization; CORS is permissive in dev, strict (requires `ALLOWED_ORIGINS`) in production, refuses to start without it
- **`apps/dashboard`** — Next.js Event Explorer page; fetches server-side (React Server Component) so the API key never reaches the browser, sidestepping CORS entirely for this page; visually minimal by design — the doc's real "Dashboard UX" spec (section 32: severity, incidents, risky identities) is a later phase, this is just the Phase 1 raw-event browser
- **Queue** — real Google Cloud Pub/Sub client, running against the local emulator for dev; verified end-to-end (publish → subscribe → ack) against live Supabase data, including the multi-event join table
- **Docker** — `infra/docker` Dockerfiles for `ingestion`, `workers`, and `api`, built and verified working against live Supabase
- **CI** — `.github/workflows/ci.yml` written and verified passing every check locally (lint, typecheck, test); blocked from actually running by a GitHub account billing lock, unrelated to the project (see gaps below)
- **`examples/express-demo`, `examples/fastify-demo`** — real consuming apps used to verify the SDK against actual HTTP traffic end-to-end (not just synthetic test payloads), confirmed working through to the dashboard

### Scaffolded, empty

- `infra/terraform` — Cloud Run, Pub/Sub, Secret Manager resources defined, deliberately **unapplied** (no personal GCP project — the available GCP project belongs to an employer and won't be used for this)
- `tests/integration`, `tests/e2e`, `tests/security` — empty; unit tests live in `tests/unit` (43 tests) with shared helpers in `tests/fixtures`

## Known gaps / next up

- **CI workflow** — written and correct, verified passing locally, but blocked from running by a GitHub account-level "payment authorization failed" lock (known, widely-reported GitHub Free-tier issue, unrelated to this project). Support ticket filed, pending resolution.
- **Phase 3 (GCP connector)** — unblocked via a workaround, not a fix. The personal-billing route failed with error `OR_BACR2_59` ("Billing setup can't be completed"), a known, unresolved Google-side bug affecting multiple unrelated developers (different countries, different payment methods). Decision: use a **brand-new, empty throwaway GCP project (`testbox-3cc16`, Blaze plan) created by the CTO at MyCyberClinics** on their billing account, with this account added as a member, instead of waiting on Google or switching clouds. The first project offered (`rootedwebsite`) was a live production Firebase backend with real traffic and was declined: testing detection there would mix deliberate test events into real production noise and put a live system at risk. Billing stays the CTO's responsibility, so a budget alert on that project is a standing requirement. `connectors/gcp` is still stubbed until the connector work in Phase 3 begins. Deliberately **not** switching cloud providers to route around the billing bug: the doc's MVP scope (section 35: "Do not support AWS, Azure, and GCP simultaneously") and the project's origin story (the real MyCyberClinics incident was GCP-specific) both argue for staying on GCP.
- **Real GCP infra** — Terraform defined but unapplied; Pub/Sub is currently only the local emulator, not real Cloud Pub/Sub; `connectors/gcp` listeners are stubs with no real API calls
- **Test coverage is thin** — 43 unit tests cover the detection rules, history rules, redaction and endpoint naming; ingestion, workers, the SDK middleware, correlation and the attack graph have no automated tests, and everything beyond unit level has been verified by hand, step by step
- **`packages/detection-engine`** — only one baseline exists (previously unseen endpoint); identity, cloud, billing and hour-of-day baselines and anomaly signals are not built, and sequence detection (Phase 5) is unimplemented; all of them need real historical data to mean anything
- **Correlation time window** — 5-minute constant in `correlation-engine` is a placeholder, needs tuning against real incident data
- **Dashboard styling** — intentionally plain; real visual design work belongs to the later "Dashboard UX" phase (doc section 32) when the full incident dashboard (not just raw events) gets built
- **Pub/Sub emulator state is ephemeral** — restarting Docker wipes topics/subscriptions; must be recreated after every restart (see Dev setup below)

## Dev setup

```powershell
corepack enable
yarn install
yarn workspace @sentinel/<package-name> run build
```

Node >= 20, Yarn 4.5.0 (pinned via `packageManager`). Uses the `node-modules` linker (see `.yarnrc.yml`), not PnP — PnP broke TypeScript's `types` resolution for `@types/node`.

### Environment files

Root `.env` (copy from `.env.example`) needs: `DATABASE_URL` (Supabase transaction pooler, port 6543, `?pgbouncer=true`), `DIRECT_URL` (Supabase **session** pooler, port 5432 — not the direct `db.*.supabase.co` host, which is IPv6-only and usually unreachable), `SENTINEL_INGESTION_API_KEY_SALT` (a real random value), `PUBSUB_EMULATOR_HOST=localhost:8085`, `GCP_PROJECT_ID=sentinel-dev`.

This `.env` must be **copied into each workspace that reads it at runtime or build time** — `packages/db`, `apps/ingestion`, `apps/workers`, `apps/api` — since Yarn workspace commands change the working directory and neither Prisma nor plain `process.env` picks up a root-level `.env` automatically. `apps/dashboard` uses its own `.env.local` (Next.js convention) with `SENTINEL_API_URL` and `SENTINEL_API_KEY`.

### Pub/Sub emulator (required for apps/ingestion and apps/workers)

```powershell
docker run -d --name sentinel-pubsub -p 8085:8085 google/cloud-sdk:latest gcloud beta emulators pubsub start --host-port=0.0.0.0:8085 --project=sentinel-dev

curl.exe -X PUT "http://localhost:8085/v1/projects/sentinel-dev/topics/sentinel-events-dev"
curl.exe -v -X PUT -H "Content-Type: application/json" --data-raw '{\"topic\": \"projects/sentinel-dev/topics/sentinel-events-dev\"}' "http://localhost:8085/v1/projects/sentinel-dev/subscriptions/sentinel-workers-dev"
```

### Generating a dev API key

```powershell
yarn workspace @sentinel/db run seed
```

Prints a new Organization id and a raw API key — **the raw key is shown once and never stored**; if lost, just run `seed` again for a fresh pair.

### Seeding a baseline test integration

The unseen-endpoint baseline only trusts events older than an hour and needs at least 50 of them, so tests seed backdated events instead of waiting:

```powershell
yarn workspace @sentinel/db run seed:baseline
```

It needs `SENTINEL_ORGANIZATION_ID` in the environment (for example loaded from `examples/express-demo/.env`). It inserts 60 routine events dated two days back for integration `baseline-test` (override with `BASELINE_INTEGRATION`), plus two dated three hours back, one of which has a detection attached. Safe to run twice: existing rows are skipped. This writes test data into the real database.

## Docker Implementations

### Architecture & Base Images
Sentinel provides hardened, containerized images for its three backend services under `infra/docker/`:
- **`apps/ingestion`** (`infra/docker/ingestion.Dockerfile`): Ingests, authenticates, redacts, and enqueues events. Exposes port `8080`.
- **`apps/workers`** (`infra/docker/workers.Dockerfile`): Pulls events from Pub/Sub, executes detection and correlation pipelines, updates attack graphs, and persists incidents. Background subscriber with no HTTP port exposed.
- **`apps/api`** (`infra/docker/api.Dockerfile`): Serves the query and management REST API. Exposes port `8081`.

All three containers are based on `node:20-slim` and implement these specific patterns:
- **Explicit OpenSSL Installation**: `RUN apt-get update -y && apt-get install -y openssl && rm -rf /var/lib/apt/lists/*` ensures Prisma has the correct OpenSSL runtime libraries for Supabase TLS connections without guessing.
- **Bypassing Yarn PATH Issues**: Runs `./node_modules/.bin/prisma generate` and `./node_modules/.bin/tsc -b apps/<service>` directly, avoiding an issue where Corepack Yarn 4.5.0 with the `node-modules` linker failed to inject `node_modules/.bin` into `PATH` under Docker.
- **Monorepo Dependency Compilation**: `tsc -b apps/<service>` utilizes TypeScript project references to resolve and build all internal package dependencies (`@sentinel/db`, `@sentinel/shared`, `@sentinel/redaction`, etc.) from the workspace root.
- **Optimized Context**: `.dockerignore` excludes local `node_modules`, `.next`, build caches, test coverage, and `.env` files to prevent image bloat and leaking secrets or host-specific binaries.

### Building Docker Images
Build the images from the repository root:

```bash
# Ingestion service
docker build -f infra/docker/ingestion.Dockerfile -t sentinel:ingestion .

# Workers service
docker build -f infra/docker/workers.Dockerfile -t sentinel:workers .

# API service
docker build -f infra/docker/api.Dockerfile -t sentinel:api .
```

### Running Containers Locally
Ensure environment variables are provided (see root `.env.example` and service-specific `.env` requirements):

```bash
# Run Ingestion
docker run -d --name sentinel-ingestion \
  -p 8080:8080 \
  --env-file apps/ingestion/.env \
  sentinel:ingestion

# Run Workers (requires Pub/Sub emulator or live GCP)
docker run -d --name sentinel-workers \
  --env-file apps/workers/.env \
  sentinel:workers

# Run API
docker run -d --name sentinel-api \
  -p 8081:8081 \
  --env-file apps/api/.env \
  sentinel:api
```

### CI/CD Automation (CircleCI)
Automated container builds and registry publication are handled in `.circleci/config.yml`:
- Runs on pushes to the `main` branch.
- Configured with `setup_remote_docker` and `docker_layer_caching: true` for build performance.
- Authenticates with Docker Hub via `$DOCKERHUB_USERNAME` and `$DOCKERHUB_PASSWORD`.
- Builds and pushes three tagged images:
  - `$DOCKERHUB_USERNAME/sentinel:ingestion`
  - `$DOCKERHUB_USERNAME/sentinel:workers`
  - `$DOCKERHUB_USERNAME/sentinel:api`

## Observations / gotchas encountered

- **BOM breaks JSON**: `Set-Content -Encoding utf8` in PowerShell prepends a byte-order-mark, which Node's JSON parser can't handle. Use `[System.IO.File]::WriteAllText(...)` instead (no BOM by default).
- **Yarn PnP breaks `@types/node` resolution**: TypeScript's `"types": [...]` compiler option can't resolve packages through Yarn's virtual PnP filesystem. Fixed by setting `nodeLinker: node-modules` in `.yarnrc.yml`.
- **Yarn PnP is per-package strict**: a workspace package can only resolve dependencies declared in *its own* `package.json`, not anything hoisted from the root.
- **New workspace packages need `yarn install` before `yarn workspace <name> run <script>` works** — otherwise Yarn throws `Package for ... not found in the project`.
- **`noPropertyAccessFromIndexSignature` (strict mode) requires bracket notation** on `process.env.X` and any `Record<string, unknown>` field access.
- **New `apps/*` and `packages/*` directories need an explicit `src/` subfolder** created manually — several were missed during initial scaffolding and caused `DirectoryNotFoundException` on first file write.
- **PowerShell backtick-escaping doesn't nest**: writing a literal `` `${...}` `` template-literal syntax into a `.ts` file via a double-quoted PowerShell string collapses instead of producing real backticks — use string concatenation (`+`) instead when generating files this way.
- **PowerShell double-quoted strings interpolate `$` as variables**: writing literal code containing `$` (e.g. `prisma.$disconnect()`) via a double-quoted `WriteAllText` string silently corrupts it. Escape with a backtick (`` `$ ``).
- **Supabase direct connection is IPv6-only**: `db.<ref>.supabase.co` (port 5432) isn't reachable from most IPv4-only networks. Use the **Session pooler** connection string as `DIRECT_URL` instead.
- **Prisma env files are workspace-scoped, not root-scoped**: `yarn workspace <name> run <script>` changes CWD, so a root `.env` isn't picked up automatically.
- **`yarn workspace <name> run <script>` (and even plain `yarn run` inside a workspace dir) can fail to inject `node_modules/.bin` into PATH under Docker** with Corepack-fetched Yarn 4.5.0 + `node-modules` linker on `node:20-slim` — gives `command not found: tsc` even though the binary and workspace registration are correct. Workaround: bypass Yarn's script runner in Docker builds and invoke `tsc -b` directly via its root-relative path against one leaf project (TypeScript's project-reference build mode walks the full dependency graph automatically).
- **Prisma can't auto-detect OpenSSL on `node:20-slim`**, silently defaulting to a guessed version — a real TLS risk, not cosmetic. Fixed with explicit `apt-get install -y openssl` before `yarn install` in the Dockerfile.
- **`docker build ... | Out-String` in PowerShell can throw a spurious top-level error** even when the build succeeds — check the actual BuildKit step output, not PowerShell's error framing.
- **On Windows, Prisma's `generate` fails with `EPERM: ... rename ... query_engine-windows.dll.node.tmp...`** whenever any running Node process (an app using `@prisma/client`, or Prisma Studio) still has the engine DLL loaded. Stop every running `apps/*` service before rebuilding `packages/db`.
- **Vitest exits with code 1 on "no test files found" by default** — use `--passWithNoTests` until real tests exist, or CI fails for a reason unrelated to actual code health.
- **`yarn workspaces foreach -Apt run test` fails if even one workspace lacks a `test` script** — safer to define root-level scripts directly (e.g. a single `vitest run`) until every package has its own.
- **Pub/Sub emulator state is entirely in-memory** — restarting Docker Desktop (or the container) wipes all topics/subscriptions; recreate them after every restart. A running container does not prove the topic exists: check with `curl.exe http://localhost:8085/v1/projects/sentinel-dev/topics` and `curl.exe http://localhost:8085/v1/projects/sentinel-dev/subscriptions`. Restart `apps/workers` after recreating the subscription, because a pull opened against a missing subscription may not recover on its own.
- **`saveEvent` must be idempotent**: a client retry after a partial failure (e.g. the DB write succeeds but the subsequent Pub/Sub publish times out and the request returns a 500) will resubmit the same event id. Without idempotency handling, this throws a Prisma unique-constraint error (`P2002`) instead of succeeding safely on retry.
- **CORS must be environment-aware, not just permissive**: `apps/api` allows any origin in dev but requires an explicit `ALLOWED_ORIGINS` allowlist in production, refusing to start without it rather than silently falling back to an open policy.
- **`apps/ingestion` was persisting raw, unredacted event payloads to Postgres** — `packages/redaction` only ever ran in `apps/workers`, after the data was already durably stored. Fixed by redacting immediately after validation/org-check, before both `saveEvent` and `publishEvent`, so neither the database nor the queue message ever carries raw payload data. This is why redaction should happen as early as possible in a pipeline, not just before the stage that "needs" it — the SDK now also redacts at `enqueue()` time, before anything leaves the client process, for a second independent layer.
- **`yarn lint` runs with `--max-warnings=0`, so a warning fails the run, not just an error.** Separately, running `next dev` or `next build` creates `apps/dashboard/.next/` containing generated TypeScript that violates our own lint rules. It is git-ignored, but ESLint has to ignore it too or lint fails locally; it never fails in CI, where `.next` doesn't exist.
- **Moving or copying the project folder breaks `node_modules`.** After the project moved from `C:` to `D:`, the `@sentinel/*` entries in `node_modules` were plain folder copies instead of workspace links, so imports such as `@sentinel/shared` failed with "Cannot find package" even though the packages and their `dist` folders were present. `yarn install` reported nothing to do because Yarn trusted its install state. Fix: delete `node_modules` with `cmd /c rmdir /s /q node_modules` (not PowerShell's recursive `Remove-Item`, which can follow links on Windows PowerShell 5.1), run `yarn install`, then build `packages/db` to regenerate the Prisma client.
- **Dummy `DATABASE_URL` and `DIRECT_URL` set in a terminal to satisfy `prisma generate` leak into anything started from that terminal.** Node's `--env-file` does not override variables that are already set, so a service would silently use the dummy URL instead of the real one in `.env`. Remove them (`Remove-Item Env:DATABASE_URL, Env:DIRECT_URL`) straight after generating.
- **A `.git/hooks/pre-push` file whose lines are all commented out, including the `#!/bin/sh` line, makes `git push` fail with `cannot spawn .git/hooks/pre-push: No such file or directory`.** Git runs any file that carries a hook name, and with the shebang commented out the file has no interpreter. The file was a disabled script that built and pushed Docker images on every push. Fix: rename it (for example to `pre-push.disabled`); Git only runs exact hook names.
- **Pasting several PowerShell statements on separate lines can join them into one line**, and a joined line fails to parse (for example `The ampersand (&) character is not allowed` when statements using the call operator run together). Nothing in the pasted block runs when that happens. Give multi-statement scripts as semicolon-separated single lines, or run the statements one at a time.

## Decision log

Decisions made while building, with the reasoning, so they aren't re-litigated or forgotten. Items marked **open** are not yet decided; items marked **planned** are decided but not yet built.

- **Phase 4 scope (corrected):** an earlier version of this entry deferred threshold rules such as repeated authentication failures to Phase 5, on the reasoning that they need event history. That was wrong. The plan lists "Repeated authorization failures" under deterministic rules (section 12.1), and Phase 5's sequence detection (section 12.3) is the multi-stage chain of enumeration, credential abuse, privilege escalation and sensitive access, which is a different thing. History-dependent rules therefore belong in Phase 4, and so do behavioral baselines.
- **GCP-specific detection rules deferred (decided):** real Cloud Audit Log event shapes can't be observed until the Phase 3 connector is live, and writing rules against guessed shapes would be unverifiable. The first new rule batch therefore targets SDK-sourced authentication and authorization events, which can be tested against real traffic.
- **Evidence tiers for new rules (decided, built):** a single failed login or authorization denial is `suspected`, since one event is not proof of an attack. API key creation stays `confirmed`. Later correlation can raise confidence when events repeat.
- **GCP project (decided):** a throwaway project, `testbox-3cc16`, created by the CTO on his billing account. See the Phase 3 entry under Known gaps for why the personal billing route and the live `rootedwebsite` project were both rejected.
- **Enabled GCP APIs (decided):** only `cloudresourcemanager`, `iam`, `logging` and `apikeys`. `run.googleapis.com` is deferred until the Cloud Run monitoring item, to keep the enabled surface as small as the phase allows. Other APIs visible on the project came with Firebase defaults and are left untouched.
- **Connector service account roles (decided, verified):** read-only and nothing broader: `roles/logging.viewer`, `roles/iam.securityReviewer`, `roles/serviceusage.apiKeysViewer`, bound to `sentinel-connector@testbox-3cc16.iam.gserviceaccount.com`. Verified by listing the project's IAM policy filtered to that account: exactly those three roles and no others.
- **GCP access level (decided):** Owner on `testbox-3cc16` only, granted by the CTO. This corrects earlier advice that Editor would be enough: Editor can create a service account but cannot bind roles or change IAM policy, and this phase needs both, to grant the connector its roles and to generate real IAM-change events to test detection. Owner is acceptable because the project is empty and disposable.
- **No detection rule on HTTP 4xx responses (decided):** the SDK middleware tags every 4xx as `blocked`, which puts a harmless 404 in the same bucket as a real 403, so a rule on it would be noise. Revisit if the middleware starts distinguishing 401 and 403 from other 4xx.
- **Connector credentials (open):** prefer service account impersonation over a downloaded key file, so no long-lived secret sits on disk. If a key turns out to be unavoidable, store it outside the repository and add its path pattern to `.gitignore`. Decide after the role binding is sorted.
- **Unit tests import source, not `dist` (decided, built):** tests under `tests/unit` import the code under test directly from `packages/*/src`, so a test always exercises the code just edited rather than a possibly stale build. `tests/tsconfig.json` exists so ESLint's type-aware parsing can see test files; without it `yarn lint` fails on them. The first suite has 10 tests covering the three detection rules and `runDetection`, and all pass.
- **Lint scope (decided):** ESLint ignores generated Next.js output (`**/.next/**`), and `no-console` is switched off for `examples/*/src` alongside the existing `logger.ts` and `seed.ts` exceptions, since all of them print on purpose. Both fixes came from `yarn lint` failing locally after the dashboard and demos had been run.
- **Persist the full queryable event context (decided, built, verified):** the `Event` table stored `actionType` but not `actionCategory`, `actionTarget`, the integration id, or request context (request id, source IP, user agent). Rules key off category, and history queries and baselines must filter and group by these fields, so none of that could run against stored data. They are being added as explicit indexed columns rather than a JSON blob, because baseline queries (distinct endpoints, per-IP counts, activity by hour) need to filter and group on them. Rows saved before the change get `actionCategory` and `integrationId` set to `unknown` rather than guessed values. Source IP and user agent are now stored, so revisit retention before any real deployment. Verified end to end by sending a failed-login event with category, target and request context: all six new columns were populated, and the authentication-failure rule fired on the live event.
- **Baseline design constraint (decided, not built):** section 23 says an attacker must not be able to immediately redefine a baseline. Baselines will therefore be computed from a trailing window that excludes the most recent period, and will need a minimum sample size before they can flag anything, so a burst of new behavior cannot become normal the moment it starts. Exact window and thresholds get fixed when the first baseline is built.
- **Threshold windows use server-assigned `ingestedAt` (decided):** SDK event timestamps are set by the client, so a skewed clock or a forged timestamp could keep events out of a counting window and evade a threshold rule. Windows for threshold rules therefore count on `ingestedAt`, and the indexes were changed to end in `ingestedAt` to match (the first versions ended in `timestamp`, which was a mistake caught before any history query was written). Which clock baselines should use is **open**: hour-of-day behavior needs the real event time, but that value is client-controlled.
- **History-aware rules are a separate async rule type (decided, built; not yet wired into `apps/workers`):** rules that need event history will implement their own interface and run through their own engine function, with history access passed in as an injected dependency, so `detection-engine` never imports the database. The existing single-event rules stay synchronous and unchanged, and `apps/workers` will run both kinds and combine the results.
- **Repeated-failure rule behavior (decided, built, unit-tested, verified live):** a rule fires when the count of matching events inside the window, including the current one, reaches the threshold. Ingestion saves an event before publishing it, so the current event is always already counted. Grouping is by actor, falling back to source IP when no actor is known, because a failed login often has no identified user. Defaults of 5 failures in 10 minutes are placeholders to tune against real data, like the 5-minute correlation window. Known limitation: every event at or past the threshold produces its own detection rather than one per burst; deduplication is left to correlation, which already links detections that share an actor. Verified live with five failed logins from one user, 6 seconds apart: events 1 to 4 each produced one detection from the single-event rule, and event 5 produced two (one from the new rule) plus an incident, because the two detections shared a source event. Timing caveat: the worker counts "as of now", so if it lags during a burst, an earlier event can also see later events that are already stored. Under load the rule can therefore fire on an earlier event than the fifth, so counts near the threshold are approximate, not exact.
- **Shared test fixtures live in `tests/fixtures/` (decided, built):** the `makeEvent` helper moved out of the first test file so single-event and history rule tests build events the same way. History-aware rules are tested against a fake history that records every query it receives, so tests assert exactly what a rule asked for, with no database or clock involved. 21 tests pass: 10 for single-event rules and 11 for history rules.
- **Database-backed history is composed in `apps/workers` (decided, built, verified live):** the adapter that turns a rule's window duration into a cutoff time and calls `countRecentEvents` lives in `apps/workers`, the one place that already depends on both `detection-engine` and `db`. That keeps `detection-engine` free of any database dependency, and it means the clock is read once, at the edge, never inside a rule. The pipeline runs single-event and history-aware rules side by side and logs how many detections came from the history rules.
- **Events can be stored but never published (decided, built, verified live):** `apps/ingestion` saves an event and then publishes it. If the queue is unavailable, the save has already happened, the client gets a 500, and a retry with the same id was treated as a duplicate and skipped, so the event was never processed. This happened when the emulator's topic was missing: five failed-login events were stored and never reached detection. Fix: events get a nullable `publishedAt`, set only after a successful publish, and a retry of an unpublished event publishes it again. Two details matter. First, the retry publishes the **stored** copy of the event, never the body of the retry request: republishing the incoming body under an existing id would let a caller get different content processed under that id and, since ids are unique across all organizations, could attach one organization's payload to another's event. So the full redacted event is stored in an `envelope` column at save time, and both the lookup and the marking are scoped to the authenticated organization. Second, publish-then-mark is at-least-once: if the publish succeeds but marking fails, a retry publishes again and the worker may process the event twice. Rows saved before this change have no envelope and cannot be re-published; a retry of one is treated as a duplicate. Verified live by deleting the emulator's topic, sending a failed-login event (500, stored but unpublished), restoring the topic, and retrying with a deliberately different body (`success` instead of `failure`): the retry was accepted and the worker flagged the original failure, which shows the stored copy was published and not the retry body. A second retry was recognized as a duplicate and nothing was published. Events stored before this change, including the five from the earlier missing-topic run, stay unpublished with no envelope and are not recovered.
- **Event ids are unique across all organizations (open, low risk):** the `Event` primary key is the id alone, so a tenant that submits an id already used by another tenant gets a duplicate reply, which reveals that the id exists. SDK ids are random UUIDs, so guessing is impractical, but the stricter design is uniqueness per organization (a composite key). Revisit before any multi-tenant deployment.
- **Query strings can leak secrets into stored events (decided, built, unit-tested, verified live):** the HTTP middleware records the full URL, query string included, as `action.target`, and redaction only covered payload keys, so a request such as `/reset?token=abc123` would have been stored in clear in Postgres and returned by the API. Fix: `redactEvent` now cuts `action.target` at the first `?` or `#`. The SDK gets this without a separate change because it already runs `redactEvent` when queuing an event, and ingestion applies it server-side, which also covers clients that never use the SDK. Known limitation: secrets embedded in path segments (for example `/reset/<token>`) are not caught; recording the framework's route pattern instead of the raw path would address that and would also give baselines a stable endpoint name. This was also needed before endpoint baselines, which cannot work if every query string looks like a new endpoint. Verified live two ways: an event posted straight to ingestion with `/reset?token=abc123#top` was stored as `/reset`, and a real request to the Express demo for `/health?token=abc123&secret=xyz` was stored as `/health`. A scan of the last 100 stored events found no query string or fragment. Events stored before the `actionTarget` column existed have no target at all, so there was nothing to leak historically.
- **Redaction mangled arrays nested inside arrays (fixed, unit-tested):** `redactPayload` treated every object-typed array item as a key-value record, so a nested array such as `[[1, 2], [3]]` was returned as `[{"0":1,"1":2},{"0":3}]`. That corrupted the shape of stored payloads but did not leak, since sensitive keys inside were still redacted. Fixed by recursing on arrays at any depth. Three unit tests cover nested arrays, secrets inside nested arrays, and arrays of plain values, and the 13 existing redaction tests still pass.
- **Docker images are not pushed from a git hook (decided):** `docker build` with `COPY . .` copies the working directory, not the commit being pushed, so an image built on a developer machine carries whatever local files exist, including untracked and git-ignored ones such as `apps/dashboard/.env.local`, and cannot be reproduced from git. Images should be built from a clean checkout in CI. The CircleCI pipeline documented under Docker Implementations is meant to do that on pushes to `main`; its current status is unverified, since the Docker Hub tag had not updated after one recent push and the cause has not been established.
- **`.dockerignore` must exclude nested env files (decided, built):** the existing root-level `.env.*` pattern only matches in the build context root, so `apps/dashboard/.env.local` was copied into images by `COPY . .`. Added `**/.env.*` and `**/.next`. An image built after the change has no env files and no `.next` directory under `apps/dashboard`. Caveat: that check proves exclusion only while `apps/dashboard/.env.local` actually exists on the build machine.
- **Endpoints are recorded by route pattern where the framework matched one (decided, built, unit-tested, verified live):** a baseline of normal endpoints cannot learn from raw paths, because `/users/123` and `/users/124` look like different endpoints. The SDK now records the matched route pattern (`/users/:id`) as `action.target` for Express (`req.baseUrl` plus `req.route.path`) and Fastify (`request.routeOptions.url`). When no route matched it keeps the raw path, deliberately: a scanner probing `/wp-admin` matches no route, and a path this application has never served is exactly what an endpoint baseline should flag, so collapsing unmatched paths into one bucket would hide it. For matched routes this also keeps secrets that sit in path segments (such as `/reset/<token>`) out of stored events, which narrows the limitation noted in the query-string entry. Verified live on both demos: requests to `/users/1` and `/users/2` were stored as the single endpoint `/users/:id` on Express and Fastify alike, and a request matching no route was stored under its raw path (`/nope`) with outcome `blocked` on both. Fastify reports no route for unmatched requests, so no special handling was needed.
- **First baseline: previously unseen endpoint (decided, built, unit-tested, verified live):** flags an `http` event whose endpoint (`action.target`) has not been seen for the same organization and integration inside the baseline window. Evidence tier is `suspected`, since a new endpoint alone is not proof (a deploy adds endpoints). It runs as a third rule type, separate from single-event and history rules, with its own engine function and its own injected history interface, following the same pattern as the history-aware rules. The window (14 days), the learning lag (1 hour) and the minimum sample are placeholders to tune against real data. Verified live through the worker pipeline against a seeded integration: a known endpoint stayed quiet and a never-seen endpoint fired, with no history-rule detections mixed in.
- **Baseline hardening (decided, built, unit-tested, verified live):** section 23 says an attacker must not be able to immediately redefine a baseline. The baseline therefore excludes the most recent hour (the learning lag), excludes any event that already has a detection attached, and is not trusted until it holds a minimum number of events (default 50 for the organization and integration), so a new integration is never flagged wholesale. Excluding detected events matters because a lag alone only delays the problem: an attacker who keeps using a new endpoint for an hour would otherwise make it normal. Trade-off: a legitimate new endpoint keeps being flagged until a review mechanism exists to mark it legitimate. That mechanism is not built, which is one more reason these flags are `suspected` and not `confirmed`. Verified live with two events of the same age, both past the 1-hour lag: an endpoint whose old event had no detection stayed quiet, while an endpoint whose old event had a detection attached still fired, which isolates the exclusion rule from the lag. Repeating a flagged endpoint kept firing.
- **Baseline queries count on `ingestedAt`, with the clock kept at the edge (decided):** the endpoint baseline does not need real event time, so it uses the server-assigned `ingestedAt`, which settles the open clock question for this baseline only; hour-of-day baselines remain open. As with the history rules, the database function takes explicit `from` and `to` dates and the worker adapter computes them from the clock.
- **No index yet for baseline queries (open):** the baseline count filters on organization, integration, category, target and `ingestedAt`, and the existing indexes cover only part of that. Add a composite index when there is enough data to measure against.
- **The baseline counts events of every outcome (open):** while an integration is still below the minimum sample, nothing is flagged, so everything it receives, including a scanner's 404s, is learned as normal once it is older than the lag. Counting only successful requests would close that gap, because an endpoint that never served a request successfully would never become normal. Not done yet to keep the first version simple; revisit when tuning against real traffic.
- **Baseline test data is seeded, not waited for (decided, built):** the rule only trusts events older than the lag and needs at least 50 of them, so a live proof that waited for real traffic to age would take hours. `seed:baseline` inserts backdated events for a test integration so the real defaults are exercised, rather than weakened options that would prove less. The seed is idempotent, and it writes test data into the real database.
- **Phase 0 status corrected (decided):** the README used to call Phase 0 complete. It is not: the plan's Phase 0 includes a PRD, an architecture document, a threat model and an API specification, and none of those has been written. The monorepo, event schema, Docker images, CI definition and Terraform exist.
- **Plan coverage is tracked in `docs/plan-coverage.md` (decided):** it holds a phase scoreboard, a section-by-section comparison with the plan, the deviations that section 39 says must be documented and approved, and a recommended order. It is updated whenever a phase closes, and its deviations are proposals until approved.
- **Deviations from the plan awaiting approval (open):** the SDK sends a client-supplied `organizationId`; the dashboard calls the API with an ingestion key; the SDK package and API are named differently from section 8; CircleCI and Docker Hub sit alongside the blocked GitHub Actions workflow; Postgres is hosted on Supabase; and the correlation and graph engines were built before Phase 3. The coverage document gives a proposed resolution for each.
- **Staying on the MVP path (decided):** every step is checked against the plan's MVP definition (section 35): application telemetry, Google Cloud telemetry, normalization, deterministic detection, cross-domain correlation, incident timeline, attack graph and evidence-backed explanation. Work that serves none of those, or none of the non-negotiable principles in section 38, waits. Items deferred on that basis are listed in the decision log as post-MVP.
- **Event validation is strict and lives in `event-schema` (decided, built, unit-tested, verified live):** the previous check looked at a handful of top-level fields, so a missing `payload` crashed redaction with a 500 and field values were never checked. The new validator is hand-written, to avoid adding a runtime dependency that the SDK would inherit. It checks types, the allowed values for source type and outcome, string lengths, a confidence between 0 and 1, a payload that is an object nested at most 8 levels deep, and it builds a fresh object from known fields, so unknown fields are never stored. A batch is limited to 100 events per request and larger ones get a 413. Rejections return the offending field in a `reason`. 26 unit tests cover the validator. Verified live against the running service: an event with no payload returned a 400 naming `event.payload`, an unknown source type returned a 400 listing the allowed values, a batch of 101 returned a 413, and in a mixed batch the valid event was accepted while the invalid one was rejected with its reason and nothing rejected was stored.
- **The tenant comes from the API key (decided, built; SDK side unit-tested, live check pending):** ingestion stamps `organizationId` from the authenticated key and `ingestionTimestamp` from the server clock, so neither is taken from the client. A client-supplied `organizationId` is now optional; if one is present and differs from the key's organization the event is still rejected with a 403 and a warning is logged, because a wrong id points to a misconfigured or hostile client. The SDK stops sending it in the next step. This resolves deviation 1 in the coverage document. Server side verified live: an event with no `organizationId` was accepted and stored under the key's organization, and one carrying a different `organizationId` was rejected with a 403 and a warning. The SDK side is built: the config field is gone, events carry no organization id, and a unit test confirms none reaches the wire.
- **SDK reliability scope for the MVP (decided, built, unit-tested; live check pending):** in scope now: an explicit request timeout, try/catch around every capture path so the SDK cannot throw into the host application, a bounded queue that drops the oldest events, and a cap on concurrent deliveries. Post-MVP: a circuit breaker, local buffering to disk, and priority-based dropping. Section 10 lists them, but none is needed to meet "never take down the customer's application". Seven SDK tests cover it: no organization id on the wire, an abort signal on every request, query strings stripped before delivery, delivery failures never throwing into the host, the express handler surviving a failing capture, the queue capped at 1000 with at most 5 deliveries in flight during an outage, and the batch size capped at the server limit of 100. Each guard was broken on purpose to confirm its test fails without it.