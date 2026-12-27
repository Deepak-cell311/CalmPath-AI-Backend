# CoveMind AI — Backend

**An AI-assisted memory-care and caregiver coordination portfolio project.**

CoveMind AI (original repository and implementation name: CalmPath AI) explores how a patient, a family member or facility staff could use an application to organize care context, memory photos, reminders and supportive conversation. It is a software engineering demonstration, not a medical device, healthcare service, crisis response system, or clinically validated treatment. Use synthetic records only.

> **Security status — 28 December 2026:** base main `7aabc8e` includes merged [PR #1](https://github.com/Deepak-cell311/CalmPath-AI-Backend/pull/1) and [README PR #2](https://github.com/Deepak-cell311/CalmPath-AI-Backend/pull/2). This follow-on candidate scopes eight previously unprotected standalone resource routes to the signed-in account and restricts facility member listings to signed current facility staff. See [patient resource security and test evidence](PATIENT-RESOURCE-SECURITY.md). Candidate is local-tested, not deployed or certified. Never use real health information or production integrations.

## 1. Problem and intended solution

Care information can be scattered across reminders, notes, family photos, messages and patient profiles. A prototype can demonstrate a shared workflow: create a fictional profile, add memory prompts and reminders, request AI-generated conversational support, review mood suggestions and coordinate a fictional facility account. The intent is to assist human caregivers, not replace professional judgement or automate medical decisions.

| Feature | What code does today | Boundaries |
|---|---|---|
| Accounts | Signup, password verification with bcryptjs, session and token login, account types Patient / Family Member / Facility Staff, invite login | Merged PR #1 signs tokens and hardens selected paths; other unsafe access paths remain. No assurance of identity verification, MFA, account recovery or clinical roles. |
| Patient records | Patient profiles, notes, status, interactions, mood history | Stored in PostgreSQL; access controls incomplete on default branch. |
| Memory photos | Patient photos and family memory uploads, ownership checks on protected file download | Multer local filesystem uploads plus database references; no complete malware/privacy/retention controls. |
| Reminders, medications and personal information | CRUD routes, active reminders, completion, patient details and daily activity | Record keeping only; no medically validated scheduler, prescription, medication instruction or dosage advice. |
| Conversation | Generic chat and patient-context conversation invoking OpenAI; suggested mood/sentiment and staff-attention flags | Inference from external API, not a self-trained model; human verification required. |
| Voice | Text-based message/context handling and scripted calming response endpoint | Voice history returns an empty placeholder; no backend audio transcription integration or guaranteed emergency escalation. |
| Facility | Profiles, members, branding, invite package and invite usage operations | Tenant isolation incomplete; facility staff identity and invite flows need independent verification. |
| Billing | Stripe checkout, customer/subscription/invoice/payment-method and webhook-related paths | Integration code exists; do not exercise payments in this demo. No verified settlement, webhook, or production test. |
| Alerts and dashboard | Alert storage, status counts, recent activity, patient overview | Not an emergency notification or monitored clinical system. |

### Primary user journeys (intended)

- **Patient:** register a fictional individual account, view own profile/reminders, request supportive text conversation.
- **Family member:** use own account and own memory-photo workspace; linking to other patients requires a future verified relationship/authorization flow.
- **Facility staff:** view/manage records within a registered facility when authorized, coordinate notes and reminders. Merged PR #1 enforces same-facility scope on the patient route family. This follow-on candidate scopes standalone photos, medications, reminders, alerts, analytics and facility member listings; other facility routes remain unverified.

## 2. Architecture and data flow

```mermaid
flowchart LR
  UI[Separate CoveMind AI frontend] -->|HTTP / JSON| API[Express + TypeScript]
  API --> AUTH[Session and token handling]
  AUTH --> API
  API --> ST[Storage layer]
  ST --> DB[(PostgreSQL)]
  API --> UP[Multer / local uploads]
  API --> AI[OpenAI API]
  API --> PAY[Stripe SDK: integration only]
  PAY -->|Signed webhook route| API
  DB --> SES[(Session records)]
```

1. Browser calls Express routes on configured API host/port, subject to CORS and authentication paths.
2. Signup/login uses the user record and password hash. Express sessions use a PostgreSQL store; some clients also send a bearer token. Merged PR #1 issues signed tokens with expiry and removes token-debug logs.
3. Route code validates selected input with Zod/Drizzle schemas. Storage functions query persisted user/patient/facility data. Patient queries derive ownership or facility from stored account state, not arbitrary caller-provided identifiers.
4. Patient conversation routes collect context and call OpenAI. Parsed response fields can be recorded in conversation/mood/alert workflows. The model response is a suggestion; it cannot determine medical status.
5. Images are stored separately under the upload directory, with associated database references. Back up database and files together if retaining synthetic data.
6. Stripe-related routes initiate checkout or query customer/subscription data and webhook code handles callbacks. There is no verified configured payment flow in this review; keep it disconnected from real accounts.

### Technology stack

| Layer | Code/dependency |
|---|---|
| Runtime | Node.js, TypeScript, compiled to CommonJS (`dist/`) |
| HTTP | Express 4, CORS, JSON body handling |
| Validation | Zod, drizzle-zod |
| Persistence | PostgreSQL via `pg`, Drizzle ORM and Drizzle Kit |
| Session/auth | express-session, connect-pg-simple, bcryptjs; HMAC-SHA256 Node crypto |
| AI | OpenAI JavaScript SDK, `gpt-4o` in source; external inference |
| Uploads | Multer, server-local disk |
| Billing | Stripe SDK and webhook handlers |
| Tooling | pnpm 10.11.0, TypeScript, ts-node, nodemon, Vite-related utilities |

The separate frontend is a different repository. Redis, Docker and CI pipelines are not declared as part of this backend checkout; do not assume they exist. Current database pool explicitly uses `ssl: false`; keep it local-only until verified TLS configuration is implemented for remote databases.

### Repository structure

```text
server/
  index.ts              Express entry, CORS, body parsing, webhook, listener
  routes.ts             Account, patient, family, facility, billing APIs
  auth.ts               Account lookup and creation
  auth/middleware.ts    Session and token guards
  db.ts                 PostgreSQL pool / Drizzle
  storage.ts            Persistence operations
  services/openai.ts    Conversation and sentiment inference
  voice.ts              Text/context processing and placeholder history
  stripe.ts, webhook.ts Billing integration
  uploads/              Local media directory (do not store real data)
shared/schema.ts        Tables, types and validation schemas
migrations/            Existing database migrations
scripts/               Setup, migration and diagnostic utilities
package.json           Scripts and dependency manifest
pnpm-lock.yaml         Reproducible dependency versions
```

Merged PR #1 adds `server/auth/token.ts`, `server/auth/patient-access.ts`, `tests/auth-security.cjs` and `SECURITY-PATCH.md`.

## 3. Local setup (isolated synthetic environment only)

### Prerequisites

- Git and Node.js 24 (the security candidate was compiled/tested using Node.js 24). Use the repository's pinned pnpm **10.11.0**.
- A disposable PostgreSQL database, local or isolated in a development network. Do not use a work, employer, patient, existing demo or production database.
- Private local environment configuration. Startup initializes Stripe clients even without invoking payment actions; do not use live keys. If needed, use authorized test-mode integration configuration solely to start the local process. Keep external network calls disabled unless explicitly testing in an authorized isolated environment. Do not call billing or AI endpoints for routine smoke.
- The backend listens on port **5000** and binds all interfaces in code. Run in an isolated VM/container/WSL or host firewall that blocks external access; do not expose port 5000 to internet or LAN. This is important on the vulnerable default branch.

Open a PowerShell terminal (Windows) or a Linux/WSL shell:

```sh
git clone https://github.com/Deepak-cell311/CalmPath-AI-Backend.git
cd CalmPath-AI-Backend
npx pnpm@10.11.0 install --frozen-lockfile --ignore-scripts
```

The published repo may retain the older name during branding transition; use its actual URL. Do not use a global newer pnpm if it rejects the lockfile's override settings. Avoid unreviewed dependency upgrades or running legacy debug scripts.

Create a private local `.env` in the repository root using a local editor. Define only applicable names in the next section and enter values locally; never commit or screenshot them. Verify Git ignores the file before adding any configuration. Do not paste values into AI tools or logs. For an isolated local database, configure its disposable connection URL and verify target identity before database operations.

Generate each independent secret privately with your local password manager or cryptographic generator. For example, run Node's random generator twice and keep the generated values local (do not paste output into chat):

```sh
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

### Database initialization

Read `shared/schema.ts` and `migrations/` first. The repo has both generated and manual migration files, including overlapping numeric prefixes. Do not assume every SQL file can be replayed blindly, in filename order, or safely against existing tables.

On a **new, empty, disposable** database only, review and apply the current Drizzle schema using the package script:

```sh
npx pnpm@10.11.0 run db:push
```

Inspect the proposed schema changes first; abort if the target is uncertain or any destructive operation appears. This command is documented from the package, but not exercised against a real database in the current review. Use `db:generate` to generate migration SQL for review; `db:migrate` only after validating a consistent versioned migration sequence. Never run schema push for a production update.

### Build and local launch

```sh
npx pnpm@10.11.0 exec tsc --noEmit
npx pnpm@10.11.0 run build
```

`build` runs TypeScript compilation and its `postbuild` script prepares/copies uploads. Inspect that script before running; use only synthetic uploads. To start compiled backend:

PowerShell:

```powershell
$env:NODE_ENV = "production"
npx pnpm@10.11.0 start
Invoke-RestMethod http://127.0.0.1:5000/api/health
```

Linux/WSL:

```sh
NODE_ENV=production npx pnpm@10.11.0 start
curl --fail http://127.0.0.1:5000/api/health
```

Expected smoke: JSON containing `status: ok` from the health endpoint. This is liveness only, not proof of database or integration readiness. Stop via Ctrl+C. `dev` uses nodemon and ts-node but is not verified end-to-end. Secure cookie settings require HTTPS for cross-site session behaviour; local HTTP may not retain cookie sessions. Do not weaken production cookie settings to work around this; use a proper local HTTPS setup or wait for tested signed-token integration.

### Environment configuration (names only)

| Variable | Scope/purpose |
|---|---|
| `DATABASE_URL` | Local disposable PostgreSQL connection, required by DB and Drizzle config |
| `SESSION_SECRET` | Independent session signing secret; generate a unique random secret even locally |
| `AUTH_TOKEN_SECRET` | Independent random token-signing secret, at least 32 bytes; must differ from SESSION_SECRET |
| `NODE_ENV` | Node runtime mode |
| `OPENAI_API_KEY` | Optional authorized development AI provider credential; do not use real health data |
| `OPENAI_API_KEY_ENV_VAR` | Legacy alternate AI configuration read by backend |
| `STRIPE_SECRET_KEY` | Stripe SDK configuration required on startup; test-only if authorized; never live |
| `STRIPE_WEBHOOK_SECRET` | Test webhook signing credential only, not used for ordinary smoke |
| `STRIPE_PRICE_ID` | Identifier for a test price where applicable; no checkout in standard demo |
| `API_URL`, `BACKEND_BASE_URL` | Billing and protected file URL construction |
| `NEXT_PUBLIC_API_URL`, `NEXT_PUBLIC_APP_URL` | Redirect/frontend URL configuration used by billing code |
| `APP_URL`, `NEON_DATABASE_URL` | Legacy/commented migration or diagnostic variables; not replacements for DATABASE_URL |

Git history contains historical credential-like material. Merged PR #1 removed a particular literal, but this does not revoke it or remove it from Git history. Owner should revoke/rotate if genuine, inspect access and logs, and avoid reusing exposed credentials. Rotate session and token signing secrets independently and coordinate re-login. After key rotation existing tokens become invalid; session signing secret change may require signing in again. Use a secret manager in deployment, not plaintext values in source or frontend.

## 4. Data model and safety

`shared/schema.ts` defines the relational schema:
- `users`, `facilities`, `patients`: accounts and care context; patient may reference a user or facility.
- `sessions`, `auth_sessions`, `user_sessions`: authentication and usage bookkeeping.
- `conversations`, `staff_notes`, `mood_logs`, `alerts`, `emergency_events`: interaction and suggested context.
- `memory_photos`, `therapeutic_photos`: persisted image references.
- `medications`, `reminders`, `personal_info`: record keeping.
- `facility_invite_packages`, `facility_invite_purchases`, `facility_invites`: invite/billing workflow.

No real patient information, contact data, health images, employer content or medical records should be entered into this prototype. For future qualified deployment: encryption in transit/at rest, segregated tenancy, role-based least privilege, access audit, consent and data minimization, retention/deletion, storage isolation, malware scanning, tested backup/restore, and independent security/privacy/clinical review are required. Public tracked sample images need licensing/privacy review.

## 5. API map and access status

**Legend:** `Token` = explicitly uses token middleware in default branch, with signed expiring tokens after merged PR #1. `Session` = checks session data in handler. `Open/partial` = no verified full auth and ownership protection; unsafe for real use. The merged patient route guard and follow-on resource guard are separate, not a blanket guarantee for other route families. The following map describes source functionality, not deployed or approved endpoints.

| Endpoint family | Methods / paths | Current access & scope |
|---|---|---|
| Liveness | GET `/api/health` | Open, basic status only |
| Account creation/login | POST `/api/auth/signup`, `/api/auth/login`, `/api/auth/login-token`, `/api/auth/facility/login`, `/api/auth/invite-login`, `/api/auth/logout` | Entry routes; passwords checked on password login; invite-based flow requires review. PR #1 signs token issuers. Session logout does not revoke all bearer tokens. |
| Current identity | GET `/api/auth/user`, `/api/auth/currentUser`, `/api/user/me`; GET `/api/auth/user-token`, `/api/auth/currentUser-token` | Session/token paths respectively; PR #1 validates signed token and current-user lookup on user-token. |
| Patient CRUD | GET/POST `/api/patients`; GET/DELETE `/api/patients/:id`; PATCH `/api/patients/:id/status`, `/interaction` | Merged PR #1 requires bearer, scopes list to authenticated owner or staff facility, checks direct IDs, staff-only facility-bound creation. |
| Patient notes/photos/mood | GET/POST `/api/patients/:id/notes`, `/photos`; GET `/mood-history`; POST `/conversation` | Merged direct patient owner/facility guard; follow-on candidate scopes standalone DELETE `/api/photos/:id` in SQL. |
| Patient medications/reminders/info | GET/POST `/api/patients/:id/medications`, `/reminders`, `/personal-info`; GET `/api/patients/:id/reminders/active` | Merged direct guard; follow-on candidate scopes standalone DELETE `/api/medications/:id`, PUT/DELETE `/api/reminders/:id`, POST `/api/reminders/:id/complete` in SQL. |
| Patient dashboard | GET `/api/patients/:id/today-sessions`, `/recent-activity`, `/dashboard-overview`; GET `/api/user/patient` | Merged PR #1 direct guard and signed individual owner on default patient route. |
| Family photos | GET/POST `/api/family/memoryPhotos`; DELETE `/api/family/memoryPhotos/:id`; GET `/uploads/:filename` | Token paths plus ownership check for uploads; PR #1 central verification, filename validation/private caching. Query token compatibility remains a risk; use resource-specific signed download later. |
| AI chat/voice | POST `/api/chat`, `/api/voice/process`, `/api/voice/emergency`; GET `/api/voice/history` | Open/partial; not safe to expose or send real data. History placeholder; no human emergency dispatch implied. |
| Alerts/analytics | GET `/api/alerts`, `/api/analytics/status-counts`; PATCH `/api/alerts/:id/read` | Follow-on candidate requires current signed actor and scopes list, mutation and aggregation in SQL. |
| Facility profiles/members | GET/POST `/api/facility`; GET `/api/facility/members`; PUT `/api/facility/:id`; POST `/api/facility/logo` | Follow-on candidate makes members staff-only, derives facility from current account, and returns minimal dashboard fields; other facility routes remain mixed token/open and are unverified. |
| Facility invites/billing | GET/POST `/api/facility/billing`; GET `/invite-packages`, `/invite-purchases`, `/available-invites`, `/invite-status`, `/invite-limits`; POST `/purchase-invites`, `/create-invites`, `/validate-invite`, `/use-invite` | Mixed token/access controls, not verified and not safe for real billing or access. |
| Customer billing | POST `/api/billing/checkout-session`, `/portal-session`, `/cancel-subscription`, `/reactivate-subscription`, `/customer`, `/payment-method`; GET `/subscription`, `/invoices`, `/payment-methods`; POST `/validate-coupon` | Most token endpoints, partial remaining; test-only integration code, never use real payment details. |
| Stripe callback/redirect | POST `/api/stripe/create-checkout-session`, `/webhook`; GET `/billing/success`, `/billing/cancel`, `/api/billing/payment-details` | Stripe SDK path and webhook handler; verification/config/idempotency/security require integration tests; do not exercise in demo. |
| Debug, test and admin | `/api/debug/*`, `/debug/*`, `/api/test-uploads`, `/api/test-static/*`, `/api/auth/create-test-user`, billing/facility webhook test/manual activation/quick-fix; `/api/admin/users`, `/api/admin/users/:userId`, `/api/admin/stats`, `/api/billing/debug-user` | **Unsafe**. PR blocks selected debug and manual activation endpoints; admin/debug-user remain separate review areas. Never expose or use for demo. |

The table abbreviates child paths under the same prefix. Actual route definitions live in `server/patient-resource-routes.ts`, `server/routes.ts`, `server/voice.ts`, `server/stripe.ts` and `server/index.ts`.

### Intended HTTP examples after security PR is independently verified

Use only a disposable local environment and fake user/profile identifiers. Begin by verifying app liveness. Obtain a token through the appropriate local credential login; keep that short-lived token in private memory. Do not copy actual credentials into documentation. Example header placeholder:

```sh
curl --fail http://127.0.0.1:5000/api/patients \
  -H "Authorization: Bearer <LOCAL_DEMO_TOKEN>"
curl --fail http://127.0.0.1:5000/api/patients/123/notes \
  -H "Authorization: Bearer <LOCAL_DEMO_TOKEN>"
```

Expected with PR candidate and synthetic fixtures: eligible own/facility access 200; missing/unsigned/expired token 401; ineligible actor 403; missing or cross-tenant patient 404; malformed ID 400. Merged guard source is present on the base main; production outcomes remain unverified. No need to probe the vulnerable default branch against any deployed host.

## Follow-on security verification

See [PATIENT-RESOURCE-SECURITY.md](PATIENT-RESOURCE-SECURITY.md) for the exact endpoint matrix, data flow, local integration tests, migration finding, rollout and rollback. Frontend requests must send the signed bearer token; do not remove the new guard to work around a 401. The current frontend must receive its separate reviewed compatibility update before or alongside a backend rollout. Facility member listings no longer expose emails, phone numbers, subscription status or clinical fields.

## 6. AI implementation and model limits

`server/services/openai.ts` constructs an OpenAI SDK client with the configured key. `generateResponse` uses the hardcoded model string `gpt-4o`, a supportive conversation system prompt and a context prompt with patient name, age, mood and recent notes/photo context. The provider returns JSON; backend validates sentiment/mood categories and interprets the staff-attention flag. Error handling uses a generic fallback. A second method summarizes transcript sentiment/mood/topics, also through external inference. No locally trained ML model, fine-tuning dataset, embedding index or measured accuracy exists in the reviewed backend.

The model may hallucinate, misread emotional distress, provide inappropriate reassurance, or follow misleading input. Fallback text may hide provider failure; distinguish it from actual successful inference. Model output does not diagnose, prescribe or determine actual emotions. Treat conversation as a software demo; no real patient context should be transmitted to a third party. An emergency endpoint returns scripted text, **not** a dispatch service. Seek qualified human support for a real emergency.

## 7. Testing and evidence

| Check | Verified outcome |
|---|---|
| Git base | Main `8b60308cc3f74149493b0816b4a7f1cb8c773e63` verified at documentation review |
| Security candidate dependencies | Pinned pnpm 10.11.0 frozen dependency install successful in isolated checkout |
| TypeScript | Candidate full compilation passed |
| Candidate automated regression | 3/3 top-level tests passed, with 14 loopback HTTP assertions using fake store data; verifies signed/expired/forged token denial, owner/facility access, inactive/unknown users, invalid IDs and selected debug/payment-helper denial |
| Candidate exact Git state | Revised tree `a4fb5a1d173cf778d12cfe387d88acada411de42`; PR head `3cc0a49dd5d55dbdc0696b02faab12512afd3651`, PR #1 merged (merge commit `76af63e`) |
| Real PostgreSQL, actual frontend integration, hosted CI and deploy | **Not verified** |
| External AI, Stripe payment/webhook | **Not tested** |
| Current main test script | Package `test` is a placeholder failing with “no test specified”; candidate adds separate test file |
| Follow-on candidate | TypeScript and 21/21 local tests including actual scoped Drizzle statements on disposable PostgreSQL WASM; see linked evidence. Not deployed. |

For the merged PR #1 regressions in a disposable test environment:
```sh
npx pnpm@10.11.0 install --frozen-lockfile --ignore-scripts
npx pnpm@10.11.0 exec tsc
node --test tests/auth-security.cjs
```
Tests use ephemeral generated secrets and synthetic records; no real API requests. The prior tests are already on main; see [follow-on QA evidence](PATIENT-RESOURCE-SECURITY.md) for the 21-test complete regression. Do not run legacy debug/protocol scripts against any external host.

### Next acceptance test plan

1. Provision disposable PostgreSQL and synthetic records; migration generation/review and schema initialization.
2. Verify frontend login/signup with candidate and forced re-login from legacy token.
3. Run integration tests for individual and facility users, rejected cross-tenant requests, role changes, image ownership, session rotation and unauthorized standalone IDs.
4. Validate no sensitive logging, no unsafe debug or billing path, correct CORS and local HTTPS session behaviour.
5. Test database+upload backup and restore in a fresh isolated environment.
6. Use mocked AI and Stripe adapters first; if external test-mode validation later authorized, verify webhook signature/idempotency and failure handling only with synthetic data.
7. Independent security/privacy review; document evidence and unresolved risks before any release.

## 8. Operations, recovery and rollout gate

- **Before release:** owner review/merge, dependency and secret scan, all scoped authorization checks, frontend and database integration, disabled unsafe paths, verified HTTPS/TLS and narrow CORS, robust session/cookie/CSRF controls, safe media store, rate limits, reliable observability without personal data, and test-only non-production billing setup.
- **Build:** use immutable candidate revision and lockfile; compile with pinned pnpm/Node. Backend listens on 5000. Reverse proxy with TLS and private service network should be separately designed and tested; no verified hosting claim here.
- **Deployment:** use private configured environment, least-privilege DB user, secret manager, segregated synthetic data, no real payment or real patient records. Require automated tests and manual smoke in an isolated staging system. Keep main unchanged until owner approves release.
- **Recovery:** backup DB and upload artifacts together; document schema version/checksum, retention, restore point and access. Restore to an isolated target and compare synthetic fixtures. Do not assume historical data is recoverable.
- **Rollback:** PR #1 and this follow-on have no schema changes; app rollback is theoretically possible, but reverting restores known critical auth flaws. Prefer isolate/shut down unsafe service rather than return to vulnerable code. Do not downgrade data or restore over a live DB automatically. If secrets are exposed, rotate/revoke independently, clear affected sessions, review historical commits/logs.
- **Ongoing improvement:** finish standalone resource frontend/real DB integration; separately test and repair admin APIs, facility/branding, invitation flows, AI/voice access, webhook and payment authorization, account/session revocation, rate limiting, CORS/CSRF, logs, secret scanning, and public media privacy. The candidate does not fix all risks.

Existing [deployment notes](DEPLOYMENT-GUIDE.md) and [database migration notes](SUPABASE-MIGRATION-GUIDE.md) remain historical reference material. Their environment examples, pricing, commands and production assumptions are not approved for execution in the current review. Use synthetic isolated local workflow above, and revalidate any infrastructure plan before following historical guides.

## 9. Roadmap

1. Complete signed-token and patient-scope candidate review and full synthetic frontend/backend/database integration.
2. Complete remaining route-by-route tenant/role enforcement, session lifecycle, secrets and logging.
3. Add deterministic CI tests, typed API contracts, dependency/secret checks and recovery drills.
4. Improve AI safety evaluation, explicit consent, external provider isolation, explainable fallback and human review.
5. Infrastructure and secure staging; never claim clinical or regulated readiness without independent validation.

**License:** package metadata currently declares ISC; no separate license file was found in this checkout. Verify repository licensing and media rights before redistribution.

**Brand note:** README adopts the requested CoveMind AI product branding. The repository URL, package name, historical documentation, application code and configuration identifiers may still refer to CalmPath AI; this documentation update does not rename code, repository, integrations or deployment.
