# CoveMind AI: patient resource access follow-on (28 December 2026)

## Scope and finding

Base `7aabc8e1eed7565f885c2727209d2fd3478b8418` includes the earlier signed-token and direct patient-path scope fix. Eight standalone routes still accepted requests without any token check. Their database lookups/mutations used only a supplied child record ID, or returned global alerts/counts. A ninth route, GET /api/facility/members, also accepted arbitrary unauthenticated facility IDs and returned patient rows plus invited family members’ contact and subscription information. This is an application authorization and cross-account data risk, not a dependency CVE. This review was conducted only in a local checkout; there was no attempt to exploit a deployed system. No schema migration, external data transfer, clinical function or payment behavior is added.

| Method and route | Before | After |
|---|---|---|
| DELETE /api/photos/:id | Deletes by child ID alone | Signed actor and authorized parent patient; returns 200 or 404 |
| DELETE /api/medications/:id | Deletes by child ID alone | Same; no effect on other patients |
| PUT /api/reminders/:id | Updates by child ID alone | Same; fixed allowlist, bounded message, boolean active status, valid future time, returns updated row |
| DELETE /api/reminders/:id | Deletes by child ID alone | Same; 204 on success |
| POST /api/reminders/:id/complete | Sets completion by child ID | Same; 200 on success |
| PATCH /api/alerts/:id/read | Sets read by child ID | Same; 200 on success |
| GET /api/alerts | All unread alerts, with names | Signed actor and scoped unread alerts only |
| GET /api/analytics/status-counts | Global status counts | Signed actor and aggregation only within permitted patient IDs |
| GET /api/facility/members | Unauthenticated caller-selected facility; full patient rows and invited-family contacts | Signed current facility staff only, facility derived from stored membership; optional legacy query must match actual facility; return only id, firstName, lastName, type, displayName, status, roomNumber |

Status codes: absent, unsigned or expired token = 401; missing/ineligible/inactive actor = 403; invalid positive integer ID or malformed reminder input = 400; absent or inaccessible resource = identical 404; database error = generic 500 without SQL or driver detail. The original eight resource success shapes remain unchanged for valid callers. The ninth facility-members response retains the dashboard fields and type, but deliberately removes contact, subscription, credential and clinical fields. A mismatched or ambiguous facility query, or a personal/family account attempting the staff-only listing, returns 403. Reminder update ignores unsupported fields and rejects requests with no supported update fields. A client must send signed bearer authentication even for formerly open endpoints.

## Implementation by file

- `server/auth/patient-access.ts`: exported the existing `PatientFilter` type. Existing policy retained: personal/family accounts only their linked user ID; facility staff only their assigned facility ID; unknown, unassigned and explicitly inactive accounts fail closed. This is same-facility scope, not a full clinical least-privilege role model.
- `server/patient-resource-routes.ts`: shared Express registration of the nine real handlers, signed-token middleware, current database account lookup, strict record ID parser, field validation and error mapping. No caller-provided patient/facility ID can expand scope.
- `server/routes.ts`: registers those handlers exactly once; removes the nine old handlers so a second unprotected route cannot remain reachable.
- `server/storage.ts`: child deletes/updates and aggregate/list reads incorporate a parameterized SQL subquery selecting authorized patient IDs. The mutation's record ID and tenant predicate are evaluated in the **same SQL statement**, and returning affected rows distinguishes missing/out-of-scope resources. The background inactivity worker still has its internal global alert read, while the HTTP handler calls the separate scoped method. Facility member queries derive the server-authorized facility and select only required patient and invited-family summary fields; invited-family rows must have a used invite in that facility, and inactive invitees are labeled inactive. User lookup now queries only the requested account, and removes the prior all-users email/ID debug log.
- `tests/patient-resource-security.cjs`: actual HTTP requests against the production handler registration and production Drizzle storage, with only its database connection replaced by in-process PostgreSQL WASM. Tests create only fictional records. No backend service credentials, external network calls, real PostgreSQL server, or patient data are needed.
- `README.md`: corrects merged PR #1/#2 status, API scope and links this evidence.

Data flow: client sends bearer → verify HMAC and expiry → lookup current actor → derive personal/facility filter → validate child ID/input → SQL checks child ID AND parent patient scope → return result or generic 404. Role/active status is read per request; concurrent in-flight account revocation semantics and full role-level permissions still need review. SQL scope guards patient ownership at statement time, not universal database row-level security.

## Setup and test (isolated repository checkout)

Node, npm and pinned pnpm 10.11.0, no Docker needed for this test. Install frozen project dependencies without lifecycle scripts. The separate pinned PGlite test tool is placed outside the repository to avoid changing application dependencies.

WSL/Linux:
```bash
npx pnpm@10.11.0 install --frozen-lockfile --ignore-scripts
npx pnpm@10.11.0 exec tsc
TEST_DIR="$(mktemp -d)"
npm install --prefix "$TEST_DIR" --ignore-scripts --no-audit --no-fund @electric-sql/pglite@0.3.14
NODE_PATH="$TEST_DIR/node_modules" node --test tests/auth-security.cjs tests/patient-resource-security.cjs
```

Windows PowerShell:
```powershell
npx pnpm@10.11.0 install --frozen-lockfile --ignore-scripts
npx pnpm@10.11.0 exec tsc
$testDir = Join-Path ([System.IO.Path]::GetTempPath()) ("covemind-test-" + [guid]::NewGuid())
npm install --prefix "$testDir" --ignore-scripts --no-audit --no-fund @electric-sql/pglite@0.3.14
$env:NODE_PATH = Join-Path $testDir "node_modules"
node --test tests/auth-security.cjs tests/patient-resource-security.cjs
Remove-Item Env:NODE_PATH
```

No environment credentials required; each test generates ephemeral signatures. The application start/setup remains in README; do not point it at any actual healthcare database.

### Additional confirmed migration blocker

The first run against the canonical migration journal reproduced PostgreSQL SQLSTATE 42804 in historical `0001_grey_veda.sql`: it changes a varchar to enum before dropping the incompatible default. The isolated fixture removes the defaults for patients.care_level and users.role immediately before this historical migration, then runs the checked-in journal. The fixture starts empty, drops only column defaults (not rows, columns or tables), then inserts synthetic records. This avoids rewriting the production migration history and tests actual post-migration resource SQL. A pristine migration replay is **not verified** and requires separately reviewed migration repair/reconciliation; never replay old schema SQL blindly against an existing database.

## Regression register

The frozen dependency install succeeded, TypeScript compiled, and **21/21** top-level tests passed (0 failed/skipped). The earlier 3 tests use Express with synthetic store; 18 follow-on cases use real Drizzle SQL against PGlite in-memory PostgreSQL. The exact measured durations below are from the verified run, rounded in milliseconds. The first unsuccessful migration attempt above is retained as a known blocker.

| ID | Scenario | Expected / actual | Duration |
|---|---|---|---:|
| A1 | Token signing, expiry, tampering and configuration | PASS | 1.66 ms |
| A2 | Actor-derived filter | PASS | 0.62 ms |
| A3 | Existing direct-patient auth boundary and unsafe debug denial (14 HTTP assertions) | PASS | 46.02 ms |
| R1 | Photo DELETE missing and unsigned token | 401 / PASS | 1357.42 ms (includes fixture startup) |
| R2 | Medication DELETE missing and unsigned token | 401 / PASS | 3.33 ms |
| R3 | Reminder PUT missing and unsigned token | 401 / PASS | 12.32 ms |
| R4 | Reminder DELETE missing and unsigned token | 401 / PASS | 2.37 ms |
| R5 | Reminder completion missing and unsigned token | 401 / PASS | 2.86 ms |
| R6 | Alert PATCH missing and unsigned token | 401 / PASS | 1.77 ms |
| R7 | Alert GET missing and unsigned token | 401 / PASS | 1.61 ms |
| R8 | Analytics GET missing and unsigned token | 401 / PASS | 1.60 ms |
| R9 | Inactive, unknown, unassigned actors (all eight standalone routes) | 403 / PASS | 56.92 ms |
| R10 | Foreign owner and staff mutation, unknown IDs indistinguishable; DB unchanged | 404 / PASS | 78.09 ms |
| R11 | Malformed/zero/negative/out-of-range/leading-zero IDs | 400 / PASS | 54.16 ms |
| R12 | Alert and count listing limited to four authorized actor scopes; spoofed query ignored | 200, only expected IDs/counts / PASS | 25.42 ms |
| R13 | Patient facility reassign and staff deactivation | Former facility 404/empty; inactive 403 / PASS | 11.21 ms |
| R14 | Own mutations succeed; invalid input rejected; no reassignment; other tenant DB rows preserved | 200/204/400/404 as applicable / PASS | 34.40 ms |
| R15 | Facility member listing missing/unsigned token, personal and invited-family actors, inactive/unassigned/unknown staff | 401/403 / PASS | 11.53 ms |
| R16 | Staff A and B receive only actual facility members; same legacy query compatible, foreign/ambiguous query denied | 200/403 / PASS | 14.69 ms |
| R17 | Patient and invited-family projections omit contact, subscription, clinical and other fields | Only seven dashboard fields / PASS | 3.23 ms |
| R18 | Staff reassign/revoke and invite membership changes take effect; inactive invited-family row labeled inactive | 200/403, required scope/status / PASS | 15.74 ms |

Total measured run 2.14 s. Production backend bootstrap, real network PostgreSQL, actual frontend integration, hosted CI, deployed endpoints, Stripe and AI integrations are NOT tested here. This fixture is a development integration verification, not evidence of regulated/clinical readiness.

## Deployment and rollback

No database schema changes or secret changes. Review the diff; coordinate frontend to include signed bearer token on all impacted requests. The current frontend has two cookie-only analytics requests, an active reminder delete without bearer, and a latent medication delete without bearer. Its legacy facility dashboard points to the old mixed-member route without bearer. Deploy the separately reviewed compatible client first or coordinate the same release window, then the guarded backend; a signed patient-only list can be used safely in the first frontend release. Restore the invited-family summary only after both corresponding versions are verified. Do not rely on an anonymous fallback. Run the above tests and separately check migration strategy, real disposable PostgreSQL authentication/integration, frontend scenarios, HTTPS/CORS and deployment configuration. Keep existing hosted services isolated; do not call real billing/AI or enter real patient records. If a client lacks a token it must sign in again, not bypass guards.

Rollback: simply reverting the change restores known unsafe authorization. Prefer disable/isolate affected routes/service rather than expose that regression. Back up and verify data restoration in a disposable environment before any real operational change. Remaining issues include admin/debug-user routes, facility branding/invites, AI/voice, billing/webhooks, media privacy/retention, comprehensive role/tenant isolation, token revocation and dependency audit. This patch does not certify the product.
