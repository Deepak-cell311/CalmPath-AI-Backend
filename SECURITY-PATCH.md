# Authentication and patient-scope security slice

**Status:** reviewed locally only; not deployed. This change hardens selected backend boundaries; it is not a production or medical-data compliance signoff.

## What and why
- Both password-token and invite-token issuers now produce a versioned HMAC-SHA256 signed token containing user ID and expiry, valid for one hour. Unsigned base64 JSON is rejected, including direct identity, patient and photo route consumers. Constant-time comparison checks the signature. Clients continue passing the token as an opaque Bearer string, but must sign in again after upgrade and upon expiry; a legacy frontend parsing the old base64 payload needs adjustment. Image query token support is preserved for existing clients, with private/no-store cache response; a future migration should replace query tokens with short-lived resource-specific URLs.
- Startup requires two independent random secrets of at least 32 bytes: AUTH_TOKEN_SECRET and SESSION_SECRET. No fallback session secret. SHA256 signature verification does not query the database by itself. Scoped patient access and identity endpoint retrieve current account details; missing/inactive accounts denied by the patient guards.
- GET /api/patients uses the signed actor's current stored account, not caller-provided userId/facilityId filters. Patient/family accounts only see records linked by patients.userId; facility staff only see records for their registered facility; no facility means deny. Direct /api/patients/:id and nested routes run the same signed-token and row ownership checks before handlers (404 for another tenant, 400 invalid ID, 401 missing/invalid token, 403 no eligible account). Creation requires facility staff and sets facilityId server-side, preventing cross-facility/user assignment. Individual default-patient creation through GET /api/user/patient is restricted to the signed individual owner.
- Debug/session forging/test payment/manual activation routes are denied before route handlers, even in dev; no public debug switch. Generic raw headers, full response payloads and token issuance/decoding logs removed. This does not erase old logs.
- No dependency or DB migration in this slice; current user and patient records provide scope. Bearer auth required for these patient endpoints, including previously unauthenticated/cookie-only clients.

## Local setup / test
Node.js, pinned pnpm 10.11.0, TypeScript. Run:
```sh
npx pnpm@10.11.0 install --frozen-lockfile --ignore-scripts
npx pnpm@10.11.0 exec tsc
node --test tests/auth-security.cjs
```
Tests create ephemeral random keys, mock account/patient records, and start a disposable loopback Express HTTP listener with the production middleware. No external API, Stripe request, Neon connection, or real patient record. Current record test result: 3/3 top-level tests; HTTP test checks 14 status outcomes, including unsigned/expired token denial, own/foreign access, malformed IDs, inactive/missing accounts, and debug/payment-helper denial. Token test checks altered signature, expiry, old token rejection and missing config; filter test checks staff/owner and ineligible cases.

For a disposable full-app environment provide only new synthetic local PostgreSQL credentials and local test integration config per DEPLOYMENT-GUIDE.md. Generate each secret privately (e.g. run openssl rand -hex 32 twice); put keys in private environment, not Git. Example variable names only:
```
AUTH_TOKEN_SECRET=<independent random 32+ bytes>
SESSION_SECRET=<different random 32+ bytes>
```
Then run pnpm build/start after applying existing schema in the disposable database. The full server requires additional configuration and was not started against any real database.

Example with synthetic values (token obtained after a local login; do not log or paste real tokens):
```sh
curl http://localhost:5000/api/patients -H "Authorization: Bearer <local-token>"
curl http://localhost:5000/api/patients/123/notes -H "Authorization: Bearer <local-token>"
```
Owner or staff in the same facility may receive 200; cross-tenant ID yields 404.

## Release and rollback
Review the exact patch and deploy only after a full synthetic end-to-end frontend/backend/DB integration run. Configure the two new secrets on every server instance and plan forced re-login; rotate keys if exposed. Existing unsigned tokens cannot be safely migrated. No schema change, so reverting code requires no schema downgrade, but reverting restores known critical access flaws; prefer disable/isolate affected service rather than restoring the vulnerable app. Do not use real health records or production payments yet.

## Remaining security risks
A credential-like Stripe signing value was previously embedded in source. This patch removes the literal and blocks the test route, but the previous value remains in Git history and potentially old logs. The owner must rotate/revoke it if genuine and review history/logs. The actual diff contains the removed value; review copies redact that single deleted line. No value included here. Other API route families (alerts, standalone medication/reminder/photo IDs, facility member/branding, voice, payment and webhook flows, passwordless invite security, session fixation/CSRF/CORS, rate-limits, all sensitive logs, revocation and data handling) need their own scoped review. Current patch does not claim those are safe. Existing public uploaded images may require a privacy review. No live test, DB integration or CI run has been performed.

## Layman explanation (Hinglish)
Pehle token sirf encoded data tha, signature nahi thi. Ab backend signed aur time-limited token verify karta hai. Patient ka data ID guess karke dusre tenant se nahi khol sakte, jab tak actual stored ownership ya staff facility match na ho. Unsafe test/debug routes band hain. Purane users ko dobara login karna hoga. Ye first security fix hai; baki route families aur full deployment testing alag se zaroori hai.
