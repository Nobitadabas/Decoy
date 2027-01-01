# Person 3 Security Implementation Report

## Scope and architecture

The changes complete the security workflow in the existing Node.js, Express, SQLite, browser-local vault, and four-role application. They do not add or configure a live model/provider. The UI uses a clearly labeled local mock boundary and a user-pasted response for exercising response validation and restoration.

Raw prompts and reversible mappings remain in the browser. The server stores request state, token/type manifests, validation metadata, payload/response digests, attempt counts, review decisions, and audit metadata; it does not receive the original prompt or mapping values.

## Implementation

- **Request-scoped workflow:** The server issues request IDs. The browser assigns deterministic request-specific tokens, reuses a token for repeated occurrences of the same entity, and avoids collisions between different entities. Token manifests contain token strings and entity types, not original labels.
- **Pre-send gate:** Candidate approval calls `POST /api/security/pre-send`. The endpoint validates the transformed context and manifest, stores an approval digest, and associates approval with the exact request. `POST /api/mock-plane/submit` requires an owned request, that approval, a matching payload digest, and an unused submission. Legacy/unscoped submission shapes are rejected. The endpoint remains a mock boundary and makes no provider call.
- **Post-response and restoration:** The response must pass `POST /api/security/post-response` before restoration. It checks residual sensitive patterns, unknown tokens, and tokens belonging to other requests. Restoration authorization verifies the authenticated principal, role, ownership, request status, and digest. Only then does the browser vault restore locally; the backend receives only restoration outcome metadata.
- **Vault:** `public/vault.js` stores AES-GCM-encrypted mapping records in IndexedDB, with non-extractable per-user key material and user/request/expiry context authenticated as additional data. The current authenticated identity is checked with the backend rather than accepted from a caller-supplied user ID. Expired, unknown, malformed, cross-user, and cross-request restoration is rejected. Logout removes the local user key and records.
- **Attempt enforcement:** Failed pre-send, submission-approval, and post-response validations use an atomic SQLite counter scoped to the request. Success does not reset failures. The third failure durably blocks the request and creates a review case. A user with a blocked request cannot create or advance other requests until review. Only reviewer/admin decisions may unblock; a frontend reset cannot clear server state.
- **Audit integrity:** Audit events are hash-linked using canonical JSON serialization. Appends verify the chain; SQLite triggers reject ordinary updates/deletes; `GET /api/audit/integrity` exposes verification status to an authorized administrator. Audit details contain decision metadata, not prompts, mappings, or restored values.
- **Documentation/tests:** `README.md` now documents the request-scoped flow, the mock-only boundary, and the locked install command. Security tests cover API gates, frontend orchestration, token assignment, vault behavior, persistence, reviewer/admin permissions, sensitive-value non-persistence, and audit tampering.

## Verification performed

Commands run on the final code:

| Check | Result |
|---|---|
| `npm ci` | Passed; 77 packages installed, 0 reported vulnerabilities |
| `npm test` | Passed: 31 tests, 0 failures |
| `npm run test:unit` | Passed: 26 tests, 0 failures |
| `npm run test:integration` | Passed: 5 tests, 0 failures |
| Browser workflow on an in-memory local app | Passed: synthetic prompt → backend pre-send approval → mock submission → response validation → local restoration of `$2,400,000` |
| `/api/health` during browser check | Confirmed `liveCallsEnabled: false` and `serverReceivesRawPrompts: false` |
| `git diff --check` | Passed |

The browser exercise was performed against a local in-memory database and synthetic demo input. It was not a live provider call.

## Limitations

- This is a local prototype, not production security. A compromised browser or same-origin XSS can access live plaintext and invoke the vault key while the application is running. Web Crypto non-extractability does not protect against malicious script executing in the page.
- Browser storage encryption is not hardware-backed. Expiry is checked during vault operations; logout performs logical key/record deletion, not a guarantee of physical media erasure.
- SQLite hash chaining and triggers detect ordinary event alteration, deletion, or reordering. An attacker able to alter the database and recompute the entire chain and its stored head can defeat it; the head is not anchored outside SQLite. Existing records are bootstrapped when the chain is first initialized, so integrity before that bootstrap cannot be established.
- Organization/custom detector labels stay in the browser. The server receives only detection type categories and cannot independently verify arbitrary client-only dictionaries without receiving their sensitive labels. Built-in server-side patterns still run.
- There is no live external provider, response fetch, Presidio service, production key custody, or security certification.
- `npm ci` and the test suite ran with Node.js 26.15.0; `package.json` declares Node.js `>=22.15`.
