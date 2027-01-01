# Person 3 Implementation Report

## Assessment

The repository already had browser-local transformation code, metadata-only SQLite operations, four-role sessions, review queues, audit metadata, and mock-boundary approval. Person 3 gaps included an encrypted local vault, request-scoped restoration, persistent security-attempt counters, post/pre-send policy endpoints, block enforcement, and integrity-linked audit records.

## Files created

- `migrations/002_person3_security.sql`
- `src/security.js`
- `public/vault.js`
- `tests/security.test.js`
- `PERSON3_IMPLEMENTATION_REPORT.md`

## Files modified

- `src/db.js`
- `src/app.js`
- `public/index.html`
- `public/app.js`
- `README.md` was updated for the final security workflow.

## Architecture

Raw prompts and reversible mappings remain in the browser. IndexedDB stores an AES-GCM encrypted collection per request and user. The Web Crypto key is stored as a non-extractable browser key. Original values are not included in API calls or SQLite.

The backend owns request state, attempt counters, role checks, validation metadata, review decisions, and a hash-linked audit chain. It never receives original prompts or mapping dictionaries.

## Security mechanisms

- AES-256-GCM vault envelope support in Node and browser Web Crypto AES-GCM.
- Unique 12-byte browser/nonces and Node 12-byte GCM nonces.
- Request/user ownership checks and request-scoped IndexedDB collections.
- Expiry and explicit collection deletion.
- Exact-token and partial-restoration handling in the browser vault.
- Deterministic residual identifier, vault-disclosure, and response-token validation.
- Atomic SQLite increment to three, then persistent security block.
- Reviewer/admin unblock endpoint; employees cannot unblock.
- Integrity hash and previous hash fields for each audit insertion.
- Existing same-origin, CSRF marker, session, role, and bounded JSON controls preserved.

## API contracts

All mutation endpoints require authentication and `X-Decoy-Request: 1`.

- `POST /api/security/requests` creates or returns an owned request state.
- `GET /api/security/requests/:id` reads owned status; privileged roles may inspect metadata.
- `POST /api/security/pre-send` validates a transformed context and increments failures.
- `POST /api/security/post-response` validates a model response and token set.
- `POST /api/security/restoration/authorize` authorizes browser-local restoration.
- `POST /api/security/requests/:id/unblock` allows reviewer/admin to clear a block.
- `POST /api/mock-plane/submit` now accepts an optional request ID and enforces request ownership/block state when supplied.

Expected security responses are structured and contain request IDs, stage, validation status, risk class, reason code, attempt count, and block state. Sensitive values are omitted.

## Tests

Run:

```sh
npm test
npm run test:unit
npm run test:integration
```

The suite includes AES success/failure, nonce uniqueness, persistent block counters, residual-data checks, unknown/cross-request tokens, and existing API/RBAC/boundary tests.

## Known limitations

- The browser Web Crypto key and IndexedDB records are vulnerable to a compromised browser, malicious script, and XSS.
- IndexedDB encryption protects at-rest browser data but is not a hardware-backed key vault.
- Audit hash chaining detects ordinary tampering but cannot defend against an attacker who can modify SQLite and recompute the chain.
- Presidio, provider calls, and live model restoration remain outside this implementation.
- The prototype does not provide production key custody, HSM integration, hardware attestation, or certificate-based deployment security.

## Team integration

- Person 1: supply entity types and spans; do not send original labels or prompt text to the backend.
- Person 2: supply the transformed text and mapping metadata; store originals only in `DecoyVault`.
- Person 4: call pre-send validation before external approval and post-response validation before browser restoration.
- Person 5: display request state and validation metadata only; never render plaintext mappings or audit secrets.
