# Threat model — Decoy Twin v2

## Scope and trust boundary

This model describes a local synthetic prototype bound to `127.0.0.1`, not a production deployment. The browser Local Client Plane is the trust boundary for raw input and any reversible replacement mapping. The Express service receives authentication data, coarse operation/review metadata, and (only after an explicit user action) a transformed context at the mock boundary. Mock context is discarded after request handling; database rows contain metadata and byte count only. There are no external provider calls.

## Assets

- Raw prompt text and local transformation mappings (browser memory only).
- Session cookies and demo credentials.
- Tenant operation counts, coarse risk estimates, audit events, review status and notes.
- Approved transformed context while the mock endpoint handles a single request.

## Actors and assumptions

- Demo employee, analyst, administrator, reviewer, and a local browser user.
- A malicious website attempting cross-origin API mutations.
- A user entering real sensitive data despite synthetic-only guidance.
- A local process or person with filesystem access to the SQLite file.
- The detector and attacker evaluator are fallible heuristics, not trusted privacy or security oracles.

Assumptions: user controls the local device and browser; local filesystem and Node installation are not compromised; the server remains loopback-bound; all datasets are synthetic. These assumptions are not validated by this prototype.

## Main risks and controls

| Risk | Prototype control | Residual risk |
|---|---|---|
| Raw prompt or reversible mapping leaks to backend | Browser-only transformation; metadata schemas reject unknown prompt/mapping fields; no prompt persistence | Browser extensions, devtools, host compromise, user-generated side channels and future code changes are outside the guarantee |
| Cross-site request or session abuse | Same-origin `Origin` check, custom mutation header, SameSite/HttpOnly cookie, session regeneration on login | No TLS, CSRF token framework, hardened proxy deployment, or comprehensive rate limiting |
| Unauthorized admin/review action | Per-route role checks and durable actor audit metadata | Demo role model is not connected to enterprise identity, SSO, MFA, or provisioning |
| Review decision is lost | SQLite review-case state, transactional update guard against repeat resolution | Local database can be deleted, copied, corrupted, or modified by a machine user |
| Sensitive material in audit/logs | Audit events contain event IDs and bounded metadata, not request bodies; no access logging configured | OS-level logs, process diagnostics, crash dumps, backups, and operator mistakes are not comprehensively controlled |
| Payload mistakenly includes original data | Explicit approval, candidate transformations, bounded body, no persistence, no provider connection | Heuristic validation cannot prove an approved context is safe; user approval is not a security guarantee |
| Re-identification via combinations or tenant accumulation | Local synthetic accumulation simulation and risk warnings | No empirical re-identification study, disclosure budget, production tenant isolation test, or formal privacy analysis |
| Candidate generation falsely passes | Three local attempts, privacy/utility checks, fail-closed review path | Recognizers and thresholds are incomplete; “pass” is an estimate, never a proof |
| Provider or allowlist misuse | Providers disabled; Tavily helper only checks exact official-domain suffixes over HTTPS | No upstream fetch verification, domain governance process, provider account isolation, or egress controls |

## Security acceptance checks

`tests/api.test.js`, `tests/privacy.test.js`, and `tests/attacker.test.js` exercise role denial, same-origin rejection, schema rejection, no mock payload persistence, durable three-failure review, reviewer decisions, allowlist behavior, and transformation rules. Running these tests does not establish production security or certification.

## Data handling

- SQLite stores user password hashes (scrypt with per-account salt), session state, operation metadata, audit metadata, and review metadata.
- Mock context is not logged, included in error messages, or stored in SQLite.
- The in-memory login throttling map is process-local and resets on restart.
- Demo users and all sample values are synthetic. No real employee, customer, or health data should be entered.
