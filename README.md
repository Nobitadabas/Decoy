# Decoy Twin v2

A runnable local prototype for browser-side privacy transformations, synthetic decoy contexts, metadata-only administration, and a durable human review queue. The original source is preserved as [`original-decoy1-reference.html`](./original-decoy1-reference.html).

> **Prototype notice:** synthetic demo data only. No privacy guarantee, certification, live provider, or production-ready security claim. Raw prompt text and reversible mappings are processed in the browser. The backend persists bounded metadata, never the submitted mock payload text.

## Requirements

- Node.js 22.15 or newer
- npm
- macOS, Linux, or Windows with a no native SQLite add-on build step (the Node `node:sqlite` API is used)

## Exact local setup

From the project directory:

```sh
cp .env.example .env
npm ci
npm test
npm start
```

Open <http://127.0.0.1:3080>. The server binds to loopback only. To change the port or SQLite location, edit `.env`. The session secret is randomly generated at startup unless you set a stable random `SESSION_SECRET` in `.env`; a stable secret preserves sessions across restarts. Do not expose this prototype to a network. The first startup applies `migrations/001_initial.sql`, creates the local SQLite database at `data/decoy-twin.sqlite`, and seeds the four demo accounts. The original reference file is read-only and is not modified.

### Demo credentials

| Username | Password | Role |
|---|---|---|
| `employee` | `employee-demo` | EMPLOYEE |
| `analyst` | `analyst-demo` | ANALYST |
| `admin` | `admin-demo` | ADMIN |
| `reviewer` | `reviewer-demo` | REVIEWER |

Demo passwords can be overridden in `.env` before first database creation. Existing users are not silently re-seeded or have their passwords overwritten. Remove the local SQLite database only when you intend to reset this synthetic demo state.


### Person 1 — Privacy Detection Engine additions

- Added local recognizers for vendor/invoice/policy references, financial-value phrases, project/initiative names, and common regulatory identifiers (ISO, SOC 2, PCI DSS, NIST SP 800, and 21 CFR).
- Each finding includes its entity type, exact start/end character offsets, confidence, sensitivity, and recommended action.
- Organisation-specific terms remain editable through the existing `Privacy.detect(prompt, 'default', customTerms)` interface. Example: `Privacy.detect(prompt, 'default', ['BluePeak Logistics', 'Project Falcon'])`.
- Financial-value phrases are marked `review` rather than blindly substituted; the existing currency transformation remains separate.
- Added focused regression tests in `tests/person1-detection.test.js`.

**Integration status:** the current `PresidioRecognizerAdapter` is still an interface placeholder. Microsoft Presidio itself is not installed or running in this JavaScript project yet; do not describe this build as a completed Presidio integration.

## What is implemented

- Employee Workspace with browser-local detection and transformation, a server-issued request ID, request-scoped unique tokens, pre-send approval bound to the exact transformed payload, response validation, and authorised browser-local restoration. The prototype uses a pasted response; it does not call a live model.
- Activity History, Privacy Reports, Admin Overview, Risk Monitoring, Employees, AI Tools & Policies, TwinScore Analytics, Audit Logs, Security Architecture, Shadow AI, a local Relationship Graph, provider status, and a functioning Human Review Queue.
- Local recognizers for email, phone, SSN-like values, account references, dates, US/UK postal codes, selected regions, statutes/regulations, organization dictionary terms, and contextually-described people. Findings contain span offsets, confidence, sensitivity, action, and recommendation.
- Money is fictionalized before entity substitution. Canonical transformations tokenize eligible amounts with `[FIN_01]`-style tokens by default; `{ moneyMode: 'scale' }` applies one deterministic shared scalar instead so arithmetic ratios survive, and `{ moneyMode: 'preserve' }` leaves amounts untouched. Statutory limits, percentages, dates, and unit counts are excluded from monetary changes.
- The context-aware engine also emits relationship metadata for connected people, organizations, accounts, regions, and amounts, plus separate currency-normalization and preservation reports. Request IDs or request-scoped assigners produce backend-safe `[TYPE_SCOPE_NNN]` tokens.

### Context-aware transformation engine

`Privacy.transform(prompt, options)` returns a sanitised prompt plus mappings, preserved spans, money metadata, relationship links, and a token manifest. It replaces only detected sensitive entities; ordinary numbers, dates, percentages, section references, and protected semantic spans are left intact.

- Default canonical tokens: `[ORG_01]`, `[PERSON_01]`, `[ID_01]`, `[FIN_01]`, `[EMAIL_01]`, etc. Repeated values reuse the same token; different values get different tokens.
- Request-scoped mode: pass `requestId` (a 32-hex UUID is recommended) or a `tokenForEntity` / `tokenForMoney` pair. Tokens become `[TYPE_SCOPE_NNN]` and can be validated by the existing pre-send workflow.
- Money: default canonical output tokenizes amounts. Use `{ moneyMode: 'scale' }` for one shared scalar (ratios preserved) or `{ moneyMode: 'preserve' }` to leave amounts untouched.
- Currency: `Privacy.normalizeCurrency(text, { currencyStyle: 'code' | 'preserve' })` formats/normalizes currency symbols or ISO codes without scaling. `Privacy.fictionalizeMoney(text, { scalar })` fictionalizes without normalizing. `transform` keeps these concerns in separate metadata and pipeline steps.
- Type-aware preservation: dates, percentages, statutory/legal limits, regulations, unit counts, and durations are preserved and excluded from monetary scaling.
- Legacy compatibility: `Privacy.transformLegacy(text, options)` keeps the previous descriptive placeholders and scalar money behavior.

The engine is available as `public/transformation-engine.js`; `public/privacy-engine.js` re-exports it.
- Independent attacker and tenant-accumulation heuristics work on local text or synthetic/coarse metadata only. They are illustrative simulations, not actual re-identification tests.
- Three candidate generation attempts each run privacy and utility checks. If all three fail, output is blocked and a metadata-only review case is durably created. A reviewer or admin can approve or reject it.
- SQLite-backed migrations, salted password hashes, HTTP-only/SameSite sessions, role checks, CSRF/origin checks, input bounds, structured errors, metadata audit records, and same-origin-only API serving.
- Request-scoped AES-GCM browser vault, authorised local restoration, pre-send/post-response validation, persistent three-failure blocking, reviewer/admin unblocking, and hash-linked audit metadata.
- Synthetic-only data in `data/synthetic-samples.json` and the workspace sample.

## Boundary and providers

The **Local Client Plane** is browser JavaScript: raw prompts and reversible mappings are not sent to the server. Server endpoints do not accept raw-prompt or mapping fields. The **Mock External Plane** requires an owned request with successful pre-send approval, the exact approved payload hash, and a single-use submission; it uses transformed content in memory and discards it. SQLite keeps bounded security metadata and request-scoped tokens/types, not original labels or prompt mappings. A persistent per-user block prevents requests from proceeding until authorised review. There is no outbound provider call.

Presidio, Nebius, and Tavily are represented by interface/status surfaces only and are **not configured**. The Tavily helper validates HTTPS URLs against a small official-domain allowlist; it does not fetch or query anything. No API keys are shipped to the frontend. Live analytics, model evaluation, and live provider success are not claimed.

## Roles and API

- EMPLOYEE: own operation metadata and client workspace.
- ANALYST: aggregate operation metadata, audit records, risk and analytics views.
- ADMIN: all demo administration views and review decisions.
- REVIEWER: review queue and decision actions, audit and analytics views.

The API is served from the same origin as the UI; there is no permissive CORS middleware. Mutations require the same-origin marker and reject a mismatched `Origin`. See [`THREAT_MODEL.md`](./THREAT_MODEL.md) for boundaries and [`LIMITATIONS.md`](./LIMITATIONS.md) for known gaps.

## Tests

```sh
npm test                 # complete Node test-runner suite
npm run test:unit         # privacy and heuristic tests
npm run test:integration  # API, session, RBAC, boundary and review tests
```

Test results should be treated as checks of the local implementation only—not certification or a guarantee of anonymity, tenant isolation, or production readiness.
