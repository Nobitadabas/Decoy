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

## What is implemented

- Employee Workspace with browser-local detection and transformation, a server-issued request ID, request-scoped unique tokens, explicit employee approval bound to the exact transformed payload, response validation, and authorised browser-local restoration.
- Activity History, Privacy Reports, Admin Overview, Risk Monitoring, Employees, AI Tools & Policies, TwinScore Analytics, Audit Logs, Security Architecture, Shadow AI, a local Relationship Graph, provider status, and a functioning Human Review Queue.
- Local recognizers for email, phone, SSN-like values, account references, dates, US/UK postal codes, selected regions, statutes/regulations, organization dictionary terms, and contextually-described people. Findings contain span offsets, confidence, sensitivity, action, and recommendation.
- The context-aware transformation engine accepts validated detection results, applies consistent request-scoped tokens, preserves relationships where supported, and keeps direct `Privacy.transform()` calls backward-compatible. Exact labels and offsets are validated before transformation.
- Money is canonical-tokenized by default. `{ moneyMode: 'scale' }` applies one deterministic shared scalar to eligible monetary amounts in one prompt; dates, percentages, statutory limits, and non-currency unit counts are preserved. Amount transformations are estimates and can change downstream meaning.
- Independent attacker and tenant-accumulation heuristics work on local text or synthetic/coarse metadata only. They are illustrative simulations, not actual re-identification tests.
- Three candidate generation attempts each run privacy and utility checks. If all three fail, output is blocked and a metadata-only review case is durably created. A reviewer or admin can approve or reject it.
- SQLite-backed migrations, salted password hashes, HTTP-only/SameSite sessions, role checks, CSRF/origin checks, input bounds, structured errors, metadata audit records, and same-origin-only API serving.
- Request-scoped AES-GCM browser vault, authorised local restoration, pre-send/post-response validation, persistent three-failure blocking, reviewer/admin unblocking, and hash-linked audit metadata.
- Synthetic-only data in `data/synthetic-samples.json` and the workspace sample.

## Boundary and providers

The **Local Client Plane** is browser JavaScript: raw prompts and reversible mappings are not sent to the server. Server endpoints do not accept raw-prompt or mapping fields. The **Secure Boundary** requires an owned request with successful pre-send approval, the exact approved payload hash, and a single-use submission. Without Nebius credentials, the local mock boundary uses transformed content in memory and discards it. With Nebius credentials, the live route performs the same approval/hash checks before calling the provider. SQLite keeps bounded security metadata and request-scoped tokens/types, not original labels or prompt mappings. A persistent per-user block prevents requests from proceeding until authorised review.

Presidio is an optional local interface and is **not configured by default**. If its local service is unavailable, scans continue with the local detection engine and show a notice; Presidio-specific detections are then not included.

Nebius live calls are enabled only when `NEBIUS_API_KEY` and `NEBIUS_MODEL` are configured. When not configured, the secure boundary uses the local mock submission. Tavily retrieval is enabled only when `TAVILY_ENABLED=true` and `TAVILY_API_KEY` are configured. Retrieval queries are generated from approved transformed context, official-domain URLs are validated, retrieved content is sanitized, and prompt-injection text is rejected.

No API keys are shipped to the frontend. Live provider success is not claimed unless credentials are configured and a controlled live test is performed.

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
npm run test:adversarial  # direct, contextual, quasi, ownership and leakage adversarial tests
```

Test results should be treated as checks of the local implementation only—not certification or a guarantee of anonymity, tenant isolation, or production readiness.
