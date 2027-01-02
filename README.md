# Decoy Twin v2

**Browser-Side Privacy Transformation and Synthetic Context Platform**

Decoy Twin is a local prototype that explores safer AI interactions through browser-side sensitive information detection, privacy transformations, synthetic contexts, and controlled AI submission.

It combines local data processing, request-scoped tokenization, privacy validation, role-based administration, security monitoring, and human review.

The original implementation is preserved in [`original-decoy1-reference.html`](https://github.com/Nobitadabas/Decoy/blob/main/original-decoy1-reference.html).

> **Prototype notice:** Uses synthetic demonstration data only. It is not a certified privacy solution or production-ready security system.

## Key Features

- **Privacy Detection:** Identifies sensitive information using local recognizers and contextual detection.
- **Data Transformation:** Replaces sensitive values with consistent, request-scoped synthetic tokens.
- **Synthetic Context:** Preserves supported relationships while transforming prompt content.
- **Privacy Validation:** Performs privacy and utility checks across up to three candidate generations.
- **Local Restoration:** Uses a browser-side AES-GCM vault for authorized restoration.
- **Human Review:** Creates persistent review cases when automated validation fails.
- **Administration:** Includes employee management, activity history, risk monitoring, audit logs, and TwinScore analytics.
- **Security Controls:** Implements role-based access, session protection, origin checks, and audit metadata.

## Architecture

Decoy Twin separates processing into three components:

- **Local Client Plane:** Handles raw prompts, detection, transformations, reversible mappings, and restoration within the browser.
- **Secure Boundary:** Enforces employee approval, transformed-payload hash verification, and single-use submission authorization.
- **Backend:** Manages authentication, role permissions, metadata persistence, audit records, analytics, and human review.

Raw prompts and reversible mappings are not transmitted to the backend.

## Technology and Integrations

- Node.js and JavaScript
- SQLite with `node:sqlite`
- Browser-side AES-GCM encryption
- Nebius AI – optional live provider integration
- Tavily – optional retrieval integration
- Presidio – interface adapter; not configured

Live integrations require their respective credentials. Without Nebius credentials, the application uses a local mock submission boundary.

## Getting Started

**Requirements:** Node.js 22.15+, npm, and a supported operating system.

Clone the repository:

```bash
git clone https://github.com/Nobitadabas/Decoy.git
cd Decoy
```

Install and run:

```bash
cp .env.example .env
npm ci
npm test
npm start
```

Open **http://127.0.0.1:3080**

The first startup initializes the SQLite database, applies migrations, and creates four demonstration accounts.

### Demo Accounts

| Username | Password | Role |
|---|---|---|
| `employee` | `employee-demo` | EMPLOYEE |
| `analyst` | `analyst-demo` | ANALYST |
| `admin` | `admin-demo` | ADMIN |
| `reviewer` | `reviewer-demo` | REVIEWER |

## Testing

```bash
npm test
npm run test:unit
npm run test:integration
npm run test:adversarial
```

These suites cover privacy transformations, detection heuristics, API security, authentication, authorization, submission boundaries, and human review workflows.

## Documentation

- [Threat Model](THREAT_MODEL.md)
- [Known Limitations](LIMITATIONS.md)
- [Original Reference Implementation](original-decoy1-reference.html)

## Project Goal

To explore how privacy transformations, synthetic contexts, controlled AI submission, and human oversight can work together to reduce unnecessary exposure of sensitive information in AI-assisted workflows.

**Decoy Twin v2 — Transform. Protect. Review.**
