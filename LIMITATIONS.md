# Limitations

- This is a local demonstration, not production software, a certified privacy system, or a guarantee of anonymization, confidentiality, regulatory compliance, or tenant isolation.
- The service binds to loopback and uses demo accounts. There is no SSO, MFA, enterprise user provisioning, password reset flow, TLS setup, hardened deployment configuration, or operational monitoring.
- `express-session` state is stored in SQLite for the prototype. Database encryption-at-rest, backup protection, key management, retention/deletion controls, and tamper-evident audit storage are not implemented.
- The local recognizers are limited regexes, a small synthetic organization dictionary, and simple context patterns. Presidio is an interface only and is not configured. False positives and false negatives are expected; locations and confidence are heuristic.
- Monetary scaling uses one deterministic per-prompt scalar. It preserves ratios among detected eligible currency amounts, but can change interpretation, units, forecasts, or business decisions. The engine surfaces a semantic-distortion warning; users must validate meaning. Percentages, date values, statutory limits, and unit counts are excluded by current rules.
- Candidate privacy/utility validation, risk estimates, TwinScore, independent attacker score, Shadow AI discovery, relationship graph, and tenant accumulation are simulated/estimated heuristics. They are not validated privacy metrics and should not be used for real risk acceptance.
- The failure stress action deliberately injects local validation failures to demonstrate durable review-case creation. It is not representative of provider behavior.
- Nebius, Tavily, and Presidio are not configured. No API keys, live data retrieval, model inference, or external traffic is used. The Tavily official-domain allowlist is a static local check only.
- The mock external plane discards approved context but is still local prototype code; it is not an external provider boundary. Provider-backed analytics and independent red-team testing remain pending.
- Tests cover selected behaviors and acceptance boundaries only. Passing tests do not imply security review completion, legal compliance, enterprise readiness, or certification.
