ALTER TABLE security_requests ADD COLUMN token_manifest_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE security_requests ADD COLUMN token_manifest_set INTEGER NOT NULL DEFAULT 0;
ALTER TABLE security_requests ADD COLUMN approved_payload_hash TEXT;
ALTER TABLE security_requests ADD COLUMN response_digest TEXT;
ALTER TABLE security_requests ADD COLUMN response_validated INTEGER NOT NULL DEFAULT 0;
ALTER TABLE security_requests ADD COLUMN submission_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE security_requests ADD COLUMN submitted_at TEXT;

CREATE TABLE IF NOT EXISTS audit_chain_state (
  singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
  last_event_id INTEGER NOT NULL,
  head_hash TEXT NOT NULL
);
