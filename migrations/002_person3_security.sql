CREATE TABLE IF NOT EXISTS security_requests (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  state TEXT NOT NULL CHECK(state IN ('OPEN','BLOCKED','UNBLOCKED','APPROVED')) DEFAULT 'OPEN',
  attempt_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  blocked_at TEXT,
  blocked_reason TEXT
);

CREATE INDEX IF NOT EXISTS security_requests_user ON security_requests(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS security_validations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id TEXT NOT NULL REFERENCES security_requests(id),
  user_id INTEGER NOT NULL REFERENCES users(id),
  stage TEXT NOT NULL CHECK(stage IN ('PRE_SEND','POST_RESPONSE','RESTORE')),
  outcome TEXT NOT NULL CHECK(outcome IN ('PASS','FAIL','BLOCKED','DENIED','TEMP_ERROR')),
  risk_class TEXT NOT NULL,
  reason_code TEXT,
  attempt_count INTEGER NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS security_validations_request ON security_validations(request_id, created_at DESC);

ALTER TABLE review_cases ADD COLUMN request_id TEXT;
ALTER TABLE audit_logs ADD COLUMN previous_hash TEXT;
ALTER TABLE audit_logs ADD COLUMN integrity_hash TEXT;
