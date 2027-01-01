ALTER TABLE operations ADD COLUMN direct_identifier_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE operations ADD COLUMN quasi_identifier_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE operations ADD COLUMN context_identifier_count INTEGER NOT NULL DEFAULT 0;

PRAGMA foreign_keys=OFF;
CREATE TABLE security_requests_person5 (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  state TEXT NOT NULL CHECK(state IN ('OPEN','BLOCKED','UNBLOCKED','APPROVED','SUBMITTED')) DEFAULT 'OPEN',
  attempt_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  blocked_at TEXT,
  blocked_reason TEXT,
  token_manifest_json TEXT NOT NULL DEFAULT '[]',
  token_manifest_set INTEGER NOT NULL DEFAULT 0,
  approved_payload_hash TEXT,
  response_digest TEXT,
  response_validated INTEGER NOT NULL DEFAULT 0,
  submission_count INTEGER NOT NULL DEFAULT 0,
  submitted_at TEXT
);
INSERT INTO security_requests_person5(id,user_id,state,attempt_count,created_at,updated_at,blocked_at,blocked_reason,token_manifest_json,token_manifest_set,approved_payload_hash,response_digest,response_validated,submission_count,submitted_at)
SELECT id,user_id,state,attempt_count,created_at,updated_at,blocked_at,blocked_reason,token_manifest_json,token_manifest_set,approved_payload_hash,response_digest,response_validated,submission_count,submitted_at FROM security_requests;
DROP TABLE security_requests;
ALTER TABLE security_requests_person5 RENAME TO security_requests;
CREATE INDEX security_requests_user ON security_requests(user_id, created_at DESC);
PRAGMA foreign_keys=ON;
