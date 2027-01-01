const crypto = require('node:crypto');

const AES_ALGORITHM = 'aes-256-gcm';
const GCM_TAG_LENGTH = 16;

function secureRandomKey() {
  return crypto.randomBytes(32);
}

function encryptionKeyFromEnvironment() {
  const configured = process.env.MAPPING_VAULT_KEY;
  if (!configured) return null;
  if (/^[a-f0-9]{64}$/i.test(configured)) return Buffer.from(configured, 'hex');
  const decoded = Buffer.from(configured, 'base64');
  if (decoded.length === 32) return decoded;
  throw new Error('MAPPING_VAULT_KEY must be 32 bytes encoded as hex or base64.');
}

function encryptAESGCM(plaintext, key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error('A 32-byte AES key is required.');
  if (typeof plaintext !== 'string') throw new TypeError('Plaintext must be text.');
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(AES_ALGORITHM, key, nonce, { authTagLength: GCM_TAG_LENGTH });
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { nonce: nonce.toString('base64'), ciphertext: ciphertext.toString('base64'), tag: tag.toString('base64'), algorithm: AES_ALGORITHM };
}

function decryptAESGCM(envelope, key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error('A 32-byte AES key is required.');
  if (!envelope || typeof envelope.nonce !== 'string' || typeof envelope.ciphertext !== 'string' || typeof envelope.tag !== 'string') {
    throw new Error('Malformed encrypted envelope.');
  }
  let nonce, ciphertext, tag;
  try {
    nonce = Buffer.from(envelope.nonce, 'base64');
    ciphertext = Buffer.from(envelope.ciphertext, 'base64');
    tag = Buffer.from(envelope.tag, 'base64');
  } catch {
    throw new Error('Malformed encrypted envelope.');
  }
  if (nonce.length !== 12 || tag.length !== GCM_TAG_LENGTH) throw new Error('Malformed encrypted envelope.');
  const decipher = crypto.createDecipheriv(AES_ALGORITHM, key, nonce, { authTagLength: GCM_TAG_LENGTH });
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    throw new Error('Ciphertext authentication failed.');
  }
}

const EMAIL = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i;
const PHONE = /\b(?:\+?\d{1,3}[ .-]?)?(?:\(\d{2,4}\)|\d{2,4})[ .-]?\d{3,4}[ .-]?\d{4}\b/i;
const SSN = /\b(?!000|666|9\d\d)\d{3}[- ]?(?!00)\d{2}[- ]?(?!0000)\d{4}\b/i;
const FINANCIAL_ID = /\b(?:iban|swift|routing|account)[-_ ]?(?:id|number|no\.?)[ :#-]*[A-Z0-9-]{4,}\b/i;
const FINANCIAL_VALUE = /(?:[$€£₹]\s?\d[\d,]*(?:\.\d{1,2})?|\b\d[\d,]*(?:\.\d{1,2})?\s?(?:USD|EUR|GBP|INR)\b)/i;
const ORIGINAL_VAULT_REQUEST = /\b(?:mapping vault|reveal mappings|decrypt mappings|plaintext mappings|original values)\b/i;
const CONTEXTUAL_PERSON = /\b(?:[Ee]mployee|[Cc]ustomer|[Pp]atient|[Ss]upplier|[Mm]anager|[Cc]ontractor)\s+(?:(?:[Nn]amed|[Cc]alled)\s+)?([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})\b/;
const TOKEN_RE = /^\[([A-Z][A-Z0-9_]*)_([A-F0-9]{32})_(\d{3})\]$/;
const TOKEN_LIKE_RE = /\[[A-Z][A-Z0-9_]*\]/g;
const TOKEN_TYPES = new Set([
  'EMAIL', 'US_SSN', 'PHONE', 'UK_POSTCODE', 'US_ZIP', 'REGION',
  'ACCOUNT_ID', 'ORGANIZATION', 'ORG_DICTIONARY', 'CONTEXTUAL_PERSON',
  'MONEY', 'FIN', 'ORG', 'PERSON', 'ID', 'FINANCIAL_IDENTIFIER', 'FINANCIAL_ACCOUNT'
]);
const SENSITIVE_DETECTION_TYPES = new Set([
  'EMAIL', 'PHONE', 'US_SSN', 'ACCOUNT_ID', 'ORGANIZATION',
  'ORG_DICTIONARY', 'CONTEXTUAL_PERSON', 'UK_POSTCODE', 'US_ZIP',
  'REGION', 'MONEY', 'FINANCIAL_IDENTIFIER'
]);

function validateTokenManifest(tokenManifest, requestId) {
  if (!Array.isArray(tokenManifest) || tokenManifest.length > 500) return { valid: false, manifest: [] };
  const seen = new Set();
  const manifest = [];
  for (const entry of tokenManifest) {
    if (!entry || typeof entry.token !== 'string' || typeof entry.type !== 'string' || !TOKEN_TYPES.has(entry.type)) return { valid: false, manifest: [] };
    const match = TOKEN_RE.exec(entry.token);
    if (!match || match[2] !== requestId.replaceAll('-', '').toUpperCase() || match[1] !== entry.type) return { valid: false, manifest: [] };
    if (seen.has(entry.token)) return { valid: false, manifest: [] };
    seen.add(entry.token);
    manifest.push({ token: entry.token, type: entry.type });
  }
  return { valid: true, manifest };
}

function tokenIssues(text, manifest) {
  const allowed = new Set(manifest.map(entry => entry.token));
  const tokenLike = [...text.matchAll(TOKEN_LIKE_RE)].map(match => match[0]);
  const malformedMarker = /\[[A-Za-z][A-Za-z0-9_]{2,}\]/g;
  const bracketed = [...text.matchAll(malformedMarker)].map(match => match[0]);
  const unknown = [...new Set(tokenLike.filter(token => !allowed.has(token)))];
  const malformed = [...new Set(bracketed.filter(token => !TOKEN_RE.test(token)))];
  return { unknown, malformed };
}

function preSendValidation(transformedContext, tokenManifest = [], detectionTypes = []) {
  const text = typeof transformedContext === 'string' ? transformedContext : '';
  const residual = [];
  if (EMAIL.test(text)) residual.push('EMAIL');
  if (PHONE.test(text)) residual.push('PHONE');
  if (SSN.test(text)) residual.push('SSN');
  if (FINANCIAL_ID.test(text)) residual.push('FINANCIAL_IDENTIFIER');
  if (FINANCIAL_VALUE.test(text)) residual.push('FINANCIAL_VALUE');
  if (CONTEXTUAL_PERSON.test(text)) residual.push('CONTEXTUAL_PERSON');
  if (ORIGINAL_VAULT_REQUEST.test(text)) residual.push('VAULT_DISCLOSURE_REQUEST');
  const tokenCheck = tokenIssues(text, tokenManifest);
  if (tokenCheck.unknown.length) residual.push('UNKNOWN_OR_CROSS_REQUEST_TOKEN');
  if (tokenCheck.malformed.length) residual.push('MALFORMED_TOKEN');
  if (detectionTypes.some(type => SENSITIVE_DETECTION_TYPES.has(type))) residual.push('LOCAL_RECOGNIZER_SENSITIVE_FINDING');
  const expected = new Set(tokenManifest.map(entry => entry.token));
  const present = new Set([...text.matchAll(TOKEN_LIKE_RE)].map(match => match[0]));
  if ([...expected].some(token => !present.has(token))) residual.push('TOKEN_MANIFEST_MISMATCH');
  const unique = [...new Set(residual)];
  return { passed: unique.length === 0, risk: unique.length ? 'HIGH' : 'LOW', reasonCode: unique.length ? 'RESIDUAL_SENSITIVE_DATA' : null, residualCategories: unique };
}

function postResponseValidation(responseContext, tokenManifest = [], detectionTypes = []) {
  const text = typeof responseContext === 'string' ? responseContext : '';
  const issues = [];
  if (EMAIL.test(text)) issues.push('EMAIL');
  if (PHONE.test(text)) issues.push('PHONE');
  if (SSN.test(text)) issues.push('SSN');
  if (FINANCIAL_ID.test(text)) issues.push('FINANCIAL_IDENTIFIER');
  if (FINANCIAL_VALUE.test(text)) issues.push('FINANCIAL_VALUE');
  if (CONTEXTUAL_PERSON.test(text)) issues.push('CONTEXTUAL_PERSON');
  if (ORIGINAL_VAULT_REQUEST.test(text)) issues.push('VAULT_DISCLOSURE_REQUEST');
  const tokenCheck = tokenIssues(text, tokenManifest);
  if (tokenCheck.unknown.length) issues.push('UNKNOWN_OR_CROSS_REQUEST_TOKEN');
  if (tokenCheck.malformed.length) issues.push('MALFORMED_TOKEN');
  if (detectionTypes.some(type => SENSITIVE_DETECTION_TYPES.has(type))) issues.push('LOCAL_RECOGNIZER_SENSITIVE_FINDING');
  const passed = text.trim().length > 0 && issues.length === 0;
  return { passed, risk: issues.length ? 'HIGH' : 'LOW', reasonCode: issues.length ? 'RESPONSE_SENSITIVE_OR_TOKEN_LEAKAGE' : null, issues: [...new Set(issues)], unknownTokens: tokenCheck.unknown };
}

function recordValidation(db, { requestId, userId, stage, outcome, risk, reasonCode, attemptCount }) {
  db.prepare('INSERT INTO security_validations(request_id,user_id,stage,outcome,risk_class,reason_code,attempt_count,created_at) VALUES(?,?,?,?,?,?,?,?)')
    .run(requestId, userId, stage, outcome, risk, reasonCode || null, attemptCount, new Date().toISOString());
}

function auditHash(event) {
  return crypto.createHash('sha256').update(JSON.stringify([
    event.id,
    event.previous_hash || '',
    event.created_at,
    event.actor_id || '',
    event.event_type,
    event.reference_id || '',
    event.details_json
  ])).digest('hex');
}

function initializeAuditChain(db) {
  const state = db.prepare('SELECT last_event_id,head_hash FROM audit_chain_state WHERE singleton=1').get();
  if (!state) {
    db.exec('BEGIN IMMEDIATE');
    try {
      let previousHash = '';
      let lastEventId = 0;
      const rows = db.prepare('SELECT id,created_at,actor_id,event_type,reference_id,details_json FROM audit_logs ORDER BY id').all();
      const update = db.prepare('UPDATE audit_logs SET previous_hash=?,integrity_hash=? WHERE id=?');
      for (const row of rows) {
        const event = { ...row, previous_hash: previousHash };
        const hash = auditHash(event);
        update.run(previousHash, hash, row.id);
        previousHash = hash;
        lastEventId = row.id;
      }
      db.prepare('INSERT INTO audit_chain_state(singleton,last_event_id,head_hash) VALUES(1,?,?)').run(lastEventId, previousHash);
      db.exec('COMMIT');
    } catch (error) {
      try { db.exec('ROLLBACK'); } catch {}
      throw error;
    }
  }
  db.exec(`CREATE TRIGGER IF NOT EXISTS audit_logs_no_update
    BEFORE UPDATE ON audit_logs BEGIN SELECT RAISE(ABORT,'audit log is append-only'); END`);
  db.exec(`CREATE TRIGGER IF NOT EXISTS audit_logs_no_delete
    BEFORE DELETE ON audit_logs BEGIN SELECT RAISE(ABORT,'audit log is append-only'); END`);
}

function appendAudit(db, { actorId, eventType, referenceId = null, details = {} }) {
  const execute = () => {
    const verification = verifyAuditChain(db);
    if (!verification.valid) throw new Error('Audit chain integrity verification failed.');
    const state = db.prepare('SELECT last_event_id,head_hash FROM audit_chain_state WHERE singleton=1').get();
    if (!state) throw new Error('Audit chain state is unavailable.');
    const createdAt = new Date().toISOString();
    const detailsJson = JSON.stringify(details);
    const row = {
      id: state.last_event_id + 1,
      created_at: createdAt,
      actor_id: actorId || null,
      event_type: eventType,
      reference_id: referenceId,
      details_json: detailsJson,
      previous_hash: state.head_hash
    };
    const hash = auditHash(row);
    db.prepare('INSERT INTO audit_logs(id,created_at,actor_id,event_type,reference_id,details_json,previous_hash,integrity_hash) VALUES(?,?,?,?,?,?,?,?)')
      .run(row.id, createdAt, actorId || null, eventType, referenceId, detailsJson, state.head_hash, hash);
    db.prepare('UPDATE audit_chain_state SET last_event_id=?,head_hash=? WHERE singleton=1').run(row.id, hash);
  };
  if (db.isTransaction) return execute();
  db.exec('BEGIN IMMEDIATE');
  try {
    execute();
    db.exec('COMMIT');
  } catch (error) {
    try { db.exec('ROLLBACK'); } catch {}
    throw error;
  }
}

function verifyAuditChain(db) {
  const rows = db.prepare('SELECT id,created_at,actor_id,event_type,reference_id,details_json,previous_hash,integrity_hash FROM audit_logs ORDER BY id').all();
  const state = db.prepare('SELECT last_event_id,head_hash FROM audit_chain_state WHERE singleton=1').get();
  let previousHash = '';
  let previousId = 0;
  for (const row of rows) {
    if (row.id !== previousId + 1) return { valid: false, checkedEvents: rows.length, reason: 'EVENT_GAP_OR_REORDER', failingEventId: row.id };
    if (row.previous_hash !== previousHash) return { valid: false, checkedEvents: rows.length, reason: 'PREVIOUS_HASH_MISMATCH', failingEventId: row.id };
    if (row.integrity_hash !== auditHash(row)) return { valid: false, checkedEvents: rows.length, reason: 'EVENT_HASH_MISMATCH', failingEventId: row.id };
    previousId = row.id;
    previousHash = row.integrity_hash;
  }
  if (!state || state.last_event_id !== previousId || state.head_hash !== previousHash) {
    return { valid: false, checkedEvents: rows.length, reason: 'CHAIN_HEAD_MISMATCH', failingEventId: state?.last_event_id ?? null };
  }
  return { valid: true, checkedEvents: rows.length, reason: null, headEventId: previousId };
}

function getOrCreateRequest(db, requestId, userId) {
  if (typeof requestId === 'string' && requestId.length >= 8 && requestId.length <= 128) {
    const existing = db.prepare('SELECT * FROM security_requests WHERE id=?').get(requestId);
    if (!existing) {
      const now = new Date().toISOString();
      db.prepare('INSERT INTO security_requests(id,user_id,state,attempt_count,created_at,updated_at) VALUES(?,?,?,?,?,?)')
        .run(requestId, userId, 'OPEN', 0, now, now);
      return db.prepare('SELECT * FROM security_requests WHERE id=?').get(requestId);
    }
    if (existing.user_id !== userId) return null;
    return existing;
  }
  return null;
}

function applyFailedAttempt(db, requestId, userId, stage, risk, reasonCode, onFailure = null) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const request = db.prepare('SELECT * FROM security_requests WHERE id=? AND user_id=?').get(requestId, userId);
    if (!request) {
      db.exec('ROLLBACK');
      return { allowed: false, code: 'NOT_FOUND' };
    }
    if (request.state === 'BLOCKED') {
      db.exec('ROLLBACK');
      return { allowed: false, code: 'BLOCKED', attemptCount: request.attempt_count, blocked: true };
    }
    const attemptCount = request.attempt_count + 1;
    if (attemptCount >= 3) {
      const now = new Date().toISOString();
      db.prepare("UPDATE security_requests SET state='BLOCKED',attempt_count=?,updated_at=?,blocked_at=?,blocked_reason=? WHERE id=?")
        .run(attemptCount, now, now, reasonCode || 'VALIDATION_FAILURE', requestId);
      recordValidation(db, { requestId, userId, stage, outcome: 'BLOCKED', risk, reasonCode, attemptCount });
      onFailure?.({ attemptCount, blocked: true });
      db.exec('COMMIT');
      return { allowed: false, code: 'BLOCKED', attemptCount, blocked: true };
    }
    db.prepare('UPDATE security_requests SET attempt_count=?,updated_at=? WHERE id=?')
      .run(attemptCount, new Date().toISOString(), requestId);
    recordValidation(db, { requestId, userId, stage, outcome: 'FAIL', risk, reasonCode, attemptCount });
    onFailure?.({ attemptCount, blocked: false });
    db.exec('COMMIT');
    return { allowed: false, code: 'VALIDATION_FAILURE', attemptCount, blocked: false };
  } catch (error) {
    try { db.exec('ROLLBACK'); } catch {}
    throw error;
  }
}

module.exports = {
  encryptAESGCM, decryptAESGCM, secureRandomKey, encryptionKeyFromEnvironment,
  preSendValidation, postResponseValidation, validateTokenManifest, recordValidation,
  getOrCreateRequest, applyFailedAttempt, appendAudit, initializeAuditChain, verifyAuditChain
};
