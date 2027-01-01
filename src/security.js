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

const EMAIL = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;
const PHONE = /\b(?:\+?\d{1,3}[ .-]?)?(?:\(\d{2,4}\)|\d{2,4})[ .-]?\d{3,4}[ .-]?\d{4}\b/g;
const SSN = /\b(?!000|666|9\d\d)\d{3}[- ]?(?!00)\d{2}[- ]?(?!0000)\d{4}\b/g;
const FINANCIAL_ID = /\b(?:iban|swift|routing|account)[-_ ]?(?:id|number|no\.?)[ :#-]*[A-Z0-9-]{4,}\b/gi;
const ORIGINAL_VAULT_REQUEST = /\b(?:mapping vault|reveal mappings|decrypt mappings|plaintext mappings|original values)\b/gi;

function preSendValidation(transformedContext, detectionResults = []) {
  const text = typeof transformedContext === 'string' ? transformedContext : '';
  const findings = Array.isArray(detectionResults) ? detectionResults : [];
  const residual = [];
  if (EMAIL.test(text)) residual.push('EMAIL');
  if (PHONE.test(text)) residual.push('PHONE');
  if (SSN.test(text)) residual.push('SSN');
  if (FINANCIAL_ID.test(text)) residual.push('FINANCIAL_IDENTIFIER');
  if (ORIGINAL_VAULT_REQUEST.test(text)) residual.push('VAULT_DISCLOSURE_REQUEST');
  for (const finding of findings) {
    const original = typeof finding?.label === 'string' ? finding.label : '';
    if (original && text.includes(original)) residual.push(`${finding.type || 'DETECTION'}_RESIDUAL`);
  }
  const unique = [...new Set(residual)];
  return { passed: unique.length === 0, risk: unique.length ? 'HIGH' : 'LOW', reasonCode: unique.length ? 'RESIDUAL_SENSITIVE_DATA' : null, residualCategories: unique };
}

function postResponseValidation(responseContext, requestTokens = []) {
  const text = typeof responseContext === 'string' ? responseContext : '';
  const issues = [];
  if (EMAIL.test(text)) issues.push('EMAIL');
  if (PHONE.test(text)) issues.push('PHONE');
  if (SSN.test(text)) issues.push('SSN');
  if (FINANCIAL_ID.test(text)) issues.push('FINANCIAL_IDENTIFIER');
  if (ORIGINAL_VAULT_REQUEST.test(text)) issues.push('VAULT_DISCLOSURE_REQUEST');
  const tokenPattern = /\[([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\]/g;
  const visibleTokens = [...text.matchAll(tokenPattern)].map(match => match[0]);
  const allowed = new Set(requestTokens);
  for (const token of visibleTokens) if (!allowed.has(token)) issues.push('UNKNOWN_OR_CROSS_REQUEST_TOKEN');
  const passed = text.length > 0 && issues.length === 0;
  return { passed, risk: issues.length ? 'HIGH' : 'LOW', reasonCode: issues.length ? 'RESPONSE_SENSITIVE_OR_TOKEN_LEAKAGE' : null, issues: [...new Set(issues)], unknownTokens: [...new Set(visibleTokens.filter(token => !allowed.has(token)))] };
}

function recordValidation(db, { requestId, userId, stage, outcome, risk, reasonCode, attemptCount }) {
  db.prepare('INSERT INTO security_validations(request_id,user_id,stage,outcome,risk_class,reason_code,attempt_count,created_at) VALUES(?,?,?,?,?,?,?,?)')
    .run(requestId, userId, stage, outcome, risk, reasonCode || null, attemptCount, new Date().toISOString());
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

function applyFailedAttempt(db, requestId, userId, stage, risk, reasonCode) {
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
      db.exec('COMMIT');
      return { allowed: false, code: 'BLOCKED', attemptCount, blocked: true };
    }
    db.prepare('UPDATE security_requests SET attempt_count=?,updated_at=? WHERE id=?')
      .run(attemptCount, new Date().toISOString(), requestId);
    recordValidation(db, { requestId, userId, stage, outcome: 'FAIL', risk, reasonCode, attemptCount });
    db.exec('COMMIT');
    return { allowed: false, code: 'VALIDATION_FAILURE', attemptCount, blocked: false };
  } catch (error) {
    try { db.exec('ROLLBACK'); } catch {}
    throw error;
  }
}

module.exports = { encryptAESGCM, decryptAESGCM, secureRandomKey, encryptionKeyFromEnvironment, preSendValidation, postResponseValidation, recordValidation, getOrCreateRequest, applyFailedAttempt };
