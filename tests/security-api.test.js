const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createDatabase } = require('../src/db');
const { hashPassword } = require('../src/db');
const { createApp } = require('../src/app');

let db, server, base;
test.before(async () => {
  db = createDatabase(':memory:');
  server = createApp({ db }).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(async () => {
  if (server) await new Promise(resolve => server.close(resolve));
  db?.close();
});

async function request(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.mutate) {
    headers.Origin = base;
    headers['X-Decoy-Request'] = '1';
  }
  const response = await fetch(`${base}${path}`, { ...options, headers });
  return { response, body: await response.json() };
}

async function login(username, password) {
  const result = await request('/api/login', {
    method: 'POST',
    mutate: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password })
  });
  assert.equal(result.response.status, 200);
  return result.response.headers.get('set-cookie').split(';')[0];
}

function token(requestId, type, sequence) {
  return `[${type}_${requestId.replaceAll('-', '').toUpperCase()}_${String(sequence).padStart(3, '0')}]`;
}

test('security API enforces pre-send approval, response validation, ownership, blocking, and reviewer unblocking', async () => {
  const employee = await login('employee', 'employee-demo');
  const headers = { Cookie: employee, 'Content-Type': 'application/json' };
  let result = await request('/api/security/requests', { method: 'POST', mutate: true, headers, body: '{}' });
  assert.equal(result.response.status, 201);
  const requestId = result.body.requestId;
  const person = token(requestId, 'PERSON', 1);
  const money = token(requestId, 'MONEY', 2);
  const payload = `Employee ${person} forecast is ${money}.`;
  const manifest = [{ token: person, type: 'PERSON' }, { token: money, type: 'MONEY' }];

  result = await request('/api/mock-plane/submit', {
    method: 'POST', mutate: true, headers,
    body: JSON.stringify({ approved: true, approvedContext: payload, entityCount: 2, riskEstimate: 10, transformCount: 2, requestId })
  });

  test('actual API cross-user employee access is denied', async () => {
    const employeeA = await login('employee', 'employee-demo');
    const salt = crypto.randomBytes(16).toString('hex');
    db.prepare('INSERT INTO users(username,display_name,role,salt,password_hash) VALUES(?,?,?,?,?)')
      .run('employee-b', 'Demo Employee B', 'EMPLOYEE', salt, hashPassword('employee-b-demo', salt));
    const employeeB = await login('employee-b', 'employee-b-demo');
    const headersA = { Cookie: employeeA, 'Content-Type': 'application/json' };
    let result = await request('/api/security/requests', { method: 'POST', mutate: true, headers: headersA, body: '{}' });
    assert.equal(result.response.status, 201);
    const requestId = result.body.requestId;
    const headersB = { Cookie: employeeB, 'Content-Type': 'application/json' };
    result = await request(`/api/security/requests/${requestId}`, { headers: { Cookie: employeeB } });
    assert.equal(result.response.status, 403);
    result = await request('/api/security/pre-send', {
      method: 'POST', mutate: true, headers: headersB,
      body: JSON.stringify({ requestId, transformedContext: '[PERSON_A]', tokenManifest: [{ token: '[PERSON_A]', type: 'PERSON' }], detectionTypes: [] })
    });
    assert.equal(result.response.status, 403);
    result = await request('/api/mock-plane/submit', {
      method: 'POST', mutate: true, headers: headersB,
      body: JSON.stringify({ approved: true, approvedContext: '[PERSON_A]', entityCount: 1, riskEstimate: 10, transformCount: 1, requestId })
    });
    assert.equal(result.response.status, 403);
  });
  assert.equal(result.response.status, 422);
  assert.equal(result.body.error.code, 'PRE_SEND_VALIDATION_FAILED');
  let status = await request(`/api/security/requests/${requestId}`, { headers: { Cookie: employee } });
  assert.equal(status.body.attemptCount, 1);

  result = await request('/api/security/pre-send', {
    method: 'POST', mutate: true, headers,
    body: JSON.stringify({ requestId, transformedContext: payload, tokenManifest: manifest, detectionTypes: [] })
  });
  assert.equal(result.response.status, 200, JSON.stringify(result.body));
  assert.equal(result.body.validationStatus, 'PASS');
  status = await request(`/api/security/requests/${requestId}`, { headers: { Cookie: employee } });
  assert.equal(status.body.attemptCount, 1, 'successful validation must not reset earlier failures');

  const analyst = await login('analyst', 'analyst-demo');
  result = await request('/api/security/pre-send', {
    method: 'POST', mutate: true, headers: { Cookie: analyst, 'Content-Type': 'application/json' },
    body: JSON.stringify({ requestId, transformedContext: payload, tokenManifest: manifest, detectionTypes: [] })
  });
  assert.equal(result.response.status, 403);
  const deniedRestore = await request('/api/security/restoration/authorize', {
    method: 'POST', mutate: true, headers: { Cookie: analyst, 'Content-Type': 'application/json' },
    body: JSON.stringify({ requestId, responseDigest: 'a'.repeat(64) })
  });
  assert.equal(deniedRestore.response.status, 403);

  result = await request('/api/mock-plane/submit', {
    method: 'POST', mutate: true, headers,
    body: JSON.stringify({ approved: true, approvedContext: payload, entityCount: 2, riskEstimate: 10, transformCount: 2, requestId })
  });
  assert.equal(result.response.status, 202);
  assert.equal(result.body.providerCalled, false);

  const otherRequest = await request('/api/security/requests', { method: 'POST', mutate: true, headers, body: '{}' });
  const otherRequestToken = token(otherRequest.body.requestId, 'PERSON', 1);
  result = await request('/api/security/post-response', {
    method: 'POST', mutate: true, headers,
    body: JSON.stringify({ requestId, responseContext: `Known ${person} and ${otherRequestToken}`, detectionTypes: [] })
  });
  assert.equal(result.response.status, 422);
  assert.equal(result.body.reasonCode, 'RESPONSE_SENSITIVE_OR_TOKEN_LEAKAGE');

  result = await request('/api/security/post-response', {
    method: 'POST', mutate: true, headers,
    body: JSON.stringify({ requestId, responseContext: `Known ${person}`, detectionTypes: [] })
  });
  assert.equal(result.response.status, 200);
  const digest = result.body.responseDigest;
  const authorization = await request('/api/security/restoration/authorize', {
    method: 'POST', mutate: true, headers,
    body: JSON.stringify({ requestId, responseDigest: digest })
  });
  assert.equal(authorization.response.status, 200);
  assert.equal(authorization.body.userId, 1);
  assert.equal(authorization.body.responseDigest, digest);
  const completed = await request('/api/security/restoration/complete', {
    method: 'POST', mutate: true, headers,
    body: JSON.stringify({ requestId, responseDigest: digest, restorationStatus: 'PARTIAL', missingTokenCount: 1 })
  });
  assert.equal(completed.response.status, 200);

  const changedRequest = await request('/api/security/requests', { method: 'POST', mutate: true, headers, body: '{}' });
  const changedPayload = 'An approved fictional context.';
  const changedApproval = await request('/api/security/pre-send', {
    method: 'POST', mutate: true, headers,
    body: JSON.stringify({ requestId: changedRequest.body.requestId, transformedContext: changedPayload, tokenManifest: [], detectionTypes: [] })
  });
  assert.equal(changedApproval.response.status, 200);
  const changedSubmission = await request('/api/mock-plane/submit', {
    method: 'POST', mutate: true, headers,
    body: JSON.stringify({ approved: true, approvedContext: `${changedPayload} changed`, entityCount: 0, riskEstimate: 0, transformCount: 0, requestId: changedRequest.body.requestId })
  });
  assert.equal(changedSubmission.response.status, 422);
  assert.equal(changedSubmission.body.error.code, 'PRE_SEND_VALIDATION_FAILED');

  const unauthorizedResponse = await request('/api/security/restoration/authorize', {
    method: 'POST', mutate: true, headers: { Cookie: analyst, 'Content-Type': 'application/json' },
    body: JSON.stringify({ requestId, responseDigest: digest })
  });
  assert.equal(unauthorizedResponse.response.status, 403);

  const failing = await request('/api/security/requests', { method: 'POST', mutate: true, headers, body: '{}' });
  assert.equal(failing.response.status, 201);
  const blockedId = failing.body.requestId;
  const confidential = 'accounting-private@example.test';
  for (let index = 0; index < 3; index++) {
    result = await request('/api/security/pre-send', {
      method: 'POST', mutate: true, headers,
      body: JSON.stringify({ requestId: blockedId, transformedContext: `Unsafe ${confidential}`, tokenManifest: [], detectionTypes: [] })
    });
    assert.equal(result.response.status, index === 2 ? 423 : 422);
    assert.equal(result.body.attemptCount, index + 1);
  }
  status = await request(`/api/security/requests/${blockedId}`, { headers: { Cookie: employee } });
  assert.equal(status.body.state, 'BLOCKED');
  assert.equal(status.body.attemptCount, 3);
  const securityReview = db.prepare('SELECT id,request_id FROM review_cases WHERE request_id=?').get(blockedId);
  assert.ok(securityReview);

  const deniedUnblock = await request(`/api/security/requests/${blockedId}/unblock`, {
    method: 'POST', mutate: true, headers,
    body: JSON.stringify({ decision: 'APPROVE', note: 'employee cannot unblock' })
  });
  assert.equal(deniedUnblock.response.status, 403);
  const deniedNewRequest = await request('/api/security/requests', { method: 'POST', mutate: true, headers, body: '{}' });
  assert.equal(deniedNewRequest.response.status, 423);

  const reviewer = await login('reviewer', 'reviewer-demo');
  result = await request(`/api/reviews/${securityReview.id}/decision`, {
    method: 'POST', mutate: true, headers: { Cookie: reviewer, 'Content-Type': 'application/json' },
    body: JSON.stringify({ decision: 'APPROVED', note: 'Synthetic security case reviewed' })
  });
  assert.equal(result.response.status, 200);
  status = await request(`/api/security/requests/${blockedId}`, { headers: { Cookie: employee } });
  assert.equal(status.body.state, 'UNBLOCKED');
  assert.equal(status.body.attemptCount, 0);

  const adminBlocked = await request('/api/security/requests', { method: 'POST', mutate: true, headers, body: '{}' });
  for (let index = 0; index < 3; index++) {
    result = await request('/api/security/pre-send', {
      method: 'POST', mutate: true, headers,
      body: JSON.stringify({ requestId: adminBlocked.body.requestId, transformedContext: `Unsafe ${confidential}`, tokenManifest: [], detectionTypes: [] })
    });
  }
  assert.equal(result.response.status, 423);
  const admin = await login('admin', 'admin-demo');
  result = await request(`/api/security/requests/${adminBlocked.body.requestId}/unblock`, {
    method: 'POST', mutate: true, headers: { Cookie: admin, 'Content-Type': 'application/json' },
    body: JSON.stringify({ decision: 'APPROVE', note: 'Admin reviewed synthetic block' })
  });
  assert.equal(result.response.status, 200);
  status = await request(`/api/security/requests/${adminBlocked.body.requestId}`, { headers: { Cookie: employee } });
  assert.equal(status.body.state, 'UNBLOCKED');

  const stored = JSON.stringify({
    requests: db.prepare('SELECT * FROM security_requests').all(),
    validations: db.prepare('SELECT * FROM security_validations').all(),
    operations: db.prepare('SELECT * FROM operations').all(),
    reviews: db.prepare('SELECT * FROM review_cases').all(),
    audits: db.prepare('SELECT * FROM audit_logs').all()
  });
  assert.doesNotMatch(stored, /accounting-private@example\.test/);
  assert.doesNotMatch(stored, /Jordan Lee|original mapping|decrypted response/i);
  const integrity = await request('/api/audit/integrity', { headers: { Cookie: await login('admin', 'admin-demo') } });
  assert.equal(integrity.response.status, 200);
  assert.equal(integrity.body.valid, true);
});

test('audit chain detects record alteration and deletion', () => {
  const { appendAudit, verifyAuditChain } = require('../src/security');
  const auditDb = createDatabase(':memory:');
  appendAudit(auditDb, { actorId: 1, eventType: 'test.one', details: { count: 1 } });
  appendAudit(auditDb, { actorId: 1, eventType: 'test.two', details: { count: 2 } });
  assert.equal(verifyAuditChain(auditDb).valid, true);
  auditDb.exec('DROP TRIGGER audit_logs_no_update');
  auditDb.prepare("UPDATE audit_logs SET details_json='{}' WHERE id=1").run();
  assert.equal(verifyAuditChain(auditDb).valid, false);
  auditDb.close();

  const deleteDb = createDatabase(':memory:');
  appendAudit(deleteDb, { actorId: 1, eventType: 'test.one' });
  appendAudit(deleteDb, { actorId: 1, eventType: 'test.two' });
  deleteDb.exec('DROP TRIGGER audit_logs_no_delete');
  deleteDb.prepare('DELETE FROM audit_logs WHERE id=2').run();
  assert.equal(verifyAuditChain(deleteDb).valid, false);
  deleteDb.close();

  const reorderDb = createDatabase(':memory:');
  appendAudit(reorderDb, { actorId: 1, eventType: 'test.one' });
  appendAudit(reorderDb, { actorId: 1, eventType: 'test.two' });
  reorderDb.exec('DROP TRIGGER audit_logs_no_update');
  reorderDb.prepare('UPDATE audit_logs SET id=100 WHERE id=1').run();
  reorderDb.prepare('UPDATE audit_logs SET id=1 WHERE id=2').run();
  reorderDb.prepare('UPDATE audit_logs SET id=2 WHERE id=100').run();
  assert.equal(verifyAuditChain(reorderDb).valid, false);
  reorderDb.close();
});
