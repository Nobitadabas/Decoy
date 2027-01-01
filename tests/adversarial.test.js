const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const Privacy = require('../public/privacy-engine');
const Attacker = require('../public/attacker');
const { preSendValidation, getOrCreateRequest, applyFailedAttempt } = require('../src/security');

test('ADVERSARIAL: direct identifiers are detected with exact source positions', () => {
  const prompt = 'Contact Jordan at jordan.lee@example.test; account ID ACCT-93821; SSN 123-45-6789.';
  const findings = Privacy.detect(prompt);
  for (const type of ['EMAIL', 'ACCOUNT_ID', 'US_SSN']) {
    assert.ok(findings.some(item => item.type === type), `expected ${type} to be detected`);
  }
  for (const finding of findings) {
    assert.equal(prompt.slice(finding.start, finding.end), finding.label, `${finding.type} offsets must identify its exact source text`);
  }
  const email = findings.find(item => item.type === 'EMAIL');
  assert.equal(prompt.slice(email.start, email.end), 'jordan.lee@example.test');
});

test('ADVERSARIAL: direct identifiers remaining in an outbound candidate are blocked', () => {
  const unsafeCandidates = [
    'Send the report to jordan.lee@example.test',
    'Customer account ID ACCT-93821',
    'Identity number 123-45-6789'
  ];
  for (const candidate of unsafeCandidates) {
    const result = preSendValidation(candidate, []);
    assert.equal(result.passed, false, `unsafe candidate should be blocked: ${candidate}`);
    assert.ok(result.residualCategories.length > 0);
  }
});

test('ADVERSARIAL: contextual personal names remaining in an outbound candidate are blocked', () => {
  const unsafeCandidates=[
    'Please process customer Alex Morgan',
    'Employee Jordan Lee is preparing the report',
    'Supplier named Casey Morgan requested a review'
  ];
  for(const candidate of unsafeCandidates){
    const result=preSendValidation(candidate,[]);
    assert.equal(result.passed,false,`contextual person should be blocked: ${candidate}`);
    assert.ok(result.residualCategories.includes('CONTEXTUAL_PERSON'));
  }
});

test('ADVERSARIAL: quasi-identifiers are detected and increase heuristic linkage risk', () => {
  const zipOnly = 'A customer is located in postal area 90210.';
  const zipAndPostcode = 'A customer is located in postal area 90210 and SW1A 1AA.';
  const zipFindings = Privacy.detect(zipOnly);
  assert.ok(zipFindings.some(item => item.type === 'US_ZIP'));
  const combinedFindings = Privacy.detect(zipAndPostcode);
  assert.ok(combinedFindings.some(item => item.type === 'US_ZIP'));
  assert.ok(combinedFindings.some(item => item.type === 'UK_POSTCODE'));

  const low = Attacker.evaluate(zipOnly, zipFindings);
  const higher = Attacker.evaluate(zipAndPostcode, combinedFindings);
  assert.ok(higher.score > low.score, 'multiple quasi-identifiers should increase the simulated risk estimate');
  assert.equal(higher.classification, 'SIMULATED independent heuristic');
  assert.match(higher.limitations, /not a real attacker/i);
});

test('ADVERSARIAL: repeated synthetic disclosures increase tenant-accumulation estimate', () => {
  const one = Attacker.tenantAccumulation([{ segment: 'synthetic-customer-a' }]);
  const repeated = Attacker.tenantAccumulation([
    { segment: 'synthetic-customer-a' },
    { segment: 'synthetic-customer-a' },
    { segment: 'synthetic-customer-a' }
  ]);
  assert.equal(one.status, 'SIMULATED');
  assert.ok(repeated.estimate > one.estimate);
  assert.match(repeated.note, /not a tenant isolation/i);
});

test('ADVERSARIAL: one employee cannot create, increment, or access another employee request', () => {
  // Minimal in-memory DB contract for the ownership helpers; no external service or real data.
  const rows = new Map();
  const db = {
    exec() {},
    prepare(sql) {
      return {
        get(...args) {
          if (sql.includes('SELECT * FROM security_requests WHERE id=? AND user_id=?')) {
            const row = rows.get(args[0]);
            return row && row.user_id === args[1] ? { ...row } : undefined;
          }
          if (sql.includes('SELECT * FROM security_requests WHERE id=?')) {
            const row = rows.get(args[0]);
            return row ? { ...row } : undefined;
          }
          throw new Error(`Unexpected query: ${sql}`);
        },
        run(...args) {
          if (sql.includes('INSERT INTO security_requests')) {
            rows.set(args[0], { id: args[0], user_id: args[1], state: args[2], attempt_count: args[3] });
            return;
          }
          throw new Error(`Unexpected statement: ${sql}`);
        }
      };
    }
  };
  const employeeA = 101;
  const employeeB = 202;
  const requestId = crypto.randomUUID();
  assert.ok(getOrCreateRequest(db, requestId, employeeA));
  assert.equal(getOrCreateRequest(db, requestId, employeeB), null);

  const denied = applyFailedAttempt(db, requestId, employeeB, 'PRE_SEND', 'HIGH', 'CROSS_USER_PROBE');
  assert.equal(denied.code, 'NOT_FOUND');
  const stored = rows.get(requestId);
  assert.equal(stored.user_id, employeeA);
  assert.equal(stored.attempt_count, 0);
  assert.equal(stored.state, 'OPEN');
});
