const test = require('node:test');
const assert = require('node:assert/strict');
const Privacy = require('../public/privacy-engine');

test('detects organisation-specific financial, project, account and regulatory entities with exact spans', () => {
  const prompt = 'Project Falcon budget is INR 4,50,000; vendor reference VND-8821; ISO 27001 controls apply.';
  const found = Privacy.detect(prompt);
  for (const type of ['PROJECT_NAME', 'FINANCIAL_VALUE', 'ACCOUNT_ID', 'REGULATORY_IDENTIFIER']) {
    assert.ok(found.some(item => item.type === type), `expected ${type}`);
  }
  for (const item of found) {
    assert.equal(prompt.slice(item.start, item.end), item.label);
    assert.ok(item.start >= 0 && item.end > item.start);
  }
});

test('editable organisation dictionary terms are detected case-insensitively', () => {
  const prompt = 'The confidential initiative is BluePeak Logistics.';
  const found = Privacy.detect(prompt, 'default', ['BluePeak Logistics']);
  const entity = found.find(item => item.type === 'ORG_DICTIONARY');
  assert.ok(entity);
  assert.equal(prompt.slice(entity.start, entity.end), 'BluePeak Logistics');
});

test('phone and account identifiers survive overlapping unit-count matches', () => {
  const source='Please process customer Alex Morgan, email alex@example.com, phone 9876543210, account ID ACC123456, and prepare a financial report.';
  const findings=Privacy.detect(source);
  const phone=findings.find(entity=>entity.type==='PHONE');
  const account=findings.find(entity=>entity.type==='ACCOUNT_ID');
  assert.ok(phone);
  assert.equal(source.slice(phone.start,phone.end),'9876543210');
  assert.ok(account);
  assert.equal(source.slice(account.start,account.end),'account ID ACC123456');
  assert.equal(findings.some(entity=>entity.type==='UNIT_COUNT'&&entity.start<=phone.start&&entity.end>=phone.end),false);
});

test('financial values are flagged for review rather than blindly replaced', () => {
  const prompt = 'Annual revenue was INR 900000.';
  const entity = Privacy.detect(prompt).find(item => item.type === 'FINANCIAL_VALUE');
  assert.ok(entity);
  assert.equal(entity.action, 'review');
});
