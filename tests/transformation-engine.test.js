const test = require('node:test');
const assert = require('node:assert/strict');
const Privacy = require('../public/privacy-engine');
const TokenAssigner = require('../public/token-assigner');
const { preSendValidation } = require('../src/security');

test('canonical tokens are type-consistent and stable across repeated values', () => {
  const source = 'Acme Corporation signed with Acme Corporation. Employee named Jordan Lee at Acme Corporation paid Account ID 458921.';
  const result = Privacy.transform(source);

  assert.equal((result.text.match(/\[ORG_01\]/g) || []).length, 3);
  assert.equal((result.text.match(/\[PERSON_01\]/g) || []).length, 1);
  assert.equal((result.text.match(/\[ID_01\]/g) || []).length, 1);
  assert.doesNotMatch(result.text, /Acme Corporation|Jordan Lee|458921/);

  const org = result.mappings.find(entry => entry.token === '[ORG_01]');
  const person = result.mappings.find(entry => entry.token === '[PERSON_01]');
  const id = result.mappings.find(entry => entry.token === '[ID_01]');
  assert.equal(org.label, 'Acme Corporation');
  assert.equal(person.label, 'Jordan Lee');
  assert.equal(id.label, 'Account ID 458921');
});

test('validated detected entities are passed to transformation without a second detection', () => {
  const source = 'Please process customer Alex Morgan, email alex@example.test and phone 9876543210.';
  const detected = Privacy.detect(source).filter(entity => entity.type === 'EMAIL');
  const result = Privacy.transform(source, { detectedEntities: detected, moneyMode: 'token' });
  assert.deepEqual(result.entities.map(entity => entity.type), ['EMAIL']);
  assert.doesNotMatch(result.text, /alex@example\.test/);
  assert.match(result.text, /9876543210/);
  assert.match(result.text, /Alex Morgan/);
});

test('invalid detected entity offsets and labels are rejected safely', () => {
  const source = 'Please process customer Alex Morgan.';
  const detected = Privacy.detect(source).find(entity => entity.type === 'CONTEXTUAL_PERSON');
  assert.ok(detected);
  assert.throws(() => Privacy.transform(source, {
    detectedEntities: [{ ...detected, start: 0, end: 5, label: 'Alex Morgan' }]
  }), /label does not match|invalid source offsets/i);
  assert.throws(() => Privacy.transform(source, {
    detectedEntities: [{ ...detected, label: 'Morgan Alex' }]
  }), /label does not match/i);
  assert.throws(() => Privacy.transform(source, {
    detectedEntities: [{ ...detected, start: -1, end: 2 }]
  }), /invalid source offsets/i);
  assert.throws(() => Privacy.transform(source, {
    detectedEntities: [{ ...detected, type: 'UNKNOWN_TYPE' }]
  }), /unsupported type/i);
});

test('relationships between connected people and organizations are preserved', () => {
  const result = Privacy.transform('Employee named Jordan Lee at Acme Corporation signed the contract.');
  assert.match(result.text, /\[PERSON_01\].*\[ORG_01\]/);
  assert.equal(result.relationships.length, 1);
  assert.equal(result.relationships[0].source, '[PERSON_01]');
  assert.equal(result.relationships[0].target, '[ORG_01]');
  assert.equal(result.relationships[0].relation, 'works_for');
});

test('tokenized money keeps a consistent FIN token and links to the organization', () => {
  const result = Privacy.transform('Acme Corporation owes $2,400,000 and another $85,000.', { moneyMode: 'token' });
  assert.equal((result.text.match(/\[FIN_01\]/g) || []).length, 1);
  assert.equal((result.text.match(/\[FIN_02\]/g) || []).length, 1);
  assert.ok(result.relationships.some(relation =>
    relation.source === '[ORG_01]' && relation.relation === 'amount_for'
  ));
  const fin = result.mappings.filter(entry => entry.type === 'FIN');
  assert.equal(fin.length, 2);
  assert.equal(fin[0].label, '$2,400,000');
  assert.equal(fin[1].label, '$85,000');
});

test('repeated money values reuse one FIN token', () => {
  const result = Privacy.transform('Acme owes $85,000 and $85,000 more.', { moneyMode: 'token' });
  assert.equal((result.text.match(/\[FIN_01\]/g) || []).length, 2);
  assert.equal(result.mappings.filter(entry => entry.token === '[FIN_01]').length, 1);
});

test('percentages, dates, statutory limits, unit counts, and durations are preserved', () => {
  const source = 'Revenue $2,400,000 on 2026-03-15 with 12% margin; statutory limit of $500 and legal cap of $250; 1,200 customers; 30 days.';
  const result = Privacy.transform(source, { moneyMode: 'token' });

  assert.match(result.text, /\$500/);
  assert.match(result.text, /\$250/);
  assert.match(result.text, /2026-03-15/);
  assert.match(result.text, /12%/);
  assert.match(result.text, /1,200 customers/);
  assert.match(result.text, /30 days/);
  assert.doesNotMatch(result.text, /\$2,400,000/);
  assert.match(result.text, /\[FIN_01\]/);

  assert.equal(result.moneyCount, 1);
  for (const type of ['DATE', 'PERCENTAGE', 'STATUTORY_LIMIT', 'UNIT_COUNT', 'DURATION']) {
    assert.ok(result.preserved.some(entry => entry.type === type), `${type} should be preserved`);
  }
});

test('default canonical transformation tokenizes money with stable FIN tokens', () => {
  const result = Privacy.transform('Acme Corporation owes $2,400,000 and $85,000 more.');
  assert.match(result.text, /\[FIN_01\]/);
  assert.match(result.text, /\[FIN_02\]/);
  assert.doesNotMatch(result.text, /\$/);
  assert.equal(result.moneyCount, 2);
  assert.equal(result.tokenizedMoney, true);
  assert.ok(result.relationships.some(relation => relation.relation === 'amount_for'));
});

test('explicit scaling mode uses one shared scalar and preserves statutory limits', () => {
  const result = Privacy.transform('Acme revenue $2,400,000 and costs $1,200,000; statutory limit $500; 12% margin.', { moneyMode: 'scale' });
  assert.equal(result.moneyCount, 2);
  assert.ok(result.scalar);
  assert.ok(result.money.every(money => money.scaledAmount != null));
  const ratio = result.money[0].scaledAmount / result.money[1].scaledAmount;
  assert.ok(Math.abs(ratio - 2) < 0.001);
  assert.match(result.text, /\$500/);
  assert.doesNotMatch(result.text, /\$2,400,000/);
});

test('explicit scaleMoney true scales; default tokenizes; token override wins', () => {
  const source = 'Acme owes $2,400,000 and $1,200,000.';
  const scaled = Privacy.transform(source, { scaleMoney: true });
  assert.ok(scaled.scalar > 0 && scaled.scalar < 1);
  assert.equal(scaled.money.length, 2);
  assert.ok(Math.abs((scaled.money[0].scaledAmount / scaled.money[1].scaledAmount) - 2) < 0.001);
  assert.match(scaled.text, /\$[\d,]+/);
  assert.doesNotMatch(scaled.text, /\$2,400,000|\$1,200,000/);
  assert.doesNotMatch(scaled.text, /\[FIN_/);

  const defaulted = Privacy.transform(source);
  assert.match(defaulted.text, /\[FIN_01\]/);
  assert.match(defaulted.text, /\[FIN_02\]/);

  const assigned = Privacy.transform(source, {
    scaleMoney: true,
    tokenForMoney: () => '[FIN_999]'
  });
  assert.match(assigned.text, /\[FIN_999\]/);
});

test('currency normalization is separate from monetary fictionalization', () => {
  const normalized = Privacy.normalizeCurrency(
    'Revenue of $2,400,000 and €1,000,000 and 2,400,000 GBP.',
    { currencyStyle: 'code' }
  );
  assert.equal(normalized.text, 'Revenue of USD 2,400,000 and EUR 1,000,000 and 2,400,000 GBP.');
  assert.equal(normalized.currencies.length, 3);
  assert.doesNotMatch(normalized.text, /3,000,000|1,250,000/);
  assert.equal(Privacy.normalizeCurrency('Revenue of $2,400,000.').text, 'Revenue of USD 2,400,000.');

  const fictionalized = Privacy.fictionalizeMoney('Revenue of $2,400,000.', { scalar: 0.5 });
  assert.equal(fictionalized.text, 'Revenue of $1,200,000.');
  assert.equal(fictionalized.scalar, 0.5);
});

test('ordinary dates, percentages, counts, and section numbers are not blindly replaced', () => {
  const source = 'Meeting at 2026-03-15 about 12% margin and 1,200 customers; see Section 12 and Q1. Version 2 is ready.';
  const result = Privacy.transform(source);
  assert.equal(result.text, source);
  assert.equal(result.transformations, 0);
  assert.equal(result.entities.filter(entry => entry.action !== 'preserve').length, 0);
});

test('transformations are deterministic and legacy mode remains available', () => {
  const source = 'Acme Corporation paid Jordan Lee $85,000 on 2026-03-15.';
  assert.equal(Privacy.transform(source).text, Privacy.transform(source).text);
  assert.equal(Privacy.transform(source, { moneyMode: 'token' }).text, Privacy.transform(source, { moneyMode: 'token' }).text);

  const legacy = Privacy.transformLegacy('Contact demo.user@corp.example for Acme Corporation.');
  assert.match(legacy.text, /email pseudonym/);
  assert.match(legacy.text, /Organization A/);
});

test('request-scoped tokens remain stable and unique for repeated entities', () => {
  const requestId = '11111111-2222-4333-8444-555555555555';
  const scope = requestId.replaceAll('-', '').toUpperCase();
  const assigner = TokenAssigner.create(requestId);
  const source = 'Employee named Jordan Lee at Acme Corporation owed $85,000. Employee named Jordan Lee returned to Acme Corporation.';
  const result = Privacy.transform(source, {
    tokenForEntity: assigner.forEntity,
    tokenForMoney: assigner.forMoney
  });

  const tokens = [...result.text.matchAll(/\[[A-Z]+_[A-F0-9]{32}_\d{3}\]/g)].map(match => match[0]);
  assert.ok(tokens.length >= 3);
  assert.equal(new Set(tokens).size, 3);
  assert.ok(tokens.every(token => token.includes(scope)));
  const jordanToken = assigner.records().find(record => record.original === 'Jordan Lee').token;
  assert.equal((result.text.match(new RegExp(jordanToken.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'g')) || []).length, 2);
  const acmeToken = assigner.records().find(record => record.original === 'Acme Corporation').token;
  assert.equal((result.text.match(new RegExp(acmeToken.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'g')) || []).length, 2);
});

test('generateCandidates with a request assigner produces backend-valid scoped tokens', () => {
  const requestId = '22222222-3333-4444-8555-666666666666';
  const scope = requestId.replaceAll('-', '').toUpperCase();
  const assigner = TokenAssigner.create(requestId);
  const source = 'Acme Corporation expects revenue of $2,400,000. Employee named Jordan Lee in London is preparing the GDPR review by 2026-03-15; the statutory limit is 30 days and the forecast margin is 12%.';
  const result = Privacy.generateCandidates(source, {
    tokenForEntity: assigner.forEntity,
    tokenForMoney: assigner.forMoney
  });

  assert.equal(result.status, 'ready');
  assert.equal(result.candidate, result.attempts[0].candidate);
  assert.ok(result.candidate.includes(`[ORG_${scope}_`));
  assert.equal(preSendValidation(result.candidate, assigner.manifest(), []).passed, true);
});

test('requestId produces request-scoped tokens accepted by backend pre-send validation', () => {
  const requestId = '11111111-2222-4333-8444-555555555555';
  const scope = requestId.replaceAll('-', '').toUpperCase();
  const source = 'Acme Corporation expects revenue of $2,400,000. Employee named Jordan Lee in London is preparing the GDPR review by 2026-03-15; the statutory limit is 30 days and the forecast margin is 12%.';
  const result = Privacy.transform(source, { requestId });

  assert.match(result.text, new RegExp(`\\[ORG_${scope}_[0-9]{3}\\]`));
  assert.match(result.text, new RegExp(`\\[PERSON_${scope}_[0-9]{3}\\]`));
  assert.match(result.text, new RegExp(`\\[FIN_${scope}_[0-9]{3}\\]`));
  assert.equal(preSendValidation(result.text, result.tokenManifest, []).passed, true, JSON.stringify(preSendValidation(result.text, result.tokenManifest, [])));
});