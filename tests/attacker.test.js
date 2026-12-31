const test = require('node:test');
const assert = require('node:assert/strict');
const Attacker = require('../public/attacker');
const { isAllowedOfficialUrl } = require('../src/providers');

test('independent attacker heuristic reports bounded simulated estimates',()=>{
  const r=Attacker.evaluate('Contact someone@example.test at 90210',[{type:'EMAIL'},{type:'REGION'}]);
  assert.equal(r.classification,'SIMULATED independent heuristic');
  assert.ok(r.score>0&&r.score<=100);
  assert.match(r.limitations,/not a real attacker/i);
});

test('tenant accumulation only evaluates supplied coarse synthetic segments',()=>{
  const r=Attacker.tenantAccumulation([{segment:'synthetic-a'},{segment:'synthetic-a'},{segment:'synthetic-b'}]);
  assert.equal(r.status,'SIMULATED');assert.equal(r.sampleCount,3);assert.equal(r.distinctSegments,2);
  assert.match(r.note,/not a tenant isolation/i);
});

test('Tavily interface allows official HTTPS domains only without fetching',()=>{
  assert.equal(isAllowedOfficialUrl('https://www.nist.gov/privacy'),true);
  assert.equal(isAllowedOfficialUrl('http://nist.gov'),false);
  assert.equal(isAllowedOfficialUrl('https://nist.gov.attacker.invalid'),false);
  assert.equal(isAllowedOfficialUrl('https://example.com'),false);
});
