const test = require('node:test');
const assert = require('node:assert/strict');
const Privacy = require('../public/privacy-engine');
const TokenAssigner = require('../public/token-assigner');

test('money uses one shared deterministic scalar before entity replacement', () => {
  const source='Acme Corporation revenue is $2,400,000 and costs are $1,200,000.';
  const a=Privacy.transformLegacy(source), b=Privacy.transformLegacy(source);
  assert.equal(a.scalar,b.scalar);
  assert.equal(a.text,b.text);
  const values=[...a.text.matchAll(/\$([\d,]+(?:\.\d+)?)/g)].map(m=>Number(m[1].replaceAll(',','')));
  assert.equal(values.length,2);
  assert.ok(Math.abs(values[0]/values[1]-2)<0.00001,'coupled amounts must keep their ratio');
  assert.match(a.text,/Organization A/);
  assert.equal(a.moneyCount,2);
  assert.equal(a.semanticFlags.length,1);
});

test('percentages, dates, statutory limits, and unit counts are not scaled', () => {
  const source='Revenue of $1,000 for 12% margin on 2026-03-15; statutory limit of $500 applies to 24 units; legal cap is $250.';
  const result=Privacy.transform(source,{moneyMode:'scale'});
  assert.match(result.text,/12%/);
  assert.match(result.text,/2026-03-15/);
  assert.match(result.text,/statutory limit of \$500/);
  assert.match(result.text,/legal cap is \$250/);
  assert.match(result.text,/24 units/);
  assert.match(result.text,/Revenue of \$/);
  assert.equal(result.moneyCount,1);
});

test('recognizers expose location, confidence, sensitivity, action, and recommendations', () => {
  const text='Employee named Jordan Lee at jordan@example.test in London follows GDPR and the UK postcode SW1A 1AA.';
  const found=Privacy.detect(text,'extended');
  for(const type of ['CONTEXTUAL_PERSON','EMAIL','REGION','REGULATION','UK_POSTCODE']) assert.ok(found.some(e=>e.type===type),`expected ${type}`);
  for(const e of found){assert.ok(e.start>=0&&e.end>e.start);assert.ok(e.confidence>0&&e.confidence<=1);assert.ok(e.sensitivity);assert.ok(e.action);assert.ok(e.recommendation);}
  assert.equal(found.find(e=>e.type==='REGULATION').action,'preserve');
  assert.equal(found.find(e=>e.type==='EMAIL').action,'pseudonymize');
});

test('bare contextual person names expose exact source positions', () => {
  const text='Please process customer Alex Morgan, email alex@example.test.';
  const finding=Privacy.detect(text).find(e=>e.type==='CONTEXTUAL_PERSON');
  assert.ok(finding);
  assert.equal(finding.label,'Alex Morgan');
  assert.equal(finding.start,24);
  assert.equal(finding.end,35);
  assert.equal(text.slice(finding.start,finding.end),'Alex Morgan');
  const transformed=Privacy.transform(text,{tokenForEntity:e=>`[${e.type}_TEST_001]`});
  assert.doesNotMatch(transformed.text,/Alex Morgan/);
});

test('three candidate generations occur and failed validation blocks output for review', () => {
  const result=Privacy.generateCandidates('Synthetic revenue is $2,000 for Northstar Health.',{forceFail:true});
  assert.equal(result.status,'blocked');
  assert.equal(result.attempts.length,3);
  assert.deepEqual(result.attempts.map(x=>x.attempt),[1,2,3]);
  assert.ok(result.attempts.every(x=>x.transform&&x.candidate&&x.validation.passed===false));
});

test('email pseudonymization removes the detectable original identifier', () => {
  const result=Privacy.transformLegacy('Contact demo.user@corp.example for Acme Corporation.');
  assert.doesNotMatch(result.text,/demo\.user@corp\.example/i);
  assert.match(result.text,/email pseudonym/i);
  assert.equal(Privacy.privacyUtilityValidate('Contact demo.user@corp.example for Acme Corporation.',result.text).privacyPassed,true);
});

test('regional generalization control changes only the local replacement style', () => {
  assert.match(Privacy.transformLegacy('London',{generalizeRegions:true}).text,/region generalized/);
  assert.match(Privacy.transformLegacy('London',{generalizeRegions:false}).text,/region token/);
});

test('request-scoped tokens are unique across entities and stable for repeats', () => {
  const requestId='9a6c6312-3f8f-4f78-9dbc-82bd8d1a55bc';
  const assigner=TokenAssigner.create(requestId);
  const input='Employee named Jordan Lee met Employee named Alex Kim and Employee named Jordan Lee again. Revenue was $85,000 and $85,000 and $120,000; Employee ID 458921 and Employee ID 732104.';
  const result=Privacy.transform(input,{
    tokenForEntity:assigner.forEntity,
    tokenForMoney:assigner.forMoney
  });
  const tokens=[...result.text.matchAll(/\[[A-Z][A-Z0-9_]*\]/g)].map(match=>match[0]);
  const uniqueTokens=new Set(tokens);
  assert.equal(uniqueTokens.size,6);
  assert.equal(tokens.filter(token=>token===assigner.records().find(record=>record.original==='Jordan Lee').token).length,2);
  assert.equal(tokens.filter(token=>token===assigner.records().find(record=>record.original==='$85,000').token).length,2);
  assert.equal(assigner.records().length,6);
  assert.equal(new Set(assigner.records().map(record=>record.original)).size,6);
  assert.doesNotMatch(result.text,/Jordan Lee|Alex Kim|85,000|120,000|458921|732104/);
  assert.ok(tokens.every(token=>token.includes(requestId.replaceAll('-','').toUpperCase())));
});

test('token IDs are deterministic within one request and isolated across requests', () => {
  const id='9a6c6312-3f8f-4f78-9dbc-82bd8d1a55bc';
  const a=TokenAssigner.create(id);
  const b=TokenAssigner.create(id);
  const c=TokenAssigner.create('1a6c6312-3f8f-4f78-9dbc-82bd8d1a55bc');
  assert.equal(a.forEntity({type:'PERSON',label:'Jordan Lee'}),b.forEntity({type:'PERSON',label:'Jordan Lee'}));
  assert.notEqual(a.forEntity({type:'PERSON',label:'Alex Kim'}),a.forEntity({type:'PERSON',label:'Jordan Lee'}));
  assert.notEqual(a.forEntity({type:'PERSON',label:'Jordan Lee'}),c.forEntity({type:'PERSON',label:'Jordan Lee'}));
});
