const test = require('node:test');
const assert = require('node:assert/strict');
const { analyze } = require('../public/presidio-client');

test('Presidio client returns valid local service entities', async () => {
  const entities = [{ label: 'Jordan Lee', start: 0, end: 10, type: 'PERSON' }];
  const result = await analyze('Jordan Lee', async (url, options) => {
    assert.equal(url, 'http://127.0.0.1:5055/analyze');
    assert.deepEqual(JSON.parse(options.body), { text: 'Jordan Lee' });
    return { ok: true, json: async () => ({ entities }) };
  });

  assert.deepEqual(result, { entities, warning: null });
});

test('Presidio connection failure falls back to local detection with a notice', async () => {
  const result = await analyze('Jordan Lee', async () => {
    throw new TypeError('Failed to fetch');
  });

  assert.deepEqual(result, {
    entities: [],
    warning: 'Presidio is unavailable; this scan used local detection only.'
  });
});

test('invalid Presidio entities fall back to local detection with a notice', async () => {
  const result = await analyze('Jordan Lee', async () => ({
    ok: true,
    json: async () => ({ entities: [{ label: 'Jordan Lee', start: -1, end: 10 }] })
  }));

  assert.deepEqual(result, {
    entities: [],
    warning: 'Presidio is unavailable; this scan used local detection only.'
  });
});
