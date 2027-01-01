const test = require('node:test');
const assert = require('node:assert/strict');
const { webcrypto } = require('node:crypto');
const { IDBFactory } = require('fake-indexeddb');
const Vault = require('../public/vault');

let principal;
test.beforeEach(() => {
  globalThis.indexedDB = new IDBFactory();
  globalThis.crypto = webcrypto;
  principal = { id: 1, role: 'EMPLOYEE' };
  globalThis.fetch = async () => ({
    ok: true,
    async json() { return { user: { ...principal, username: `user-${principal.id}` } }; }
  });
});

function requestContext(requestId) {
  return { requestId, userId: principal.id, role: principal.role };
}

function restoreAuthorization(requestId) {
  return { authorized: true, requestId, userId: principal.id, role: principal.role, responseDigest: 'a'.repeat(64) };
}

async function readStoredCollection(requestId) {
  const db = await new Promise((resolve, reject) => {
    const request = indexedDB.open('decoy-twin-vault', 2);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  return new Promise((resolve, reject) => {
    const transaction = db.transaction(['collections'], 'readonly');
    const request = transaction.objectStore('collections').get(requestId);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

test('vault encrypts mappings at rest and restores repeated exact token matches locally', async () => {
  const requestId = '9a6c6312-3f8f-4f78-9dbc-82bd8d1a55bc';
  const token = `[PERSON_${requestId.replaceAll('-', '').toUpperCase()}_001]`;
  await Vault.storeCollection(requestContext(requestId), [{ token, type: 'PERSON', original: 'Jordan Lee' }]);
  const stored = await readStoredCollection(requestId);
  assert.doesNotMatch(JSON.stringify(stored), /Jordan Lee/);
  const result = await Vault.restoreResponse(`${token} met ${token}`, restoreAuthorization(requestId));
  assert.equal(result.restored, 'Jordan Lee met Jordan Lee');
  assert.deepEqual(result.missingTokens, []);
});

test('vault rejects caller-supplied user identities, cross-user access, and cross-request restoration', async () => {
  const requestId = '9a6c6312-3f8f-4f78-9dbc-82bd8d1a55bc';
  const token = `[PERSON_${requestId.replaceAll('-', '').toUpperCase()}_001]`;
  await Vault.storeCollection(requestContext(requestId), [{ token, type: 'PERSON', original: 'Jordan Lee' }]);
  await assert.rejects(
    Vault.restoreResponse(token, { ...restoreAuthorization(requestId), userId: 999 }),
    /authenticated user/
  );
  await assert.rejects(
    Vault.restoreResponse(token, restoreAuthorization('11111111-2222-4333-8444-555555555555')),
    /not found/
  );
  principal = { id: 2, role: 'EMPLOYEE' };
  await assert.rejects(
    Vault.restoreResponse(token, { authorized: true, requestId, userId: 2, role: 'EMPLOYEE', responseDigest: 'b'.repeat(64) }),
    /ownership mismatch/
  );
});

test('vault rejects unknown or malformed tokens before changing the response', async () => {
  const requestId = '9a6c6312-3f8f-4f78-9dbc-82bd8d1a55bc';
  const token = `[PERSON_${requestId.replaceAll('-', '').toUpperCase()}_001]`;
  await Vault.storeCollection(requestContext(requestId), [{ token, type: 'PERSON', original: 'Jordan Lee' }]);
  const unknown = '[PERSON_11111111222243338444555555555555_001]';
  await assert.rejects(Vault.restoreResponse(`${token} ${unknown}`, restoreAuthorization(requestId)), /unknown or cross-request/);
  await assert.rejects(Vault.restoreResponse('[PERSON_BAD]', restoreAuthorization(requestId)), /unknown or cross-request|malformed/);
  await assert.rejects(Vault.restoreResponse({ text: token }, restoreAuthorization(requestId)), /Malformed or empty response/);
});

test('vault expires and deletes collections, and logout deletes user key material', async () => {
  const requestId = '9a6c6312-3f8f-4f78-9dbc-82bd8d1a55bc';
  const token = `[PERSON_${requestId.replaceAll('-', '').toUpperCase()}_001]`;
  await Vault.storeCollection(requestContext(requestId), [{ token, type: 'PERSON', original: 'Jordan Lee' }], Date.now() + 100);
  await new Promise(resolve => setTimeout(resolve, 150));
  await assert.rejects(Vault.restoreResponse(token, restoreAuthorization(requestId)), /expired/);
  await Vault.storeCollection(requestContext('11111111-2222-4333-8444-555555555555'), [{ token: `[PERSON_${'11111111222243338444555555555555'}_001]`, type: 'PERSON', original: 'Jordan Lee' }]);
  await Vault.clearCurrentUser();
  await assert.rejects(
    Vault.restoreResponse('[PERSON_11111111222243338444555555555555_001]', restoreAuthorization('11111111-2222-4333-8444-555555555555')),
    /not found/
  );
});

test('vault rejects roles without restoration permission', async () => {
  principal = { id: 3, role: 'ANALYST' };
  await assert.rejects(
    Vault.restoreResponse('response', { authorized: true, requestId: '9a6c6312-3f8f-4f78-9dbc-82bd8d1a55bc', userId: 3, role: 'ANALYST' }),
    /cannot access restoration/
  );
});

