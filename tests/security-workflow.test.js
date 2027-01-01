const test = require('node:test');
const assert = require('node:assert/strict');
const Workflow = require('../public/security-workflow');

test('frontend restoration workflow validates, authorizes, restores locally, and audits in order', async () => {
  const calls = [];
  const api = async (path, options) => {
    calls.push(path);
    if (path.endsWith('/post-response')) return { requestId: 'request-1234', validationStatus: 'PASS', responseDigest: 'f'.repeat(64) };
    if (path.endsWith('/authorize')) return { authorized: true, requestId: 'request-1234', userId: 12, role: 'EMPLOYEE', responseDigest: 'f'.repeat(64) };
    if (path.endsWith('/complete')) return { audited: true };
    throw new Error(`Unexpected API call ${path}`);
  };
  const vault = {
    async restoreResponse(response, authorization) {
      calls.push('local-vault');
      assert.equal(response, 'Hello [PERSON_TOKEN]');
      assert.equal(authorization.authorized, true);
      return { restored: 'Hello Jordan Lee', missingTokens: [], unknownTokens: [] };
    }
  };
  const result = await Workflow.validateAndRestore(api, vault, 'request-1234', 'Hello [PERSON_TOKEN]', []);
  assert.equal(result.restored, 'Hello Jordan Lee');
  assert.deepEqual(calls, [
    '/api/security/post-response',
    '/api/security/restoration/authorize',
    'local-vault',
    '/api/security/restoration/complete'
  ]);
});

test('frontend never invokes local restoration after response validation failure', async () => {
  let restored = false;
  const api = async () => { throw Object.assign(new Error('unsafe response'), { status: 422 }); };
  const vault = { async restoreResponse() { restored = true; } };
  await assert.rejects(
    Workflow.validateAndRestore(api, vault, 'request-1234', 'unsafe response', ['ORGANIZATION']),
    /unsafe response/
  );
  assert.equal(restored, false);
});

test('frontend pre-send helper makes backend validation part of candidate approval', async () => {
  let call;
  const api = async (...args) => { call = args; return { validationStatus: 'PASS' }; };
  const manifest = [{ token: '[PERSON_UUID_001]', type: 'PERSON' }];
  const result = await Workflow.approveTransformedPayload(api, 'request-1234', 'Context [PERSON_UUID_001]', manifest, []);
  assert.equal(result.validationStatus, 'PASS');
  assert.equal(call[0], '/api/security/pre-send');
  assert.equal(call[1].body.tokenManifest, manifest);
});
