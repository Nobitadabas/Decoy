(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.DecoySecurityWorkflow = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  async function approveTransformedPayload(api, requestId, transformedContext, tokenManifest, detectionTypes) {
    return api('/api/security/pre-send', {
      method: 'POST',
      body: { requestId, transformedContext, tokenManifest, detectionTypes }
    });
  }

  async function validateAndRestore(api, vault, requestId, responseContext, detectionTypes) {
    const validation = await api('/api/security/post-response', {
      method: 'POST',
      body: { requestId, responseContext, detectionTypes }
    });
    if (validation.validationStatus !== 'PASS' || validation.requestId !== requestId || !validation.responseDigest) {
      throw new Error('Response validation did not authorize restoration.');
    }
    const authorization = await api('/api/security/restoration/authorize', {
      method: 'POST',
      body: { requestId, responseDigest: validation.responseDigest }
    });
    if (authorization.authorized !== true || authorization.requestId !== requestId ||
        authorization.responseDigest !== validation.responseDigest) {
      throw new Error('Backend restoration authorization is invalid.');
    }
    let restored;
    try {
      restored = await vault.restoreResponse(responseContext, authorization);
    } catch (error) {
      await api('/api/security/restoration/complete', {
        method: 'POST',
        body: { requestId, responseDigest: validation.responseDigest, restorationStatus: 'FAILED', missingTokenCount: 0 }
      });
      throw error;
    }
    await api('/api/security/restoration/complete', {
      method: 'POST',
      body: {
        requestId,
        responseDigest: validation.responseDigest,
        restorationStatus: restored.missingTokens.length ? 'PARTIAL' : 'SUCCESS',
        missingTokenCount: restored.missingTokens.length
      }
    });
    return restored;
  }

  return { approveTransformedPayload, validateAndRestore };
});
