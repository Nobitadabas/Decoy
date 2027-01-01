(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.DecoyPrivacy = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  if (typeof module === 'object' && module.exports) {
    return require('./transformation-engine');
  }

  if (!root.DecoyTransformationEngine) {
    throw new Error('Load transformation-engine.js before privacy-engine.js.');
  }

  return root.DecoyTransformationEngine;
});
