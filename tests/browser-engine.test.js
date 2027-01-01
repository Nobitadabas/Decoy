const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

test('browser-loaded privacy engine exposes detection and transformation APIs', () => {
  const publicDir = path.join(__dirname, '..', 'public');
  const browser = vm.createContext({});
  vm.runInContext(fs.readFileSync(path.join(publicDir, 'transformation-engine.js'), 'utf8'), browser);
  vm.runInContext(fs.readFileSync(path.join(publicDir, 'privacy-engine.js'), 'utf8'), browser);

  assert.equal(typeof browser.DecoyPrivacy.detect, 'function');
  assert.equal(typeof browser.DecoyPrivacy.generateCandidates, 'function');
  assert.ok(browser.DecoyPrivacy.detect('Contact alex@example.test').some(entity => entity.type === 'EMAIL'));
});
