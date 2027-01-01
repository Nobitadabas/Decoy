(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.DecoyVault = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const DB_NAME = 'decoy-twin-vault';
  const DB_VERSION = 2;
  const COLLECTION_TTL = 24 * 60 * 60 * 1000;
  const TOKEN_RE = /\[[A-Z][A-Z0-9_]{2,}\]/g;

  function openVault() {
    return new Promise((resolve, reject) => {
      if (!('indexedDB' in globalThis)) return reject(new Error('Encrypted vault storage is unavailable.'));
      const request = indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains('keys')) db.createObjectStore('keys');
        if (!db.objectStoreNames.contains('collections')) db.createObjectStore('collections');
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(new Error('Encrypted vault storage could not be opened.'));
    });
  }

  async function currentPrincipal() {
    const response = await fetch('/api/me', { credentials: 'same-origin', cache: 'no-store' });
    if (!response.ok) throw new Error('An authenticated session is required for vault access.');
    const data = await response.json();
    if (!Number.isInteger(data.user?.id) || !['EMPLOYEE', 'REVIEWER', 'ADMIN'].includes(data.user?.role)) {
      throw new Error('The authenticated account cannot access restoration.');
    }
    return data.user;
  }

  function checkContext(context, principal, restoration = false) {
    if (!context || typeof context !== 'object' ||
        typeof context.requestId !== 'string' ||
        context.userId !== principal.id ||
        context.role !== principal.role) {
      throw new Error('Vault authorization does not match the current authenticated user.');
    }
    if (restoration && context.authorized !== true) throw new Error('Backend restoration authorization is required.');
    return context.requestId;
  }

  async function getUserKey(userId) {
    const name = `user-key:${userId}`;
    const generated = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const db = await openVault();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(['keys'], 'readwrite');
      const store = tx.objectStore('keys');
      let selected;
      const request = store.get(name);
      request.onsuccess = () => {
        selected = request.result || generated;
        if (!request.result) store.put(generated, name);
      };
      tx.oncomplete = () => resolve(selected);
      tx.onerror = () => reject(new Error('The user-specific vault key could not be retrieved.'));
      tx.onabort = () => reject(new Error('The user-specific vault key transaction was aborted.'));
    });
  }

  async function requestValue(storeName, mode, operation) {
    const db = await openVault();
    return new Promise((resolve, reject) => {
      const tx = db.transaction([storeName], mode);
      let result;
      try { result = operation(tx.objectStore(storeName)); }
      catch (error) { reject(error); return; }
      tx.oncomplete = () => resolve(result && typeof result === 'object' && 'result' in result ? result.result : result);
      tx.onerror = () => reject(new Error('Vault operation failed.'));
      tx.onabort = () => reject(new Error('Vault operation was aborted.'));
    });
  }

  function additionalData(requestId, userId, expiresAt) {
    return new TextEncoder().encode(`${DB_NAME}|v${DB_VERSION}|${requestId}|${userId}|${expiresAt}`);
  }

  async function storeCollection(context, mappings, expiresAt) {
    const principal = await currentPrincipal();
    const requestId = checkContext(context, principal);
    if (!Array.isArray(mappings) || mappings.length > 500) throw new Error('Invalid vault collection.');
    const seenTokens = new Set();
    for (const mapping of mappings) {
      if (!mapping || typeof mapping.token !== 'string' || typeof mapping.original !== 'string' || !mapping.original.length ||
          typeof mapping.type !== 'string' || !/^\[[A-Z][A-Z0-9_]*_[A-F0-9]{32}_\d{3}\]$/.test(mapping.token) ||
          seenTokens.has(mapping.token)) throw new Error('Invalid or colliding vault mapping.');
      seenTokens.add(mapping.token);
    }
    const now = Date.now();
    const expires = expiresAt === undefined ? now + COLLECTION_TTL : expiresAt;
    if (!Number.isSafeInteger(expires) || expires <= now || expires > now + COLLECTION_TTL) throw new Error('Vault expiry must be within 24 hours.');
    const key = await getUserKey(principal.id);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const plaintext = JSON.stringify({ requestId, userId: principal.id, expiresAt: expires, mappings });
    const ciphertext = await crypto.subtle.encrypt({
      name: 'AES-GCM',
      iv: nonce,
      additionalData: additionalData(requestId, principal.id, expires),
      tagLength: 128
    }, key, new TextEncoder().encode(plaintext));
    const confirmedPrincipal = await currentPrincipal();
    if (confirmedPrincipal.id !== principal.id || confirmedPrincipal.role !== principal.role) {
      throw new Error('Authenticated user changed during vault storage.');
    }
    const db = await openVault();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(['collections'], 'readwrite');
      tx.objectStore('collections').add({
        requestId,
        userId: principal.id,
        nonce: Array.from(nonce),
        ciphertext: Array.from(new Uint8Array(ciphertext)),
        expiresAt: expires,
        algorithm: 'AES-256-GCM'
      }, requestId);
      tx.oncomplete = () => resolve({ requestId, expiresAt: expires });
      tx.onerror = () => reject(new Error('A vault collection already exists or could not be stored.'));
      tx.onabort = () => reject(new Error('Vault collection storage was aborted.'));
    });
  }

  async function deleteCollection(requestId) {
    const principal = await currentPrincipal();
    return deleteOwnedCollection(requestId, principal);
  }

  async function deleteOwnedCollection(requestId, principal) {
    const record = await requestValue('collections', 'readonly', store => store.get(requestId));
    if (!record) return false;
    if (record.userId !== principal.id) throw new Error('Vault collection access denied.');
    await requestValue('collections', 'readwrite', store => store.delete(requestId));
    return true;
  }

  async function retrieveCollection(context, principal) {
    const requestId = checkContext(context, principal, true);
    const record = await requestValue('collections', 'readonly', store => store.get(requestId));
    if (!record) throw new Error('Mapping collection not found.');
    if (record.userId !== principal.id || record.requestId !== requestId) throw new Error('Vault collection ownership mismatch.');
    if (!Number.isSafeInteger(record.expiresAt) || record.expiresAt <= Date.now()) {
      await deleteOwnedCollection(requestId, principal);
      throw new Error('Mapping collection expired.');
    }
    const key = await getUserKey(principal.id);
    let plaintext;
    try {
      plaintext = await crypto.subtle.decrypt({
        name: 'AES-GCM',
        iv: new Uint8Array(record.nonce),
        additionalData: additionalData(requestId, principal.id, record.expiresAt),
        tagLength: 128
      }, key, new Uint8Array(record.ciphertext));
    } catch {
      throw new Error('Ciphertext authentication failed or vault data is corrupted.');
    }
    let collection;
    try {
      collection = JSON.parse(new TextDecoder().decode(plaintext));
    } catch {
      throw new Error('Decrypted vault data is malformed.');
    }
    if (collection.requestId !== requestId || collection.userId !== principal.id ||
        collection.expiresAt !== record.expiresAt || !Array.isArray(collection.mappings)) {
      throw new Error('Vault collection context mismatch.');
    }
    const confirmedPrincipal = await currentPrincipal();
    if (confirmedPrincipal.id !== principal.id || confirmedPrincipal.role !== principal.role) {
      throw new Error('Authenticated user changed during vault access.');
    }
    return collection;
  }

  async function restoreResponse(response, authorization) {
    if (typeof response !== 'string' || !response.trim() || response.length > 6000) throw new Error('Malformed or empty response.');
    const principal = await currentPrincipal();
    const requestId = checkContext(authorization, principal, true);
    const collection = await retrieveCollection(authorization, principal);
    const allowedTokens = new Set(collection.mappings.map(mapping => mapping.token));
    const tokens = [...response.matchAll(TOKEN_RE)].map(match => match[0]);
    const unknownTokens = [...new Set(tokens.filter(token => !allowedTokens.has(token)))];
    if (unknownTokens.length) throw new Error('Response contains unknown or cross-request tokens.');
    const malformed = [...response.matchAll(/\[[A-Za-z][A-Za-z0-9_]{2,}\]/g)]
      .map(match => match[0]).filter(token => !allowedTokens.has(token));
    if (malformed.length) throw new Error('Response contains malformed tokens.');
    let restored = response;
    const missingTokens = [];
    for (const mapping of collection.mappings) {
      if (!tokens.includes(mapping.token)) {
        missingTokens.push(mapping.token);
        continue;
      }
      restored = restored.split(mapping.token).join(mapping.original);
    }
    return { requestId, restored, missingTokens, unknownTokens: [] };
  }

  async function clearCurrentUser() {
    const principal = await currentPrincipal();
    const db = await openVault();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(['keys', 'collections'], 'readwrite');
      const collections = tx.objectStore('collections');
      const cursor = collections.openCursor();
      cursor.onsuccess = () => {
        const item = cursor.result;
        if (!item) return;
        if (item.value.userId === principal.id) item.delete();
        item.continue();
      };
      tx.objectStore('keys').delete(`user-key:${principal.id}`);
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => reject(new Error('User vault data could not be cleared.'));
      tx.onabort = () => reject(new Error('User vault deletion was aborted.'));
    });
  }

  return { storeCollection, restoreResponse, deleteCollection, clearCurrentUser };
});
