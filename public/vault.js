(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.DecoyVault = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const DB_NAME = 'decoy-twin-vault';
  const DB_VERSION = 1;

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

  async function getKey() {
    const db = await openVault();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(['keys'], 'readwrite');
      const store = tx.objectStore('keys');
      const get = store.get('request-key');
      get.onsuccess = async () => {
        if (get.result) return resolve(get.result);
        try {
          const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
          store.put(key, 'request-key');
          tx.oncomplete = () => resolve(key);
          tx.onerror = () => reject(new Error('Vault key could not be created.'));
        } catch {
          reject(new Error('Vault key could not be created.'));
        }
      };
      get.onerror = () => reject(new Error('Vault key could not be read.'));
    });
  }

  async function transaction(storeName, mode, operation) {
    const db = await openVault();
    return new Promise((resolve, reject) => {
      const tx = db.transaction([storeName], mode);
      const store = tx.objectStore(storeName);
      let result;
      try { result = operation(store); } catch (error) { reject(error); return; }
      tx.oncomplete = () => resolve(result?.result ?? result);
      tx.onerror = () => reject(new Error('Vault operation failed.'));
    });
  }

  async function storeCollection(requestId, userId, mappings, expiresAt) {
    if (!requestId || typeof userId !== 'string' || !Array.isArray(mappings)) throw new Error('Invalid vault collection.');
    const key = await getKey();
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const plaintext = JSON.stringify({ requestId, userId, mappings });
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, new TextEncoder().encode(plaintext));
    await transaction('collections', 'readwrite', store => {
      store.put({
        requestId,
        userId,
        nonce: Array.from(nonce),
        ciphertext: Array.from(new Uint8Array(ciphertext)),
        expiresAt: expiresAt || Date.now() + 24 * 60 * 60 * 1000,
        algorithm: 'AES-256-GCM'
      }, requestId);
    });
  }

  async function retrieveCollection(requestId, userId) {
    const record = await transaction('collections', 'readonly', store => store.get(requestId));
    if (!record) throw new Error('Mapping collection not found.');
    if (record.userId !== userId) throw new Error('Mapping collection access denied.');
    if (record.expiresAt <= Date.now()) { await deleteCollection(requestId, userId); throw new Error('Mapping collection expired.'); }
    const key = await getKey();
    try {
      const plaintext = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: new Uint8Array(record.nonce) },
        key,
        new Uint8Array(record.ciphertext)
      );
      const collection = JSON.parse(new TextDecoder().decode(plaintext));
      if (collection.requestId !== requestId || collection.userId !== userId) throw new Error('Mapping collection ownership mismatch.');
      return collection;
    } catch {
      throw new Error('Ciphertext authentication failed or vault data is corrupted.');
    }
  }

  async function deleteCollection(requestId, userId) {
    const record = await transaction('collections', 'readonly', store => store.get(requestId));
    if (!record) return false;
    if (record.userId !== userId) throw new Error('Mapping collection access denied.');
    await transaction('collections', 'readwrite', store => store.delete(requestId));
    return true;
  }

  async function restoreResponse(response, requestId, userId) {
    const collection = await retrieveCollection(requestId, userId);
    let restored = typeof response === 'string' ? response : '';
    const unknown = [];
    const missing = [];
    for (const mapping of collection.mappings) {
      if (!mapping.token || typeof mapping.original !== 'string') continue;
      const escaped = mapping.token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      if (new RegExp(escaped, 'g').test(restored)) restored = restored.replace(new RegExp(escaped, 'g'), mapping.original);
      else missing.push(mapping.token);
    }
    const remainingTokens = [...restored.matchAll(/\[([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\]/g)].map(match => match[0]);
    for (const token of remainingTokens) if (!unknown.includes(token)) unknown.push(token);
    return { restored, missingTokens: missing, unknownTokens: unknown };
  }

  return { storeCollection, retrieveCollection, deleteCollection, restoreResponse };
});
