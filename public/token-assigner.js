(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.DecoyTokenAssigner = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const TOKEN_FAMILY = {
    US_SSN: 'ID',
    ORGANIZATION: 'ORG',
    ORG_DICTIONARY: 'ORG',
    CONTEXTUAL_PERSON: 'PERSON',
    PERSON: 'PERSON',
    ACCOUNT_ID: 'ID',
    FINANCIAL_IDENTIFIER: 'ID',
    FINANCIAL_ACCOUNT: 'ID',
    MONEY: 'FIN',
    FINANCIAL_VALUE: 'FIN'
  };

  function create(requestId) {
    if (typeof requestId !== 'string' || !/^[a-f0-9]{8}-[a-f0-9-]{27}$/i.test(requestId)) {
      throw new TypeError('A server-issued request ID is required.');
    }
    const requestScope = requestId.replaceAll('-', '').toUpperCase();
    const assigned = new Map();
    const byToken = new Map();

    function tokenFor(type, original) {
      if (typeof type !== 'string' || typeof original !== 'string' || !original.length) {
        throw new TypeError('Token assignment requires an entity type and original value.');
      }
      const safeType = (TOKEN_FAMILY[type] || type).replace(/[^A-Z0-9_]/gi, '_').toUpperCase();
      const key = `${safeType}\u0000${original}`;
      const existing = assigned.get(key);
      if (existing) return existing;
      const token = `[${safeType}_${requestScope}_${String(assigned.size + 1).padStart(3, '0')}]`;
      assigned.set(key, token);
      byToken.set(token, { token, type: safeType, original });
      return token;
    }

    return {
      forEntity: entity => tokenFor(entity.type, entity.label),
      forMoney: original => tokenFor('FIN', original),
      records: () => [...byToken.values()].map(record => ({ ...record })),
      manifest: () => [...byToken.values()].map(({ token, type }) => ({ token, type })),
      reset() {
        assigned.clear();
        byToken.clear();
      }
    };
  }

  return { create };
});
