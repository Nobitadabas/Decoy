(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.DecoyPresidioClient = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  async function analyze(text, fetchImpl = globalThis.fetch) {
    try {
      const response = await fetchImpl('http://127.0.0.1:5055/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text })
      });
      if (!response.ok) throw new Error(`Presidio service returned ${response.status}.`);

      const data = await response.json();
      if (!Array.isArray(data.entities) || data.entities.some(entity =>
        !entity ||
        typeof entity.label !== 'string' ||
        !Number.isInteger(entity.start) ||
        !Number.isInteger(entity.end) ||
        entity.start < 0 ||
        entity.start >= entity.end ||
        entity.end > text.length
      )) {
        throw new Error('Presidio service returned invalid entities.');
      }

      return { entities: data.entities, warning: null };
    } catch (error) {
      console.warn('Presidio analysis unavailable; continuing with local detection.', error);
      return {
        entities: [],
        warning: 'Presidio is unavailable; this scan used local detection only.'
      };
    }
  }

  return { analyze };
});
