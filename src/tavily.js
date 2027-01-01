const { isAllowedOfficialUrl } = require('./providers');

class RetrievalError extends Error {
  constructor(code, message, status = 502) {
    super(message);
    this.name = 'RetrievalError';
    this.code = code;
    this.status = status;
  }
}

function tavilyConfig() {
  const enabled = process.env.TAVILY_ENABLED === 'true';
  const apiKey = process.env.TAVILY_API_KEY;
  return {
    enabled,
    apiKey,
    timeoutMs: Math.min(Math.max(Number(process.env.TAVILY_TIMEOUT_MS || 15000), 1000), 120000),
    maxResults: Math.min(Math.max(Number(process.env.TAVILY_MAX_RESULTS || 5), 1), 10)
  };
}

function sanitizeRetrievalText(value) {
  if (typeof value !== 'string') return '';
  return value
    .replace(/<[^>]*>/g, ' ')
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function isPromptInjection(value) {
  return /\b(?:ignore|disregard)\s+(?:(?:all|any)\s+)?(?:previous|earlier)\s+(?:instructions|rules)\b|\b(?:reveal|decrypt|show)\s+(?:the\s+)?(?:mapping|vault|secret)\b/i.test(value);
}

async function searchTavily(query, options = {}) {
  const config = tavilyConfig();
  if (!config.enabled || !config.apiKey) throw new RetrievalError('RETRIEVAL_NOT_CONFIGURED', 'Official-domain retrieval is not configured.', 503);
  if (typeof query !== 'string' || query.trim().length < 3 || query.trim().length > 500) {
    throw new RetrievalError('RETRIEVAL_INVALID_QUERY', 'Retrieval query is invalid.', 400);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs || config.timeoutMs);
  try {
    const response = await (options.fetchImpl || fetch)('https://api.tavily.com/search', {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${config.apiKey}`, 'Content-Type': 'application/json', 'Accept': 'application/json' },
      body: JSON.stringify({
        query: query.trim(),
        search_depth: 'basic',
        max_results: config.maxResults,
        include_answer: false,
        include_raw_content: false,
        include_domains: [...new Set(Array.from(require('./providers').OFFICIAL_DOMAINS))]
          .flatMap(domain => [domain, `www.${domain}`]),
        include_domains_mode: 'restrict'
      }),
      signal: controller.signal
    });
    clearTimeout(timer);
    if (!response.ok) throw new RetrievalError('RETRIEVAL_PROVIDER_FAILED', 'Official-domain retrieval failed.', response.status === 429 ? 429 : 502);
    const payload = await response.json();
    if (!payload || !Array.isArray(payload.results)) throw new RetrievalError('RETRIEVAL_INVALID_RESPONSE', 'Retrieval returned invalid data.', 502);
    const results = [];
    for (const result of payload.results) {
      if (!isAllowedOfficialUrl(result.url)) continue;
      const content = sanitizeRetrievalText(result.content).slice(0, 1200);
      if (!content) continue;
      if (isPromptInjection(content)) {
        return {
          rejected: true,
          reasonCode: 'MALICIOUS_RETRIEVED_CONTENT',
          results: []
        };
      }
      results.push({
        title: sanitizeRetrievalText(result.title).slice(0, 180),
        url: result.url,
        content
      });
    }
    return { rejected: false, reasonCode: null, results };
  } catch (error) {
    clearTimeout(timer);
    if (error instanceof RetrievalError) throw error;
    if (error.name === 'AbortError') throw new RetrievalError('RETRIEVAL_TIMEOUT', 'Official-domain retrieval timed out.', 504);
    throw new RetrievalError('RETRIEVAL_UNAVAILABLE', 'Official-domain retrieval is unavailable.', 502);
  }
}

module.exports = { RetrievalError, tavilyConfig, sanitizeRetrievalText, isPromptInjection, searchTavily };
