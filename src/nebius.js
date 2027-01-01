const DEFAULT_BASE_URL = 'https://api.tokenfactory.nebius.com/v1/';

class ProviderCallError extends Error {
  constructor(code, message, status = 502, retryable = false) {
    super(message);
    this.name = 'ProviderCallError';
    this.code = code;
    this.status = status;
    this.retryable = retryable;
  }
}

function nebiusConfig() {
  const apiKey = process.env.NEBIUS_API_KEY;
  const model = process.env.NEBIUS_MODEL;
  const baseUrl = process.env.NEBIUS_API_BASE_URL || DEFAULT_BASE_URL;
  if (!apiKey || !model) return null;
  try {
    const parsed = new URL(baseUrl);
    if (parsed.protocol !== 'https:' || parsed.hostname !== 'api.tokenfactory.nebius.com' || parsed.search || parsed.hash) {
      throw new Error('Invalid Nebius base URL');
    }
  } catch {
    throw new ProviderCallError('PROVIDER_CONFIGURATION_INVALID', 'External provider is not configured correctly.', 500, false);
  }
  return {
    apiKey,
    model,
    baseUrl: baseUrl.replace(/\/?$/, '/'),
    timeoutMs: Math.min(Math.max(Number(process.env.NEBIUS_TIMEOUT_MS || 30000), 1000), 120000),
    maxRetries: Math.min(Math.max(Number(process.env.NEBIUS_MAX_RETRIES || 2), 0), 5)
  };
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function extractResponseText(payload) {
  if (!payload || !Array.isArray(payload.choices) || payload.choices.length === 0) return null;
  const content = payload.choices[0]?.message?.content;
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    const text = content.filter(part => part && typeof part.text === 'string').map(part => part.text).join('');
    return text || null;
  }
  return null;
}

async function chatWithNebius(messages, options = {}) {
  const config = nebiusConfig();
  if (!config) throw new ProviderCallError('PROVIDER_NOT_CONFIGURED', 'Nebius is not configured.', 503, false);
  let lastError;
  for (let attempt = 0; attempt <= config.maxRetries; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs || config.timeoutMs);
    try {
      const response = await (options.fetchImpl || fetch)(`${config.baseUrl}chat/completions`, {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${config.apiKey}`,
          'Content-Type': 'application/json',
          'Accept': 'application/json'
        },
        body: JSON.stringify({
          model: config.model,
          messages,
          temperature: options.temperature ?? 0.2,
          max_tokens: options.maxTokens ?? 800
        }),
        signal: controller.signal
      });
      clearTimeout(timer);
      if (!response.ok) {
        const retryable = response.status === 408 || response.status === 429 || response.status === 529 || response.status >= 500;
        if (retryable && attempt < config.maxRetries) {
          const retryAfter = Number(response.headers?.get?.('retry-after') || 0);
          const delay = retryAfter > 0 ? retryAfter * 1000 : Math.min(1000 * (2 ** attempt), 8000) + Math.floor(Math.random() * 250);
          await sleep(delay);
          continue;
        }
        if (response.status === 429) throw new ProviderCallError('PROVIDER_RATE_LIMIT', 'The external provider is currently rate limited.', 429, true);
        if (response.status === 529) throw new ProviderCallError('PROVIDER_OVERLOADED', 'The external provider is temporarily overloaded.', 529, true);
        throw new ProviderCallError('PROVIDER_REJECTED', 'The external provider rejected the request.', 502, response.status >= 500);
      }
      let payload;
      try { payload = await response.json(); } catch { throw new ProviderCallError('PROVIDER_INVALID_RESPONSE', 'The external provider returned an invalid response.', 502, false); }
      const text = extractResponseText(payload);
      if (!text || text.length > 6000) throw new ProviderCallError('PROVIDER_INVALID_RESPONSE', 'The external provider returned an invalid response.', 502, false);
      return { text, model: typeof payload.model === 'string' ? payload.model : config.model };
    } catch (error) {
      clearTimeout(timer);
      if (error.name === 'AbortError') {
        lastError = new ProviderCallError('PROVIDER_TIMEOUT', 'The external provider timed out.', 504, true);
      } else if (error instanceof ProviderCallError) {
        throw error;
      } else {
        lastError = new ProviderCallError('PROVIDER_UNAVAILABLE', 'The external provider is unavailable.', 502, true);
      }
      if (attempt < config.maxRetries) {
        await sleep(Math.min(1000 * (2 ** attempt), 8000) + Math.floor(Math.random() * 250));
      }
    }
  }
  throw lastError || new ProviderCallError('PROVIDER_UNAVAILABLE', 'The external provider is unavailable.', 502, true);
}

module.exports = { ProviderCallError, chatWithNebius, nebiusConfig, extractResponseText };
