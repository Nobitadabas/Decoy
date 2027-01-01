const OFFICIAL_DOMAINS = new Set([
  'nist.gov', 'csrc.nist.gov', 'ico.org.uk', 'gov.uk', 'eur-lex.europa.eu',
  'edpb.europa.eu', 'cdc.gov', 'hhs.gov', 'ftc.gov', 'oag.ca.gov'
]);

function isAllowedOfficialUrl(value) {
  try {
    const url = new URL(value);
    const host = url.hostname.toLowerCase();
    if (url.protocol !== 'https:' || url.username || url.password) return false;
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(':')) return false;
    return [...OFFICIAL_DOMAINS].some(domain => host === domain || host.endsWith(`.${domain}`));
  } catch { return false; }
}

function providerStatus() {
  const nebiusConfigured = Boolean(process.env.NEBIUS_API_KEY && process.env.NEBIUS_MODEL);
  const tavilyConfigured = process.env.TAVILY_ENABLED === 'true' && Boolean(process.env.TAVILY_API_KEY);
  const liveCallsEnabled = nebiusConfigured;
  return {
    mode: 'mock-live-separation',
    liveCallsEnabled,
    providers: [
      { id: 'presidio', name: 'Microsoft Presidio', state: 'planned / not configured', configured: false },
      { id: 'nebius', name: 'Nebius', state: nebiusConfigured ? 'configured / live calls enabled' : 'planned / not configured', configured: nebiusConfigured },
      { id: 'tavily', name: 'Tavily official-domain lookup', state: tavilyConfigured ? 'configured / retrieval enabled' : 'planned / allowlist interface only', configured: tavilyConfigured }
    ],
    note: liveCallsEnabled ? 'Live Nebius calls are enabled by server environment configuration.' : 'Interfaces and policy boundaries only; no live provider call is enabled.'
  };
}

module.exports = { OFFICIAL_DOMAINS, isAllowedOfficialUrl, providerStatus };
