const OFFICIAL_DOMAINS = new Set([
  'nist.gov', 'csrc.nist.gov', 'ico.org.uk', 'gov.uk', 'eur-lex.europa.eu',
  'edpb.europa.eu', 'cdc.gov', 'hhs.gov', 'ftc.gov', 'oag.ca.gov'
]);

function isAllowedOfficialUrl(value) {
  try {
    const url = new URL(value);
    const host = url.hostname.toLowerCase();
    return url.protocol === 'https:' && [...OFFICIAL_DOMAINS].some(d => host === d || host.endsWith(`.${d}`));
  } catch { return false; }
}

function providerStatus() {
  return {
    mode: 'mock-live-separation',
    liveCallsEnabled: false,
    providers: [
      { id: 'presidio', name: 'Microsoft Presidio', state: 'planned / not configured', configured: false },
      { id: 'nebius', name: 'Nebius', state: 'planned / not configured', configured: false },
      { id: 'tavily', name: 'Tavily official-domain lookup', state: 'planned / allowlist interface only', configured: false }
    ],
    note: 'Interfaces and policy boundaries only; no provider credentials, network calls, or live success.'
  };
}

module.exports = { OFFICIAL_DOMAINS, isAllowedOfficialUrl, providerStatus };
