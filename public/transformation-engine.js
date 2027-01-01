(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.DecoyTransformationEngine = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const ENGINE_VERSION = '2.0.0-contextual';

  const FAMILIES = Object.freeze({
    EMAIL: 'EMAIL',
    PHONE: 'PHONE',
    US_SSN: 'ID',
    UK_POSTCODE: 'REGION',
    US_ZIP: 'REGION',
    REGION: 'REGION',
    DATE: 'DATE',
    REGULATION: 'REGULATION',
    STATUTORY_LIMIT: 'STATUTORY_LIMIT',
    PERCENTAGE: 'PERCENTAGE',
    UNIT_COUNT: 'UNIT_COUNT',
    DURATION: 'DURATION',
    ORGANIZATION: 'ORG',
    ORG_DICTIONARY: 'ORG',
    CONTEXTUAL_PERSON: 'PERSON',
    PERSON: 'PERSON',
    ACCOUNT_ID: 'ID',
    FINANCIAL_IDENTIFIER: 'ID',
    ID: 'ID',
    MONEY: 'FIN',
    FINANCIAL_VALUE: 'FIN',
    PROJECT_NAME: 'ORG',
    REGULATORY_IDENTIFIER: 'REGULATION'
  });

  const PRESERVE_TYPES = new Set([
    'DATE',
    'REGULATION',
    'STATUTORY_LIMIT',
    'PERCENTAGE',
    'UNIT_COUNT',
    'DURATION'
  ]);

  const ORG_DEFAULT = [
    'Acme Corporation',
    'Northstar Health',
    'Meridian Labs',
    'Bluebird Analytics'
  ];

  const ORG_EXTENDED = [
    'Project Juniper',
    'Atlas Initiative',
    'Cedar Ridge Clinic',
    'Orion Systems'
  ];

  const REGIONS = [
    'San Francisco', 'New York', 'London', 'Manchester', 'Toronto', 'California',
    'Ontario', 'Bavaria', 'Île-de-France', 'Berlin', 'Tokyo', 'Paris', 'Sydney',
    'Mumbai', 'Delhi', 'Bangalore', 'Barcelona', 'Amsterdam', 'Brussels', 'Vienna',
    'Prague', 'Warsaw', 'Madrid', 'Rome', 'Milan', 'Stockholm', 'Oslo', 'Copenhagen',
    'Helsinki', 'Dublin', 'Nairobi', 'Cairo', 'Jakarta', 'Seoul', 'Beijing',
    'Shanghai', 'Singapore', 'Hong Kong', 'Dubai', 'Riyadh', 'Mexico City',
    'São Paulo', 'Buenos Aires', 'Cape Town', 'Texas', 'New South Wales', 'Ontario'
  ];

  const RULES = [
    {
      type: 'EMAIL',
      source: '\\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}\\b',
      flags: 'gi',
      sensitivity: 'high',
      action: 'pseudonymize',
      confidence: 0.99,
      priority: 120
    },
    {
      type: 'US_SSN',
      source: '\\b(?!000|666|9\\d\\d)\\d{3}[- ]?(?!00)\\d{2}[- ]?(?!0000)\\d{4}\\b',
      flags: 'g',
      sensitivity: 'critical',
      action: 'redact',
      confidence: 0.98,
      priority: 115
    },
    {
      type: 'FINANCIAL_IDENTIFIER',
      source: '\\b(?:IBAN|SWIFT|BIC|routing(?:\\s+number)?|sort\\s+code|tax(?:\\s+identification)?\\s+number|VAT(?:\\s+number)?|passport(?:\\s+no\\.?)?|driver(?:\'s| vinyl)?\\s+license(?:\s+no\.?)?|national\\s+ID(?:\s+no\.?)?)\\s*[:#-]?\\s*[A-Z0-9][A-Z0-9-]{3,}\\b',
      flags: 'gi',
      sensitivity: 'high',
      action: 'pseudonymize',
      confidence: 0.93,
      priority: 110
    },
    {
      type: 'PHONE',
      source: '\\b(?:\\+?\\d{1,3}[ .-]?)?(?:\\(\\d{2,4}\\)|\\d{2,4})[ .-]?\\d{3,4}[ .-]?\\d{4}\\b',
      flags: 'g',
      sensitivity: 'high',
      action: 'pseudonymize',
      confidence: 0.86,
      priority: 100
    },
    {
      type: 'ACCOUNT_ID',
      source: '\\b(?:account|customer|employee|patient|case|policy|policyholder|member|client|invoice|order|ticket|device|contract|loan|mortgage|reference|ref|identifier|id)\\s*[:#-]?\\s*(?:(?:number|no\\.?|id|code)\\s*[:#-]?\\s*[A-Z0-9][A-Z0-9-]{3,}|[A-Z0-9-]*\\d[A-Z0-9-]{2,})\\b',
      flags: 'gi',
      sensitivity: 'high',
      action: 'pseudonymize',
      confidence: 0.9,
      priority: 105
    },
    {
      type: 'FINANCIAL_VALUE',
      source: '\\b(?:revenue|turnover|profit|loss|budget|valuation|salary|payroll|invoice|contract value|loan|balance)\\s*(?:was|is|of|:|=)?\\s*(?:(?:[$\\u20ac\\u00a3\\u20b9]\\s?)|(?:USD|EUR|GBP|INR)\\s?)?\\d[\\d,]*(?:\\.\\d+)?(?:\\s*(?:million|billion|thousand|k|m))?\\b',
      flags: 'gi',
      sensitivity: 'high',
      action: 'review',
      confidence: 0.87,
      priority: 93
    },
    {
      type: 'PROJECT_NAME',
      source: '\\b(?:[Pp]roject|[Ii]nitiative|[Pp]rogramme|[Pp]rogram)\\s+[A-Z][A-Za-z0-9-]*(?:\\s+[A-Z][A-Za-z0-9-]*){0,2}\\b',
      flags: 'g',
      sensitivity: 'high',
      action: 'pseudonymize',
      confidence: 0.84,
      priority: 94
    },
    {
      type: 'REGULATORY_IDENTIFIER',
      source: '\\b(?:ISO\\s?\\d{4,5}(?:-\\d+)?|SOC\\s?2(?:\\s+Type\\s?[I1]{1,2})?|PCI[- ]DSS(?:\\s?v?\\d(?:\\.\\d)*)?|NIST\\s?SP\\s?800[- ]\\d+|21\\s?CFR\\s?Part\\s?\\d+)\\b',
      flags: 'gi',
      sensitivity: 'low',
      action: 'preserve',
      confidence: 0.94,
      priority: 110
    },
    {
      type: 'ORGANIZATION',
      generic: true,
      source: '\\b(?:[A-Z][A-Za-z0-9&\'.-]*(?:\\s+[A-Z][A-Za-z0-9&\'.-]*){0,3}\\s+(?:Inc\\.?|LLC|L\\.L\\.C\\.?|Corp\\.?|Corporation|Ltd\\.?|Limited|PLC|GmbH|AG|SA|SAS|NV|Group|Holdings|Labs?|Technologies?|Systems?|Solutions?|Health|Bank|University|College|Institute)\\b)',
      flags: 'gi',
      sensitivity: 'high',
      action: 'pseudonymize',
      confidence: 0.8,
      priority: 95
    },
    {
      type: 'CONTEXTUAL_PERSON',
      source: '\\b(?:Employee|Customer|Patient|Supplier|Manager|Contractor|Client|User|Applicant|Candidate|Partner|Vendor)\\s+(?:named|called)\\s+([A-Z][A-Za-z\'’-]*(?:\\s+[A-Z][A-Za-z\'’-]*){0,2})\\b',
      flags: 'gi',
      sensitivity: 'high',
      action: 'pseudonymize',
      confidence: 0.76,
      priority: 90
    },
    {
      type: 'CONTEXTUAL_PERSON',
      source: '\\b(?:Employee|Customer|Patient|Supplier|Manager|Contractor|Client|User|Applicant|Candidate|Partner|Vendor)\\s+(?!named|called)([A-Z][A-Za-z\'’-]*(?:\\s+[A-Z][A-Za-z\'’-]*){0,2})\\b(?![\\s]*(?:ID|NO\\.?|NUMBER|CARD|CODE)\\b)',
      flags: 'gi',
      sensitivity: 'high',
      action: 'pseudonymize',
      confidence: 0.76,
      priority: 89
    },
    {
      type: 'PERSON',
      source: '\\b(?:Mr|Ms|Mrs|Dr|Prof)\\.?\\s+([A-Z][A-Za-z\'’-]*(?:\\s+[A-Z][A-Za-z\'’-]*){0,2})\\b',
      flags: 'gi',
      sensitivity: 'high',
      action: 'pseudonymize',
      confidence: 0.72,
      priority: 85
    },
    {
      type: 'UK_POSTCODE',
      source: '\\b[A-Z]{1,2}\\d[A-Z\\d]?\\s*\\d[A-Z]{2}\\b',
      flags: 'gi',
      sensitivity: 'medium',
      action: 'generalize',
      confidence: 0.84,
      priority: 88
    },
    {
      type: 'US_ZIP',
      source: '\\b\\d{5}(?:-\\d{4})?\\b',
      flags: 'g',
      sensitivity: 'medium',
      action: 'generalize',
      confidence: 0.74,
      priority: 87
    },
    {
      type: 'REGION',
      source: '\\b(?:' + REGIONS.join('|') + ')\\b',
      flags: 'gi',
      sensitivity: 'medium',
      action: 'generalize',
      confidence: 0.84,
      priority: 80
    },
    {
      type: 'STATUTORY_LIMIT',
      source: '\\b(?:statutory|legal|regulatory)\\s+(?:limit|cap|threshold|maximum|minimum|ceiling|allowance)\\b(?:\\s+(?:of|is|was|set\\s+at|equals|:))?\\s*(?:(?:[€£₹$]\\s?\\d[\\d,]*(?:\\.\\d{1,2})?|\\d[\\d,]*(?:\\.\\d{1,2})?\\s*(?:%|percent|days?|months?|years?|hours?|weeks?|units?|customers?|employees?))?)',
      flags: 'gi',
      sensitivity: 'medium',
      action: 'preserve',
      confidence: 0.93,
      priority: 75
    },
    {
      type: 'PERCENTAGE',
      source: '\\b\\d{1,4}(?:[.,]\\d+)?\\s*(?:%|percent|percentage)(?!\\w)',
      flags: 'gi',
      sensitivity: 'low',
      action: 'preserve',
      confidence: 0.97,
      priority: 70
    },
    {
      type: 'DATE',
      source: '\\b(?:\\d{4}-\\d{2}-\\d{2}|\\d{4}/\\d{1,2}/\\d{1,2}|\\d{1,2}/\\d{1,2}/\\d{4}|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\\s+\\d{1,2},?\\s+\\d{4}|\\d{1,2}\\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\\s+\\d{4})\\b',
      flags: 'gi',
      sensitivity: 'low',
      action: 'preserve',
      confidence: 0.95,
      priority: 65
    },
    {
      type: 'UNIT_COUNT',
      source: '\\b\\d[\\d,]*(?:\\.\\d+)?\\s*(?:customers?|users?|employees?|staff|members?|units?|items?|records?|rows?|tickets?|accounts?|licenses?|permits?|seats?|devices?|headcount|patients?|claims?|policies?|orders?|invoices?)\\b',
      flags: 'gi',
      sensitivity: 'low',
      action: 'preserve',
      confidence: 0.9,
      priority: 60
    },
    {
      type: 'DURATION',
      source: '\\b\\d{1,4}\\s*(?:days?|hours?|minutes?|weeks?|months?|years?)\\b',
      flags: 'gi',
      sensitivity: 'low',
      action: 'preserve',
      confidence: 0.9,
      priority: 55
    },
    {
      type: 'REGULATION',
      source: '\\b(?:GDPR|HIPAA|CCPA|CPRA|SOX|PCI\\s+DSS|DMCA|DSGVO|RGPD|21\\s*CFR\\s+Part\\s*11|Article\\s+\\d{1,3}\\s+of\\s+the\\s+GDPR)\\b',
      flags: 'gi',
      sensitivity: 'low',
      action: 'preserve',
      confidence: 0.96,
      priority: 50
    }
  ];

  const GENERIC_ORG_FORBIDDEN = /\b(?:at|with|and|or|to|for|in|from|by|on|as|is|are|was|were|also|works|working|employs|employed|owns|led|manages|reported|said|according)\b/i;

  const LEGACY_TOKENS = {
    EMAIL: '[email pseudonym]',
    PHONE: '+1-555-0100',
    US_SSN: '[identifier removed]',
    ORGANIZATION: 'Organization A',
    ORG_DICTIONARY: 'Organization A',
    CONTEXTUAL_PERSON: 'Person A',
    PERSON: 'Person A',
    ACCOUNT_ID: 'Record A',
    FINANCIAL_IDENTIFIER: 'Record A',
    MONEY: '[financial value removed]'
  };

  const LEGACY_GENERALIZE_TOKENS = {
    EMAIL: '[email removed]',
    PHONE: '[contact removed]',
    US_SSN: '[identifier removed]',
    ORGANIZATION: '[organization A]',
    ORG_DICTIONARY: '[organization A]',
    CONTEXTUAL_PERSON: '[person A]',
    PERSON: '[person A]',
    ACCOUNT_ID: '[record generalized]',
    FINANCIAL_IDENTIFIER: '[record generalized]',
    MONEY: '[financial value removed]'
  };

  function escapeRegExp(value) {
    return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function overlaps(aStart, aEnd, bStart, bEnd) {
    return aStart < bEnd && bStart < aEnd;
  }

  function spansOverlap(a, b) {
    return overlaps(a.start, a.end, b.start, b.end);
  }

  function isWordBoundary(text, start, end) {
    const before = start > 0 ? text[start - 1] : '';
    const after = end < text.length ? text[end] : '';
    const word = /[A-Za-z0-9_]/;
    return !word.test(before) && !word.test(after);
  }

  function dictionaryMatches(text, terms, type, sensitivity, action, confidence, priority, family) {
    const escaped = (terms || []).filter(Boolean)
      .sort((a, b) => b.length - a.length)
      .map(escapeRegExp);
    if (!escaped.length) return [];
    const expression = new RegExp(`\\b(?:${escaped.join('|')})\\b`, 'gi');
    return [...text.matchAll(expression)].map(match => ({
      type,
      name: type,
      label: match[0],
      start: match.index,
      end: match.index + match[0].length,
      confidence,
      sensitivity,
      action,
      recommendation: action,
      priority,
      family: family || FAMILIES[type] || 'ENTITY'
    }));
  }

  function extractPersonLabel(raw) {
    const named = raw.match(/(?:named|called)\s+([A-Z][A-Za-z'’-]*(?:\s+[A-Z][A-Za-z'’-]*){0,2})/);
    if (named) return named[1];
    const titled = raw.match(/\b(?:Mr|Ms|Mrs|Dr|Prof)\.?\s+([A-Z][A-Za-z'’-]*(?:\s+[A-Z][A-Za-z'’-]*){0,2})/);
    if (titled) return titled[1];
    const role = raw.match(/\b(?:Employee|Customer|Patient|Supplier|Manager|Contractor|Client|User|Applicant|Candidate|Partner|Vendor)\s+([A-Z][A-Za-z'’-]*(?:\s+[A-Z][A-Za-z'’-]*){0,2})/i);
    return role ? role[1] : null;
  }

  function detectEntities(text, options = {}) {
    if (typeof text !== 'string') throw new TypeError('Prompt must be text');
    const dictionary = options.dictionary || 'default';
    const customTerms = options.customTerms || [];
    const found = [];

    for (const rule of RULES) {
      const expression = new RegExp(rule.source, rule.flags);
      for (const match of text.matchAll(expression)) {
        if (!match[0]) continue;
        if (rule.generic && GENERIC_ORG_FORBIDDEN.test(match[0])) continue;
        let start = match.index;
        let label = match[0];
        let end = start + label.length;
        if (rule.type === 'CONTEXTUAL_PERSON' || rule.type === 'PERSON') {
          const name = extractPersonLabel(match[0]);
          if (!name) continue;
          start = match.index + match[0].indexOf(name);
          label = name;
          end = start + name.length;
        }

        if (!isWordBoundary(text, start, end)) continue;
        found.push({
          type: rule.type,
          name: rule.type,
          label,
          start,
          end,
          confidence: rule.confidence,
          sensitivity: rule.sensitivity,
          action: rule.action,
          recommendation: rule.action,
          priority: rule.priority,
          family: FAMILIES[rule.type] || 'ENTITY'
        });
      }
    }

    const orgTerms = ORG_DEFAULT.slice();
    if (dictionary === 'extended') orgTerms.push(...ORG_EXTENDED);
    found.push(...dictionaryMatches(
      text,
      orgTerms,
      'ORGANIZATION',
      'high',
      'pseudonymize',
      0.96,
      98,
      'ORG'
    ));

    if (customTerms.length) {
      found.push(...dictionaryMatches(
        text,
        customTerms,
        'ORG_DICTIONARY',
        'high',
        'pseudonymize',
        0.96,
        97,
        'ORG'
      ));
    }

    const sorted = found.sort((a, b) =>
      b.priority - a.priority ||
      a.start - b.start ||
      (b.end - b.start) - (a.end - a.start)
    );

    const accepted = [];
    for (const entity of sorted) {
      if (accepted.some(existing => spansOverlap(entity, existing))) continue;
      accepted.push(entity);
    }

    return accepted
      .sort((a, b) => a.start - b.start)
      .map((entity, index) => ({
        ...entity,
        id: `entity-${index + 1}`,
        recommendation: entity.action
      }));
  }

  function validateDetectedEntities(text, detectedEntities) {
    if (!Array.isArray(detectedEntities)) throw new TypeError('Detected entities must be an array.');
    return detectedEntities.map((entity, index) => {
      if (!entity || typeof entity !== 'object') throw new TypeError(`Detected entity ${index + 1} is invalid.`);
      if (typeof entity.type !== 'string' || !FAMILIES[entity.type]) {
        throw new TypeError(`Detected entity ${index + 1} has an unsupported type.`);
      }
      if (typeof entity.label !== 'string' || !Number.isInteger(entity.start) || !Number.isInteger(entity.end)) {
        throw new TypeError(`Detected entity ${index + 1} has invalid label or offsets.`);
      }
      if (entity.start < 0 || entity.end <= entity.start || entity.end > text.length) {
        throw new RangeError(`Detected entity ${index + 1} has invalid source offsets.`);
      }
      const sourceLabel = text.slice(entity.start, entity.end);
      if (sourceLabel !== entity.label) {
        throw new RangeError(`Detected entity ${index + 1} label does not match its source offsets.`);
      }
      return {
        ...entity,
        name: entity.name || entity.type,
        family: entity.family || FAMILIES[entity.type] || 'ENTITY',
        confidence: Number.isFinite(entity.confidence) ? entity.confidence : 0,
        sensitivity: entity.sensitivity || 'medium',
        action: entity.action || 'pseudonymize',
        recommendation: entity.recommendation || entity.action || 'pseudonymize',
        priority: Number.isFinite(entity.priority) ? entity.priority : 50
      };
    });
  }

  const CURRENCY_SYMBOLS = { '$': 'USD', '\u20ac': 'EUR', '\u00a3': 'GBP', '\u20b9': 'INR', '\u00a5': 'JPY' };
  const CURRENCY_CODES = ['USD', 'EUR', 'GBP', 'INR', 'JPY', 'CAD', 'AUD', 'CHF', 'SEK', 'NOK', 'NZD', 'SGD', 'HKD', 'CNY', 'ZAR'];
  const CURRENCY_SYMBOL_PATTERN = '[$\\u20ac\\u00a3\\u20b9\\u00a5]';
  const CURRENCY_TOKEN = `(?:${CURRENCY_SYMBOL_PATTERN}|${CURRENCY_CODES.join('|')})`;
  const MONEY_NUMBER = '\\d[\\d,]*(?:\\.\\d{1,2})?';
  const MONEY_SUFFIX = '(?:\\s*(?:trillion|billion|million|thousand|bn|mn)(?![A-Za-z])|\\s*[mk](?![A-Za-z]))?';
  const MONEY_SOURCE = `(?:${CURRENCY_TOKEN}\\s?${MONEY_NUMBER}${MONEY_SUFFIX}|${MONEY_NUMBER}\\s?${MONEY_SUFFIX}\\s?${CURRENCY_TOKEN})`;
  const MONEY_RE = new RegExp(MONEY_SOURCE, 'gi');

  const SUFFIX_MULTIPLIERS = {
    trillion: 1e9,
    billion: 1e9,
    million: 1e6,
    thousand: 1e3,
    bn: 1e9,
    m: 1e6,
    mn: 1e6,
    k: 1e3
  };

  function parseMoney(source, start, end) {
    const currencyMatch = source.match(new RegExp(`^(${CURRENCY_TOKEN})`, 'i')) ||
      source.match(new RegExp(`(${CURRENCY_TOKEN})$`, 'i'));
    const rawCurrency = currencyMatch ? currencyMatch[1] : '';
    const currency = /^[A-Za-z]{3}$/.test(rawCurrency) ? rawCurrency.toUpperCase() : rawCurrency;
    const prefixMatch = source.match(new RegExp(`^(${CURRENCY_TOKEN})\\s?`, 'i'));
    const suffixMatch = source.match(new RegExp(`\\s?(${CURRENCY_TOKEN})$`, 'i'));
    const prefix = prefixMatch && prefixMatch[1] ? prefixMatch[1] : '';
    const suffixCode = suffixMatch && suffixMatch[1] ? suffixMatch[1] : '';
    const suffixWord = (source.match(/\s*(trillion|billion|million|thousand|bn|mn|m|k)(?![A-Za-z])$/i) || [null, ''])[1].toLowerCase();
    const numeric = source.replace(/[^\d.]/g, '');
    const amount = Number(numeric);
    const multiplier = SUFFIX_MULTIPLIERS[suffixWord] || 1;
    return {
      source,
      start,
      end,
      currency,
      prefix,
      suffixCode,
      suffixWord,
      amount: Number.isFinite(amount) ? amount * multiplier : 0,
      raw: source
    };
  }

  function formatAmount(amount, options = {}) {
    if (!Number.isFinite(amount)) return '0';
    const maximumFractionDigits = Number.isFinite(options.maxFractionDigits)
      ? options.maxFractionDigits
      : 2;
    return new Intl.NumberFormat('en-US', {
      minimumFractionDigits: 0,
      maximumFractionDigits
    }).format(amount);
  }

  function isSymbol(currency) {
    return Object.prototype.hasOwnProperty.call(CURRENCY_SYMBOLS, currency);
  }

  function normalizeMoney(match, options = {}) {
    const style = options.currencyStyle || 'preserve';
    const amountText = formatAmount(match.amount, options);
    const code = match.currency ? (isSymbol(match.currency) ? CURRENCY_SYMBOLS[match.currency] : match.currency.toUpperCase()) : '';
    if (style === 'code') {
      if (match.prefix) return `${code} ${amountText}`;
      if (match.suffixCode) return `${amountText} ${code}`;
      return amountText;
    }
    if (match.prefix) {
      const separator = /^[A-Za-z]{3}$/.test(match.prefix) ? ' ' : '';
      return `${match.prefix}${separator}${amountText}`;
    }
    if (match.suffixCode) return `${amountText} ${match.suffixCode}`;
    return amountText;
  }

  function formatScaled(match, amount, options = {}) {
    const style = options.currencyStyle || 'preserve';
    const amountText = formatAmount(amount, options);
    const code = match.currency ? (isSymbol(match.currency) ? CURRENCY_SYMBOLS[match.currency] : match.currency.toUpperCase()) : '';
    if (style === 'code') {
      if (match.prefix) return `${code} ${amountText}`;
      if (match.suffixCode) return `${amountText} ${code}`;
      return amountText;
    }
    if (match.prefix) {
      const separator = /^[A-Za-z]{3}$/.test(match.prefix) ? ' ' : '';
      return `${match.prefix}${separator}${amountText}`;
    }
    if (match.suffixCode) return `${amountText} ${match.suffixCode}`;
    return amountText;
  }

  function statutoryContext(text, start, end) {
    const before = text.slice(Math.max(0, start - 140), start).toLowerCase();
    return /\b(?:statutory|legal|regulatory)\b[^.;]{0,100}?\b(?:limit|cap|threshold|maximum|minimum|ceiling|allowance)\b\s*(?:of|is|was|set\s+at|equals|:)?\s*$/.test(before);
  }

  function findMoneySpans(text, options = {}) {
    const excluded = options.excludeSpans || [];
    const money = [];
    for (const match of text.matchAll(MONEY_RE)) {
      const start = match.index;
      const end = start + match[0].length;
      if (excluded.some(span => spansOverlap({ start, end }, span))) continue;
      if (!isWordBoundary(text, start, end)) continue;
      if (/^\s*%/.test(text.slice(end, end + 4))) continue;
      if (/(?:%)\s*$/.test(text.slice(Math.max(0, start - 4), start))) continue;
      if (statutoryContext(text, start, end)) continue;
      money.push(parseMoney(match[0], start, end));
    }
    return money;
  }

  function normalizeCurrency(text, options = {}) {
    const normalizedOptions = { ...options, currencyStyle: options.currencyStyle || 'code' };
    const money = findMoneySpans(text, { excludeSpans: options.excludeSpans || [] });
    let output = text;
    const currencies = [];
    for (const match of money.slice().sort((a, b) => b.start - a.start)) {
      const normalized = normalizeMoney(match, normalizedOptions);
      output = output.slice(0, match.start) + normalized + output.slice(match.end);
      currencies.push({
        original: match.source,
        normalized,
        currency: match.currency,
        amount: match.amount,
        start: match.start,
        end: match.end
      });
    }
    return { text: output, currencies };
  }

  function createTokenFactory(options = {}) {
    const scoped = Boolean(options.requestId) && !options.tokenForEntity && !options.tokenForMoney;
    const scope = options.requestId ? String(options.requestId).replaceAll('-', '').toUpperCase() : null;
    const style = scoped ? 'request' : (options.tokenStyle || (options.tokenForEntity ? 'request' : 'canonical'));
    const counters = new Map();
    const entries = new Map();
    let requestCounter = 0;

    const keyFor = (type, label) => `${type}\u0000${String(label).trim().toLowerCase()}`;

    function register(type, label, token) {
      const key = keyFor(type, label);
      if (!entries.has(key)) entries.set(key, { token, type, label: String(label) });
      return entries.get(key).token;
    }

    function canonicalToken(type, label) {
      const key = keyFor(type, label);
      if (entries.has(key)) return entries.get(key).token;
      const next = (counters.get(type) || 0) + 1;
      counters.set(type, next);
      const token = `[${type}_${String(next).padStart(2, '0')}]`;
      return register(type, label, token);
    }

    function requestToken(type, label) {
      const key = keyFor(type, label);
      if (entries.has(key)) return entries.get(key).token;
      requestCounter += 1;
      const token = `[${type}_${scope}_${String(requestCounter).padStart(3, '0')}]`;
      return register(type, label, token);
    }

    function legacyToken(entity, regionToken) {
      if (entity.type === 'REGION' || entity.type === 'UK_POSTCODE' || entity.type === 'US_ZIP') {
        return regionToken || '[region generalized]';
      }
      if (options.strategy === 'generalize') {
        return LEGACY_GENERALIZE_TOKENS[entity.type] || '[sensitive value removed]';
      }
      return LEGACY_TOKENS[entity.type] || '[sensitive value removed]';
    }

    function tokenFor(entity) {
      const type = entity.tokenType || entity.family || 'ENTITY';
      if (options.tokenForEntity) {
        const key = keyFor(type, entity.label);
        if (entries.has(key)) return entries.get(key).token;
        let token = null;
        try {
          token = options.tokenForEntity({ ...entity, type, family: type, label: entity.label });
        } catch {
          token = null;
        }
        if (typeof token !== 'string' || !token) token = canonicalToken(type, entity.label);
        return register(type, entity.label, token);
      }
      if (scoped) return requestToken(type, entity.label);
      if (style === 'legacy') {
        return register(type, entity.label, legacyToken(entity, options.regionToken));
      }
      return canonicalToken(type, entity.label);
    }

    function tokenForMoney(money) {
      const type = 'FIN';
      if (options.tokenForMoney) {
        const key = keyFor(type, money.source);
        if (entries.has(key)) return entries.get(key).token;
        let token = null;
        try {
          token = options.tokenForMoney(money.source);
        } catch {
          token = null;
        }
        if (typeof token !== 'string' || !token) token = canonicalToken(type, money.source);
        return register(type, money.source, token);
      }
      if (options.tokenForEntity) {
        const key = keyFor(type, money.source);
        if (entries.has(key)) return entries.get(key).token;
        let token = null;
        try {
          token = options.tokenForEntity({
            type: 'MONEY',
            name: 'MONEY',
            label: money.source,
            start: money.start,
            end: money.end,
            confidence: 0.99,
            sensitivity: 'high',
            action: 'tokenize',
            recommendation: 'tokenize',
            priority: 90,
            family: 'FIN',
            tokenType: 'FIN',
            money: true
          });
        } catch {
          token = null;
        }
        if (typeof token !== 'string' || !token) token = canonicalToken(type, money.source);
        return register(type, money.source, token);
      }
      if (scoped) return requestToken(type, money.source);
      if (style === 'legacy') return register(type, money.source, '[financial value removed]');
      return canonicalToken(type, money.source);
    }

    return {
      tokenFor,
      tokenForMoney,
      records: () => [...entries.values()].map(entry => ({ ...entry })),
      manifest: () => [...entries.values()].map(({ token, type }) => ({ token, type }))
    };
  }

  function processMoney(text, options = {}, tokenFactory) {
    const money = findMoneySpans(text, { excludeSpans: options.excludeSpans || [] });
    const factory = tokenFactory || createTokenFactory(options);
    const scalar = options.scalar == null ? scalarFor(text) : options.scalar;
    const preserve = options.moneyMode === 'preserve' || (options.scaleMoney === false && options.moneyMode !== 'token');
    const tokenize = !preserve && (Boolean(options.tokenForMoney) || options.moneyMode === 'token' || (Boolean(options.requestId) && !options.tokenForMoney));
    const entries = [];
    let output = text;
    let usedScalar = null;

    for (const match of money.slice().sort((a, b) => a.start - b.start)) {
      const normalized = normalizeMoney(match, options);
      let replacement = normalized;
      let scaledAmount = null;
      let token = null;

      if (tokenize) {
        token = factory.tokenForMoney(match);
        replacement = token;
      } else if (!preserve) {
        scaledAmount = match.amount * scalar;
        replacement = formatScaled(match, scaledAmount, options);
        usedScalar = scalar;
      }

      entries.push({
        ...match,
        normalized,
        scaledAmount,
        token,
        replacement,
        action: tokenize ? 'tokenize' : scaledAmount == null ? 'preserve' : 'scale'
      });
    }

    for (const entry of entries.slice().sort((a, b) => b.start - a.start)) {
      output = output.slice(0, entry.start) + entry.replacement + output.slice(entry.end);
    }

    return {
      text: output,
      money: entries,
      count: entries.length,
      scalar: usedScalar,
      tokenizedMoney: tokenize && entries.length > 0
    };
  }

  function preserveReason(type) {
    switch (type) {
      case 'DATE': return 'Date values are preserved by type-aware policy.';
      case 'PERCENTAGE': return 'Percentages are preserved and excluded from monetary scaling.';
      case 'STATUTORY_LIMIT': return 'Statutory/legal limits are preserved and excluded from monetary scaling.';
      case 'REGULATION': return 'Regulatory references are preserved.';
      case 'UNIT_COUNT': return 'Unit counts are preserved rather than treated as money.';
      case 'DURATION': return 'Durations are preserved rather than treated as money.';
      default: return 'Preserved by type-aware policy.';
    }
  }

  function inferRelation(text, before, between, a, b) {
    const combined = `${before} ${between}`.toLowerCase();
    const personTypes = new Set(['PERSON', 'CONTEXTUAL_PERSON']);
    const orgTypes = new Set(['ORGANIZATION', 'ORG_DICTIONARY']);
    const idTypes = new Set(['ID', 'ACCOUNT_ID', 'FINANCIAL_IDENTIFIER']);
    const finTypes = new Set(['FIN', 'MONEY']);

    const aPerson = personTypes.has(a.family) || personTypes.has(a.type);
    const bPerson = personTypes.has(b.family) || personTypes.has(b.type);
    const aOrg = orgTypes.has(a.family) || orgTypes.has(a.type);
    const bOrg = orgTypes.has(b.family) || orgTypes.has(b.type);
    const aId = idTypes.has(a.family) || idTypes.has(a.type);
    const bId = idTypes.has(b.family) || idTypes.has(b.type);
    const aFin = finTypes.has(a.family) || finTypes.has(a.type);
    const bFin = finTypes.has(b.family) || finTypes.has(b.type);
    const aRegion = (a.family === 'REGION' || a.type === 'REGION') && !a.financial;
    const bRegion = (b.family === 'REGION' || b.type === 'REGION') && !b.financial;

    if ((aPerson || bPerson) && (aOrg || bOrg)) {
      if (/\b(?:works?|employed|working)\s+(?:at|for)\b/.test(combined) || /\bat\b/.test(combined)) return 'works_for';
      if (/\bworks?\s+with\b/.test(combined)) return 'works_with';
      if (/\b(?:customer|customer_of|client)\s+of\b/.test(combined)) return 'is_customer_of';
      if (/\bsupplier\b/.test(combined)) return 'is_supplier_to';
      if (/\bmember\s+of\b/.test(combined)) return 'member_of';
      return 'co_mentioned_with';
    }
    const identifierCue = /\b(?:account|identifier|belongs|registered|associated|linked|for|of)\b/i.test(`${before} ${between}`);
    if ((aPerson || bPerson) && (aId || bId)) {
      return identifierCue ? 'has_identifier' : null;
    }
    if ((aOrg || bOrg) && (aId || bId)) {
      return identifierCue ? 'has_identifier' : null;
    }
    if ((aPerson || bPerson || aOrg || bOrg) && (aFin || bFin)) {
      if (/\b(?:revenue|profit|income|cost|expense|invoice|payment|budget|forecast|valuation|deal|investment|amount|fee|salary|pay|owes|owing|debt|balance|receivable)\b/.test(combined)) {
        return 'amount_for';
      }
      return 'co_mentioned_with';
    }
    if ((aPerson || bPerson || aOrg || bOrg) && (aRegion || bRegion)) {
      if (/\b(?:in|located|headquartered|based)\b/.test(combined)) return 'located_in';
      return 'co_mentioned_with';
    }
    if (aFin && bFin) return 'coupled_amounts';
    return null;
  }

  function buildRelationships(text, entities, tokenLookup) {
    const clauses = [];
    const clauseRegex = /[^.;!?\n]+/g;
    for (const match of text.matchAll(clauseRegex)) {
      clauses.push({ start: match.index, end: match.index + match[0].length, text: match[0] });
    }

    const relationships = [];
    const seen = new Set();

    for (const clause of clauses) {
      const clauseEntities = entities.filter(entity =>
        entity.start >= clause.start && entity.end <= clause.end
      );
      for (let i = 0; i < clauseEntities.length; i++) {
        for (let j = i + 1; j < clauseEntities.length; j++) {
          const a = clauseEntities[i];
          const b = clauseEntities[j];
          const between = text.slice(a.end, b.start);
          const before = text.slice(clause.start, a.start);
          const relation = inferRelation(text, before, between, a, b);
          if (!relation) continue;
          const tokenA = tokenLookup.get(a) || null;
          const tokenB = tokenLookup.get(b) || null;
          if (!tokenA || !tokenB) continue;
          const key = `${tokenA}\u0000${tokenB}\u0000${relation}`;
          if (seen.has(key)) continue;
          seen.add(key);
          relationships.push({
            source: tokenA,
            target: tokenB,
            sourceType: a.type,
            targetType: b.type,
            relation,
            evidence: text.slice(Math.max(clause.start, a.start - 40), Math.min(text.length, b.end + 40))
          });
        }
      }
    }

    return relationships;
  }

  function transformInternal(text, options = {}) {
    if (typeof text !== 'string') throw new TypeError('Prompt must be text');
    const opts = { ...options };
    const legacy = Boolean(opts.legacy);
    const entities = opts.detectedEntities !== undefined
      ? validateDetectedEntities(text, opts.detectedEntities)
      : detectEntities(text, opts);
    const preserved = entities.filter(entity => entity.action === 'preserve');
    const replaceable = entities.filter(entity => entity.action !== 'preserve');
const scalar = opts.scalar == null ? scalarFor(text) : opts.scalar;
    let moneyMode = opts.moneyMode;
    if (!moneyMode) {
      if (opts.scaleMoney === false) moneyMode = 'preserve';
      else if (opts.tokenForMoney || opts.tokenForEntity) moneyMode = 'token';
      else if (opts.scaleMoney === true) moneyMode = 'scale';
      else if (!opts.legacy) moneyMode = 'token';
      else moneyMode = null;
    }
    const effectiveOptions = moneyMode ? { ...opts, moneyMode } : opts;
    const tokenFactory = createTokenFactory({
      ...effectiveOptions,
      tokenStyle: legacy ? 'legacy' : (effectiveOptions.tokenStyle || 'canonical'),
      regionToken: opts.generalizeRegions === false ? '[region token]' : '[region generalized]'
    });

    const moneyResult = processMoney(text, {
      ...effectiveOptions,
      excludeSpans: preserved.map(entity => ({ start: entity.start, end: entity.end })),
      scalar,
      tokenFactory
    }, tokenFactory);

    const replacements = [];
    const tokenLookup = new Map();
    const moneyEntities = moneyResult.money.map(money => {
      const entity = {
        type: 'MONEY',
        name: 'MONEY',
        label: money.source,
        start: money.start,
        end: money.end,
        confidence: 0.99,
        sensitivity: 'high',
        action: money.action,
        recommendation: money.action,
        priority: 90,
        family: 'FIN',
        money: true
      };
      if (money.token) {
        entity.token = money.token;
        tokenLookup.set(entity, money.token);
      }
      return entity;
    });

    for (const entity of replaceable) {
      if (moneyResult.money.some(money => spansOverlap(entity, money))) continue;
      const token = tokenFactory.tokenFor(entity);
      tokenLookup.set(entity, token);
      replacements.push({
        start: entity.start,
        end: entity.end,
        text: token,
        priority: entity.priority || 0,
        kind: 'entity',
        entity
      });
    }

    for (const money of moneyResult.money) {
      replacements.push({
        start: money.start,
        end: money.end,
        text: money.replacement,
        priority: 90,
        kind: 'money',
        money
      });
    }

    replacements.sort((a, b) => a.start - b.start || b.priority - a.priority);
    let output = '';
    let cursor = 0;
    for (const replacement of replacements) {
      if (replacement.start < cursor) continue;
      output += text.slice(cursor, replacement.start) + replacement.text;
      cursor = replacement.end;
    }
    output += text.slice(cursor);

    const allEntities = [
      ...entities,
      ...moneyEntities
    ];

    const mappings = tokenFactory.records();
    const relationships = buildRelationships(text, allEntities, tokenLookup);

    const semanticFlags = [];
    if (moneyResult.tokenizedMoney) {
      semanticFlags.push('Eligible monetary values are opaque request-scoped tokens; originals remain in the local vault.');
    } else if (moneyResult.count > 0) {
      semanticFlags.push('Estimated monetary amounts are scaled uniformly; downstream conclusions may change.');
    }

    return {
      text: output,
      entities: allEntities,
      findings: allEntities.map(({ id, type, label, start, end, confidence, sensitivity, action, recommendation }) => ({
        id, type, label, start, end, confidence, sensitivity, action, recommendation
      })),
      preserved: preserved.map(entity => ({ ...entity, reason: preserveReason(entity.type) })),
      transformations: replaceable.length + moneyResult.money.filter(money => money.action !== 'preserve').length,
      moneyCount: moneyResult.count,
      scalar: moneyResult.scalar,
      tokenizedMoney: moneyResult.tokenizedMoney,
      money: moneyResult.money,
      currencyNormalization: moneyResult.money.map(money => ({
        original: money.source,
        normalized: money.normalized,
        currency: money.currency,
        amount: money.amount
      })),
      relationships,
      mappings,
      tokenManifest: tokenFactory.manifest(),
      semanticFlags,
      policyNotes: [
        'Dates, percentages, statutory limits, regulations, unit counts, and durations are preserved by type-aware rules.',
        'Currency normalization and monetary fictionalization are separate operations.'
      ],
      typeRules: [
        { type: 'ORGANIZATION', action: 'tokenize', tokenFamily: 'ORG', note: 'Consistent organization tokens preserve repeated references.' },
        { type: 'PERSON', action: 'tokenize', tokenFamily: 'PERSON', note: 'Contextual and titled names use stable person tokens.' },
        { type: 'ACCOUNT_ID', action: 'tokenize', tokenFamily: 'ID', note: 'Account and government-style identifiers become ID tokens.' },
        { type: 'MONEY', action: 'scale-or-tokenize', tokenFamily: 'FIN', note: 'Amounts can be scaled to preserve arithmetic or tokenized when requested.' },
        { type: 'DATE', action: 'preserve', tokenFamily: null, note: 'Dates remain intact for utility.' },
        { type: 'PERCENTAGE', action: 'preserve', tokenFamily: null, note: 'Percentages remain intact and are never scaled as money.' },
        { type: 'STATUTORY_LIMIT', action: 'preserve', tokenFamily: null, note: 'Statutory limits are preserved and excluded from scaling.' },
        { type: 'REGULATION', action: 'preserve', tokenFamily: null, note: 'Regulation references remain intact.' },
        { type: 'UNIT_COUNT', action: 'preserve', tokenFamily: null, note: 'Counts with units are not treated as monetary amounts.' },
        { type: 'DURATION', action: 'preserve', tokenFamily: null, note: 'Durations remain intact.' }
      ],
      engine: 'context-aware-transformation-engine',
      version: ENGINE_VERSION
    };
  }

  function transform(text, options = {}) {
    return transformInternal(text, { ...options, legacy: false });
  }

  function transformLegacy(text, options = {}) {
    return transformInternal(text, { ...options, legacy: true });
  }

  function scalarFor(text) {
    let hash = 2166136261;
    for (let i = 0; i < text.length; i++) {
      hash ^= text.charCodeAt(i);
      hash = Math.imul(hash, 16777619);
    }
    hash >>>= 0;
    let factor = 0.62 + (hash % 7600) / 10000;
    if (factor > 0.96 && factor < 1.04) factor += 0.14;
    return Number(factor.toFixed(4));
  }

  function scaleMoney(text, factor, tokenForMoney = null) {
    const tokenFactory = createTokenFactory({ tokenForMoney, tokenStyle: 'legacy' });
    const result = processMoney(text, {
      scalar: factor,
      tokenForMoney,
      excludeSpans: detectEntities(text).filter(entity => entity.action === 'preserve')
        .map(entity => ({ start: entity.start, end: entity.end }))
    }, tokenFactory);
    return { text: result.text, slots: result.money.map(money => [money.source, money.replacement]) };
  }

  function privacyUtilityValidate(original, candidate, options = {}) {
    if (options.forceFail) {
      return {
        passed: false,
        privacyPassed: false,
        utilityPassed: false,
        reason: 'Synthetic policy stress case: injected validator rejection.'
      };
    }
    const remaining = detectEntities(candidate, options).filter(entity =>
      ['critical', 'high'].includes(entity.sensitivity) && entity.action !== 'preserve'
    );
    const originalWords = (original.match(/[\p{L}\p{N}]+/gu) || []).length;
    const keptWords = (candidate.match(/[\p{L}\p{N}]+/gu) || []).length;
    const utility = originalWords ? Math.min(1, keptWords / originalWords) : 1;
    const privacyPassed = remaining.length === 0;
    const utilityPassed = utility >= 0.35;
    return {
      passed: privacyPassed && utilityPassed,
      privacyPassed,
      utilityPassed,
      utility: Number(utility.toFixed(2)),
      remaining: remaining.map(entity => entity.type),
      reason: privacyPassed && utilityPassed ? 'Local heuristic checks passed' : 'Privacy or utility threshold not met'
    };
  }

  function generateCandidates(text, options = {}) {
    const attempts = [];
    const strategies = options.strategies || ['balanced', 'generalize', 'balanced'];
    const moneyMode = options.moneyMode ||
      (options.scaleMoney === false ? 'preserve' : (!options.tokenForMoney && !options.tokenForEntity ? 'token' : null));
    const candidateOptions = moneyMode ? { ...options, moneyMode } : options;
    for (let index = 0; index < 3; index++) {
      const candidate = transform(text, {
        ...candidateOptions,
        strategy: strategies[index] || 'balanced',
        tokenStyle: options.tokenStyle || 'canonical'
      });
      const validation = privacyUtilityValidate(text, candidate.text, options);
      attempts.push({
        attempt: index + 1,
        strategy: strategies[index] || 'balanced',
        candidate: candidate.text,
        validation,
        transform: candidate
      });
      if (validation.passed) {
        return { status: 'ready', candidate: candidate.text, attempts, transform: candidate };
      }
    }
    return {
      status: 'blocked',
      candidate: null,
      attempts,
      reason: 'Three candidate attempts failed local privacy/utility validation; human review required.'
    };
  }

  class PresidioRecognizerAdapter {
    constructor() {
      this.configured = false;
      this.status = 'not configured';
    }

    recognize() {
      return [];
    }
  }

  function detect(text, dictionaryOrOptions = 'default', customTerms = []) {
    const options = typeof dictionaryOrOptions === 'string'
      ? { dictionary: dictionaryOrOptions, customTerms }
      : (dictionaryOrOptions && typeof dictionaryOrOptions === 'object' ? dictionaryOrOptions : {});
    return detectEntities(text, options);
  }

  return {
    ENGINE_VERSION,
    FAMILIES,
    PRESERVE_TYPES,
    DEFAULT_ORG_TERMS: ORG_DEFAULT,
    EXTENDED_ORG_TERMS: ORG_EXTENDED,
    detect,
    detectEntities,
    transform,
    transformLegacy,
    processMoney,
    normalizeCurrency,
    fictionalizeMoney(text, options = {}) {
      const factory = createTokenFactory(options);
      return processMoney(text, options, factory);
    },
    scaleMoney,
    scalarFor,
    privacyUtilityValidate,
    generateCandidates,
    createTokenFactory,
    PresidioRecognizerAdapter,
    OFFICIAL_PRESIDIO_STATUS: 'interface-only; not configured'
  };
});