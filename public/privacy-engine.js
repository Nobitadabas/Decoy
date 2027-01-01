(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.DecoyPrivacy = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';
  const ORG = ['Acme Corporation', 'Northstar Health', 'Meridian Labs', 'Bluebird Analytics'];
  const EXTENDED = ['Project Juniper', 'Atlas Initiative', 'Cedar Ridge Clinic', 'Orion Systems'];
  const replaceTerms = (text, terms, type, sensitivity, action) => {
    const escaped = terms.filter(Boolean).sort((a,b)=>b.length-a.length).map(x=>x.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'));
    if (!escaped.length) return [];
    const rx = new RegExp(`\\b(?:${escaped.join('|')})\\b`, 'gi');
    return [...text.matchAll(rx)].map(m=>({type,name:type,label:m[0],start:m.index,end:m.index+m[0].length,confidence:.96,sensitivity,action,recommendation:action}));
  };
  class PresidioRecognizerAdapter {
    constructor(){this.configured=false;this.status='not configured';}
    recognize(){return [];}
  }
  function detect(text, dictionary='default', customTerms=[]) {
    if (typeof text !== 'string') throw new TypeError('Prompt must be text');
    const found=[];
    const rules=[
      ['EMAIL',/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,.99,'high','pseudonymize'],
      ['US_SSN',/\b(?!000|666|9\d\d)\d{3}[- ]?(?!00)\d{2}[- ]?(?!0000)\d{4}\b/g,.98,'critical','redact'],
      ['PHONE',/\b(?:\+?\d{1,3}[ .-]?)?(?:\(\d{2,4}\)|\d{2,4})[ .-]?\d{3,4}[ .-]?\d{4}\b/g,.86,'high','pseudonymize'],
      ['UK_POSTCODE',/\b[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2}\b/gi,.83,'medium','generalize'],
      ['US_ZIP',/\b\d{5}(?:-\d{4})?\b/g,.72,'medium','generalize'],
      ['DATE',/\b(?:\d{4}-\d{2}-\d{2}|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+\d{4})\b/gi,.94,'low','preserve'],
      ['REGULATION',/\b(?:GDPR|HIPAA|CCPA|CPRA|21\s*CFR\s*Part\s*11|Article\s+\d{1,3}\s+of\s+the\s+GDPR)\b/gi,.95,'low','preserve'],
      ['STATUTORY_LIMIT',/\b(?:statutory|legal|regulatory)\s+(?:limit|cap|threshold)\s*(?:(?:of|is|was|set\s+at|equals)\s+)?(?:[$€£]\s?)?\d[\d,.]*(?:\s*(?:days?|months?|years?|percent|%))?\b/gi,.91,'medium','preserve'],
      ['REGION',/\b(?:San Francisco|New York|London|Manchester|Toronto|California|Ontario|Bavaria|Île-de-France)\b/gi,.82,'medium','generalize'],
      ['ACCOUNT_ID',/\b(?:account|customer|employee|patient|case|vendor|invoice|policy)[-_ ]?(?:id|number|no\.?|ref(?:erence)?)[ :#-]*[A-Z0-9-]{4,}\b/gi,.90,'high','pseudonymize'],
      ['FINANCIAL_VALUE',/\b(?:revenue|turnover|profit|loss|budget|valuation|salary|payroll|invoice|contract value|loan|balance)\s*(?:was|is|of|:|=)?\s*(?:(?:[$€£₹]\s?)|(?:USD|EUR|GBP|INR)\s?)?\d[\d,.]*(?:\s?(?:USD|EUR|GBP|INR|million|billion|k|m))?\b/gi,.87,'high','review'],
      ['PROJECT_NAME',/\b(?:[Pp]roject|[Ii]nitiative|[Pp]rogramme|[Pp]rogram)\s+[A-Z][A-Za-z0-9-]*(?:\s+[A-Z][A-Za-z0-9-]*){0,2}\b/g,.84,'high','pseudonymize'],
      ['REGULATORY_IDENTIFIER',/\b(?:ISO\s?\d{4,5}(?:-\d+)?|SOC\s?2(?:\s+Type\s?[I1]{1,2})?|PCI[- ]DSS(?:\s?v?\d(?:\.\d)*)?|NIST\s?SP\s?800[- ]\d+|21\s?CFR\s?Part\s?\d+)\b/gi,.94,'low','preserve'],
    ];
    for (const [type,rx,confidence,sensitivity,action] of rules) for (const m of text.matchAll(rx)) {
      found.push({type,name:type,label:m[0],start:m.index,end:m.index+m[0].length,confidence,sensitivity,action,recommendation:action});
    }
    found.push(...replaceTerms(text,ORG,'ORGANIZATION','high','pseudonymize'));
    if (dictionary==='extended') found.push(...replaceTerms(text,EXTENDED,'ORGANIZATION','high','pseudonymize'));
    found.push(...replaceTerms(text,customTerms,'ORG_DICTIONARY','high','pseudonymize'));
    const contextual = /\b(?:[Ee]mployee|[Cc]ustomer|[Pp]atient|[Ss]upplier|[Mm]anager|[Cc]ontractor)\s+(?:(?:[Nn]amed|[Cc]alled)\s+)?([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})\b/g;
    for(const m of text.matchAll(contextual)) {
      if(m[1]==='Person') continue;
      const start=m.index+m[0].lastIndexOf(m[1]);
      found.push({type:'CONTEXTUAL_PERSON',name:'CONTEXTUAL_PERSON',label:m[1],start,end:start+m[1].length,confidence:.73,sensitivity:'high',action:'pseudonymize',recommendation:'pseudonymize'});
    }
    const rank={critical:4,high:3,medium:2,low:1};
    const seen=new Set();
    return found.sort((a,b)=>a.start-b.start||b.end-a.end).filter(e=>{
      const key=`${e.start}:${e.end}:${e.type}`; if(seen.has(key)) return false; seen.add(key); return true;
    }).map((e,i)=>({...e,id:`entity-${i+1}`}));
  }
  function hash32(s) { let h=2166136261; for(let i=0;i<s.length;i++){h^=s.charCodeAt(i);h=Math.imul(h,16777619);} return h>>>0; }
  function scalarFor(text) { const n=hash32(text); let f=.62+(n%7600)/10000; if(f>.96&&f<1.04) f+=.14; return Number(f.toFixed(4)); }
  const MONEY_RE=/([$€£₹]\s?\d[\d,]*(?:\.\d{1,2})?|\b\d[\d,]*(?:\.\d{1,2})?\s?(?:USD|EUR|GBP|INR)\b)/gi;
  function formatMoney(source, factor) {
    const currency=(source.match(/[$€£₹]|USD|EUR|GBP|INR/i)||[''])[0];
    const amount=Number(source.replace(/[^\d.]/g,''));
    if(!Number.isFinite(amount)) return source;
    const scaled=amount*factor;
    const formatted=new Intl.NumberFormat('en-US',{maximumFractionDigits:2,minimumFractionDigits:0}).format(scaled);
    const prefixMatch=source.match(/^\s*[$€£₹]\s?/);
    const prefix=prefixMatch?prefixMatch[0]:'';
    const suffix=/\b(?:USD|EUR|GBP|INR)\s*$/i.test(source)?' '+currency:'';
    return `${prefix}${formatted}${suffix}`.trim();
  }
  function scaleMoney(text, factor, tokenForMoney=null) {
    const slots=[]; let i=0;
    const transformed=text.replace(MONEY_RE,(match,capture,offset,whole)=>{
      const before=whole.slice(Math.max(0,offset-2),offset);
      const after=whole.slice(offset+match.length,offset+match.length+2);
      if(/\d$/.test(before)||/^\s*%/.test(after)||/^\s*(?:percent|percentage)\b/i.test(after)) return match;
      const dateWindow=whole.slice(Math.max(0,offset-10),offset+match.length+10);
      if(/\b(?:19|20)\d{2}[-/]\d{1,2}[-/]\d{1,2}\b/.test(dateWindow)) return match;
      if(/\b(?:statutory|legal|regulatory)\s+(?:limit|cap|threshold)\s*(?:(?:of|is|was|set\s+at|equals)\s+)?(?:[$€£]\s?)?$/i.test(whole.slice(Math.max(0,offset-55),offset))) return match;
      const marker=`ZXMONEY${i++}XZ`;
      slots.push([marker,tokenForMoney?tokenForMoney(match):formatMoney(match,factor)]);
      return marker;
    });
    return {text:transformed,slots};
  }
  function applyEntities(text, entities, strategy='balanced', settings={}) {
    const regionToken=settings.generalizeRegions===false?'[region token]':'[region generalized]';
    const tokens = strategy==='generalize'
      ? {EMAIL:'[email removed]',PHONE:'[contact removed]',US_SSN:'[identifier removed]',UK_POSTCODE:regionToken,US_ZIP:regionToken,REGION:regionToken,ORGANIZATION:'[organization A]',ORG_DICTIONARY:'[organization A]',CONTEXTUAL_PERSON:'[person A]',ACCOUNT_ID:'[record generalized]',PROJECT_NAME:'[project generalized]'}
      : {EMAIL:'[email pseudonym]',PHONE:'+1-555-0100',US_SSN:'[identifier removed]',UK_POSTCODE:regionToken,US_ZIP:regionToken,REGION:regionToken,ORGANIZATION:'Organization A',ORG_DICTIONARY:'Organization A',CONTEXTUAL_PERSON:'Person A',ACCOUNT_ID:'Record A',PROJECT_NAME:'Project A'};
    const selected=entities.filter(e=>e.action!=='preserve' && e.type!=='DATE' && e.type!=='REGULATION' && e.type!=='STATUTORY_LIMIT' && e.action!=='review').sort((a,b)=>b.start-a.start);
    let out=text;
    for(const e of selected) out=out.slice(0,e.start)+ (settings.tokenForEntity?settings.tokenForEntity(e):(tokens[e.type]||'[sensitive value removed]')) +out.slice(e.end);
    return out;
  }
  function transform(text, options={}) {
    const entities=detect(text,options.dictionary||'default',options.customTerms||[]);
    const scalar=options.scaleMoney===false?1:scalarFor(text);
    // Money is fictionalized into opaque local markers before any entity replacement.
    const tokenForMoney=typeof options.tokenForMoney==='function'?options.tokenForMoney:null;
    const scaled=options.scaleMoney===false&&!tokenForMoney?{text,slots:[]}:scaleMoney(text,options.scaleMoney===false?1:scalar,tokenForMoney);
    const adjusted=detect(scaled.text,options.dictionary||'default',options.customTerms||[]);
    let transformed=applyEntities(scaled.text,adjusted,options.strategy||'balanced',options);
    for(const [marker,value] of scaled.slots) transformed=transformed.split(marker).join(value);
    const moneyCount=scaled.slots.length;
    return {text:transformed,entities,transformations:entities.filter(e=>e.action!=='preserve').length+moneyCount,moneyCount,scalar:moneyCount&&!tokenForMoney?scalar:null,tokenizedMoney:moneyCount>0&&Boolean(tokenForMoney),
      findings:entities.map(({id,type,label,start,end,confidence,sensitivity,action,recommendation})=>({id,type,label,start,end,confidence,sensitivity,action,recommendation})),
      semanticFlags:moneyCount?(tokenForMoney?['Eligible monetary values are opaque request-scoped tokens; originals remain in the local vault.']:['Estimated monetary amounts are scaled uniformly; downstream conclusions may change.']):[]};
  }
  function privacyUtilityValidate(original,candidate,options={}) {
    if(options.forceFail) return {passed:false,privacyPassed:false,utilityPassed:false,reason:'Synthetic policy stress case: injected validator rejection.'};
    const remaining=detect(candidate,options.dictionary||'default',options.customTerms||[]).filter(e=>['critical','high'].includes(e.sensitivity)&&!['REGULATION','STATUTORY_LIMIT'].includes(e.type));
    const originalWords=(original.match(/[\p{L}\p{N}]+/gu)||[]).length;
    const keptWords=(candidate.match(/[\p{L}\p{N}]+/gu)||[]).length;
    const utility=originalWords?Math.min(1,keptWords/originalWords):1;
    const privacyPassed=remaining.length===0;
    const utilityPassed=utility>=.35;
    return {passed:privacyPassed&&utilityPassed,privacyPassed,utilityPassed,utility:Number(utility.toFixed(2)),remaining:remaining.map(e=>e.type),reason:privacyPassed&&utilityPassed?'Local heuristic checks passed':'Privacy or utility threshold not met'};
  }
  function generateCandidates(text,options={}) {
    const attempts=[]; const strategies=['balanced','generalize','balanced'];
    for(let i=0;i<3;i++) {
      const candidate=transform(text,{...options,strategy:strategies[i]});
      const validation=privacyUtilityValidate(text,candidate.text,options);
      attempts.push({attempt:i+1,strategy:strategies[i],candidate:candidate.text,validation,transform:candidate});
      if(validation.passed) return {status:'ready',candidate:candidate.text,attempts,transform:candidate};
    }
    return {status:'blocked',candidate:null,attempts,reason:'Three candidate attempts failed local privacy/utility validation; human review required.'};
  }
  return {detect,transform,scaleMoney,scalarFor,privacyUtilityValidate,generateCandidates,PresidioRecognizerAdapter,OFFICIAL_PRESIDIO_STATUS:'interface-only; not configured',DEFAULT_ORG_TERMS:ORG,EXTENDED_ORG_TERMS:EXTENDED};
});
