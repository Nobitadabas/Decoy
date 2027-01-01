(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.DecoyPrivacy = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';
  const root = typeof globalThis !== 'undefined' ? globalThis : this;

  if (typeof module === 'object' && module.exports) {
    return require('./transformation-engine');
  }

  if (!root.DecoyTransformationEngine) {
    throw new Error('Load transformation-engine.js before privacy-engine.js.');
  }
  const {
    detect,
    transform,
    scaleMoney,
    scalarFor,
    PresidioRecognizerAdapter,
    DEFAULT_ORG_TERMS: ORG,
    EXTENDED_ORG_TERMS: EXTENDED
  } = root.DecoyTransformationEngine;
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
