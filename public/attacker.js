(function(root,factory){const api=factory();if(typeof module==='object'&&module.exports)module.exports=api;else root.DecoyAttacker=api;})(globalThis,function(){
  'use strict';
  function evaluate(text,entities=[]) {
    const residual=(text.match(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi)||[]).length;
    const quasi=(text.match(/\b(?:\d{5}(?:-\d{4})?|[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2})\b/gi)||[]).length;
    const namedOrg=(text.match(/\b(?:Acme Corporation|Northstar Health|Meridian Labs|Bluebird Analytics)\b/gi)||[]).length;
    const details=[];
    if(residual) details.push(`${residual} contact-like marker(s) remain detectable.`);
    if(quasi) details.push(`${quasi} region-like quasi-identifier(s) remain detectable.`);
    if(namedOrg) details.push(`${namedOrg} organization label(s) remain detectable.`);
    if(entities.length>3) details.push('Entity density raises linkage uncertainty in this synthetic evaluation.');
    const score=Math.min(100,residual*34+quasi*18+namedOrg*24+Math.max(0,entities.length-3)*6);
    return {score,band:score>59?'Elevated':score>24?'Guarded':'Lower (heuristic)',details,classification:'SIMULATED independent heuristic',limitations:'Not a real attacker, re-identification test, anonymity proof, or security guarantee.'};
  }
  function tenantAccumulation(records) {
    const safe=Array.isArray(records)?records:[];
    const groups=new Map();
    for(const r of safe) { const k=String(r.segment||'unspecified'); groups.set(k,(groups.get(k)||0)+1); }
    const largest=Math.max(0,...groups.values());
    const score=safe.length<2?0:Math.min(100,largest*12+Math.max(0,safe.length-4)*5);
    return {status:'SIMULATED',sampleCount:safe.length,distinctSegments:groups.size,estimate:score,band:score>59?'Elevated':score>24?'Guarded':'Lower (heuristic)',note:'Synthetic metadata-only accumulation check; not a tenant isolation or re-identification guarantee.'};
  }
  return {evaluate,tenantAccumulation};
});
