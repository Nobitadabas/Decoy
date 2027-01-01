const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { createDatabase } = require('../src/db');
const { createApp } = require('../src/app');

let db,server,base,lastCookieHeader;
test.before(async()=>{
  db=createDatabase(':memory:');
  server=createApp({db}).listen(0,'127.0.0.1');
  await new Promise(resolve=>server.once('listening',resolve));
  base=`http://127.0.0.1:${server.address().port}`;
});
test.after(async()=>{
  if(server) await new Promise(resolve=>server.close(resolve));
  db?.close();
});
async function request(path,opts={}){
  const headers={...(opts.headers||{})};
  if(opts.mutate){headers.Origin=base;headers['X-Decoy-Request']='1';}
  const res=await fetch(base+path,{...opts,headers});
  return {res,body:await res.json()};
}
async function login(username,password){
  const {res,body}=await request('/api/login',{method:'POST',mutate:true,headers:{'Content-Type':'application/json'},body:JSON.stringify({username,password})});
  assert.equal(res.status,200,JSON.stringify(body));
  lastCookieHeader=res.headers.get('set-cookie');
  return lastCookieHeader.split(';')[0];
}
test('API enforces same-origin, sessions, RBAC, bounded metadata, mock payload discard, and durable review decisions',async()=>{
  let r=await request('/api/me');assert.equal(r.res.status,401);
  r=await request('/api/operations',{method:'POST',headers:{'Content-Type':'application/json'},body:'{'});
  assert.equal(r.res.status,400);assert.equal(r.body.error.code,'INVALID_JSON');
  r=await request('/api/operations',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({large:'x'.repeat(12000)})});
  assert.equal(r.res.status,413);assert.equal(r.body.error.code,'REQUEST_TOO_LARGE');
  const employee=await login('employee','employee-demo');
  assert.match(employee,/^decoy\.sid=/);assert.match(lastCookieHeader,/HttpOnly/i);assert.match(lastCookieHeader,/SameSite=Strict/i);
  r=await request('/api/employees',{headers:{Cookie:employee}});assert.equal(r.res.status,403);
  r=await request('/api/operations',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({entityCount:1,riskEstimate:10,transformCount:1,status:'LOCAL_ONLY',payloadBytes:0,rawPrompt:'DO_NOT_STORE_44'})});
  assert.equal(r.res.status,400);
  r=await request('/api/operations',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({entityCount:2,riskEstimate:25,transformCount:1,status:'LOCAL_ONLY',payloadBytes:0,directIdentifierCount:1,quasiIdentifierCount:1,contextIdentifierCount:1})});
  assert.equal(r.res.status,201);
  const sentinel='SYNTHETIC-DECOY-PAYLOAD-NOT-PERSISTED-77';
  r=await request('/api/mock-plane/submit',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({approved:true,approvedContext:sentinel,entityCount:2,riskEstimate:25,transformCount:1})});
  assert.equal(r.res.status,400);assert.equal(r.body.error.code,'VALIDATION_ERROR');
  const stored=JSON.stringify({ops:db.prepare('SELECT * FROM operations').all(),audits:db.prepare('SELECT * FROM audit_logs').all(),reviews:db.prepare('SELECT * FROM review_cases').all()});
  assert.doesNotMatch(stored,new RegExp(sentinel));
  assert.doesNotMatch(stored,/MOCK_ACCEPTED/);
  r=await request('/api/mock-plane/submit',{method:'POST',headers:{Cookie:employee,Origin:'https://elsewhere.invalid','X-Decoy-Request':'1','Content-Type':'application/json'},body:JSON.stringify({approved:true,approvedContext:'synthetic',entityCount:0,riskEstimate:0,transformCount:0})});
  assert.equal(r.res.status,403);assert.equal(r.body.error.code,'CROSS_ORIGIN_REJECTED');
  r=await request('/api/review-cases',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({reason:'Three candidates failed local validation',attemptCount:2})});
  assert.equal(r.res.status,400);
  r=await request('/api/review-cases',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({reason:'Three candidates failed local validation',attemptCount:3})});
  assert.equal(r.res.status,201);const caseId=r.body.id;
  assert.equal(db.prepare('SELECT status FROM review_cases WHERE id=?').get(caseId).status,'PENDING');
  r=await request('/api/reviews',{headers:{Cookie:employee}});assert.equal(r.res.status,403);
  const analyst=await login('analyst','analyst-demo');
  r=await request('/api/analytics',{headers:{Cookie:analyst}});assert.equal(r.res.status,200);
  r=await request('/api/employees',{headers:{Cookie:analyst}});assert.equal(r.res.status,403);
  const admin=await login('admin','admin-demo');
  r=await request('/api/employees',{headers:{Cookie:admin}});assert.equal(r.res.status,200);assert.equal(r.body.employees.length,4);
  r=await request('/api/analytics',{headers:{Cookie:admin}});assert.equal(r.res.status,200);assert.deepEqual(r.body.riskBreakdown,{directIdentifiers:1,quasiIdentifiers:1,contextIdentifiers:1});
  const reviewer=await login('reviewer','reviewer-demo');
  r=await request('/api/reviews',{headers:{Cookie:reviewer}});assert.equal(r.res.status,200);assert.ok(r.body.cases.some(c=>c.id===caseId));
  r=await request(`/api/reviews/${caseId}/decision`,{method:'POST',mutate:true,headers:{Cookie:reviewer,'Content-Type':'application/json'},body:JSON.stringify({decision:'APPROVED',note:'Synthetic case reviewed'})});
  assert.equal(r.res.status,200);assert.equal(db.prepare('SELECT status FROM review_cases WHERE id=?').get(caseId).status,'APPROVED');
  r=await request(`/api/reviews/${caseId}/decision`,{method:'POST',mutate:true,headers:{Cookie:reviewer,'Content-Type':'application/json'},body:JSON.stringify({decision:'REJECTED',note:''})});
  assert.equal(r.res.status,409);
  r=await request('/api/review-cases',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({reason:'Three candidates failed local validation',attemptCount:3})});
  assert.equal(r.res.status,201);const rejectedId=r.body.id;
  r=await request(`/api/reviews/${rejectedId}/decision`,{method:'POST',mutate:true,headers:{Cookie:reviewer,'Content-Type':'application/json'},body:JSON.stringify({decision:'REJECTED',note:'Synthetic case rejected'})});
  assert.equal(r.res.status,200);assert.equal(db.prepare('SELECT status FROM review_cases WHERE id=?').get(rejectedId).status,'REJECTED');
  r=await request('/api/interfaces/tavily/validate',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({url:'https://nist.gov/guidance'})});
  assert.equal(r.res.status,200);assert.equal(r.body.allowed,true);assert.equal(r.body.liveLookup,false);
  r=await request('/api/health');assert.equal(r.body.providers.liveCallsEnabled,false);assert.equal(r.body.serverReceivesRawPrompts,false);
});

test('frontend has no provider secrets and restrictive same-origin security headers',async()=>{
  const res=await fetch(base+'/');assert.equal(res.status,200);
  assert.match(res.headers.get('content-security-policy'),/connect-src 'self'/);
  const appJs=fs.readFileSync(path.join(__dirname,'..','public','app.js'),'utf8');
  const indexHtml=fs.readFileSync(path.join(__dirname,'..','public','index.html'),'utf8');
  assert.doesNotMatch(appJs,/style\s*=|\.style\./);
  assert.doesNotMatch(indexHtml,/style\s*=/i);
  const files=['public/app.js','public/index.html','public/attacker.js','public/privacy-engine.js'].map(f=>fs.readFileSync(path.join(__dirname,'..',f),'utf8')).join('\n');
  assert.doesNotMatch(files,/(?:sk-[A-Za-z0-9]{20,}|NEBIUS_API_KEY|TAVILY_API_KEY)/i);
});

test('Nebius live boundary accepts tokenised input and rejects raw or mapping-bearing input',async()=>{
  const employee=await login('employee','employee-demo');
  let r=await request('/api/security/requests',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:'{}'});
  assert.equal(r.res.status,201);
  const requestId=r.body.requestId;
  const token=`[PERSON_${requestId.replaceAll('-','').toUpperCase()}_001]`;
  const approvedContext=`Organization A reported ${token}.`;
  r=await request('/api/security/pre-send',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({requestId,transformedContext:approvedContext,tokenManifest:[{token,type:'PERSON'}],detectionTypes:[]})});
  assert.equal(r.res.status,200);

  process.env.NEBIUS_API_KEY='test-api-key';
  process.env.NEBIUS_MODEL='test/model';
  process.env.NEBIUS_MAX_RETRIES='0';
  const nativeFetch=globalThis.fetch;
  globalThis.fetch=async(url,options)=>{
    if(String(url).startsWith(base)) return nativeFetch(url,options);
    return new Response(JSON.stringify({model:'test/model',choices:[{message:{role:'assistant',content:`Organization A reported ${token}.`}}]}),{status:200,headers:{'Content-Type':'application/json'}});
  };
  try{
    r=await request('/api/providers/nebius/chat',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({requestId,approved:true,approvedContext:approvedContext,detectionTypes:[],retrievalEnabled:false})});
    assert.equal(r.res.status,200);
    assert.equal(r.body.status,'NEBIUS_ACCEPTED');
    assert.equal(r.body.payloadStored,false);
    assert.equal(r.body.providerCalled,true);
    r=await request('/api/providers/nebius/chat',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({requestId,approved:true,approvedContext:approvedContext,detectionTypes:[],retrievalEnabled:false})});
    assert.equal(r.res.status,409);

    r=await request('/api/security/requests',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:'{}'});
    const rawRequestId=r.body.requestId;
    const rawToken=`[PERSON_${rawRequestId.replaceAll('-','').toUpperCase()}_001]`;
    const rawApprovedContext=`Organization A reported ${rawToken}.`;
    r=await request('/api/security/pre-send',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({requestId:rawRequestId,transformedContext:rawApprovedContext,tokenManifest:[{token:rawToken,type:'PERSON'}],detectionTypes:[]})});
    assert.equal(r.res.status,200);
    r=await request('/api/providers/nebius/chat',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({requestId:rawRequestId,approved:true,approvedContext:'Rahul Sharma demo@example.test',detectionTypes:[],retrievalEnabled:false})});
    assert.equal(r.res.status,422);
    r=await request('/api/providers/nebius/chat',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({requestId:rawRequestId,approved:true,approvedContext:'[PERSON_01]',detectionTypes:[],retrievalEnabled:false,mappings:{'[PERSON_01]':'Rahul Sharma'}})});
    assert.equal(r.res.status,400);
  }finally{
    globalThis.fetch=nativeFetch;
    delete process.env.NEBIUS_API_KEY;
    delete process.env.NEBIUS_MODEL;
  }
});

test('Nebius failed provider calls can retry safely without duplicate submissions',async()=>{
  const employee=await login('employee','employee-demo');
  let r=await request('/api/security/requests',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:'{}'});
  const requestId=r.body.requestId;
  const token=`[PERSON_${requestId.replaceAll('-','').toUpperCase()}_001]`;
  const approvedContext=`Organization A reported ${token}.`;
  r=await request('/api/security/pre-send',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({requestId,transformedContext:approvedContext,tokenManifest:[{token,type:'PERSON'}],detectionTypes:[]})});
  assert.equal(r.res.status,200);
  process.env.NEBIUS_API_KEY='test-api-key';
  process.env.NEBIUS_MODEL='test/model';
  process.env.NEBIUS_MAX_RETRIES='0';
  const nativeFetch=globalThis.fetch;
  let externalCalls=0;
  globalThis.fetch=async(url,options)=>{
    if(String(url).startsWith(base)) return nativeFetch(url,options);
    externalCalls+=1;
    if(externalCalls===1)return new Response('{}',{status:429});
    return new Response(JSON.stringify({model:'test/model',choices:[{message:{role:'assistant',content:`Organization A reported ${token}.`}}]}),{status:200,headers:{'Content-Type':'application/json'}});
  };
  try{
    r=await request('/api/providers/nebius/chat',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({requestId,approved:true,approvedContext,detectionTypes:[],retrievalEnabled:false})});
    assert.equal(r.res.status,429);
    r=await request('/api/providers/nebius/chat',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({requestId,approved:true,approvedContext,detectionTypes:[],retrievalEnabled:false})});
    assert.equal(r.res.status,200);
    assert.equal(externalCalls,2);
  }finally{
    globalThis.fetch=nativeFetch;
    delete process.env.NEBIUS_API_KEY;
    delete process.env.NEBIUS_MODEL;
  }
});

test('Nebius invalid provider responses return responseContext for authorized post-response validation',async()=>{
  const employee=await login('employee','employee-demo');
  let r=await request('/api/security/requests',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:'{}'});
  const requestId=r.body.requestId;
  const token=`[PERSON_${requestId.replaceAll('-','').toUpperCase()}_001]`;
  const approvedContext=`Organization A reported ${token}.`;
  r=await request('/api/security/pre-send',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({requestId,transformedContext:approvedContext,tokenManifest:[{token,type:'PERSON'}],detectionTypes:[]})});
  assert.equal(r.res.status,200);
  process.env.NEBIUS_API_KEY='test-api-key';
  process.env.NEBIUS_MODEL='test/model';
  process.env.NEBIUS_MAX_RETRIES='0';
  const nativeFetch=globalThis.fetch;
  globalThis.fetch=async(url,options)=>{
    if(String(url).startsWith(base))return nativeFetch(url,options);
    return new Response(JSON.stringify({model:'test/model',choices:[{message:{role:'assistant',content:'Rahul Sharma demo@example.test'}}]}),{status:200,headers:{'Content-Type':'application/json'}});
  };
  try{
    r=await request('/api/providers/nebius/chat',{method:'POST',mutate:true,headers:{Cookie:employee,'Content-Type':'application/json'},body:JSON.stringify({requestId,approved:true,approvedContext,detectionTypes:[],retrievalEnabled:false})});
    assert.equal(r.res.status,422);
    assert.equal(r.body.responseContext,'Rahul Sharma demo@example.test');
    const state=db.prepare('SELECT state,submission_count,provider_call_status FROM security_requests WHERE id=?').get(requestId);
    assert.equal(state.state,'SUBMITTED');
    assert.equal(state.submission_count,1);
    assert.equal(state.provider_call_status,'SUCCEEDED');
  }finally{
    globalThis.fetch=nativeFetch;
    delete process.env.NEBIUS_API_KEY;
    delete process.env.NEBIUS_MODEL;
  }
});

test('frontend exposes persisted light and dark theme controls',async()=>{
  const html=fs.readFileSync(path.join(__dirname,'..','public','index.html'),'utf8');
  const css=fs.readFileSync(path.join(__dirname,'..','public','styles.css'),'utf8');
  const js=fs.readFileSync(path.join(__dirname,'..','public','app.js'),'utf8');
  assert.match(html,/id="themeToggle"/);
  assert.match(html,/id="themeColor"/);
  assert.match(css,/data-theme="light"/);
  assert.match(css,/theme-toggle/);
  assert.match(js,/localStorage\.setItem\('decoy-twin-theme'/);
  assert.match(js,/applyTheme\(next\)/);
});
