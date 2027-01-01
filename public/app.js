(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  function applyTheme(theme) {
    const next = theme === 'light' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    const button = $('themeToggle');
    if (button) {
      const isLight = next === 'light';
      button.querySelector('.theme-icon').textContent = isLight ? '☾' : '☀';
      button.querySelector('.theme-label').textContent = isLight ? 'Dark' : 'Light';
      button.setAttribute('aria-label', `Switch to ${isLight ? 'dark' : 'light'} mode`);
      button.setAttribute('title', `Switch to ${isLight ? 'dark' : 'light'} mode`);
    }
    const themeColor = $('themeColor');
    if (themeColor) themeColor.setAttribute('content', next === 'light' ? '#f4f7fb' : '#101a2d');
  }
  let savedTheme = 'dark';
  try { savedTheme = localStorage.getItem('decoy-twin-theme') || 'dark'; } catch {}
  applyTheme(savedTheme);
  document.addEventListener('click', event => {
    if (event.target.closest('#themeToggle')) {
      const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
      applyTheme(next);
      try { localStorage.setItem('decoy-twin-theme', next); } catch {}
    }
  });
  const state={user:null,current:null,history:[],reviews:[],lastOperation:null,nebiusConfigured:false,tavilyConfigured:false};
  const TITLES={workspace:'Employee Workspace',history:'Activity History',reports:'Privacy Reports',overview:'Admin Overview',risk:'Risk Monitoring',employees:'Employees',policies:'AI Tools & Policies',analytics:'TwinScore Analytics',audit:'Audit Logs',reviews:'Human Review Queue',shadow:'Shadow AI',graph:'Relationship Graph',security:'Security Architecture'};
  const ACCESS={
    EMPLOYEE:new Set(['workspace','history','reports','policies','shadow','graph','security']),
    ANALYST:new Set(Object.keys(TITLES).filter(x=>x!=='employees'&&x!=='reviews')),
    ADMIN:new Set(Object.keys(TITLES)),
    REVIEWER:new Set(['workspace','history','reports','overview','risk','analytics','audit','reviews','policies','graph','security'])
  };
  const html=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  let toastTimer;
  function toast(message,error=false){const el=$('toast');el.textContent=message;el.classList.toggle('error',error);el.classList.add('visible');clearTimeout(toastTimer);toastTimer=setTimeout(()=>el.classList.remove('visible'),3500);}
  async function api(path,options={}){
    const method=(options.method||'GET').toUpperCase();
    const headers={'Accept':'application/json',...(options.headers||{})};
    if(options.body!==undefined){headers['Content-Type']='application/json';options.body=JSON.stringify(options.body);}
    if(!['GET','HEAD'].includes(method))headers['X-Decoy-Request']='1';
    const res=await fetch(path,{...options,method,headers,credentials:'same-origin',cache:'no-store'});
    const data=await res.json().catch(()=>({error:{message:'Unexpected server response.'}}));
    if(!res.ok)throw Object.assign(new Error(data.error?.message||data.message||`Request failed (${res.status})`),{status:res.status,code:data.error?.code||data.code,attemptCount:data.attemptCount??data.error?.attemptCount,blocked:data.blocked??data.error?.blocked});
    return data;
  }
  function showApp(user){state.user=user;$('loginScreen').classList.add('hidden');$('appShell').classList.remove('hidden');$('userName').textContent=user.displayName;$('rolePill').textContent=user.role;applyAccess();goto('workspace');loadProviders();loadWorkspaceData();}
  function applyAccess(){document.querySelectorAll('.nav-item').forEach(b=>{b.classList.toggle('hidden',!ACCESS[state.user?.role]?.has(b.dataset.view));});}
  function goto(name){if(!ACCESS[state.user?.role]?.has(name)){toast('This view is unavailable for your role.',true);return;}$('viewTitle').textContent=TITLES[name]||'Workspace';document.querySelectorAll('.view').forEach(v=>v.classList.toggle('active',v.id===`view-${name}`));document.querySelectorAll('.nav-item').forEach(b=>b.classList.toggle('active',b.dataset.view===name));if(name==='history')loadHistory();if(name==='overview'||name==='analytics'||name==='risk')loadAnalytics();if(name==='reviews')loadReviews();if(name==='audit')loadAudit();if(name==='employees')loadEmployees();if(name==='security')loadSecurityModel();}
  document.querySelectorAll('.nav-item').forEach(b=>b.addEventListener('click',()=>goto(b.dataset.view)));
  $('loginForm').addEventListener('submit',async e=>{e.preventDefault();$('loginError').textContent='';try{const {user}=await api('/api/login',{method:'POST',body:{username:$('username').value.trim(),password:$('password').value}});showApp(user);}catch(err){$('loginError').textContent=err.message;}});
  $('logoutButton').addEventListener('click',async()=>{try{await DecoyVault.clearCurrentUser();await api('/api/logout',{method:'POST',body:{}});state.user=null;state.current=null;$('appShell').classList.add('hidden');$('loginScreen').classList.remove('hidden');$('password').value='';}catch(err){toast(`Sign out could not clear local vault data: ${err.message}`,true);}});
  async function restoreSession(){try{const {user}=await api('/api/me');showApp(user);}catch{$('loginScreen').classList.remove('hidden');}}
  $('loadExample').addEventListener('click',()=>{$('promptInput').value='Northstar Health expects revenue of $2,400,000 from 1,200 customers. Employee named Jordan Lee in London is preparing the GDPR review by 2026-03-15; the statutory limit is 30 days and the forecast margin is 12%.';updateChars();});
  $('clearPrompt').addEventListener('click',async()=>{const requestId=state.current?.requestContext?.requestId;$('promptInput').value='';$('responseInput').value='';$('restoredOutput').textContent='No response restored.';$('restoredOutput').classList.add('placeholder');$('restoreResponse').disabled=true;$('responseInput').disabled=true;$('restoreStatus').textContent='A submitted request and successful response validation are required.';updateChars();$('decoyOutput').textContent='Your validated fictionalized context appears here.';$('decoyOutput').classList.add('placeholder');$('payloadPreview').textContent='Nothing approved for the boundary.';$('payloadPreview').classList.add('placeholder');$('submitMock').disabled=true;state.current=null;if(requestId){try{await DecoyVault.deleteCollection(requestId);}catch(err){toast(`Local vault collection was not deleted: ${err.message}`,true);}}});
  $('promptInput').addEventListener('input',updateChars);
  function updateChars(){$('charCount').textContent=`${$('promptInput').value.length.toLocaleString()} characters`;}
  $('processButton').addEventListener('click',processPrompt);
  $('regenerateButton').addEventListener('click',processPrompt);
  function estimateRisk(entities){const w={critical:35,high:22,medium:11,low:3};return Math.min(100,entities.reduce((n,e)=>n+(w[e.sensitivity]||6),0));}
  function options(){return{dictionary:$('dictionarySelect').value,scaleMoney:$('scaleToggle').checked,generalizeRegions:$('generalizeToggle').checked,customTerms:[]};}
  function sensitiveDetectionTypes(text) {
    return [...new Set(DecoyPrivacy.detect(text,options().dictionary,options().customTerms)
      .filter(entity=>['critical','high'].includes(entity.sensitivity)&&entity.action!=='preserve')
      .map(entity=>entity.type))];
  }
  async function createLocalSecurityRequest() {
    const context=await api('/api/security/requests',{method:'POST',body:{}});
    return {context,assigner:DecoyTokenAssigner.create(context.requestId)};
  }
  async function recordOperation(data){try{const saved=await api('/api/operations',{method:'POST',body:{entityCount:data.entityCount,riskEstimate:data.riskEstimate,transformCount:data.transformCount,status:data.status,payloadBytes:data.payloadBytes||0}});state.lastOperation=saved.id;}catch(err){toast(`Metadata record was not saved: ${err.message}`,true);}}
  async function processPrompt(){
    const raw=$('promptInput').value;
    if(!raw.trim()){toast('Enter synthetic demo text first.',true);return;}
    if(state.current?.raw===raw&&state.current.securityBlocked){toast('This request is blocked pending reviewer/admin action.',true);return;}
    $('processButton').disabled=true;
    $('scanStatus').textContent='SCANNING';
    try{
      const existing=state.current?.raw===raw&&state.current.requestContext;
      const request=existing?{context:state.current.requestContext,assigner:state.current.assigner}:await createLocalSecurityRequest();
      const result=DecoyPrivacy.generateCandidates(raw,{
        ...options(),
        tokenForEntity:request.assigner.forEntity,
        tokenForMoney:request.assigner.forMoney
      });
      const entities=result.attempts[0].transform.entities;
      state.current={
        raw,entities,attempts:result.attempts,result,risk:estimateRisk(entities),
        requestContext:request.context,assigner:request.assigner,
        backendApproved:false,securityBlocked:false,vaultStored:Boolean(existing&&state.current.vaultStored)
      };
      renderScan(state.current);
      if(result.status==='ready'){
        if(!state.current.vaultStored){
          await DecoyVault.storeCollection(request.context,request.assigner.records());
          state.current.vaultStored=true;
        }
        try{
          const approval=await DecoySecurityWorkflow.approveTransformedPayload(
            api,request.context.requestId,result.candidate,request.assigner.manifest(),sensitiveDetectionTypes(result.candidate)
          );
          state.current.backendApproved=approval.validationStatus==='PASS'&&approval.requestId===request.context.requestId;
          if(!state.current.backendApproved)throw new Error('Backend pre-send validation did not approve this request.');
        }catch(error){
          state.current.securityBlocked=error.blocked===true||error.status===423;
          renderCandidate(result);
          toast(`Pre-send security validation rejected the candidate: ${error.message}`,true);
        }
        renderCandidate(result);
        await recordOperation({entityCount:entities.length,riskEstimate:state.current.risk,transformCount:result.transform.transformations,status:'LOCAL_ONLY'});
      }else{
        renderCandidate(result);
        toast('Local privacy/utility checks blocked all generated candidates; no payload was approved.',true);
      }
      $('reportRisk').textContent=`${state.current.risk}/100`;
      $('reportEntities').textContent=entities.length;
      $('reportTransforms').textContent=result.transform?.transformations??0;
      $('reportNote').textContent=result.status==='ready'&&state.current.backendApproved?'Local checks and backend pre-send validation passed. This is not a guarantee.':'Candidate was not approved for submission.';
      renderRiskBreakdown();
      renderGraph(entities);
    }catch(err){toast(`Local scan or security workflow failed: ${err.message}`,true);}
    finally{$('processButton').disabled=false;}
  }
  function renderScan(current){
    const entities=current.entities;
    const transform=current.result.transform;
    $('riskScore').textContent=current.risk;
    $('riskBar').style.width=`${current.risk}%`;
    $('riskRing').querySelector('span').textContent=current.risk;
    $('scanStatus').textContent='COMPLETE · ESTIMATED';
    $('findingCount').textContent=`${entities.length} detections · rule/context heuristics · browser-local`;
    $('findings').innerHTML=entities.length?entities.map(entity=>`<tr><td><b>${html(entity.label)}</b><br><span class="section-caption">${html(entity.type)} · chars ${entity.start}–${entity.end}</span></td><td>${Math.round(entity.confidence*100)}%</td><td>${html(entity.sensitivity)}</td><td><span class="tag ${entity.action==='preserve'?'neutral':'yellow'}">${html(entity.recommendation)}</span></td></tr>`).join(''):'<tr><td colspan="4" class="empty">No configured recognizers matched. Absence of detections is not proof of safety.</td></tr>';
    $('transformSummary').innerHTML=`<div class="summary-row"><span>Detections reviewed</span><b>${entities.length}</b></div><div class="summary-row"><span>Proposed transforms</span><b>${transform?.transformations??'—'}</b></div><div class="summary-row"><span>Monetary values protected</span><b>${transform?.moneyCount??0} · request-scoped token</b></div><div class="summary-row"><span>Dates, rates, units, limits</span><b>Preserved by policy</b></div><div class="summary-row"><span>Recognizer status</span><b>Regex/context · Presidio not configured</b></div>`;
    if(transform?.semanticFlags?.length)$('transformSummary').insertAdjacentHTML('beforeend',`<div class="semantic-warning">${html(transform.semanticFlags.join(' '))}</div>`);
  }
  function renderCandidate(result){const localPass=result.status==='ready';const good=localPass&&state.current?.backendApproved===true;$('candidateState').textContent=good?'BACKEND APPROVED · LOCAL ESTIMATE':localPass?'AWAITING SECURITY APPROVAL':'BLOCKED';$('candidateState').className=`tag ${good?'green':localPass?'yellow':'red'}`;$('decoyOutput').textContent=localPass?result.candidate:'Candidate output blocked after local privacy/utility validation.';$('decoyOutput').classList.toggle('placeholder',!localPass);$('payloadPreview').textContent=good?result.candidate:'No backend-approved payload available.';$('payloadPreview').classList.toggle('placeholder',!good);$('submitMock').disabled=!good;$('runAttacker').disabled=!localPass;$('regenerateButton').disabled=!state.current?.raw||state.current?.securityBlocked;const val=result.attempts[result.attempts.length-1]?.validation;$('validationResult').className=`validation-box ${good?'success':localPass?'fail':'fail'}`;$('validationResult').innerHTML=`<span class="validation-icon">${good?'✓':'!'}</span><span>${good?'Local checks and backend pre-send validation passed; this is not a guarantee.':localPass?'Candidate failed or awaits backend security approval; it cannot be submitted.':'Local privacy/utility checks blocked all candidates.'}${val?.utility!==undefined?` Estimated utility: ${Math.round(val.utility*100)}%.`:''}</span>`;$('attemptList').innerHTML=result.attempts.map(a=>`<span class="attempt-chip">Attempt ${a.attempt}: ${a.validation.passed?'PASS · estimated':'FAIL · local heuristic'}</span>`).join('');$('payloadStatus').textContent=good?'Request-scoped pre-send approval is bound to this exact payload.':'No payload can be sent without backend approval.';$('attackerResult').textContent='Run after generating a candidate.';}
  $('submitMock').addEventListener('click',async()=>{
    if(!state.current?.result?.candidate||!state.current.backendApproved)return;
    const live=state.nebiusConfigured;
    const ok=window.confirm(live?'Send only the request-scoped, backend-approved transformed candidate to Nebius?':'Send only the request-scoped, backend-approved transformed candidate to the local mock boundary? No provider is connected.');
    if(!ok)return;
    try{
      const t=state.current.result.transform;
      if(live){
        const r=await api('/api/providers/nebius/chat',{method:'POST',body:{
          requestId:state.current.requestContext.requestId,
          approved:true,
          approvedContext:state.current.result.candidate,
          detectionTypes:sensitiveDetectionTypes(state.current.result.candidate),
          retrievalEnabled:Boolean($('retrievalEnabled')?.checked&&state.tavilyConfigured)
        }});
        state.current.submitted=true;
        $('responseInput').disabled=false;
        $('restoreResponse').disabled=false;
        $('responseInput').value=r.responseContext;
        $('payloadStatus').textContent=`${r.status}. Provider response received; it must pass post-response validation before restoration.`;
        $('restoreStatus').textContent='Response received. Validate it and restore opaque tokens locally.';
        toast('Nebius response received; post-response validation is still required.');
        await loadHistory();
        return;
      }
      const r=await api('/api/mock-plane/submit',{method:'POST',body:{
        approved:true,approvedContext:state.current.result.candidate,
        entityCount:state.current.entities.length,riskEstimate:state.current.risk,
        transformCount:t.transformations,requestId:state.current.requestContext.requestId
      }});
      state.current.submitted=true;
      $('payloadStatus').textContent=`${r.status}. Payload not persisted; no provider called.`;
      $('responseInput').disabled=false;
      $('restoreResponse').disabled=false;
      $('restoreStatus').textContent='Paste a response from an authorized provider workflow; no provider is connected here.';
      toast('Mock boundary accepted the validated request; provider call: none.');
      await loadHistory();
    }catch(err){toast(err.message,true);}
  });
  $('restoreResponse').addEventListener('click',async()=>{
    const current=state.current;
    const response=$('responseInput').value;
    if(!current?.submitted||!current.requestContext){toast('Submit a backend-approved request first.',true);return;}
    $('restoreResponse').disabled=true;
    $('restoreStatus').textContent='Validating response before local restoration…';
    try{
      const detected=sensitiveDetectionTypes(response);
      const restored=await DecoySecurityWorkflow.validateAndRestore(
        api,DecoyVault,current.requestContext.requestId,response,detected
      );
      $('restoredOutput').textContent=restored.restored;
      $('restoredOutput').classList.remove('placeholder');
      $('restoreStatus').textContent=restored.missingTokens.length
        ?`Restored locally. ${restored.missingTokens.length} mapping token(s) were absent from the response.`
        :'Response passed validation and was restored locally.';
      toast('Response validated; local restoration completed.');
    }catch(err){
      $('restoreStatus').textContent=`Response not restored: ${err.message}`;
      toast(`Response validation/restoration failed: ${err.message}`,true);
    }finally{$('restoreResponse').disabled=false;}
  });
  $('runAttacker').addEventListener('click',()=>{if(!state.current?.result?.candidate)return;const out=DecoyAttacker.evaluate(state.current.result.candidate,state.current.entities);$('attackerResult').innerHTML=`<b>${html(out.band)} · ${out.score}/100</b><br>${html(out.details.join(' ')||'No configured markers found in this simulated check.')}<br><span class="section-caption">${html(out.limitations)}</span>`;state.current.attacker=out;});
  $('stressCandidate').addEventListener('click',async()=>{
    try{
      const request=await createLocalSecurityRequest();
      const unsafe='Synthetic stress-test payload with residual test@example.test';
      let finalError;
      for(let attempt=0;attempt<3;attempt++){
        try{
          await DecoySecurityWorkflow.approveTransformedPayload(api,request.context.requestId,unsafe,[],[]);
          throw new Error('The synthetic unsafe payload unexpectedly passed backend validation.');
        }catch(error){
          if(error.message.includes('unexpectedly passed'))throw error;
          finalError=error;
        }
      }
      const status=await api(`/api/security/requests/${encodeURIComponent(request.context.requestId)}`);
      if(status.state!=='BLOCKED'||status.attemptCount!==3)throw new Error('The stress test did not produce a persistent security block.');
      state.current={raw:'Synthetic security stress test',entities:[],attempts:[],result:{status:'blocked',candidate:null,attempts:[]},risk:0,requestContext:request.context,assigner:request.assigner,backendApproved:false,securityBlocked:true};
      $('candidateState').textContent='BLOCKED · REVIEW REQUIRED';
      $('candidateState').className='tag red';
      $('decoyOutput').textContent='Synthetic unsafe payload rejected; this request is blocked.';
      $('decoyOutput').classList.remove('placeholder');
      $('payloadPreview').textContent='No payload can be sent.';
      $('payloadPreview').classList.add('placeholder');
      $('submitMock').disabled=true;
      $('restoreResponse').disabled=true;
      $('responseInput').disabled=true;
      $('payloadStatus').textContent='Persistent backend block after three failed validations.';
      $('validationResult').className='validation-box fail';
      $('validationResult').textContent=`Request blocked after three backend validation failures. ${finalError?.message||''}`;
      toast('Three real backend validation failures created a persistent block and review case.',true);
    }catch(error){toast(`Security stress test failed: ${error.message}`,true);}
  });
  function renderGraph(entities){const counts={};for(const e of entities)counts[e.type]=(counts[e.type]||0)+1;const list=Object.entries(counts).slice(0,5);const markup=list.length?list.map((x,i)=>`${i?'<span class="graph-edge"></span>':''}<div class="graph-node">${html(x[0])}<small>${x[1]} local finding${x[1]===1?'':'s'}</small></div>`).join(''):'<div class="graph-empty">No entity types to display in the local graph.</div>';$('relationGraph').innerHTML=markup;if($('largeGraph'))$('largeGraph').innerHTML=markup;}
  function renderRiskBreakdown(){const entities=state.current?.entities||[];const levels=[['Direct identifiers',entities.filter(e=>['EMAIL','PHONE','US_SSN','ACCOUNT_ID'].includes(e.type)).length],['Quasi-identifiers',entities.filter(e=>['UK_POSTCODE','US_ZIP','REGION','DATE'].includes(e.type)).length],['Organization/context',entities.filter(e=>['ORGANIZATION','ORG_DICTIONARY','CONTEXTUAL_PERSON'].includes(e.type)).length]];$('riskBreakdown').innerHTML=levels.map(([n,v])=>`<div class="summary-row"><span>${n}</span><b>${v} · local detections</b></div>`).join('');}
  $('downloadReport').addEventListener('click',()=>{const report={product:'Decoy Twin v2',mode:'local prototype',generatedAt:new Date().toISOString(),riskEstimate:state.current?.risk??null,entityCount:state.current?.entities.length??null,attackerEvaluation:state.current?.attacker??null,rawPromptIncluded:false,providerEvaluation:'not performed',warning:'Heuristic estimates are not a guarantee.'};download('decoy-twin-report.json',JSON.stringify(report,null,2));});
  function download(name,text){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type:'application/json'}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);}
  $('refreshHistory').addEventListener('click',loadHistory);
  async function loadHistory(){try{const r=await api('/api/operations');const rows=r.operations||[];$('historyRows').innerHTML=rows.length?rows.map(o=>`<tr><td>${html(new Date(o.created_at).toLocaleString())}</td><td>${html(o.id.slice(0,8))}…</td><td>${o.entity_count}</td><td>${o.risk_estimate}/100 · ESTIMATED</td><td><span class="tag ${o.status==='MOCK_ACCEPTED'?'green':o.status==='REVIEW_PENDING'?'yellow':'blue'}">${html(o.status)}</span></td></tr>`).join(''):'<tr><td colspan="5" class="empty">No metadata available for this role yet.</td></tr>';}catch(e){$('historyRows').innerHTML=`<tr><td colspan="5" class="empty">${html(e.message)}</td></tr>`;}}
  async function loadWorkspaceData(){loadHistory();}
  $('tenantTest').addEventListener('click',()=>{const synthetic=[{segment:'regional-clinic'},{segment:'regional-clinic'},{segment:'regional-clinic'},{segment:'regional-clinic'},{segment:'regional-clinic'},{segment:'regional-clinic'},{segment:'pilot-team'},{segment:'pilot-team'}];const r=DecoyAttacker.tenantAccumulation(synthetic);$('tenantResult').innerHTML=`<b>${html(r.band)} · ${r.estimate}/100</b><br>${r.sampleCount} synthetic metadata records · ${r.distinctSegments} segments<br><span class="section-caption">${html(r.note)}</span>`;});
  $('refreshEmployees').addEventListener('click',loadEmployees);
  async function loadEmployees(){try{const r=await api('/api/employees');$('employeeRows').innerHTML=r.employees.map(u=>`<tr><td>${html(u.username)}</td><td>${html(u.display_name)}</td><td>${html(u.role)}</td><td>${u.active?'Active':'Disabled'} · demo</td></tr>`).join('');}catch(e){$('employeeRows').innerHTML=`<tr><td colspan="4" class="empty">${html(e.message)}</td></tr>`;}}
  async function loadAnalytics(){try{const r=await api('/api/analytics');const t=r.totals;for(const [id,val] of [['overviewOps',t.n],['overviewEntities',t.entities],['overviewReviews',t.pendingReviews],['overviewMock',r.operations.filter(x=>x.status==='MOCK_ACCEPTED').length],['analyticsOps',r.operations.length]])if($(id))$(id).textContent=val;const risk=Math.round(t.risk||0);if($('meanRisk'))$('meanRisk').textContent=`${risk}/100`;$('twinScore').textContent=`${100-risk}/100`;const rows=r.operations.slice(0,10),max=Math.max(1,...rows.map(o=>o.entity_count));const trend=rows.map(o=>`<div class="trend-row"><span>${html(new Date(o.created_at).toLocaleDateString())}</span><div class="trend-bar"><span style="width:${Math.max(3,o.entity_count/max*100)}%"></span></div><b>${o.entity_count} entities</b></div>`).join('')||'<p class="empty">No analytics metadata.</p>';if($('overviewChart'))$('overviewChart').innerHTML=trend;if($('analyticsChart'))$('analyticsChart').innerHTML=trend;}catch(e){if($('overviewChart'))$('overviewChart').innerHTML=`<p class="empty">${html(e.message)}</p>`;}}
  $('refreshAudit').addEventListener('click',loadAudit);
  async function loadAudit(){try{const r=await api('/api/audit');$('auditRows').innerHTML=r.events.map(e=>`<tr><td>${html(new Date(e.created_at).toLocaleString())}</td><td>${html(e.actor||'system')}</td><td>${html(e.event_type)}</td><td>${html((e.reference_id||'—').slice(0,12))}</td><td>${html(JSON.stringify(e.details))}</td></tr>`).join('')||'<tr><td colspan="5" class="empty">No audit events.</td></tr>';}catch(e){$('auditRows').innerHTML=`<tr><td colspan="5" class="empty">${html(e.message)}</td></tr>`;}}
  $('refreshReviews').addEventListener('click',loadReviews);
  async function loadReviews(){try{const r=await api('/api/reviews');const pending=r.cases.filter(c=>c.status==='PENDING').length;$('queueBadge').textContent=pending;state.reviews=r.cases;$('reviewRows').innerHTML=r.cases.length?r.cases.map(c=>`<article class="review-card"><div><h3>Review case ${html(c.id.slice(0,8))}… <span class="tag ${c.status==='PENDING'?'yellow':c.status==='APPROVED'?'green':'red'}">${html(c.status)}</span></h3><p>${html(c.reason)} · ${c.attempt_count} failed attempts</p><p>Created ${html(new Date(c.created_at).toLocaleString())} by ${html(c.created_by)}</p>${c.resolved_at?`<p>Resolved ${html(new Date(c.resolved_at).toLocaleString())}</p>`:''}</div><div class="review-actions">${c.status==='PENDING'?`<button class="button primary small" data-review="${html(c.id)}" data-decision="APPROVED">Approve</button><button class="button small" data-review="${html(c.id)}" data-decision="REJECTED">Reject</button>`:''}</div></article>`).join(''):'<p class="empty">No review cases. Three failed candidate validations create a durable case.</p>';$('reviewRows').querySelectorAll('[data-review]').forEach(b=>b.addEventListener('click',()=>resolveReview(b.dataset.review,b.dataset.decision)));}catch(e){$('reviewRows').innerHTML=`<p class="empty">${html(e.message)}</p>`;}}
  async function resolveReview(id,decision){const note=window.prompt(`Optional metadata-only decision note for ${decision.toLowerCase()}:`,'');if(note===null)return;try{await api(`/api/reviews/${encodeURIComponent(id)}/decision`,{method:'POST',body:{decision,note}});toast(`Case ${decision.toLowerCase()}.`);loadReviews();loadAnalytics();}catch(e){toast(e.message,true);}}
  async function loadProviders(){try{const r=await api('/api/providers');state.nebiusConfigured=Boolean(r.providers.find(p=>p.id==='nebius')?.configured);state.tavilyConfigured=Boolean(r.providers.find(p=>p.id==='tavily')?.configured);const markup=r.providers.map(p=>`<div class="provider-row"><div><b>${html(p.name)}</b><small>${html(p.id)} · configured: ${p.configured?'yes':'no'}</small></div><span class="provider-status">${html(p.state)}</span></div>`).join('');for(const id of ['providerList','shadowProviders','securityProviders'])if($(id))$(id).innerHTML=markup;if($('retrievalEnabled'))$('retrievalEnabled').disabled=!state.tavilyConfigured;}catch(e){$('providerList').textContent=e.message;}}
  async function loadSecurityModel(){try{const r=await api('/api/security-model');$('securityModel').innerHTML=[['Acceptance model',r.acceptanceStatus],['Raw prompts',r.localClientPlane.rawPrompts],['Mappings',r.localClientPlane.replacementMappings],['Mock payload persisted',String(r.mockExternalPlane.persistsPayload)],['Provider call',String(r.mockExternalPlane.providerCall)],['Controls',r.controls.join(' · ')]].map(([k,v])=>`<div class="summary-row"><span>${html(k)}</span><b>${html(v)}</b></div>`).join('');}catch(e){$('securityModel').textContent=e.message;}}
  $('scanShadow').addEventListener('click',()=>{const text=$('shadowInput').value;const tools=['ChatGPT','Claude','Gemini','Copilot','Perplexity','DeepSeek','Grok'];const found=tools.filter(t=>new RegExp(`\\b${t}\\b`,'i').test(text));$('shadowResult').innerHTML=`<b>${found.length?`${found.length} possible tool reference(s)`:'No configured tool names found'}</b><br>${found.length?found.map(html).join(', '):'Inventory scan has no matches; this is not a complete discovery.'}<br><span class="section-caption">Local synthetic heuristic · not an endpoint or device inventory.</span>`;});
  $('loadShadowExample').addEventListener('click',()=>{$('shadowInput').value='Synthetic inventory note: Northstar demo team is evaluating ChatGPT and an unapproved browser extension.';});
  $('checkOfficialUrl').addEventListener('click',async()=>{try{const r=await api('/api/interfaces/tavily/validate',{method:'POST',body:{url:$('officialUrl').value.trim()}});$('officialResult').textContent=`${r.allowed?'ALLOWLIST MATCH':'NOT ALLOWLISTED'} · live lookup: no · ${r.message}`;}catch(e){$('officialResult').textContent=e.message;}});
  restoreSession();
})();
