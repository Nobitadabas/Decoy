const express = require('express');
const session = require('express-session');
const crypto = require('node:crypto');
const { SqliteSessionStore, verifyPassword } = require('./db');
const { providerStatus, isAllowedOfficialUrl } = require('./providers');

const ROLES = ['EMPLOYEE','ANALYST','ADMIN','REVIEWER'];
const id = () => crypto.randomUUID();
function createApp({db}) {
  const app = express();
  app.disable('x-powered-by');
  app.use((req,res,next)=>{
    res.set('X-Content-Type-Options','nosniff');
    res.set('Referrer-Policy','no-referrer');
    res.set('X-Frame-Options','DENY');
    res.set('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'");
    next();
  });
  app.use(express.json({limit:'10kb',strict:true}));
  app.use(session({
    name:'decoy.sid',secret:process.env.SESSION_SECRET||crypto.randomBytes(48).toString('hex'),
    store:new SqliteSessionStore(db),resave:false,saveUninitialized:false,
    cookie:{httpOnly:true,sameSite:'strict',secure:process.env.NODE_ENV==='production',maxAge:8*60*60*1000,path:'/'}
  }));
  const audit=(actor,event,ref=null,details={})=>db.prepare('INSERT INTO audit_logs(created_at,actor_id,event_type,reference_id,details_json) VALUES(?,?,?,?,?)').run(new Date().toISOString(),actor||null,event,ref,JSON.stringify(details));
  const userFromSession=req=>req.session.user||null;
  const auth=(req,res,next)=>{ if(!userFromSession(req)) return error(res,401,'AUTH_REQUIRED','Sign in to continue.'); next(); };
  const role=(...allowed)=>(req,res,next)=>{ if(!userFromSession(req))return error(res,401,'AUTH_REQUIRED','Sign in to continue.'); if(!allowed.includes(req.session.user.role))return error(res,403,'FORBIDDEN','Your role cannot perform this action.'); next(); };
  const mutation=(req,res,next)=>{
    const origin=req.get('origin');
    if(origin) { try { if(new URL(origin).host!==req.get('host') || new URL(origin).protocol!==`${req.protocol}:`) return error(res,403,'CROSS_ORIGIN_REJECTED','Cross-origin requests are not accepted.'); } catch { return error(res,403,'CROSS_ORIGIN_REJECTED','Invalid origin.'); } }
    if(req.get('x-decoy-request')!=='1') return error(res,403,'CSRF_REJECTED','Same-origin request marker required.');
    next();
  };
  const error=(res,status,code,message,details)=>res.status(status).json({error:{code,message,...(details?{details}:{})}});
  const exactKeys=(body,keys)=>body&&typeof body==='object'&&!Array.isArray(body)&&Object.keys(body).every(k=>keys.includes(k))&&keys.every(k=>Object.hasOwn(body,k));
  const boundedInt=(v,min,max)=>Number.isInteger(v)&&v>=min&&v<=max;

  const loginAttempts=new Map();
  app.post('/api/login',mutation,async(req,res)=>{
    if(!exactKeys(req.body,['username','password'])||typeof req.body.username!=='string'||typeof req.body.password!=='string'||req.body.username.length>50||req.body.password.length>200) return error(res,400,'VALIDATION_ERROR','Provide a valid username and password.');
    const key=`${req.ip}:${req.body.username.toLowerCase()}`, state=loginAttempts.get(key)||{count:0,until:0};
    if(state.until>Date.now()&&state.count>=8) return error(res,429,'LOGIN_THROTTLED','Too many attempts. Try again later.');
    const account=verifyPassword(db,req.body.username.toLowerCase(),req.body.password);
    if(!account){ state.count=state.until>Date.now()?state.count+1:1; state.until=Date.now()+15*60*1000; loginAttempts.set(key,state); audit(null,'login.denied',null,{username:req.body.username.slice(0,40)}); return error(res,401,'INVALID_CREDENTIALS','Username or password is not correct.'); }
    loginAttempts.delete(key);
    req.session.regenerate(err=>{
      if(err) return error(res,500,'SESSION_ERROR','Unable to create a session.');
      req.session.user=account;
      req.session.save(saveErr=>{if(saveErr)return error(res,500,'SESSION_ERROR','Unable to save session.');audit(account.id,'login.succeeded');res.json({user:account});});
    });
  });
  app.post('/api/logout',mutation,auth,(req,res)=>{const uid=req.session.user.id;req.session.destroy(()=>{res.clearCookie('decoy.sid',{path:'/'});audit(uid,'logout');res.json({ok:true});});});
  app.get('/api/me',auth,(req,res)=>res.json({user:req.session.user}));
  app.get('/api/health',(req,res)=>res.json({status:'local-prototype',providers:providerStatus(),serverReceivesRawPrompts:false}));
  app.get('/api/providers',auth,(req,res)=>res.json(providerStatus()));
  app.get('/api/policies',auth,(req,res)=>res.json({localClientPlane:'Browser-only processing of raw prompt and mappings',mockExternalPlane:'Only approved transformed context and coarse metadata; mock acceptance stores metadata only',rawPromptStorage:false,mappingStorage:false,providerCallsEnabled:false,regenerationFailureLimit:3,reviewRequiredAfterFailures:true,roles:ROLES}));
  app.get('/api/operations',auth,(req,res)=>{
    const isPrivileged=['ANALYST','ADMIN','REVIEWER'].includes(req.session.user.role);
    const rows=isPrivileged
      ? db.prepare('SELECT id,created_at,entity_count,risk_estimate,transform_count,status,payload_bytes FROM operations ORDER BY created_at DESC LIMIT 100').all()
      : db.prepare('SELECT id,created_at,entity_count,risk_estimate,transform_count,status,payload_bytes FROM operations WHERE user_id=? ORDER BY created_at DESC LIMIT 100').all(req.session.user.id);
    res.json({operations:rows});
  });
  app.get('/api/analytics',role('ANALYST','ADMIN','REVIEWER'),(req,res)=>{
    const operations=db.prepare('SELECT COUNT(*) n,COALESCE(SUM(entity_count),0) entities,COALESCE(AVG(risk_estimate),0) risk,COALESCE(SUM(transform_count),0) transforms FROM operations').get();
    const reviews=db.prepare("SELECT COUNT(*) n FROM review_cases WHERE status='PENDING'").get().n;
    const rows=db.prepare('SELECT id,created_at,entity_count,risk_estimate,transform_count,status,payload_bytes FROM operations ORDER BY created_at DESC LIMIT 50').all();
    res.json({totals:{...operations,pendingReviews:reviews},operations:rows});
  });
  app.get('/api/employees',role('ADMIN'),(req,res)=>res.json({employees:db.prepare('SELECT id,username,display_name,role,active,created_at FROM users ORDER BY id').all()}));
  app.post('/api/operations',mutation,auth,(req,res)=>{
    const keys=['entityCount','riskEstimate','transformCount','status','payloadBytes'];
    if(!exactKeys(req.body,keys)||!boundedInt(req.body.entityCount,0,500)||!boundedInt(req.body.riskEstimate,0,100)||!boundedInt(req.body.transformCount,0,500)||!['LOCAL_ONLY','MOCK_ACCEPTED','REVIEW_PENDING'].includes(req.body.status)||!boundedInt(req.body.payloadBytes,0,6000))return error(res,400,'VALIDATION_ERROR','Operation must contain bounded metadata only; prompt and payload fields are not accepted.');
    const opId=id(),created=new Date().toISOString();
    db.prepare('INSERT INTO operations(id,user_id,created_at,entity_count,risk_estimate,transform_count,status,payload_bytes) VALUES(?,?,?,?,?,?,?,?)').run(opId,req.session.user.id,created,req.body.entityCount,req.body.riskEstimate,req.body.transformCount,req.body.status,req.body.payloadBytes);
    audit(req.session.user.id,'operation.recorded',opId,{entityCount:req.body.entityCount,status:req.body.status});
    res.status(201).json({id:opId,createdAt:created,status:req.body.status});
  });
  app.post('/api/mock-plane/submit',mutation,auth,(req,res)=>{
    const keys=['approved','approvedContext','entityCount','riskEstimate','transformCount'];
    if(!exactKeys(req.body,keys)||req.body.approved!==true||typeof req.body.approvedContext!=='string'||req.body.approvedContext.length<1||req.body.approvedContext.length>5000||!boundedInt(req.body.entityCount,0,500)||!boundedInt(req.body.riskEstimate,0,100)||!boundedInt(req.body.transformCount,0,500))return error(res,400,'VALIDATION_ERROR','Only an explicitly approved transformed context with bounded metadata is accepted.');
    const bytes=Buffer.byteLength(req.body.approvedContext,'utf8');
    const opId=id(),created=new Date().toISOString();
    db.prepare('INSERT INTO operations(id,user_id,created_at,entity_count,risk_estimate,transform_count,status,payload_bytes) VALUES(?,?,?,?,?,?,?,?)').run(opId,req.session.user.id,created,req.body.entityCount,req.body.riskEstimate,req.body.transformCount,'MOCK_ACCEPTED',bytes);
    audit(req.session.user.id,'mock_plane.accepted_metadata_only',opId,{bytes,entityCount:req.body.entityCount});
    res.status(202).json({id:opId,status:'MOCK_ACCEPTED',payloadStored:false,providerCalled:false,message:'Mock boundary accepted approved context in memory; payload was not persisted or sent to a provider.'});
  });
  app.post('/api/review-cases',mutation,auth,(req,res)=>{
    if(!exactKeys(req.body,['reason','attemptCount'])||req.body.attemptCount!==3||typeof req.body.reason!=='string'||req.body.reason.length<8||req.body.reason.length>180||/prompt|email|ssn|phone|value:/i.test(req.body.reason))return error(res,400,'VALIDATION_ERROR','Review case requires exactly three failures and a short metadata-only reason.');
    const caseId=id(),created=new Date().toISOString();
    db.prepare('INSERT INTO review_cases(id,created_at,created_by,reason,attempt_count,status) VALUES(?,?,?,?,3,\'PENDING\')').run(caseId,created,req.session.user.id,req.body.reason);
    audit(req.session.user.id,'review_case.created',caseId,{attemptCount:3});
    res.status(201).json({id:caseId,createdAt:created,status:'PENDING'});
  });
  app.get('/api/reviews',role('REVIEWER','ADMIN'),(req,res)=>res.json({cases:db.prepare('SELECT c.id,c.created_at,c.reason,c.attempt_count,c.status,c.resolved_at,u.username AS created_by FROM review_cases c JOIN users u ON u.id=c.created_by ORDER BY CASE c.status WHEN \'PENDING\' THEN 0 ELSE 1 END,c.created_at DESC LIMIT 100').all()}));
  app.post('/api/reviews/:id/decision',mutation,role('REVIEWER','ADMIN'),(req,res)=>{
    if(!exactKeys(req.body,['decision','note'])||!['APPROVED','REJECTED'].includes(req.body.decision)||typeof req.body.note!=='string'||req.body.note.length>300)return error(res,400,'VALIDATION_ERROR','Provide an APPROVED or REJECTED decision and a note of at most 300 characters.');
    const current=db.prepare('SELECT status FROM review_cases WHERE id=?').get(req.params.id);
    if(!current)return error(res,404,'NOT_FOUND','Review case not found.');
    if(current.status!=='PENDING')return error(res,409,'CASE_ALREADY_RESOLVED','Review case is already resolved.');
    const now=new Date().toISOString();
    db.prepare('UPDATE review_cases SET status=?,resolved_by=?,resolved_at=?,decision_note=? WHERE id=? AND status=\'PENDING\'').run(req.body.decision,req.session.user.id,now,req.body.note,req.params.id);
    audit(req.session.user.id,'review_case.resolved',req.params.id,{decision:req.body.decision});
    res.json({id:req.params.id,status:req.body.decision,resolvedAt:now});
  });
  app.get('/api/audit',role('ANALYST','ADMIN','REVIEWER'),(req,res)=>res.json({events:db.prepare('SELECT a.id,a.created_at,a.event_type,a.reference_id,a.details_json,u.username AS actor FROM audit_logs a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.id DESC LIMIT 100').all().map(a=>({...a,details:JSON.parse(a.details_json),details_json:undefined}))}));
  app.post('/api/interfaces/tavily/validate',mutation,auth,(req,res)=>{
    if(!exactKeys(req.body,['url'])||typeof req.body.url!=='string'||req.body.url.length>2048)return error(res,400,'VALIDATION_ERROR','Provide one URL.');
    const allowed=isAllowedOfficialUrl(req.body.url);
    audit(req.session.user.id,'tavily.allowlist.checked',null,{allowed});
    res.json({allowed,liveLookup:false,status:'interface-only',message:allowed?'Official-domain URL passed local allowlist; no lookup was performed.':'URL is outside the configured official-domain allowlist.'});
  });
  app.get('/api/security-model',auth,(req,res)=>res.json({localClientPlane:{rawPrompts:'browser only',replacementMappings:'browser memory only',processing:'local JavaScript'},mockExternalPlane:{receives:'approved transformed context plus coarse metadata',persistsPayload:false,providerCall:false},controls:['same-origin custom request marker','strict session cookie','role checks','bounded schemas','SQLite metadata-only audit'],acceptanceStatus:'pending manual/automated test execution'}));
  app.use('/api', (req,res)=>error(res,404,'NOT_FOUND','API route not found.'));
  app.use(express.static(require('node:path').join(__dirname,'..','public'),{index:'index.html',etag:true,maxAge:0}));
  app.use((err,req,res,next)=>{
    if(res.headersSent)return next(err);
    if(err.type==='entity.too.large')return error(res,413,'REQUEST_TOO_LARGE','Request body exceeds the configured limit.');
    if(err instanceof SyntaxError && 'body' in err)return error(res,400,'INVALID_JSON','Request body must be valid JSON.');
    console.error('Unhandled request error:',err.message);
    return error(res,500,'INTERNAL_ERROR','Unexpected local server error.');
  });
  return app;
}
module.exports={createApp};
