'use strict';
// NS SR official-source diagnostics + restricted, authenticated source relay.
// Public diagnostics remain read-only. No user-supplied arbitrary host is fetched.
const http = require('node:http');
const https = require('node:https');
const crypto = require('node:crypto');
const {lookup} = require('node:dns').promises;
const PORT = Number(process.env.PORT || 10000);
const TOKEN = String(process.env.NSSR_PROXY_TOKEN || '');
const MAX_REQUEST_BYTES = 12 * 1024;
const MAX_SOURCE_BYTES = 16 * 1024 * 1024;
const targets = [
  ['NSSR_HTTPS_HOME', 'https://www.nsud.sk/'],
  ['NSSR_OPENDATA', 'https://www.nsud.sk/ws/opendata.php?getDecision&id=124230'],
  ['NSSR_F018_PDF', 'https://www.nsud.sk/data/att/659/873803.b15efc.pdf'],
  ['NSSR_HTTP_CONTROL', 'http://www.nsud.sk/'],
  ['JUSTICE_HTTPS_CONTROL', 'https://www.justice.gov.sk/'],
  ['HB_NORM_PORTAL', 'https://www.transparenz.bremen.de/vorschriften-72741'],
  ['HB_NORM_SEARCH', 'https://www.transparenz.bremen.de/vorschriften-72741?id=72743&gsid=kogis_tp_berlin01.c.60176.de&_article_id=72743&fulltext=Bremische%20Landesverfassung&fileCnt=on&skip=0&max=50'],
  ['HB_OVG_CASE_LIST', 'https://www.oberverwaltungsgericht.bremen.de/entscheidungen/entscheidungsuebersicht-11265?max=100&skip=0'],
  ['HB_NORM_HTTP_CONTROL', 'http://www.transparenz.bremen.de/vorschriften-72741'],
  ['HB_OVG_HTTP_CONTROL', 'http://www.oberverwaltungsgericht.bremen.de/entscheidungen/entscheidungsuebersicht-11265']
];
const report = {
  title: 'NS SR and Bremen (HB) connectivity test — Render instance',
  info: 'Single outbound probe on server startup. Browser access to this JSON never triggers new requests.',
  started_at: new Date().toISOString(), completed_at: null,
  region: process.env.RENDER_REGION || 'not supplied by Render',
  status: 'running', dns: null, bremen_dns: null, results: []
};
async function resolveDns() {
  try { return {ok:true,addresses:await lookup('www.nsud.sk',{all:true})}; }
  catch(err) { return {ok:false,code:err.code || 'DNS_ERROR',message:String(err.message || err)}; }
}
async function resolveBremenDns() {
  const output=[];
  for (const host of ['www.transparenz.bremen.de','www.oberverwaltungsgericht.bremen.de']) {
    try { output.push({host,ok:true,addresses:await lookup(host,{all:true})}); }
    catch(err) { output.push({host,ok:false,code:err.code || 'DNS_ERROR',message:String(err.message || err)}); }
  }
  return output;
}
function probe(label,urlString) {
  return new Promise(resolve => {
    const started=Date.now(); let settled=false;
    const finish=value=>{if(settled)return;settled=true;resolve({label,url:urlString,elapsed_ms:Date.now()-started,...value});};
    const address=new URL(urlString);
    const transport=address.protocol==='https:'?https:http;
    const req=transport.get(urlString,{timeout:10000,headers:{'User-Agent':'NSSR-connectivity-diagnostic/1.0',Accept:'*/*'}},res=>{
      finish({outcome:'http_response',status_code:res.statusCode,remote_ip:res.socket?.remoteAddress || null,
        location:res.headers.location || null,content_type:res.headers['content-type'] || null});
      res.destroy();
    });
    req.on('timeout',()=>req.destroy(Object.assign(new Error('Connection timed out'),{code:'ETIMEDOUT'})));
    req.on('error',err=>finish({outcome:'connection_error',code:err.code || null,message:String(err.message || err)}));
  });
}
function json(res,status,data) {
  if(res.headersSent)return;
  res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});
  res.end(JSON.stringify(data));
}
function tokenMatches(req) {
  if(!TOKEN || Buffer.byteLength(TOKEN,'utf8') < 32)return false;
  const auth=String(req.headers.authorization || '');
  if(!auth.startsWith('Bearer '))return false;
  const a=Buffer.from(auth.slice(7),'utf8'),b=Buffer.from(TOKEN,'utf8');
  return a.length===b.length && crypto.timingSafeEqual(a,b);
}
function validateOfficialTarget(rawUrl,method) {
  if(typeof rawUrl!=='string' || rawUrl.length>3000 || !['GET','POST'].includes(method))return null;
  let u;
  try {u=new URL(rawUrl);}catch{return null;}
  if(u.protocol!=='https:' || !['www.nsud.sk','nsud.sk'].includes(u.hostname) ||
     u.port || u.username || u.password || u.hash || u.search.length>2400)return null;
  const p=u.pathname;
  const decision = /^\/rozhodnutia\/(?:[a-z0-9-]{1,100}\/)?$/i.test(p);
  const collection = p==='/zbierka-stanovisk-a-rozhodnuti/';
  const api = p==='/ws/opendata.php';
  const pdf = /^\/data\/att\/(?:[a-z0-9-]+\/)?[a-z0-9._-]+\.pdf$/i.test(p);
  if(!decision && !collection && !api && !pdf)return null;
  if(method==='POST' && !collection)return null;
  return u;
}
function officialHeaders(incoming,method,contentType) {
  const out={'User-Agent':'NSSR-source-relay/1.0 (+official-document-fetch)',Accept:'*/*'};
  const h=incoming && typeof incoming==='object'?incoming:{};
  const accept=String(h.Accept || h.accept || '').slice(0,150);
  if(/^[\w\s,;.*\/+=-]+$/.test(accept))out.Accept=accept;
  const cookie=String(h.Cookie || h.cookie || '');
  if(/^PHPSESSID=[A-Za-z0-9_-]{5,100}$/.test(cookie))out.Cookie=cookie;
  const referer=String(h.Referer || h.referer || '');
  if(/^https:\/\/(?:www\.)?nsud\.sk\/[a-z0-9\/?=&%._-]*$/i.test(referer))out.Referer=referer;
  if(method==='POST')out['Content-Type']=contentType;
  return out;
}
function receiveBody(req) {
  return new Promise((resolve,reject)=>{
    const chunks=[];let size=0;
    req.on('data',chunk=>{
      size+=chunk.length;
      if(size>MAX_REQUEST_BYTES){reject(new Error('REQUEST_TOO_LARGE'));req.destroy();return;}
      chunks.push(chunk);
    });
    req.on('end',()=>resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error',reject);
  });
}
function requestOfficial(url,method,headers,payload) {
  return new Promise((resolve,reject)=>{
    const upstream=https.request({protocol:'https:',hostname:url.hostname,port:443,
      path:url.pathname+url.search,method,headers,timeout:22000},response=>{
      const chunks=[];let size=0;
      response.on('data',chunk=>{
        size+=chunk.length;
        if(size>MAX_SOURCE_BYTES){upstream.destroy(new Error('SOURCE_TOO_LARGE'));return;}
        chunks.push(chunk);
      });
      response.on('end',()=>resolve({status:response.statusCode,headers:response.headers,body:Buffer.concat(chunks)}));
      response.on('error',reject);
    });
    upstream.on('timeout',()=>upstream.destroy(new Error('SOURCE_TIMEOUT')));
    upstream.on('error',reject);
    if(method==='POST' && payload)upstream.write(payload);
    upstream.end();
  });
}
async function relay(req,res) {
  if(req.method!=='POST')return json(res,405,{error:'method not allowed'});
  if(!TOKEN || Buffer.byteLength(TOKEN,'utf8')<32)return json(res,503,{error:'relay not configured'});
  if(!tokenMatches(req))return json(res,401,{error:'unauthorized'});
  let input;
  try {input=JSON.parse(await receiveBody(req));}
  catch {return json(res,400,{error:'invalid request JSON'});}
  const method=String(input.method || 'GET').toUpperCase();
  const url=validateOfficialTarget(input.url,method);
  if(!url)return json(res,400,{error:'source URL or method not allowed'});
  const contentType=String(input.contentType || 'application/x-www-form-urlencoded');
  if(method==='POST' && !['application/x-www-form-urlencoded','application/json'].includes(contentType))
    return json(res,400,{error:'content type not allowed'});
  const payload=input.payload==null?'':String(input.payload);
  if(Buffer.byteLength(payload,'utf8')>8000)return json(res,400,{error:'POST content too large'});
  const headers=officialHeaders(input.headers,method,contentType);
  if(method==='POST')headers['Content-Length']=Buffer.byteLength(payload,'utf8');
  try {
    const upstream=await requestOfficial(url,method,headers,payload);
    if(upstream.status>=300 && upstream.status<400)
      return json(res,502,{error:'official source redirect not followed',upstream_status:upstream.status});
    const replyHeaders={
      'Content-Type':upstream.headers['content-type'] || 'application/octet-stream',
      'Cache-Control':'no-store','X-NSSR-Proxy':'nssr-relay-v1',
      'X-NSSR-Upstream-Status':String(upstream.status)
    };
    // Preserve the official PHP session for the F018 year-filter POST.
    if(upstream.headers['set-cookie'])replyHeaders['Set-Cookie']=upstream.headers['set-cookie'];
    res.writeHead(upstream.status,replyHeaders);
    res.end(upstream.body);
  }catch(err){return json(res,502,{error:'official source fetch failed',reason:String(err.message || 'NETWORK_ERROR').slice(0,100)});}
}
// Bulgaria court relay — isolated namespace, same server and token.
const bgCourtsRelay = (() => {
'use strict';
// Additive Bulgaria transport for the existing Frankfurt server. No dependencies.
// Only public, already identified court endpoints. No redirects, cookies or credentials upstream.
const https = require('node:https');
const crypto = require('node:crypto');
const MAX_REQUEST = 12 * 1024;
const MAX_RESPONSE = 16 * 1024 * 1024;
const TIMEOUT = 22000;
function send(res, code, data) {
  if (res.destroyed || res.headersSent) return;
  res.writeHead(code, {'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});
  res.end(JSON.stringify(data));
}
function authorized(req, token) {
  const a = Buffer.from(String(req.headers.authorization || ''), 'utf8');
  const b = Buffer.from('Bearer ' + token, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a,b);
}
function validatedUrl(raw) {
  if (typeof raw !== 'string' || raw.length > 3000 || /[\r\n\\]/.test(raw)) return null;
  let u; try { u = new URL(raw); } catch { return null; }
  if (u.protocol !== 'https:' || u.username || u.password || u.port || u.hash) return null;
  const p = u.pathname;
  if (u.hostname === 'www.vks.bg') return p === '/search.html' && !u.search ? u : null;
  if (u.hostname === 'www.constcourt.bg') {
    if (p === '/bg/search-acts' && !u.search) return u;
    if (/^\/bg\/(?:act-\d+|case-\d+|dl-[a-f0-9]+)$/i.test(p) && !u.search) return u;
    if (p !== '/') return null;
    const keys = ['mode','year','number','act_type','judge','status','search'];
    if ([...u.searchParams.keys()].some(k => !keys.includes(k))) return null;
    if (u.searchParams.getAll('mode').length !== 1 || !['search_acts','search_cases'].includes(u.searchParams.get('mode'))) return null;
    return u;
  }
  if (u.hostname === 'sac.justice.bg') {
    const base = '/wp-json/vas/v1/edis/';
    if (!p.startsWith(base)) return null;
    const endpoint = p.slice(base.length);
    if (endpoint === 'bodies' || /^cases\/[a-zA-Z0-9_-]{1,100}$/.test(endpoint)) return !u.search ? u : null;
    if (endpoint === 'search') {
      const keys = ['reference_no','year','inst','predmet','material','department_id','reg_no','reg_year','kind','doc_type','appealed_case_no','appealed_case_year','administrative_body','ot_data','do_data','order','q','limit','offset'];
      return [...u.searchParams.keys()].every(k => keys.includes(k)) ? u : null;
    }
    if (endpoint === 'document' || endpoint === 'document/pdf') {
      if ([...u.searchParams.keys()].length !== 1 || u.searchParams.getAll('url').length !== 1) return null;
      const rawNested = u.searchParams.get('url');
      if (!/^https:\/\/info-adc\.justice\.bg\/courts\/portal\/edis\.nsf\/e_(?:act|document|protocol|reportslist)\.xsp\?[^#\s\\]+$/i.test(rawNested)) return null;
      let nested; try { nested = new URL(rawNested); } catch { return null; }
      return nested.hostname === 'info-adc.justice.bg' && !nested.username && !nested.password && !nested.port && !nested.hash ? u : null;
    }
  }
  return null;
}
function body(req) {
  return new Promise((resolve,reject) => {
    const chunks=[]; let size=0, tooLarge=false;
    req.on('data', c => { size += c.length; if(size > MAX_REQUEST) {tooLarge=true; chunks.length=0;} else if(!tooLarge) chunks.push(c); });
    req.on('end', () => tooLarge ? reject(new Error('REQUEST_TOO_LARGE')) : resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject); req.on('aborted', () => reject(new Error('REQUEST_ABORTED')));
  });
}
function requestOfficial(u, accept) {
  return new Promise((resolve,reject) => {
    const req = https.request({protocol:'https:',hostname:u.hostname,port:443,path:u.pathname+u.search,method:'GET',headers:{'User-Agent':'BHGY-BG-public-source-relay/1.0',Accept:accept,'Accept-Encoding':'identity'},timeout:TIMEOUT}, response => {
      const chunks=[]; let size=0;
      response.on('data', c => {size+=c.length; if(size>MAX_RESPONSE) req.destroy(Object.assign(new Error('SOURCE_TOO_LARGE'),{code:'SOURCE_TOO_LARGE'})); else chunks.push(c);});
      response.on('end', () => resolve({status:response.statusCode,headers:response.headers,body:Buffer.concat(chunks)}));
      response.on('aborted',()=>reject(Object.assign(new Error('SOURCE_ABORTED'),{code:'SOURCE_ABORTED'})));
      response.on('error',reject);
    });
    const timer=setTimeout(()=>req.destroy(Object.assign(new Error('SOURCE_TIMEOUT'),{code:'SOURCE_TIMEOUT'})),TIMEOUT);
    req.on('close',()=>clearTimeout(timer));
    req.on('timeout',()=>req.destroy(Object.assign(new Error('SOURCE_TIMEOUT'),{code:'SOURCE_TIMEOUT'})));
    req.on('error',reject); req.end();
  });
}
async function bgRelay(req,res) {
  if(req.method!=='POST') return send(res,405,{error:'method not allowed',relay:'bg-courts-v1'});
  const token=String(process.env.NSSR_PROXY_TOKEN || '');
  if(Buffer.byteLength(token,'utf8')<32) return send(res,503,{error:'relay not configured'});
  if(!authorized(req,token)) return send(res,401,{error:'unauthorized'});
  let input; try {input=JSON.parse(await body(req));} catch(e){return send(res,400,{error:e.message==='REQUEST_TOO_LARGE'?'request too large':'invalid request JSON'});}
  if(!input || typeof input!=='object' || String(input.method || 'GET').toUpperCase()!=='GET' || input.payload) return send(res,400,{error:'only GET source requests allowed'});
  const u=validatedUrl(input.url);
  if(!u) return send(res,400,{error:'source URL not allowed'});
  const rawAccept=String((input.headers||{}).Accept || '*/*');
  const accept=/^[\w\s,;.*\/+=-]{1,150}$/.test(rawAccept) && !/[\r\n]/.test(rawAccept)?rawAccept:'*/*';
  try {
    const upstream=await requestOfficial(u,accept);
    if(res.destroyed) return;
    const h={'Content-Type':upstream.headers['content-type']||'application/octet-stream','Cache-Control':'no-store','X-BG-Proxy':'bg-courts-v1','X-BG-Upstream-Status':String(upstream.status)};
    if(upstream.headers['content-encoding']) h['Content-Encoding']=upstream.headers['content-encoding'];
    // No redirect following and no upstream cookies. Preserve status for diagnostics.
    if(upstream.headers.location && /^[\x20-\x7e]{1,1000}$/.test(upstream.headers.location)) h['X-BG-Upstream-Location']=upstream.headers.location;
    res.writeHead(upstream.status,h); res.end(upstream.body);
  } catch(e) { return send(res,502,{error:'official source fetch failed',reason:String(e.code||'NETWORK_ERROR').slice(0,80)}); }
}
return bgRelay;

})();
// Netherlands — additive transport only. The existing SK/BG/HB code is unchanged.
// Open Data is the official machine interface. The separate browser-search API
// is disabled unless its automated use from this server has been authorized.
const NL_WEB_AUTHORIZED = process.env.NL_WEB_SEARCH_AUTHORIZED === 'true';
const NL_RELAY_BUILD = 'nl-courts-v1.0.0';
const NL_DATA_HOST = 'data.rechtspraak.nl';
const NL_WEB_HOST = 'uitspraken.rechtspraak.nl';
const NL_ECLI = /^ECLI:NL:[A-Z0-9]+:\d{4}:[A-Z0-9.]+$/i;
const nlReport = {build:NL_RELAY_BUILD,region:report.region,status:'running',
  started_at:new Date().toISOString(),completed_at:null,web_search_authorized:NL_WEB_AUTHORIZED,
  note:'Startup probes only; reading this report never contacts the sources.',results:[]};
let nlBusy=false, nlLastStart=0, nlWebBlocked=false;
function nlValidateTarget(raw, method, payload) {
  if(typeof raw!=='string'||raw.length>3000||/[\r\n\\]/.test(raw))return null;
  let u;try{u=new URL(raw);}catch{return null;}
  if(u.protocol!=='https:'||u.username||u.password||u.port||u.hash)return null;
  if(u.hostname===NL_DATA_HOST && method==='GET' && !payload){
    const p=u.searchParams;
    if(u.pathname==='/uitspraken/content'){
      if([...p.keys()].some(k=>!['id','return'].includes(k))||p.getAll('id').length!==1||!NL_ECLI.test(p.get('id'))||p.getAll('return').length>1||(p.has('return')&&p.get('return')!=='META'))return null;
      return {url:u,kind:'xml_document'};
    }
    if(u.pathname==='/uitspraken/zoeken'){
      const keys=['creator','type','date','subject','modified','return','replaces','max','from','sort'];
      if([...p.keys()].some(k=>!keys.includes(k)))return null;
      for(const k of ['return','max','from','sort'])if(p.getAll(k).length>1)return null;
      if(p.has('return')&&p.get('return')!=='DOC')return null;
      if(p.has('sort')&&!['ASC','DESC'].includes(p.get('sort')))return null;
      if(p.has('max')&&(!/^\d+$/.test(p.get('max'))||Number(p.get('max'))<1||Number(p.get('max'))>1000))return null;
      if(p.has('from')&&(!/^\d+$/.test(p.get('from'))||Number(p.get('from'))<1||!Number.isSafeInteger(Number(p.get('from')))))return null;
      if(p.getAll('date').length>2||p.getAll('modified').length>2)return null;
      return {url:u,kind:'xml_index'};
    }
  }
  if(u.hostname===NL_WEB_HOST&&u.pathname==='/api/zoek'&&!u.search&&method==='POST'){
    let v;try{v=JSON.parse(payload);}catch{return null;}
    if(!v||typeof v!=='object'||Array.isArray(v))return null;
    const keys=['StartRow','PageSize','ShouldReturnHighlights','ShouldCountFacets','SortOrder','SearchTerms','Contentsoorten','Rechtsgebieden','Instanties','DatumPublicatie','DatumUitspraak','Advanced','CorrelationId','Proceduresoorten'];
    if(Object.keys(v).some(k=>!keys.includes(k))||!Number.isInteger(v.StartRow)||v.StartRow<0||v.StartRow>1000000||!Number.isInteger(v.PageSize)||v.PageSize<1||v.PageSize>50)return null;
    if(!['Relevance','UitspraakDatumAsc','UitspraakDatumDesc'].includes(v.SortOrder))return null;
    if(!Array.isArray(v.SearchTerms)||v.SearchTerms.length>8||v.SearchTerms.some(x=>!x||typeof x.Term!=='string'||!x.Term.trim()||x.Term.length>500||x.Field!=='AlleVelden'||Object.keys(x).some(k=>!['Term','Field'].includes(k))))return null;
    for(const k of ['Contentsoorten','Rechtsgebieden','Instanties','Proceduresoorten']){
      if(!Array.isArray(v[k])||v[k].length>100||v[k].some(x=>!x||typeof x.Identifier!=='string'||x.Identifier.length>500||![1,2,3,4].includes(x.NodeType)||![1,2,3].includes(x.level)||Object.keys(x).some(y=>!['NodeType','Identifier','level'].includes(y))))return null;
    }
    for(const k of ['DatumPublicatie','DatumUitspraak'])if(!Array.isArray(v[k])||v[k].length)return null;
    if(!v.Advanced||v.Advanced.PublicatieStatus!=='AlleenGepubliceerd'||Object.keys(v.Advanced).length!==1)return null;
    if(typeof v.ShouldReturnHighlights!=='boolean'||typeof v.ShouldCountFacets!=='boolean'||! /^[a-f0-9]{32}$/i.test(v.CorrelationId||''))return null;
    return {url:u,kind:'web_search'};
  }
  return null;
}
function nlRequest(target, method, payload){
  return new Promise((resolve,reject)=>{
    const u=target.url,headers={'User-Agent':'BHGY-NL-official-source-relay/1.0',Accept:target.kind==='web_search'?'application/json':'application/xml,text/xml','Accept-Encoding':'identity'};
    if(method==='POST'){headers['Content-Type']='application/json';headers['Content-Length']=Buffer.byteLength(payload,'utf8');}
    const r=https.request({protocol:'https:',hostname:u.hostname,port:443,path:u.pathname+u.search,method,headers},response=>{
      const chunks=[];let size=0;
      response.on('data',c=>{size+=c.length;if(size>MAX_SOURCE_BYTES){r.destroy(new Error('SOURCE_TOO_LARGE'));return;}chunks.push(c);});
      response.on('end',()=>resolve({status:response.statusCode,headers:response.headers,body:Buffer.concat(chunks)}));
      response.on('aborted',()=>reject(new Error('SOURCE_ABORTED')));
      response.on('error',reject);
    });
    const timer=setTimeout(()=>r.destroy(new Error('SOURCE_TIMEOUT')),22000);
    r.on('close',()=>clearTimeout(timer));r.on('error',reject);
    if(method==='POST')r.write(payload);r.end();
  });
}
async function nlFetchLimited(target,method,payload){
  if(target.kind==='web_search'&&(!NL_WEB_AUTHORIZED||nlWebBlocked))throw Object.assign(new Error('WEB_SEARCH_NOT_AUTHORIZED_OR_BLOCKED'),{status:403});
  if(nlBusy||Date.now()-nlLastStart<1000)throw Object.assign(new Error('NL_RATE_LIMIT'),{status:429});
  nlBusy=true;nlLastStart=Date.now();
  try{
    const x=await nlRequest(target,method,payload);
    if(target.kind==='web_search'&&[401,403,429].includes(x.status))nlWebBlocked=true;
    if([301,302,303,307,308].includes(x.status))throw Object.assign(new Error('SOURCE_REDIRECT_NOT_FOLLOWED'),{status:502,upstream_status:x.status});
    return x;
  }finally{nlBusy=false;}
}
async function nlCourtsRelay(req,res){
  if(req.method!=='POST')return json(res,405,{error:'method not allowed'});
  if(!TOKEN||Buffer.byteLength(TOKEN,'utf8')<32)return json(res,503,{error:'relay not configured'});
  if(!tokenMatches(req))return json(res,401,{error:'unauthorized'});
  let input;try{input=JSON.parse(await receiveBody(req));}catch{return json(res,400,{error:'invalid request JSON'});}
  if(!input||typeof input!=='object'||Array.isArray(input))return json(res,400,{error:'invalid request object'});
  const method=String(input.method||'GET').toUpperCase();
  const payload=input.payload==null?'':typeof input.payload==='string'?input.payload:JSON.stringify(input.payload);
  if(Buffer.byteLength(payload,'utf8')>8000)return json(res,400,{error:'POST content too large'});
  const target=nlValidateTarget(input.url,method,payload);
  if(!target)return json(res,400,{error:'source URL, method or parameters not allowed'});
  try{
    const x=await nlFetchLimited(target,method,payload);
    if(res.destroyed)return;
    const h={'Content-Type':x.headers['content-type']||'application/octet-stream','Cache-Control':'no-store','X-NL-Proxy':NL_RELAY_BUILD,'X-NL-Upstream-Status':String(x.status),'X-NL-Source-Kind':target.kind};
    if(x.headers['content-encoding'])h['Content-Encoding']=x.headers['content-encoding'];
    if(x.headers['retry-after'])h['Retry-After']=x.headers['retry-after'];
    res.writeHead(x.status,h);res.end(x.body);
  }catch(e){if(e.status===429&&!res.headersSent)res.setHeader('Retry-After','1');return json(res,e.status||502,{error:e.message,upstream_status:e.upstream_status||null,web_search_blocked:nlWebBlocked});}
}
async function nlStartupProbes(){
  const tests=[
    ['NL_OPEN_DATA_INDEX','https://data.rechtspraak.nl/uitspraken/zoeken?return=DOC&max=1','GET',''],
    ['NL_OPEN_DATA_DOCUMENT','https://data.rechtspraak.nl/uitspraken/content?id=ECLI:NL:RVS:2014:1423','GET','']
  ];
  if(NL_WEB_AUTHORIZED){
    const payload={StartRow:0,PageSize:1,ShouldReturnHighlights:true,ShouldCountFacets:true,SortOrder:'Relevance',SearchTerms:[{Term:'tekortkoming in de nakoming',Field:'AlleVelden'}],Contentsoorten:[],Rechtsgebieden:[],Instanties:[],DatumPublicatie:[],DatumUitspraak:[],Advanced:{PublicatieStatus:'AlleenGepubliceerd'},CorrelationId:crypto.randomBytes(16).toString('hex'),Proceduresoorten:[]};
    tests.push(['NL_WEB_SEARCH','https://uitspraken.rechtspraak.nl/api/zoek','POST',JSON.stringify(payload)]);
  }
  for(const [label,url,method,payload] of tests){
    await new Promise(r=>setTimeout(r,1100));
    const started=Date.now();
    try{
      const target=nlValidateTarget(url,method,payload);if(!target)throw new Error('PROBE_VALIDATION_FAILED');
      const x=await nlFetchLimited(target,method,payload),t=x.body.toString('utf8');
      let shape=false,entry_count=null,full_text_present=null;
      if(x.status===200&&target.kind==='xml_index'){shape=/<(?:[\w-]+:)?feed\b/.test(t);entry_count=(t.match(/<(?:[\w-]+:)?entry(?:\s|>)/g)||[]).length;}
      if(x.status===200&&target.kind==='xml_document'){shape=/<open-rechtspraak\b/.test(t)&&/<dcterms:identifier>\s*ECLI:NL:RVS:2014:1423\s*<\/dcterms:identifier>/.test(t);full_text_present=/<(?:uitspraak|conclusie)\b/.test(t)&&/<para(?:\s|>)/.test(t);}
      if(x.status===200&&target.kind==='web_search'){try{const j=JSON.parse(t);shape=Array.isArray(j.Results)&&Number.isFinite(j.ResultCount);entry_count=shape?j.ResultCount:null;}catch{}}
      nlReport.results.push({label,url,method,http_status:x.status,content_type:x.headers['content-type']||null,bytes:x.body.length,response_shape_observed:shape,entry_count,full_text_present,elapsed_ms:Date.now()-started});
    }catch(e){nlReport.results.push({label,url,method,error:String(e.message||e),http_status:e.upstream_status||null,elapsed_ms:Date.now()-started});}
  }
  if(!NL_WEB_AUTHORIZED)nlReport.results.push({label:'NL_WEB_SEARCH',status:'not_tested',reason:'Provider authorization for automated browser API use not established. Official Open Data is independent.'});
  nlReport.status='completed';nlReport.completed_at=new Date().toISOString();
}
// Croatia — additive public-source transport. No alternate IP rotation or access-control bypass.
const HR_RELAY_BUILD='hr-courts-v1.0.6-proxy-transport';
// Native XPages tree protocol documented by hm53-byte/croatian-case-law (Apache-2.0).
const HR_AB_ACCESS_REVIEW_CONFIRMED=process.env.HR_AB_ACCESS_REVIEW_CONFIRMED==='true';
// Render uses multiple egress ranges. Only a pinned, independently checked proxy may carry HR court traffic.
const hrNet=require('node:net'),hrTls=require('node:tls');
function hrProxyConfig(raw,pinnedIp){
  if(!raw||!pinnedIp)return null;
  try{
    const u=new URL(raw),ip=String(pinnedIp).trim();
    const tlsProxy=u.protocol==='https:',plainProxy=u.protocol==='http:';
    if((!tlsProxy&&!plainProxy)||!/^[-a-z0-9]+\.usefixie\.com$/i.test(u.hostname)||hrNet.isIP(ip)!==4||!u.username||!u.password||u.pathname!=='/'||u.search||u.hash||(u.port&&u.port!==(tlsProxy?'443':'80')))return null;
    const oct=ip.split('.').map(Number);
    if(oct[0]===0||oct[0]===10||oct[0]===127||oct[0]>=224||oct[0]===169&&oct[1]===254||oct[0]===172&&oct[1]>=16&&oct[1]<=31||oct[0]===192&&oct[1]===168||oct[0]===100&&oct[1]>=64&&oct[1]<=127)return null;
    return {protocol:u.protocol,host:ip,tlsName:u.hostname,port:tlsProxy?443:80,auth:'Basic '+Buffer.from(decodeURIComponent(u.username)+':'+decodeURIComponent(u.password),'utf8').toString('base64')};
  }catch{return null;}
}
const HR_COURT_PROXY=hrProxyConfig(process.env.HR_COURT_PROXY_URL,process.env.HR_COURT_PROXY_IP);
const hrEgress={verified:false,checkedAt:0,lastAttempt:0,status:HR_COURT_PROXY?'pending':'not_configured',diagnostic:null};
function hrProxyAgent(proxy){
  const agent=new https.Agent({keepAlive:false,maxSockets:1});
  agent.createConnection=function(opts,callback){
    const host=opts.hostname||opts.host;
    if(!['odluke.sudovi.hr','api.ipify.org'].includes(host))return callback(new Error('HR_PROXY_TARGET_DENIED'));
    let done=false,socket=null,secure=null,timer=null,stage='proxy_tcp',connect;
    function fail(code){return Object.assign(new Error(code),{hrStage:stage});}
    function finish(err,value){if(done)return;done=true;clearTimeout(timer);if(err){if(secure)secure.destroy();else if(socket)socket.destroy();if(connect)connect.destroy();}callback(err,value);}
    const authority=host+':443';
    // Use the TLS hostname for authentication; resolve it to exactly the configured IPv4.
    const pinnedLookup=(name,options,cb)=>{
      if(name!==proxy.tlsName)return cb(new Error('HR_PROXY_DNS_NAME_MISMATCH'));
      if(options&&options.all)return cb(null,[{address:proxy.host,family:4}]);
      cb(null,proxy.host,4);
    };
    const encryptedProxy=proxy.protocol==='https:';
    const transport=encryptedProxy?https:http;
    connect=transport.request({hostname:proxy.tlsName,lookup:pinnedLookup,family:4,autoSelectFamily:false,...(encryptedProxy?{servername:proxy.tlsName,rejectUnauthorized:true}:{}),port:proxy.port,method:'CONNECT',path:authority,agent:false,headers:{Host:authority,'Proxy-Authorization':proxy.auth}});
    timer=setTimeout(()=>finish(fail('HR_PROXY_TIMEOUT_'+stage.toUpperCase())),12000);
    connect.on('socket',sock=>{
      sock.once('connect',()=>{stage=encryptedProxy?'proxy_tls':'proxy_connect_response';});
      sock.once('secureConnect',()=>{stage='proxy_connect_response';});
    });
    connect.on('error',e=>finish(fail('HR_PROXY_'+(/^[A-Z0-9_]+$/.test(e.code||'')?e.code:'CONNECT_FAILED'))));
    connect.on('response',res=>{res.resume();finish(fail('HR_PROXY_HTTP_STATUS_'+res.statusCode));});
    connect.on('connect',(res,sock,head)=>{
      socket=sock;if(done){sock.destroy();return;}
      if(res.statusCode!==200){finish(fail('HR_PROXY_CONNECT_STATUS_'+res.statusCode));return;}
      stage='destination_tls';if(head.length)sock.unshift(head);
      secure=hrTls.connect({socket:sock,servername:host,rejectUnauthorized:true,ALPNProtocols:['http/1.1']});
      secure.once('secureConnect',()=>finish(null,secure));
      secure.once('error',e=>finish(fail('HR_DESTINATION_'+(/^[A-Z0-9_]+$/.test(e.code||'')?e.code:'TLS_FAILED'))));
    });
    connect.end();
  };
  return agent;
}
async function hrVerifyEgress(){
  if(!HR_COURT_PROXY)throw Object.assign(new Error('HR_SINGLE_EGRESS_PROXY_NOT_CONFIGURED'),{status:503});
  if(hrEgress.verified&&Date.now()-hrEgress.checkedAt<1800000)return;
  if(hrEgress.status==='verification_failed'&&Date.now()-hrEgress.lastAttempt<60000)throw Object.assign(new Error('HR_SINGLE_EGRESS_IP_VERIFICATION_FAILED'),{status:503});
  hrEgress.verified=false;hrEgress.status='checking';hrEgress.lastAttempt=Date.now();
  hrEgress.diagnostic={stage:'ip_probe',status:'running',expected_ip:HR_COURT_PROXY.host};
  try{
    const x=await hrFetchRaw({url:new URL('https://api.ipify.org/?format=json'),kind:'court_ip_probe'},'GET',{Accept:'application/json','User-Agent':'BHGY-egress-diagnostic/1.0'},'');
    hrEgress.diagnostic.http_status=x.status;
    if(x.status!==200||x.body.length>1024)throw new Error('HR_IP_PROBE_HTTP_OR_SIZE_ERROR');
    let ip;try{ip=JSON.parse(x.body.toString('utf8')).ip;}catch{throw new Error('HR_IP_PROBE_INVALID_JSON');}
    if(hrNet.isIP(ip)!==4)throw new Error('HR_IP_PROBE_INVALID_IPV4');
    hrEgress.diagnostic.observed_ip=ip;
    if(ip!==HR_COURT_PROXY.host)throw new Error('HR_IP_PROBE_MISMATCH');
    hrEgress.verified=true;hrEgress.checkedAt=Date.now();hrEgress.status='verified';
    hrEgress.diagnostic.status='verified';
  }catch(e){
    const safe=String(e.message||'');
    hrEgress.diagnostic.stage=e.hrStage||'ip_probe_response';
    hrEgress.diagnostic.error=/^(?:HR_[A-Z0-9_]+|SOURCE_TIMEOUT|SOURCE_ABORTED|SOURCE_TOO_LARGE)$/.test(safe)?safe:'HR_IP_PROBE_TRANSPORT_ERROR';
    hrEgress.diagnostic.status='failed';
    hrEgress.status='verification_failed';throw Object.assign(new Error('HR_SINGLE_EGRESS_IP_VERIFICATION_FAILED'),{status:503});
  }
}

const HR_AB_ENABLED=process.env.HR_AB_RELAY_ENABLED==='true';
const hrReport={build:HR_RELAY_BUILD,region:report.region,status:'running',started_at:new Date().toISOString(),completed_at:null,
  court_single_ip_confirmed:false,constitutional_relay_enabled:HR_AB_ENABLED,constitutional_access_review_confirmed:HR_AB_ACCESS_REVIEW_CONFIRMED,
  note:'Court traffic requires pinned IPv4 and matching IP probe. HTTPS proxy preserves hostname-verified TLS; explicit HTTP proxy URL selects port 80 (proxy credentials unencrypted, destination TLS verified). No automatic downgrade, rotation or direct fallback. AB unchanged.',results:[]};
const hrBlocked={court:false,ab:false};
const hrStates={court:{busy:false,last:0},ab:{busy:false,last:0}};
const hrUuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const hrUnid=/^[a-f0-9]{32}$/i;
function hrValidateTarget(raw,method,payload){
  if(typeof raw!=='string'||raw.length>5000||/[\r\n\\]/.test(raw))return null;
  let u;try{u=new URL(raw);}catch{return null;}
  if(u.protocol!=='https:'||u.port||u.username||u.password||u.hash)return null;
  const p=u.pathname,q=u.searchParams,keys=[...q.keys()];
  const single=keys.every(k=>q.getAll(k).length===1);
  if(!single)return null;
  if(u.hostname==='odluke.sudovi.hr'&&method==='GET'&&!payload){
    if(p==='/Document/DisplayList'){
      if(!keys.length||keys.some(k=>!['q','pb','ecli','ct','sk','np','ev','zk','vu','os','zs','ts','us','prm','ostalo','vo','vp','pp','sg','dd_from','dd_to','fd_from','fd_to','sort','page'].includes(k)))return null;
      if(q.has('page')&&(!/^\d+$/.test(q.get('page'))||+q.get('page')<1||+q.get('page')>10000))return null;
      return {url:u,kind:'court',type:'search'};
    }
    if((p==='/Document/View'||p==='/Document/DownloadPDF')&&keys.length===1&&hrUuid.test(q.get('id')||''))return {url:u,kind:'court',type:p.endsWith('PDF')?'pdf':'document'};
    if(p==='/Document/FilterData'&&keys.length===2&&q.has('text')&&['court_registry','eurovoc','nomenklatura_prava','stvarno_kazalo','zakonsko_kazalo'].includes(q.get('type')))return {url:u,kind:'court',type:'filter'};
    if(p==='/Document/AdvancedSearch'&&!u.search)return {url:u,kind:'court',type:'form'};
  }
  if(u.hostname==='sljeme.usud.hr'){
    const base='/usud/praksaw.nsf/',lower=p.toLowerCase();
    if(method==='GET'&&!payload){
      if([base+'fsearchnew.xsp',base+'vsearchresults.xsp',base+'vsignaturapogodinizap.xsp'].includes(lower)&&!u.search)return {url:u,kind:'ab',type:'form'};
      if(lower===base+'fodluka.xsp'&&keys.length===2&&q.get('action')==='openDocument'&&hrUnid.test(q.get('documentId')||''))return {url:u,kind:'ab',type:'document'};
      if(/^\/usud\/praksaw\.nsf\/[a-f0-9]{32}\/(?:%24|\$)file\/[a-z0-9_% .()\-]+\.(?:pdf|docx)$/i.test(p)&&!u.search)return {url:u,kind:'ab',type:'attachment'};
    }
    if(method==='POST'&&lower===base+'vsignaturapogodinizap.xsp'&&keys.length===1&&q.has('$$ajaxid')){
      const f=new URLSearchParams(payload),a=[...f.keys()],view=f.get('$$viewid')||'',event=f.get('$$xspsubmitid')||'',exec=f.get('$$xspexecid')||'',ajax=q.get('$$ajaxid')||'';
      const allowedKeys=['$$viewid','$$xspsubmitid','$$xspexecid','$$xspsubmitvalue','$$xspsubmitscroll','view:_id1','view:_id1:_id2:_id3:ebSearchGlobal'];
      if(a.length!==allowedKeys.length||a.some(k=>!allowedKeys.includes(k)||f.getAll(k).length!==1)||!view||view==='[REDACTED]'||view.length>1500||/[\r\n]/.test(view))return null;
      const m=/^(view:_id1:_id2:_id3:callbackContent:fctView:_id38:rpView:\d{1,3}:_id45:(?:facetContent:rpCategory:\d{1,3}:_id49:)?)(_id46|_id50)$/.exec(event);
      if(!m||(m[1].includes('facetContent')?m[2]!=='_id50':m[2]!=='_id46')||exec!==m[1]+'divCategoryContainer'||ajax!==m[1]+'divContent'||f.get('$$xspsubmitscroll')!=='0|0'||f.get('$$xspsubmitvalue')!==''||f.get('view:_id1')!=='view:_id1'||f.get('view:_id1:_id2:_id3:ebSearchGlobal')!=='')return null;
      return {url:u,kind:'ab',type:'tree_post'};
    }
    if(method==='POST'&&[base+'fsearchnew.xsp',base+'vsearchresults.xsp'].includes(lower)&&keys.length===1&&q.has('$$ajaxid')){
      const f=new URLSearchParams(payload),event=f.get('$$xspsubmitid')||'',view=f.get('$$viewid')||'';
      if(!view||view==='[REDACTED]'||view.length>1500||[...f.keys()].some(k=>!/^\$\$[a-zA-Z0-9]+$|^view:[a-zA-Z0-9_:]+$/.test(k)))return null;
      if(lower.endsWith('fsearchnew.xsp')&&(q.get('$$ajaxid')!=='@none'||event!=='view:_id1:_id2:callbackContent:_id210'))return null;
      if(lower.endsWith('vsearchresults.xsp')&&(q.get('$$ajaxid')!=='view:_id1:_id2:callbackContent'||event!=='view:_id1:_id2:callbackContent:pager1__NextImage'))return null;
      return {url:u,kind:'ab',type:'form_post'};
    }
  }
  return null;
}
function hrHeaders(target,method,input,payload){
  const h={'User-Agent':'BHGY-HR-official-source-relay/1.0',Accept:'application/json, text/html, application/pdf, */*','Accept-Encoding':'identity'};
  const src=input&&input.headers||{};
  if(target.kind==='ab'){
    const cookie=String(src.Cookie||src.cookie||'');
    if(cookie){const pairs=cookie.split(/;\s*/);if(pairs.some(x=>! /^(?:SessionID|HASH_SessionID)=[A-Za-z0-9_+./=%-]{1,2048}$/.test(x)))throw Object.assign(new Error('INVALID_ANONYMOUS_SESSION_COOKIE'),{status:400});h.Cookie=pairs.join('; ');}
    const referer=String(src.Referer||src.referer||'');
    if(/^https:\/\/sljeme\.usud\.hr\/usud\/praksaw\.nsf\/(?:fSearchNew|vSearchResults|vSignaturaPoGodiniZap)\.xsp$/i.test(referer))h.Referer=referer;
    if(src['X-Requested-With']==='XMLHttpRequest')h['X-Requested-With']='XMLHttpRequest';
    if(method==='POST'){h['Content-Type']='application/x-www-form-urlencoded; charset=UTF-8';h['Content-Length']=Buffer.byteLength(payload,'utf8');}
  }
  return h;
}
function hrMultipart(payload,boundary){
  return [...new URLSearchParams(payload)].map(([k,v])=>'--'+boundary+'\r\nContent-Disposition: form-data; name="'+k+'"\r\n\r\n'+v+'\r\n').join('')+'--'+boundary+'--\r\n';
}
// Optional text-layer extraction from bytes already retrieved with authorization. No additional HTTP request, no OCR.
function hrPdfText(bytes){
  return new Promise(resolve=>{
    const {spawn}=require('node:child_process');let child;
    try{child=spawn('pdftotext',['-enc','UTF-8','-','-'],{stdio:['pipe','pipe','ignore'],shell:false});}catch{return resolve(null);}
    let chunks=[],size=0,done=false,timer;
    function finish(v){if(done)return;done=true;clearTimeout(timer);resolve(v);}
    timer=setTimeout(()=>{child.kill();finish(null);},8000);
    child.on('error',()=>finish(null));child.stdin.on('error',()=>{});
    child.stdout.on('data',b=>{size+=b.length;if(size>2*1024*1024){child.kill();finish(null);}else chunks.push(b);});
    child.on('close',code=>{const t=Buffer.concat(chunks).toString('utf8').replace(/\f/g,'\n').trim();finish(code===0&&t?t:null);});
    child.stdin.end(bytes);
  });
}
function hrFetchRaw(target,method,headers,payload){
  const u=target.url;
  return new Promise((resolve,reject)=>{
    const needsProxy=target.kind==='court'||target.kind==='court_ip_probe';
    if(needsProxy&&!HR_COURT_PROXY){reject(new Error('HR_SINGLE_EGRESS_PROXY_NOT_CONFIGURED'));return;}
    const agent=needsProxy?hrProxyAgent(HR_COURT_PROXY):undefined;
    const req=https.request({hostname:u.hostname,port:443,path:u.pathname+u.search,method,headers,...(agent?{agent}:{})},res=>{
      const chunks=[];let size=0;
      res.on('data',c=>{size+=c.length;if(size>MAX_SOURCE_BYTES){req.destroy(new Error('SOURCE_TOO_LARGE'));return;}chunks.push(c);});
      res.on('end',()=>resolve({status:res.statusCode,headers:res.headers,body:Buffer.concat(chunks)}));
      res.on('error',reject);res.on('aborted',()=>reject(new Error('SOURCE_ABORTED')));
    });
    const timer=setTimeout(()=>req.destroy(new Error('SOURCE_TIMEOUT')),22000);
    req.on('close',()=>{clearTimeout(timer);if(agent)agent.destroy();});req.on('error',reject);
    if(method==='POST')req.write(payload);req.end();
  });
}
async function hrFetchLimited(target,method,input,payload){
  if(target.kind==='court'&&!HR_COURT_PROXY)throw Object.assign(new Error('HR_SINGLE_EGRESS_PROXY_NOT_CONFIGURED'),{status:503});
  if(target.kind==='ab'&&!HR_AB_ENABLED)throw Object.assign(new Error('HR_AB_RELAY_NOT_ENABLED'),{status:503});
  if(target.kind==='ab'&&!HR_AB_ACCESS_REVIEW_CONFIRMED)throw Object.assign(new Error('HR_AB_ACCESS_REVIEW_REQUIRED'),{status:503});
  if(hrBlocked[target.kind])throw Object.assign(new Error('HR_SOURCE_BLOCKED_REVIEW_REQUIRED'),{status:403});
  const state=hrStates[target.kind];
  if(state.busy)throw Object.assign(new Error('HR_RELAY_BUSY'),{status:429});
  state.busy=true;
  try{
    if(target.kind==='court')await hrVerifyEgress();
    const wait=Math.max(0,1500-(Date.now()-state.last));if(wait)await new Promise(r=>setTimeout(r,wait));
    const h=hrHeaders(target,method,input,payload);let wire=payload;
    if(target.type==='tree_post'){const boundary='BHGY'+crypto.randomBytes(18).toString('hex');wire=hrMultipart(payload,boundary);h['Content-Type']='multipart/form-data; boundary='+boundary;h['Content-Length']=Buffer.byteLength(wire,'utf8');}
    state.last=Date.now();
    const x=await hrFetchRaw(target,method,h,wire);
    if([401,403,429].includes(x.status))hrBlocked[target.kind]=true;
    return x;
  }finally{state.busy=false;}
}
async function hrCourtsRelay(req,res){
  if(req.method!=='POST')return json(res,405,{error:'method not allowed'});
  if(!TOKEN||Buffer.byteLength(TOKEN,'utf8')<32)return json(res,503,{error:'relay not configured'});
  if(!tokenMatches(req))return json(res,401,{error:'unauthorized'});
  let input;try{input=JSON.parse(await receiveBody(req));}catch{return json(res,400,{error:'invalid request JSON'});}
  if(!input||typeof input!=='object'||Array.isArray(input))return json(res,400,{error:'invalid request object'});
  const method=String(input.method||'GET').toUpperCase(),payload=input.payload==null?'':String(input.payload);
  if(Buffer.byteLength(payload,'utf8')>9000)return json(res,400,{error:'POST content too large'});
  const target=hrValidateTarget(input.url,method,payload);
  if(!target)return json(res,400,{error:'source URL, method or parameters not allowed'});
  try{
    const x=await hrFetchLimited(target,method,input,payload);if(res.destroyed)return;
    const h={'Content-Type':x.headers['content-type']||'application/octet-stream','Cache-Control':'no-store','X-HR-Proxy':HR_RELAY_BUILD,'X-HR-Upstream-Status':String(x.status)};
    if(x.headers['content-encoding'])h['Content-Encoding']=x.headers['content-encoding'];
    if(x.headers['retry-after'])h['Retry-After']=x.headers['retry-after'];
    if(x.headers.location&&/^[\x20-\x7e]{1,2000}$/.test(x.headers.location))h['X-HR-Upstream-Location']=x.headers.location;
    // Only the two anonymous XPages session cookies, never authenticated cookies or relay credentials.
    if(target.kind==='ab'&&x.headers['set-cookie']){
      const cookies=x.headers['set-cookie'].filter(v=>/^(?:SessionID|HASH_SessionID)=/i.test(v));
      if(cookies.length)h['Set-Cookie']=cookies;
    }
    if(input.extract_pdf_text===true&&target.kind==='ab'&&target.type==='attachment'&&x.status===200&&x.body.subarray(0,5).toString('ascii')==='%PDF-'&&!x.headers['content-encoding']){const t=await hrPdfText(x.body);if(t){h['Content-Type']='text/plain; charset=utf-8';h['X-HR-PDF-Text']='pdftotext';h['X-HR-PDF-Source-Bytes']=String(x.body.length);res.writeHead(200,h);res.end(t);return;}h['X-HR-PDF-Warning']='Text-layer extraction unavailable; original PDF returned';}
    res.writeHead(x.status,h);res.end(x.body);
  }catch(e){if(e.status===429&&!res.headersSent)res.setHeader('Retry-After','1');return json(res,e.status||502,{error:String(e.message||e),relay:HR_RELAY_BUILD});}
}
function hrTcpProbe(host,port){
  return new Promise(resolve=>{
    const started=Date.now();let socket,timer,done=false;
    function finish(status,error){if(done)return;done=true;clearTimeout(timer);if(socket)socket.destroy();resolve({port,status,...(error?{error}:{}),elapsed_ms:Date.now()-started});}
    try{socket=hrNet.connect({host,port,family:4});socket.once('connect',()=>finish('reachable'));socket.once('error',e=>finish('failed',/^[A-Z0-9_]+$/.test(e.code||'')?e.code:'TCP_ERROR'));timer=setTimeout(()=>finish('failed','TCP_TIMEOUT'),5000);}catch{finish('failed','TCP_ERROR');}
  });
}
async function hrStartupProbes(){
  if(HR_COURT_PROXY){
    hrReport.court_proxy_transport=HR_COURT_PROXY.protocol;
    hrReport.court_proxy_tcp=await Promise.all([80,443].map(port=>hrTcpProbe(HR_COURT_PROXY.host,port)));
  }
  const tests=[
    ['HR_COURT_SEARCH','https://odluke.sudovi.hr/Document/DisplayList?q=povreda%20ugovora','court','search'],
    ['HR_COURT_DOCUMENT','https://odluke.sudovi.hr/Document/View?id=08c285a4-10ea-4515-86ef-7a9913caa2bd','court','document'],
    ['HR_AB_FORM','https://sljeme.usud.hr/usud/praksaw.nsf/fSearchNew.xsp','ab','form'],
    ['HR_AB_TREE','https://sljeme.usud.hr/usud/praksaw.nsf/vSignaturaPoGodiniZap.xsp','ab','tree'],
    ['HR_AB_DOCUMENT','https://sljeme.usud.hr/usud/praksaw.nsf/fOdluka.xsp?action=openDocument&documentId=C12570D30061CE54C1258E8F00370EA7','ab','document']
  ];
  for(const [label,url,kind,type] of tests){
    if(kind==='court'&&!HR_COURT_PROXY||kind==='ab'&&(!HR_AB_ENABLED||!HR_AB_ACCESS_REVIEW_CONFIRMED)||hrBlocked[kind]){hrReport.results.push({label,url,status:'not_tested',reason:hrBlocked[kind]?'Source refused access; operator review required.':kind==='court'?'Pinned single-IP proxy not configured.':!HR_AB_ENABLED?'AB relay not enabled.':'AB access review after HTTP 403 not confirmed.'});continue;}
    const started=Date.now();
    try{
      const t=hrValidateTarget(url,'GET','');if(!t)throw new Error('PROBE_VALIDATION_FAILED');
      const x=await hrFetchLimited(t,'GET',{},''),body=x.body.toString('utf8');
      const shape=x.status===200&&(kind==='court'?(type==='search'?/class=["'][^"']*search-results/.test(body):/class=["'][^"']*decision-text/.test(body)&&/class=["'][^"']*metadata/.test(body)):type==='form'?/\$\$viewid/.test(body):type==='tree'?/\$\$viewid/.test(body)&&/lblNazivKategorije/.test(body):/\.(?:pdf|docx)/i.test(body));
      hrReport.results.push({label,url,http_status:x.status,content_type:x.headers['content-type']||null,bytes:x.body.length,response_shape_observed:shape,elapsed_ms:Date.now()-started});
    }catch(e){hrReport.results.push({label,url,status:'error',error:String(e.message||e),elapsed_ms:Date.now()-started});}
  }
  hrReport.status='completed';hrReport.completed_at=new Date().toISOString();
}

// Madrid — bounded connectivity diagnostic only; no source relay or access-control bypass.
const ES_MADRID_DIAG_BUILD='es-madrid-diagnostic-v1.0.1';
const ES_MADRID_FORM_URL='https://sede.madrid.es/portal/site/tramites/menuitem.274ba9620d68b4f560c44cf5a8a409a0/?vgnextoid=6b3d814231ede410VgnVCM1000000b205a0aRCRD&vgnextchannel=6b3d814231ede410VgnVCM1000000b205a0aRCRD&vgnextfmt=default';
const esMadridReport={build:ES_MADRID_DIAG_BUILD,region:report.region,status:'running',started_at:new Date().toISOString(),completed_at:null,
  note:'One fixed HTTPS GET at startup. No redirects, retries, cookies sent, proxy or source relay. Report reads do not contact upstream.',result:null};
function esMadridProbe(){
  return new Promise(resolve=>{
    const started=Date.now();let settled=false,timer,req;
    function finish(v){if(settled)return;settled=true;clearTimeout(timer);resolve({url:ES_MADRID_FORM_URL,method:'GET',elapsed_ms:Date.now()-started,...v});}
    try{
      req=https.get(ES_MADRID_FORM_URL,{agent:false,headers:{'User-Agent':'BHGY-Madrid-connectivity-diagnostic/1.0',Accept:'text/html,application/xhtml+xml','Accept-Encoding':'identity'}},res=>{
        const h=res.headers,remote=res.socket?.remoteAddress||null,parts=[];let size=0,truncated=false;
        const cap=512*1024;
        function complete(){
          const body=Buffer.concat(parts).toString('utf8');
          const names=(h['set-cookie']||[]).map(v=>String(v).split('=',1)[0].trim()).filter(v=>/^[\w-]{1,80}$/.test(v));
          const deny=/access denied|request rejected|forbidden|acceso denegado/i.test(body);
          const challenge=/captcha|human verification|verify you are human/i.test(body);
          const form=/<input\b[^>]*\bname\s*=\s*["']buscador\.normativa\.texto1["']/i.test(body)&&/name\s*=\s*["']validaDatos["']/i.test(body);
          finish({outcome:'http_response',http_status:res.statusCode,remote_ip:remote,content_type:h['content-type']||null,body_bytes_inspected:size,body_truncated:truncated,
            response_header_names:Object.keys(h).filter(k=>/^(?:server|content-type|retry-after|via|x-akamai[-\w]*|akamai[-\w]*)$/i.test(k)),
            akamai_indicator_present:Object.keys(h).some(k=>/akamai/i.test(k))||/akamai|errors\.edgesuite\.net/i.test(body)||/akamai/i.test(h.server||''),
            access_denied_indicator:deny,human_verification_indicator:challenge,application_session_cookie_present:names.includes('JSESSIONID'),route_cookie_present:names.includes('ROUTEID'),response_cookie_names:[...new Set(names)],
            redirect_present:Boolean(h.location),form_shape_observed:form,form_access_verified:res.statusCode===200&&form&&!deny&&!challenge,access_cause_verified:false});
        }
        res.on('data',c=>{const left=cap-size;if(c.length>left){if(left>0)parts.push(c.subarray(0,left));size=cap;truncated=true;complete();res.destroy();return;}parts.push(c);size+=c.length;});
        res.on('end',complete);res.on('aborted',()=>finish({outcome:'connection_error',code:'SOURCE_ABORTED'}));res.on('error',e=>finish({outcome:'connection_error',code:e.code||'SOURCE_ERROR'}));
      });
      timer=setTimeout(()=>{finish({outcome:'connection_error',code:'SOURCE_TIMEOUT'});req.destroy();},15000);
      req.on('error',e=>finish({outcome:'connection_error',code:e.code||'NETWORK_ERROR'}));
    }catch(e){finish({outcome:'connection_error',code:e.code||'NETWORK_ERROR'});}
  });
}
async function esMadridStartupProbe(){
  esMadridReport.result=await esMadridProbe();
  esMadridReport.status='completed';esMadridReport.completed_at=new Date().toISOString();
}

// Madrid: restricted public-source transport; only after operator confirms authorized automated access.
const ES_MADRID_RELAY_BUILD='es-madrid-relay-v1.0.0';
const ES_MADRID_ACCESS_REVIEW_CONFIRMED=process.env.ES_MADRID_ACCESS_REVIEW_CONFIRMED==='true';
const ES_MADRID_RELAY_ENABLED=process.env.ES_MADRID_RELAY_ENABLED==='true';
const ES_MADRID_CHANNEL='6b3d814231ede410VgnVCM1000000b205a0aRCRD';
const ES_MADRID_SEARCH_PATH=new URL(ES_MADRID_FORM_URL).pathname;
const ES_MADRID_DETAIL_PATH='/portal/site/tramites/menuitem.5dd4485239c96e10f7a72106a8a409a0/';
const esMadridSessions=new Map();
const esMadridState={busy:false,last:0,blocked:false,blocked_reason:null,requests:0,last_upstream_status:null};
function esMadridEliPath(p){return /^\/eli\/es-md-01860896\/(?:odnz|reg|alia|est|iurb)\/\d{4}\/\d{2}\/\d{2}\/(?:\d+|\(\d+\)|%28\d+%29)\/(?:dof|con\/\d{8})\/spa\/(?:html|pdf)$/i.test(p);}
function esMadridTarget(raw){
  if(typeof raw!=='string'||raw.length>5000||/[\r\n\\]/.test(raw))return null;
  let u;try{u=new URL(raw);}catch{return null;}
  if(u.protocol!=='https:'||u.hostname!=='sede.madrid.es'||u.port||u.username||u.password||u.hash)return null;
  const p=u.pathname,q=u.searchParams,keys=[...q.keys()];
  if(keys.some(k=>q.getAll(k).length!==1)||keys.some(k=>(q.get(k)||'').length>1500||/[\r\n\x00]/.test(q.get(k)||'')))return null;
  if(esMadridEliPath(p))return !u.search?u:null;
  const common=['vgnextfmt','vgnextchannel','vgnextoid'];
  if(p===ES_MADRID_SEARCH_PATH){
    const allowed=common.concat(['buscar','buscador.normativa.texto1','optexto1','disposicion','tema','marginal2','marginal3','vigente','desde','hasta','orden','validaDatos','page']);
    if(keys.some(k=>!allowed.includes(k))||q.get('vgnextoid')!==ES_MADRID_CHANNEL||q.get('vgnextchannel')!==ES_MADRID_CHANNEL)return null;
    if(q.has('page')&&(!/^\d{1,4}$/.test(q.get('page'))||+q.get('page')>999))return null;
    if(q.has('optexto1')&&!['dentrotitulo','dentrotexto'].includes(q.get('optexto1')))return null;
    if(q.has('buscar')&&q.get('buscar')!=='true')return null;
  }else if(p===ES_MADRID_DETAIL_PATH||p==='/sites/v/index.jsp'){
    const oid=q.get('vgnextoid')||'';
    if(!/^[a-f0-9]{16}VgnVCM[a-z0-9]{10,40}RCRD$/i.test(oid)||q.get('vgnextchannel')!==ES_MADRID_CHANNEL)return null;
    const allowed=common.concat(p===ES_MADRID_DETAIL_PATH?['version','eli']:['version','target','titulo1','titulo2','titulo3','titulo4','titulo5','titulo6','titulo7','titulo8','titulo9']);
    if(keys.some(k=>!allowed.includes(k)))return null;
    if(q.has('eli')&&!esMadridEliPath(q.get('eli')))return null;
    if(q.has('version')&&q.get('version')!=='true')return null;
    if(p==='/sites/v/index.jsp'&&(q.get('target')!=='texto'||!/^\d{1,5}$/.test(q.get('titulo1')||'')||keys.some(k=>/^titulo\d$/.test(k)&&!/^\d{1,5}$/.test(q.get(k)))))return null;
  }else return null;
  if(q.has('vgnextfmt')&&q.get('vgnextfmt')!=='default')return null;
  return u;
}
function esMadridSession(id){
  const now=Date.now();for(const [k,s] of esMadridSessions)if(s.expires<=now)esMadridSessions.delete(k);
  if(id){if(!/^[a-f0-9]{48}$/.test(id))return null;const s=esMadridSessions.get(id);if(!s)return null;s.expires=now+600000;return s;}
  if(esMadridSessions.size>=64)return null;
  const s={id:crypto.randomBytes(24).toString('hex'),expires:now+600000,cookies:new Map()};esMadridSessions.set(s.id,s);return s;
}
function esMadridStoreCookies(session,headers){
  const names=[];for(const line of headers['set-cookie']||[]){
    const a=String(line).split(';'),m=/^([A-Za-z0-9_-]{1,80})=(.*)$/.exec(a.shift()||'');if(!m)continue;names.push(m[1]);
    // Never capture/replay anti-bot tokens, authenticated cookies or browser-supplied cookies.
    if(!['JSESSIONID','ROUTEID'].includes(m[1]))continue;
    const attrs={};for(const item of a){const i=item.indexOf('=');attrs[(i<0?item:item.slice(0,i)).trim().toLowerCase()]=i<0?'':item.slice(i+1).trim();}
    if(attrs.domain&&!['sede.madrid.es','.sede.madrid.es'].includes(attrs.domain.toLowerCase()))continue;
    if(attrs.path&&attrs.path!=='/')continue;
    if(!m[2]||attrs['max-age']==='0'||(attrs.expires&&Date.parse(attrs.expires)<=Date.now())){session.cookies.delete(m[1]);continue;}
    if(/^[A-Za-z0-9._~+%=-]{1,256}$/.test(m[2]))session.cookies.set(m[1],{value:m[2],expires:attrs['max-age']&&/^\d+$/.test(attrs['max-age'])?Date.now()+Number(attrs['max-age'])*1000:attrs.expires&&Number.isFinite(Date.parse(attrs.expires))?Date.parse(attrs.expires):session.expires});
  }return [...new Set(names)];
}
function esMadridSourceFetch(u,session){
  const h={'User-Agent':'BHGY-Madrid-official-source-relay/1.0',Accept:'text/html,application/xhtml+xml,application/pdf','Accept-Encoding':'identity','Accept-Language':'es-ES,es;q=0.9'};
  const pairs=[];for(const [k,v] of session.cookies){if(v.expires>Date.now())pairs.push(k+'='+v.value);else session.cookies.delete(k);}
  if(pairs.length)h.Cookie=pairs.join('; ');
  return new Promise((resolve,reject)=>{
    const req=https.request({hostname:u.hostname,port:443,path:u.pathname+u.search,method:'GET',headers:h,agent:false},res=>{
      const chunks=[];let size=0;res.on('data',c=>{size+=c.length;if(size>MAX_SOURCE_BYTES){req.destroy(new Error('SOURCE_TOO_LARGE'));return;}chunks.push(c);});
      res.on('end',()=>resolve({status:res.statusCode,headers:res.headers,body:Buffer.concat(chunks)}));res.on('aborted',()=>reject(new Error('SOURCE_ABORTED')));res.on('error',reject);
    });const timer=setTimeout(()=>req.destroy(new Error('SOURCE_TIMEOUT')),22000);req.on('close',()=>clearTimeout(timer));req.on('error',reject);req.end();
  });
}
function esMadridRefusal(x){
  if([401,403,429].includes(x.status))return 'HTTP_'+x.status;
  if(!/html/i.test(x.headers['content-type']||''))return null;
  const t=x.body.subarray(0,20000).toString('utf8');
  if(/<title\b[^>]*>[^<]*(?:access denied|request rejected|forbidden|captcha|human verification|verify you are human|acceso denegado|just a moment)/i.test(t)||/^\s*(?:access denied|request rejected|verify you are human)/i.test(t))return 'SOURCE_ACCESS_CHALLENGE';
  return null;
}
async function esMadridRelay(req,res){
  if(req.method!=='POST')return json(res,405,{error:'METHOD_NOT_ALLOWED'});
  if(!TOKEN||Buffer.byteLength(TOKEN,'utf8')<32)return json(res,503,{error:'ES_MADRID_TOKEN_NOT_CONFIGURED'});
  if(!tokenMatches(req))return json(res,401,{error:'UNAUTHORIZED'});
  if(!ES_MADRID_RELAY_ENABLED||!ES_MADRID_ACCESS_REVIEW_CONFIRMED)return json(res,503,{error:'ES_MADRID_ACCESS_REVIEW_REQUIRED'});
  if(esMadridState.blocked)return json(res,403,{error:'ES_MADRID_SOURCE_BLOCKED_REVIEW_REQUIRED'});
  if(!esMadridReport.result?.form_access_verified)return json(res,503,{error:'ES_MADRID_STARTUP_ACCESS_NOT_VERIFIED'});
  let input;try{input=JSON.parse(await receiveBody(req));}catch{return json(res,400,{error:'INVALID_JSON'});}
  if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).some(k=>!['url','session_id'].includes(k)))return json(res,400,{error:'INVALID_REQUEST'});
  const u=esMadridTarget(input.url);if(!u)return json(res,400,{error:'ES_MADRID_URL_NOT_ALLOWED'});
  if(esMadridState.busy)return json(res,429,{error:'ES_MADRID_RELAY_BUSY'});
  const session=esMadridSession(input.session_id);if(!session)return json(res,409,{error:'ES_MADRID_SESSION_UNAVAILABLE'});
  esMadridState.busy=true;
  try{
    const wait=Math.max(0,1200-(Date.now()-esMadridState.last));if(wait)await new Promise(r=>setTimeout(r,wait));
    esMadridState.last=Date.now();esMadridState.requests++;
    const x=await esMadridSourceFetch(u,session);esMadridState.last_upstream_status=x.status;
    const names=esMadridStoreCookies(session,x.headers),refusal=esMadridRefusal(x);
    if(refusal){esMadridState.blocked=true;esMadridState.blocked_reason=refusal;esMadridSessions.clear();}
    const reply={'Content-Type':x.headers['content-type']||'application/octet-stream','Cache-Control':'no-store','X-ES-Madrid-Relay':ES_MADRID_RELAY_BUILD,'X-ES-Upstream-Status':String(x.status),'X-ES-Response-Cookie-Names':names.join(','),'X-ES-App-Cookie-Names':[...session.cookies.keys()].join(',')};
    if(!refusal)reply['X-ES-Session-Id']=session.id;
    if(x.headers['content-encoding'])reply['Content-Encoding']=x.headers['content-encoding'];
    if(Object.keys(x.headers).some(k=>/akamai/i.test(k)))reply['X-ES-Akamai-Observed']='true';
    if(refusal==='SOURCE_ACCESS_CHALLENGE')reply['X-ES-Access-Challenge']='true';
    if(x.status>=300&&x.status<400&&x.headers.location){let dest;try{dest=new URL(x.headers.location,u).href;}catch{}if(!dest||!esMadridTarget(dest))return json(res,502,{error:'ES_MADRID_REDIRECT_NOT_ALLOWED'});reply['X-ES-Upstream-Location']=dest;}
    if(!res.destroyed){res.writeHead(200,reply);res.end(x.body);}
  }catch(e){return json(res,502,{error:'ES_MADRID_UPSTREAM_ERROR',reason:['SOURCE_TIMEOUT','SOURCE_TOO_LARGE','SOURCE_ABORTED'].includes(e.message)?e.message:'NETWORK_ERROR'});}
  finally{esMadridState.busy=false;}
}

const server=http.createServer((req,res)=>{
  if(req.url==='/api/es-madrid'){void esMadridRelay(req,res);return;}
  if(req.method==='GET'&&/^\/madrid\/?$/.test(req.url.split('?')[0]))return json(res,200,{...esMadridReport,relay_build:ES_MADRID_RELAY_BUILD,relay_enabled:ES_MADRID_RELAY_ENABLED,access_review_confirmed:ES_MADRID_ACCESS_REVIEW_CONFIRMED,relay_configured:Boolean(TOKEN&&Buffer.byteLength(TOKEN,'utf8')>=32),relay_state:{...esMadridState}});
  if(req.url==='/api/hr-courts') {void hrCourtsRelay(req,res);return;}
  if(req.method==='GET'&&req.url.split('?')[0]==='/croatia')return json(res,200,{...hrReport,court_single_ip_confirmed:hrEgress.verified&&Date.now()-hrEgress.checkedAt<1800000,court_proxy_configured:Boolean(HR_COURT_PROXY),court_egress_status:hrEgress.status,court_egress_diagnostic:hrEgress.diagnostic,court_egress_checked_at:hrEgress.checkedAt?new Date(hrEgress.checkedAt).toISOString():null,source_blocked:hrBlocked,relay_configured:Boolean(TOKEN&&Buffer.byteLength(TOKEN,'utf8')>=32)});
  // New routes only; legacy routing remains byte-for-byte below.
  if(req.url==='/api/nl-courts') {void nlCourtsRelay(req,res);return;}
  if(req.url==='/netherlands')return json(res,200,{...nlReport,web_search_blocked:nlWebBlocked,relay_configured:Boolean(TOKEN&&Buffer.byteLength(TOKEN,'utf8')>=32)});
  if(req.url==='/api/bg-courts') {void bgCourtsRelay(req,res);return;}
  if(req.url==='/api/nssr') {void relay(req,res);return;}
  if(req.url==='/health')return json(res,200,{status:'ok',relay_configured:Boolean(TOKEN && Buffer.byteLength(TOKEN,'utf8')>=32)});
  if(req.url==='/bremen')return json(res,200,{
    title:'Bremen (HB) official-source connectivity test',
    note:'A HTTP 200 response confirms connectivity only, not successful legal-text extraction.',
    started_at:report.started_at,completed_at:report.completed_at,region:report.region,
    status:report.status,dns:report.bremen_dns,results:report.results.filter(x=>x.label.startsWith('HB_'))
  });
  if(req.url==='/' || req.url==='/report')return json(res,200,report);
  return json(res,404,{error:'not found'});
});
server.listen(PORT,'0.0.0.0',async()=>{
  void esMadridStartupProbe().catch(()=>{esMadridReport.status='error';esMadridReport.completed_at=new Date().toISOString();});
  void hrStartupProbes().catch(e=>{hrReport.status='error';hrReport.completed_at=new Date().toISOString();hrReport.error=String(e.message||e);});
  void nlStartupProbes().catch(e=>{nlReport.status='error';nlReport.completed_at=new Date().toISOString();nlReport.error=String(e.message||e);});
  report.dns=await resolveDns();
  report.bremen_dns=await resolveBremenDns();
  for(const [label,url] of targets) report.results.push(await probe(label,url));
  report.completed_at=new Date().toISOString();
  report.status='completed';
});
