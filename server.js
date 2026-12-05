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


// LT: one startup-only, fixed-target connectivity diagnostic. No access-control bypass.
const ltDiagnostics=(()=>{
const BUILD = 'lt-frankfurt-connectivity-v1.0.0';
const SOURCES = [
  { id: 'LT006', origin: 'https://e-seimasx.lrs.lt/', search: 'https://e-seimasx.lrs.lt/portal/simpleSearch/lt', document: 'https://e-seimasx.lrs.lt/rs/legalact/TAD/TAIS.20466/', hosts: ['e-seimasx.lrs.lt','e-seimas.lrs.lt'] },
  { id: 'LT001', origin: 'https://www.e-tar.lt/', search: 'https://www.e-tar.lt/portal/lt/index', document: 'https://www.e-tar.lt/rs/legalact/93e66f30eee511f1a00ce3714d8fe201/', hosts: ['www.e-tar.lt','e-tar.lt'] }
];
const MAX_BYTES = 4 * 1024 * 1024;
function cookieUpdate(jar, url, lines) {
  const u = new URL(url);
  for (const line of lines || []) {
    const parts = line.split(';'); const first = parts.shift(); const i = first.indexOf('=');
    if (i <= 0) continue;
    const name = first.slice(0,i).trim(), value = first.slice(i+1).trim();
    if (!/^[\w!#$%&'*+.^`|~-]+$/.test(name) || /[\r\n]/.test(value)) continue;
    const attrs = Object.fromEntries(parts.map(p=>{const [k,...v]=p.trim().split('=');return [k.toLowerCase(),v.join('=')];}));
    const path = attrs.path && attrs.path.startsWith('/') ? attrs.path : (u.pathname.slice(0,u.pathname.lastIndexOf('/')+1) || '/');
    const key = `${u.hostname}\t${path}\t${name}`;
    if (attrs['max-age'] === '0' || (attrs.expires && Date.parse(attrs.expires) <= Date.now())) jar.delete(key);
    else jar.set(key,{host:u.hostname,path,name,value}); // intentionally host-bound; no cross-origin cookie forwarding
  }
}
function cookieHeader(jar, url) {
  const u = new URL(url);
  return [...jar.values()].filter(c=>c.host===u.hostname && (u.pathname===c.path || u.pathname.startsWith(c.path.endsWith('/')?c.path:c.path+'/'))).sort((a,b)=>b.path.length-a.path.length).map(c=>`${c.name}=${c.value}`).join('; ');
}
function request(url,cookie) {
  return new Promise((resolve,reject)=>{
    const headers={'User-Agent':'BLG-source-connectivity-diagnostic/1.0','Accept':'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.1','Accept-Encoding':'identity'};
    if(cookie) headers.Cookie=cookie;
    const req=https.get(url,{headers},res=>{
      const chunks=[]; let bytes=0;
      res.on('data',c=>{bytes+=c.length; if(bytes>MAX_BYTES) res.destroy(new Error('RESPONSE_SIZE_LIMIT'));else chunks.push(c);});
      res.on('error',reject);
      res.on('end',()=>resolve({status:res.statusCode,headers:res.headers,body:Buffer.concat(chunks).toString('utf8'),bytes}));
    });
    const timer=setTimeout(()=>req.destroy(new Error('REQUEST_TIMEOUT')),7000);
    req.on('close',()=>clearTimeout(timer));req.on('error',reject);
  });
}
function names(lines){return (lines||[]).map(s=>s.split('=',1)[0].trim()).filter(Boolean);}
async function probe(source,send=request){
  const jar=new Map(), trace=[]; let url=source.origin, phase='bootstrap', visited=new Set();
  for(let i=0;i<8;i++){
    try{
      if(visited.has(phase+' '+url))return {source_id:source.id,status:'redirect_loop',trace};
      visited.add(phase+' '+url);
      const cookie=cookieHeader(jar,url);const r=await send(url,cookie);const h=r.headers||{},body=r.body||'';
      const setCookies=Array.isArray(h['set-cookie'])?h['set-cookie']:h['set-cookie']?[h['set-cookie']]:[];
      cookieUpdate(jar,url,setCookies);
      const row={phase,url,method:'GET',http_status:r.status,server:h.server||null,cf_ray:h['cf-ray']||null,cf_mitigated:h['cf-mitigated']||null,retry_after:h['retry-after']||null,content_type:h['content-type']||null,response_bytes:r.bytes??Buffer.byteLength(body),request_cookie_names:names(cookie?cookie.split('; '):[]),response_cookie_names:names(setCookies),native_part_markers_present:/\b(?:id|name)=["']part_[\w.:-]+["']/i.test(body),jsf_viewstate_present:/name=["'](?:jakarta|javax)\.faces\.ViewState["']/i.test(body),block_indication:/<title>\s*(?:Access Denied|Forbidden|Just a moment)/i.test(body)?'access_or_challenge_page':null,response_sha256:crypto.createHash('sha256').update(body).digest('hex')};
      trace.push(row);
      if(r.status===401||r.status===403||r.status===429||row.block_indication||row.cf_mitigated==='challenge')return {source_id:source.id,status:'access_limited',trace};
      if(r.status>=300&&r.status<400&&h.location){
        const next=new URL(h.location,url);if(next.protocol!=='https:'||!source.hosts.includes(next.hostname)||next.username||next.password||next.port)return {source_id:source.id,status:'redirect_outside_allowlist',trace};
        url=next.href;continue;
      }
      if(r.status!==200)return {source_id:source.id,status:'http_error',trace};
      if(phase==='bootstrap'){if(url===source.search&&row.jsf_viewstate_present){phase='document';url=source.document;}else{phase='search_form';url=source.search;}continue;}
      if(phase==='search_form'){if(!row.jsf_viewstate_present)return {source_id:source.id,status:'http_200_form_unverified',trace};phase='document';url=source.document;continue;}
      return {source_id:source.id,status:row.native_part_markers_present?'document_markers_received':'http_200_document_unverified',trace};
    }catch(e){return {source_id:source.id,status:'transport_error',message:String(e.message||e),trace};}
  }
  return {source_id:source.id,status:'request_limit',trace};
}

const report={build:BUILD,region:process.env.RENDER_REGION||'not supplied by Render',started_at:null,completed_at:null,status:'not_started',results:[]};
async function start(){if(report.status!=='not_started')return;report.status='running';report.started_at=new Date().toISOString();try{for(const source of SOURCES){report.results.push(await probe(source));}report.status='completed';}catch(e){report.status='error';report.error=String(e.message||e);}finally{report.completed_at=new Date().toISOString();}}
return {report,start};
})();

// LT006 public e-Seimas transport; scoped authenticated relay, no challenge handling.
const ltRelay=(()=>{
  // Keep the deployed GAS client's exact protocol build identifier.
  const BUILD='lt-seimas-relay-v1.0.0',REVISION='1.0.2-edition-list-get',F='searchCompositeComponent:contentForm',T=F+':resultsTable',S=F+':searchButton';
  const sessions=new Map(), TTL=300000, MAX_SESSIONS=32, MAX_BYTES=15000000;
  let busy=false, blocked=false, lastStart=0;
  function target(raw,method){
    if(typeof raw!=='string'||raw.length>2000||/[\s\\]/.test(raw))return null;
    let u;try{u=new URL(raw);}catch{return null;}
    if(u.protocol!=='https:'||!['e-seimasx.lrs.lt','e-seimas.lrs.lt'].includes(u.hostname)||u.username||u.password||u.port||u.hash)return null;
    const p=u.pathname,id='(?:TAIS\\.\\d+|[a-fA-F0-9]{32})';
    // Native JSF form action, observed in HAR. Only POST on this exact path may carry buildNumber.
    if(method==='POST'){
      if(p!=='/portal/simpleSearch/lt')return null;
      if(u.search&&!/^\?buildNumber=[a-fA-F0-9]{40}$/.test(u.search))return null;
      return u;
    }
    if(method!=='GET')return null;
    // HAR-confirmed public version list, strictly one documentId and category=TAD.
    if(p==='/portal/legalActEditions/lt'){
      const pairs=[...u.searchParams.entries()];
      return pairs.length===2&&u.searchParams.getAll('documentId').length===1&&u.searchParams.getAll('category').length===1&&new RegExp('^'+id+'$').test(u.searchParams.get('documentId')||'')&&u.searchParams.get('category')==='TAD'?u:null;
    }
    if(u.search)return null;
    return p==='/'||p==='/portal/simpleSearch/lt'||new RegExp('^/rs/(?:legalact/TAD/'+id+'|actualedition/'+id+'/[A-Za-z0-9]+)/?$').test(p)||new RegExp('^/portal/legalActEditions/lt/TAD/'+id+'/?$').test(p)?u:null;
  }
  function validPost(payload){
    if(typeof payload!=='string'||Buffer.byteLength(payload)>10000)return false;
    const p=new URLSearchParams(payload),src=p.get('jakarta.faces.source');
    const common=['jakarta.faces.partial.ajax','jakarta.faces.source','jakarta.faces.partial.execute','jakarta.faces.partial.render','jakarta.faces.ViewState'];
    const search=[S,F+'_SUBMIT',F+':paramTitle',F+':titleSearchOptionSelect'];
    const page=['jakarta.faces.behavior.event','jakarta.faces.partial.event',...['_pagination','_first','_rows','_skipChildren','_encodeFeature','_rppDD','_selection'].map(x=>T+x)];
    if(![S,T].includes(src)||[...p.keys()].some(k=>!common.concat(src===S?search:page).includes(k)))return false;
    if([...new Set(p.keys())].some(k=>p.getAll(k).length>(k===T+'_rppDD'?2:1)))return false;
    if(p.get('jakarta.faces.partial.ajax')!=='true'||!p.get('jakarta.faces.ViewState')||p.get('jakarta.faces.ViewState').length>4000)return false;
    if(src===S)return p.get(S)===S&&p.get(F+'_SUBMIT')==='1'&&p.get('jakarta.faces.partial.execute')==='@all'&&p.get('jakarta.faces.partial.render')===F+':searchParamPane '+F+':resultsPanel navBarForm navForm lastEventsPanel'&&['PHRASE','ALL_WORDS'].includes(p.get(F+':titleSearchOptionSelect'))&&!!p.get(F+':paramTitle')&&p.get(F+':paramTitle').length<=500;
    const first=p.get(T+'_first'),rows=p.get(T+'_rows');
    return p.get('jakarta.faces.partial.execute')===T&&p.get('jakarta.faces.partial.render')===T&&p.get('jakarta.faces.behavior.event')==='page'&&p.get('jakarta.faces.partial.event')==='page'&&p.get(T+'_pagination')==='true'&&p.get(T+'_skipChildren')==='true'&&p.get(T+'_encodeFeature')==='true'&&/^\d{1,5}$/.test(first||'')&&['10','20','50'].includes(rows)&&Number(first)%Number(rows)===0&&p.getAll(T+'_rppDD').every(x=>['10','20','50'].includes(x))&&(!p.has(T+'_selection')||p.get(T+'_selection')==='');
  }
  function setCookies(s,u,lines){for(const line of lines||[]){const pieces=line.split(';'), first=pieces.shift(),i=first.indexOf('=');if(i<=0)continue;const name=first.slice(0,i).trim(),value=first.slice(i+1).trim();if(!['JSESSIONID','oam.Flash.RENDERMAP.TOKEN'].includes(name)||/[\r\n]/.test(value))continue;const a=Object.fromEntries(pieces.map(x=>{const [k,...v]=x.trim().split('=');return[k.toLowerCase(),v.join('=')];}));const path=a.path&&a.path.startsWith('/')?a.path:(u.pathname.slice(0,u.pathname.lastIndexOf('/')+1)||'/'), key=u.hostname+'\t'+path+'\t'+name;if(a['max-age']!==undefined&&Number(a['max-age'])<=0||a['max-age']===undefined&&a.expires&&Date.parse(a.expires)<=Date.now())s.jar.delete(key);else s.jar.set(key,{host:u.hostname,path,name,value});}}
  function cookies(s,u){return [...s.jar.values()].filter(c=>c.host===u.hostname&&(u.pathname===c.path||u.pathname.startsWith(c.path.endsWith('/')?c.path:c.path+'/'))).sort((a,b)=>b.path.length-a.path.length);}
  function request(u,method,payload,cs){return new Promise((resolve,reject)=>{
    const headers={'User-Agent':'BLG-source-connectivity-diagnostic/1.0','Accept':method==='POST'?'application/xml, text/xml, */*':'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.1','Accept-Encoding':'identity'};
    if(cs.length)headers.Cookie=cs.map(c=>c.name+'='+c.value).join('; ');
    if(method==='POST'){headers['Content-Type']='application/x-www-form-urlencoded; charset=UTF-8';headers['Content-Length']=Buffer.byteLength(payload);headers['Faces-Request']='partial/ajax';headers['X-Requested-With']='XMLHttpRequest';headers.Referer=u.origin+'/portal/simpleSearch/lt';}
    const req=https.request(u,{method,headers},res=>{const chunks=[];let size=0;res.on('data',c=>{size+=c.length;if(size>MAX_BYTES)res.destroy(new Error('SOURCE_TOO_LARGE'));else chunks.push(c);});res.on('aborted',()=>reject(new Error('SOURCE_ABORTED')));res.on('error',reject);res.on('end',()=>{try{let body=Buffer.concat(chunks);const enc=res.headers['content-encoding'];if(enc&&enc!=='identity'){const z=require('node:zlib'),opt={maxOutputLength:MAX_BYTES};body=enc==='gzip'?z.gunzipSync(body,opt):enc==='br'?z.brotliDecompressSync(body,opt):enc==='deflate'?z.inflateSync(body,opt):null;if(!body)throw Error('UNSUPPORTED_ENCODING');}resolve({status:res.statusCode,headers:res.headers,body});}catch(e){reject(e);}});});
    const timer=setTimeout(()=>req.destroy(new Error('SOURCE_TIMEOUT')),12000);req.on('close',()=>clearTimeout(timer));req.on('error',reject);req.end(method==='POST'?payload:undefined);
  });}
  function failure(code,status,trace){return Object.assign(new Error(code),{status,trace});}
  async function fetchSource(s,u,method,payload,trace,send=request){for(let i=0;i<5;i++){
    if(s.calls>=20)throw failure('SOURCE_REQUEST_LIMIT',429,trace);
    const pause=300-(Date.now()-lastStart);if(pause>0)await new Promise(r=>setTimeout(r,pause));lastStart=Date.now();s.calls++;
    const cs=cookies(s,u),r=await send(u,method,payload,cs),h=r.headers||{},sets=h['set-cookie']||[],body=r.body,txt=body.toString('utf8',0,Math.min(body.length,12000));
    const denial=h['cf-mitigated']==='challenge'||/<title>\s*(?:Access Denied|Forbidden|Just a moment)|Unauthorized Request Blocked|cf-chl-/i.test(txt);
    trace.push({url:u.href,method,http_status:r.status,content_type:h['content-type']||null,server:h.server||null,cf_ray:h['cf-ray']||null,cf_mitigated:h['cf-mitigated']||null,retry_after:h['retry-after']||null,request_cookie_names:cs.map(c=>c.name),response_cookie_names:sets.map(x=>x.split('=',1)[0]),block_indication:denial?'access_or_challenge_page':null,transport:'frankfurt_relay'});
    if(denial||[401,403,429].includes(r.status)){blocked=true;throw failure('SOURCE_ACCESS_LIMITED',r.status===429?429:403,trace);}
    setCookies(s,u,sets);
    if([301,302,303,307,308].includes(r.status)){if(!h.location)throw failure('REDIRECT_MISSING',502,trace);let v;try{v=new URL(h.location,u);}catch{throw failure('REDIRECT_INVALID',502,trace);}if(method==='POST'&&v.hostname!==u.hostname)throw failure('CROSS_HOST_POST_REDIRECT',502,trace);if(r.status===303||[301,302].includes(r.status)&&method==='POST'){method='GET';payload='';}u=target(v.href,method);if(!u)throw failure('REDIRECT_NOT_ALLOWED',502,trace);continue;}
    return {r,url:u.href};
  }throw failure('REDIRECT_LIMIT',502,trace);}
  async function handler(req,res){
    if(req.method!=='POST')return json(res,405,{error:'METHOD_NOT_ALLOWED'});
    if(!TOKEN||Buffer.byteLength(TOKEN,'utf8')<32)return json(res,503,{error:'LT_RELAY_NOT_CONFIGURED'});
    if(!tokenMatches(req))return json(res,401,{error:'UNAUTHORIZED'});
    let p;try{p=JSON.parse(await receiveBody(req));}catch{return json(res,400,{error:'INVALID_REQUEST'});}
    if(!p||typeof p!=='object'||Array.isArray(p)||Object.keys(p).some(k=>!['url','method','payload','session_id'].includes(k)))return json(res,400,{error:'INVALID_REQUEST'});
    const method=p.method||'GET',u=target(p.url,method);if(!u||method==='POST'&&!validPost(p.payload)||method==='GET'&&p.payload)return json(res,400,{error:'SOURCE_REQUEST_NOT_ALLOWED'});
    if(blocked)return json(res,403,{error:'SOURCE_ACCESS_LIMITED_OPERATOR_REVIEW'});
    for(const [k,s] of sessions)if(Date.now()-s.last>TTL)sessions.delete(k);
    let sid=p.session_id,s=sid?sessions.get(sid):null;if(sid&&!s)return json(res,409,{error:'SESSION_EXPIRED'});
    if(method==='POST'&&!s)return json(res,409,{error:'SESSION_REQUIRED'});
    if(busy)return json(res,429,{error:'LT_RELAY_BUSY'});
    if(!s){if(sessions.size>=MAX_SESSIONS)return json(res,429,{error:'SESSION_LIMIT'});sid=crypto.randomBytes(24).toString('hex');s={jar:new Map(),last:Date.now(),calls:0,bootstrapped:false};sessions.set(sid,s);}
    busy=true;const trace=[];
    try{
      if(!s.bootstrapped&&u.pathname!=='/'){const b=await fetchSource(s,new URL(u.origin+'/'),'GET','',trace);if(b.r.status!==200)throw failure('BOOTSTRAP_HTTP_'+b.r.status,502,trace);s.bootstrapped=true;}
      const x=await fetchSource(s,u,method,p.payload||'',trace);if(u.pathname==='/'&&x.r.status===200)s.bootstrapped=true;s.last=Date.now();
      const r=x.r;return json(res,200,{status:'ok',build:BUILD,revision:REVISION,session_id:sid,url:x.url,upstream_status:r.status,content_type:r.headers['content-type']||'',body_base64:r.body.toString('base64'),sha256:crypto.createHash('sha256').update(r.body).digest('hex'),trace});
    }catch(e){sessions.delete(sid);return json(res,e.status||502,{error:e.message,trace:e.trace||trace,build:BUILD,revision:REVISION});}finally{busy=false;}
  }
  return {handler,target,validPost,fetchSource,setCookies,cookies};
})();

// MT/CY public-source relay. Isolated routes; existing relay contracts unchanged.
const mtcyRelay=(()=>{
  const BUILD='mt-cy-relay-v1.0.0', MAX_PDF_TEXT=2*1024*1024;
  const MT='ecourts.gov.mt', CYLAW=['www.cylaw.org','cylaw.org'];
  const flags={mt:process.env.MT_COURTS_ACCESS_REVIEW_CONFIRMED==='true',cylaw:process.env.CY_CYLAW_ACCESS_REVIEW_CONFIRMED==='true'};
  const state=new Map();
  const mtBase='/onlineservices/Judgements', cols=['JudgementId','CaseJudgementId','TypeJudgementId','JudgementDate','Reference','Court','Parties','Judges','Details','','AppealedCivil','Appealed_acc','Appealed_ag'];
  const mtFormKeys=['datefromCache','datetoCache','dateOptionJud','RefNo','RefYear','SequenceLetterNumber','CourtId','CourtString','JudiciaryId','JudiciaryString','Litigant_1','Litigant_2','ECLI','SearchString','Keywords','KeywordsId','KeywordsIdChecked','AllKeywords','SelectedJudgement','FastTextSearch'];
  const mtModelKeys=['RefNo','RefYear','SequenceLetterNumber','judgementDateFrom','judgementDateTo','CourtId','CourtString','JudiciaryId','JudiciaryString','Litigant_1','Litigant_2','ECLI','Keywords','KeywordsId','KeywordsIdChecked','TypeKeyword','dateOptionJud','SearchString','iTotalRecords','iTotalDisplayRecords','page','numberRecordPage','SelectedJudgement','FastTextSearch','AppealedFlag','MatchKeywords','isSearchByKeyword','AllKeywords','SearchAll','message','judgements','isMaltese','OneThousandLimit'];
  const unid='[a-f0-9]{32}', uuid='[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}';
  const isObj=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
  const only=(o,keys)=>isObj(o)&&Object.keys(o).every(k=>keys.includes(k));
  const scalar=(v,max=1000)=>v===null||typeof v==='boolean'||Number.isSafeInteger(v)&&Math.abs(v)<=1000000000||typeof v==='string'&&v.length<=max&&!/[\x00-\x1f\x7f]/.test(v);
  const integer=(n,min,max)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
  const digits=(s,min=0,max=1000000000)=>typeof s==='string'&&/^\d{1,10}$/.test(s)&&Number(s)>=min&&Number(s)<=max;
  const safeQuery=(u,keys)=>[...u.searchParams.keys()].every(k=>keys.includes(k)&&u.searchParams.getAll(k).length===1)&&[...u.searchParams.values()].every(v=>v.length<=1000&&!/[\x00-\x1f\x7f]/.test(v));
  const searchSpec=x=>only(x,['value','regex'])&&typeof x.value==='string'&&scalar(x.value,500)&&x.regex===false;
  function mtSearchJson(raw){
    let x;try{x=JSON.parse(raw);}catch{return null;}
    if(!only(x,['draw','columns','order','start','length','search','JudgementFormSearchViewModel'])||!integer(x.draw,1,1000000)||!integer(x.start,0,100000)||!integer(x.length,1,100)||!searchSpec(x.search)||!Array.isArray(x.columns)||x.columns.length!==cols.length||!Array.isArray(x.order)||x.order.length)return null;
    if(x.columns.some((c,i)=>!only(c,['data','name','searchable','orderable','search'])||c.data!==cols[i]||c.name!==''||c.searchable!==true||c.orderable!==false||!searchSpec(c.search)))return null;
    const m=x.JudgementFormSearchViewModel;
    if(!only(m,mtModelKeys)||Object.values(m).some(v=>!scalar(v))||m.judgements!=null||m.message!=null)return null;
    if(!['dateOptionAlways','dateOptionBetween'].includes(m.dateOptionJud)&&!(typeof m.dateOptionJud==='string'&&/^dateOption[A-Za-z]{1,30}$/.test(m.dateOptionJud)))return null;
    return JSON.stringify(x);
  }
  function mtSearchForm(raw){
    const form=new URLSearchParams(raw),pairs=[...form.entries()];
    if(!pairs.length||pairs.length>mtFormKeys.length+1||pairs.some(([k,v])=>!mtFormKeys.includes(k)||!scalar(v)||form.getAll(k).length>(k==='FastTextSearch'?2:1)))return null;
    return pairs;
  }
  function mtMultipart(pairs,token){
    if(typeof token!=='string'||! /^(?:[A-Za-z0-9_-]){30,512}$/.test(token))throw failure('SOURCE_FORM_TOKEN_MISSING',502,200);
    pairs=[...pairs,['__RequestVerificationToken',token]];
    // Native HTML form uses multipart; reconstruct only observed field names, never upload files.
    const boundary='BLG'+crypto.randomBytes(18).toString('hex');
    const body=pairs.map(([k,v])=>'--'+boundary+'\r\nContent-Disposition: form-data; name="'+k+'"\r\n\r\n'+v+'\r\n').join('')+'--'+boundary+'--\r\n';
    return {body,contentType:'multipart/form-data; boundary='+boundary};
  }
  function target(country,raw,method,payload){
    if(typeof raw!=='string'||raw.length>5000||/[\x00-\x20\x7f\\]/.test(raw)||/%(?:00|0a|0d|2f|5c)/i.test(raw.split('?')[0]))return null;
    let u;try{u=new URL(raw);}catch{return null;}
    if(u.protocol!=='https:'||u.port||u.username||u.password||u.hash)return null;
    const p=u.pathname,q=u.searchParams,host=u.hostname,keys=[...q.keys()];
    const result=(kind,type,extra={})=>({u,kind,type,method,payload,...extra});
    if(country==='MT'&&host===MT){
      if(method==='GET'&&!payload){
        if(p===mtBase&&!u.search)return result('mt','form');
        if([mtBase+'/Details',mtBase+'/PrintPdf'].includes(p)&&safeQuery(u,['JudgementId','CaseJudgementId'])&&keys.length===2&&digits(q.get('JudgementId'))&&digits(q.get('CaseJudgementId'))&&(Number(q.get('JudgementId'))>0||Number(q.get('CaseJudgementId'))>0))return result('mt',p.endsWith('/PrintPdf')?'pdf':'document');
      }
      if(method==='POST'&&!u.search){
        if(p==='/onlineservices/judgements/searchJson'){const wire=mtSearchJson(payload);if(wire)return result('mt','search',{payload:wire,contentType:'application/json; charset=UTF-8'});}
        if(p===mtBase+'/Search'){const f=mtSearchForm(payload);if(f)return result('mt','search_form',{formPairs:f});}
      }
      return null;
    }
    if(country!=='CY'||method!=='GET'||payload)return null;
    const cmd=(allowed)=>safeQuery(u,allowed)&&keys.every(k=>!['OpenDocument','opendocument','OpenForm','openform','Openform','OpenView'].includes(k)||q.get(k)==='');
    const dominoPdf=(rest,pattern)=>{const m=pattern.exec(rest);if(!m||u.search)return false;let name;try{name=decodeURIComponent(m[1]);}catch{return false;}return name.length<=300&&!name.startsWith('.')&&/\.pdf$/i.test(name)&&!/[\x00-\x1f\x7f/\\]/.test(name);};
    if(host==='www.mof.gov.cy'&&p.toLowerCase().startsWith('/mof/gpo/gazette.nsf/')){
      const rest=p.slice('/mof/gpo/gazette.nsf/'.length);
      if(dominoPdf(rest,new RegExp('^'+unid+'/(?:\\$|%24)file/([^/]+)$','i')))return result('cy_gazette','pdf');
      if(new RegExp('^All/'+unid+'$','i').test(rest)&&cmd(['OpenDocument','highlight'])&&q.has('OpenDocument'))return result('cy_gazette','document');
      if(rest==='SearchResults-el/SearchResults-el'&&cmd(['OpenForm','q','p','w','t','s','L','e','i'])&&q.has('OpenForm')&&digits(q.get('p'),1,10000)&&(!q.has('L')||['G','E'].includes(q.get('L'))))return result('cy_gazette','search');
      if(/^(dmlgaz_app_gr|dmlgaz_app_en|dmlgaz_appsw_gr|dmlgaz_NEW_gr|dmlprevious_Archive_gr|dmlprevious_Archive_en|dmlgazette_archive_gr|officialgazette-el|officialgazette-en)\/\1$/i.test(rest)&&cmd(['OpenDocument','OpenForm','OpenView','Start','Count','Expand','Seq','cp','app'])&&['Start','Count','Expand','Seq','cp','app'].every(k=>!q.has(k)||digits(q.get(k),0,k==='Count'?1000:100000)))return result('cy_gazette','listing');
      return null;
    }
    if(host==='www.supremecourt.gov.cy'||host==='www.supremeconstitutionalcourt.gov.cy'){
      const sc=host==='www.supremecourt.gov.cy',base=sc?'/judicial/sc.nsf':'/judicial/sc/scc.nsf',kind=sc?'cy_supreme':'cy_constitutional',low=p.toLowerCase();
      if(sc&&p==='/'&&!u.search)return result(kind,'listing');
      if(!low.startsWith(base+'/'))return null;
      const rest=p.slice(base.length+1);
      if(dominoPdf(rest,new RegExp('^(?:All/|0/)?'+unid+'/(?:\\$|%24)file/([^/]+)$','i')))return result(kind,'pdf');
      if(new RegExp('^(?:All|'+unid+')/'+unid+'$','i').test(rest)&&cmd(['OpenDocument','opendocument'])&&keys.length===1)return result(kind,'document');
      if(/^(?:home_en|services05_el)\/$/i.test(rest)&&!u.search&&!sc)return result(kind,'listing');
      if(/^(home_el|home_en|home|DMLprint(?:s|[234]|[56][a-z])_gr|DMLnews_gr|DMLpress_gr|DMLarticles_gr|DMLDcourt_gr|DMLECJudges_gr|DMLEcourt_gr|dmllinks_gr|services\d{2}_el)\/\1$/i.test(rest)&&cmd(['OpenDocument','opendocument','OpenForm','openform','Openform','Start','Count','Expand','ExpandSection'])&&['Start','Count','Expand'].every(k=>!q.has(k)||digits(q.get(k),0,k==='Count'?1000:100000))&&(!q.has('ExpandSection')||/^\d{1,5}(?:,\d{1,5}){0,10}$/.test(q.get('ExpandSection'))))return result(kind,'listing');
      return null;
    }
    if(host==='www.nicosia.org.cy'){
      if(p==='/'&&!u.search)return result('cy_municipal','listing');
      if(p==='/CMSPages/GetFile.aspx'&&safeQuery(u,['guid'])&&keys.length===1&&new RegExp('^'+uuid+'$','i').test(q.get('guid')||''))return result('cy_municipal','attachment');
      if(!u.search&&/^\/el-GR\/(?:council\/(?:decisions\/(?:minutes\/(?:\d{4}\/)?|agenda\/|regulations\/|tenders-decisions\/)?|committees\/)|informations\/documents\/|news\/announcements\/\d{4}\/\d{1,8}\/)$/i.test(p))return result('cy_municipal','listing');
      return null;
    }
    if(CYLAW.includes(host)){
      if(p==='/cgi-bin/sinocgi.pl'&&safeQuery(u,['searchoption','query','directories','hitsnom','nexthit'])&&keys.length===5&&digits(q.get('searchoption'),1,6)&&digits(q.get('directories'),2,23)&&digits(q.get('hitsnom'),1,100)&&digits(q.get('nexthit'),1,100000)&&q.get('query'))return result('cylaw','search');
      if(!u.search&&(/^\/(?:nomoi\/(?:indexes\/(?:syntagma\.html)?|enop\/(?:ind\/(?:\d+(?:_\d+){1,2}|syntagma)\/(?:section-[a-z0-9-]{10,180}\.html)?)?)?|apofaseised)?$/i.test(p)))return result('cylaw','document_unverified');
    }
    return null;
  }
  function failure(code,status=502,upstream=null){return Object.assign(new Error(code),{status,upstream});}
  function request(t){return new Promise((resolve,reject)=>{
    const headers={'User-Agent':'BLG-public-source-relay/1.0','Accept':t.type==='pdf'?'application/pdf':t.type==='search'&&t.kind==='mt'?'application/json':'text/html, application/pdf, */*','Accept-Encoding':'identity'};
    if(t.method==='POST'){headers['Content-Type']=t.contentType;headers['Content-Length']=Buffer.byteLength(t.payload);headers.Origin=t.u.origin;headers.Referer=t.u.origin+mtBase+(t.type==='search'?'/Search':'');if(t.type==='search')headers['X-Requested-With']='XMLHttpRequest';}
    const req=https.request(t.u,{method:t.method,headers},res=>{let size=0;const chunks=[];res.on('data',c=>{size+=c.length;if(size>MAX_SOURCE_BYTES)res.destroy(new Error('SOURCE_TOO_LARGE'));else chunks.push(c);});res.on('aborted',()=>reject(failure('SOURCE_ABORTED')));res.on('error',reject);res.on('end',()=>{try{let body=Buffer.concat(chunks);const enc=res.headers['content-encoding'];if(enc&&enc!=='identity'){const z=require('node:zlib'),opt={maxOutputLength:MAX_SOURCE_BYTES};body=enc==='gzip'?z.gunzipSync(body,opt):enc==='br'?z.brotliDecompressSync(body,opt):enc==='deflate'?z.inflateSync(body,opt):null;if(!body)throw failure('SOURCE_ENCODING_UNSUPPORTED');}resolve({status:res.statusCode,headers:res.headers,body});}catch(e){reject(e);}});});
    const timer=setTimeout(()=>req.destroy(failure('SOURCE_TIMEOUT')),22000);req.on('close',()=>clearTimeout(timer));req.on('error',reject);req.end(t.method==='POST'?t.payload:undefined);
  });}
  const isPdf=b=>Buffer.isBuffer(b)&&b.subarray(0,5).toString('ascii')==='%PDF-';
  function pdfPages(bytes){return new Promise(resolve=>{
    const {spawn}=require('node:child_process');let child;try{child=spawn('pdftotext',['-enc','UTF-8','-','-'],{stdio:['pipe','pipe','ignore'],shell:false});}catch{return resolve(null);}
    let done=false,size=0;const chunks=[];const timer=setTimeout(()=>{child.kill();finish(null);},10000);
    function finish(v){if(done)return;done=true;clearTimeout(timer);resolve(v);}
    child.on('error',()=>finish(null));child.stdin.on('error',()=>{});child.stdout.on('data',b=>{size+=b.length;if(size>MAX_PDF_TEXT){child.kill();finish(null);}else chunks.push(b);});
    child.on('close',code=>{if(code!==0)return finish(null);const parts=Buffer.concat(chunks).toString('utf8').split('\f');if(parts[parts.length-1]==='')parts.pop();if(!parts.some(p=>p.trim()))return finish(null);finish(parts.map((text,i)=>({pdf_page:i+1,text})));});child.stdin.end(bytes);
  });}
  function record(k){if(!state.has(k))state.set(k,{busy:false,last:0,blocked:false,last_status:null,last_checked_at:null,last_result:null});return state.get(k);}
  function access(t){return t.kind==='mt'?flags.mt:t.kind==='cylaw'?flags.cylaw:true;}
  async function fetchLimited(t,send=request){
    if(!access(t))throw failure('SOURCE_ACCESS_REVIEW_REQUIRED',503);
    const s=record(t.kind);if(s.blocked)throw failure('SOURCE_ACCESS_LIMITED_OPERATOR_REVIEW',403);if(s.busy)throw failure('SOURCE_BUSY',429);
    s.busy=true;try{
      const wait=1000-(Date.now()-s.last);if(wait>0)await new Promise(r=>setTimeout(r,wait));s.last=Date.now();
      const x=await send(t);s.last_checked_at=new Date().toISOString();s.last_status=x.status;
      const h=x.headers||{},head=x.body.toString('utf8',0,Math.min(x.body.length,12000));
      if([401,403,429].includes(x.status)||h['cf-mitigated']==='challenge'||(!isPdf(x.body)&&/<title>\s*(?:Access Denied|Forbidden|Just a moment)|cf-chl-/i.test(head))){s.blocked=true;s.last_result='access_limited';throw failure('SOURCE_ACCESS_LIMITED',x.status===429?429:403,x.status);}
      if(x.status>=300&&x.status<400){s.last_result='redirect_not_followed';throw failure('SOURCE_REDIRECT_NOT_FOLLOWED',502,x.status);}
      if(x.status!==200){s.last_result='source_http_error';throw failure('SOURCE_HTTP_ERROR',502,x.status);}
      if(t.type==='pdf'&&!isPdf(x.body)){s.last_result='pdf_signature_missing';throw failure('SOURCE_PDF_SIGNATURE_MISSING',502,x.status);}
      if(t.kind==='mt'&&t.type==='search'){let j;try{j=JSON.parse(x.body.toString('utf8'));}catch{throw failure('SOURCE_SEARCH_JSON_INVALID',502,200);}if(!isObj(j)||!Array.isArray(j.data)||!Number.isFinite(j.iTotalRecords)||!Number.isFinite(j.iTotalDisplayRecords))throw failure('SOURCE_SEARCH_SHAPE_INVALID',502,200);}
      s.last_result=isPdf(x.body)?'pdf_signature_verified':t.kind==='mt'&&t.type==='search'?'search_shape_verified':'http_200_content_unverified';return x;
    }catch(e){s.last_checked_at=new Date().toISOString();s.last_status=e.upstream??null;s.last_result=e.message||'source_transport_error';throw e;}finally{s.busy=false;}
  }
  function status(country){const kinds=country==='MT'?['mt']:['cy_gazette','cy_supreme','cy_constitutional','cy_municipal','cylaw'];return {build:BUILD,country,relay_configured:Boolean(TOKEN&&Buffer.byteLength(TOKEN)>=32),sources:kinds.map(kind=>{const s=record(kind);return {kind,access_review_confirmed:kind==='mt'?flags.mt:kind==='cylaw'?flags.cylaw:null,blocked:s.blocked,last_status:s.last_status,last_checked_at:s.last_checked_at,last_result:s.last_result};}),note:'Read-only status. No upstream request triggered. HTTP 200 is not legal-text verification.'};}
  async function handler(country,req,res,send=request){
    if(req.method!=='POST')return json(res,405,{error:'METHOD_NOT_ALLOWED'});
    if(!TOKEN||Buffer.byteLength(TOKEN)<32)return json(res,503,{error:'RELAY_NOT_CONFIGURED'});
    if(!tokenMatches(req))return json(res,401,{error:'UNAUTHORIZED'});
    let p;try{p=JSON.parse(await receiveBody(req));}catch{return json(res,400,{error:'INVALID_REQUEST'});}
    if(!only(p,['url','method','payload','extract_pdf_text'])||p.extract_pdf_text!==undefined&&typeof p.extract_pdf_text!=='boolean'||p.method!==undefined&&!['GET','POST'].includes(p.method)||p.payload!=null&&typeof p.payload!=='string')return json(res,400,{error:'INVALID_REQUEST'});
    const method=p.method||'GET',payload=p.payload||'';
    if(Buffer.byteLength(payload)>8000)return json(res,400,{error:'PAYLOAD_TOO_LARGE'});
    const t=target(country,p.url,method,payload);if(!t||p.extract_pdf_text&& !['pdf','attachment'].includes(t.type))return json(res,400,{error:'SOURCE_REQUEST_NOT_ALLOWED'});
    try{
      if(t.type==='search_form'){
        const bootstrap=target('MT','https://'+MT+mtBase,'GET','');
        const first=await fetchLimited(bootstrap,send);
        const tag=first.body.toString('utf8').match(/<input\b[^>]*\bname=["']__RequestVerificationToken["'][^>]*>/i);
        const token=tag&&tag[0].match(/\bvalue=["']([A-Za-z0-9_-]+)["']/i);
        const form=mtMultipart(t.formPairs,token&&token[1]);t.payload=form.body;t.contentType=form.contentType;
      }
      const x=await fetchLimited(t,send);if(res.destroyed)return;
      const sha=crypto.createHash('sha256').update(x.body).digest('hex'),pdf=isPdf(x.body),contentType=String(x.headers['content-type']||'application/octet-stream');
      const h={'Content-Type':contentType,'Cache-Control':'no-store','X-BLG-Relay':BUILD,'X-BLG-Upstream-Status':String(x.status),'X-BLG-Source-SHA256':sha,'X-BLG-Source-Bytes':String(x.body.length),'X-BLG-PDF-Signature':pdf?'verified':'not_pdf'};
      if(p.extract_pdf_text){if(!pdf)throw failure('SOURCE_PDF_SIGNATURE_MISSING',502,x.status);const pages=await pdfPages(x.body);if(pages)return json(res,200,{status:'ok',build:BUILD,source_url:t.u.href,upstream_status:x.status,source_sha256:sha,source_bytes:x.body.length,extraction:'pdftotext',page_count:pages.length,pages_with_text:pages.filter(p=>p.text.trim()).length,verbatim_verified:false,pages});h['X-BLG-PDF-Warning']='TEXT_EXTRACTION_UNAVAILABLE_OR_LIMIT; original PDF returned';}
      // Do not forward upstream cookies, redirects or credential-bearing headers.
      res.writeHead(200,h);res.end(x.body);
    }catch(e){return json(res,e.status||502,{error:/^[A-Z0-9_]+$/.test(e.message||'')?e.message:'SOURCE_TRANSPORT_ERROR',build:BUILD,upstream_status:e.upstream??null});}
  }
  return {handler,status,target,pdfPages,fetchLimited};
})();

// MT001/MT002 — exact ELI PDF transport, separate from eCourts and existing relays.
const mtLawRelay=(()=>{
  const BUILD='mt-laws-v1.0.0', MAX_TEXT=8*1024*1024, MAX_DEST=4*1024*1024;
  let busy=false,blocked=false,last=0;
  function target(raw){if(typeof raw!=='string'||raw.length>500)return null;let u;try{u=new URL(raw);}catch{return null;}if(u.protocol!=='https:'||u.hostname!=='legislation.mt'||u.username||u.password||u.port||u.search||u.hash)return null;return /^\/eli\/(?:const|slra|cap\/\d+|sl\/(?:\d+(?:\.\d+)?|const\.\d+)|(?:act|ln)\/\d{4}\/\d+|lcbl\/\d+\/\d{4}\/\d+)(?:\/\d{8})?\/(?:eng|mlt)\/pdf$/.test(u.pathname)?u:null;}
  function utility(program,args,bytes,cap){return new Promise((resolve,reject)=>{let child;try{child=require('node:child_process').spawn(program,args,{stdio:['pipe','pipe','ignore'],shell:false});}catch(e){reject(new Error('PDF_UTILITY_UNAVAILABLE'));return;}let size=0,chunks=[],done=false;const timer=setTimeout(()=>{child.kill();finish(new Error('PDF_UTILITY_TIMEOUT'));},18000);function finish(err,value){if(done)return;done=true;clearTimeout(timer);err?reject(err):resolve(value);}child.on('error',()=>finish(new Error('PDF_UTILITY_UNAVAILABLE')));child.stdin.on('error',()=>{});child.stdout.on('data',b=>{size+=b.length;if(size>cap){child.kill();finish(new Error('PDF_OUTPUT_LIMIT'));}else chunks.push(b);});child.on('close',code=>finish(code===0?null:new Error('PDF_UTILITY_FAILED'),Buffer.concat(chunks).toString('utf8')));child.stdin.end(bytes);});}
  async function extract(bytes){if(bytes.subarray(0,5).toString('ascii')!=='%PDF-')throw new Error('SOURCE_PDF_SIGNATURE_MISSING');const [text,dest,info]=await Promise.all([utility('pdftotext',['-layout','-enc','UTF-8','-','-'],bytes,MAX_TEXT),utility('pdfinfo',['-dests','-'],bytes,MAX_DEST).catch(()=>null),utility('pdfinfo',['-'],bytes,65536)]);let parts=text.split('\f');if(parts[parts.length-1]==='')parts.pop();const n=Number((info.match(/^Pages:\s+(\d+)/m)||[])[1]);if(!Number.isInteger(n)||n!==parts.length||!parts.some(x=>x.trim()))throw new Error('PDF_PAGE_TEXT_UNVERIFIED');let destinations=[];if(dest!==null)for(const line of dest.split('\n')){let m=/^\s*(\d+)\s+\[[^\]]+\]\s+"([^"\r\n]+)"\s*$/.exec(line);if(m&&Number(m[1])>=1&&Number(m[1])<=n)destinations.push({native_id:m[2],pdf_page:Number(m[1])});}return {extraction:'pdftotext-layout',page_count:n,pages_with_text:parts.filter(x=>x.trim()).length,pages:parts.map((text,i)=>({pdf_page:i+1,text})),native_destinations:destinations,native_destinations_complete:dest!==null&&dest.split('\n').filter(l=>/^\s*\d+\s+\[/.test(l)).length===destinations.length,verbatim_verified:false};}
  async function handler(req,res){if(req.method!=='POST')return json(res,405,{error:'METHOD_NOT_ALLOWED'});if(!TOKEN||Buffer.byteLength(TOKEN)<32)return json(res,503,{error:'RELAY_NOT_CONFIGURED'});if(!tokenMatches(req))return json(res,401,{error:'UNAUTHORIZED'});let p;try{p=JSON.parse(await receiveBody(req));}catch{return json(res,400,{error:'INVALID_REQUEST'});}if(!p||typeof p!=='object'||Array.isArray(p)||Object.keys(p).some(k=>!['url','method','extract_pdf_text'].includes(k))||p.method!=='GET'||p.extract_pdf_text!==true)return json(res,400,{error:'INVALID_REQUEST'});const u=target(p.url);if(!u)return json(res,400,{error:'SOURCE_REQUEST_NOT_ALLOWED'});if(blocked)return json(res,403,{error:'SOURCE_ACCESS_LIMITED_OPERATOR_REVIEW'});if(busy)return json(res,429,{error:'SOURCE_BUSY'});busy=true;try{const wait=1000-(Date.now()-last);if(wait>0)await new Promise(r=>setTimeout(r,wait));last=Date.now();const x=await requestOfficial(u,'GET',{'User-Agent':'BLG-MT-public-source/1.0',Accept:'application/pdf','Accept-Encoding':'identity'},'');if([401,403,429].includes(x.status)||x.headers['cf-mitigated']==='challenge'){blocked=true;return json(res,x.status===429?429:403,{error:'SOURCE_ACCESS_LIMITED',upstream_status:x.status});}if(x.status!==200)return json(res,502,{error:'SOURCE_HTTP_ERROR',upstream_status:x.status});if(x.body.subarray(0,5).toString('ascii')!=='%PDF-'){if(/cf-chl-|Attention Required|Just a moment/i.test(x.body.toString('utf8',0,12000)))blocked=true;return json(res,502,{error:'SOURCE_PDF_SIGNATURE_MISSING',upstream_status:200});}const result=await extract(x.body);return json(res,200,{status:'ok',build:BUILD,source_url:u.href,upstream_status:200,source_sha256:crypto.createHash('sha256').update(x.body).digest('hex'),source_bytes:x.body.length,...result});}catch(e){return json(res,502,{error:/^[A-Z0-9_]+$/.test(e.message||'')?e.message:'SOURCE_TRANSPORT_ERROR'});}finally{busy=false;}}
  return {handler,target,extract};
})();

const server=http.createServer((req,res)=>{
  const diagnosticPath=String(req.url||'').split('?')[0].replace(/\/$/,'');
  if(req.url==='/api/mt-laws') {void mtLawRelay.handler(req,res);return;}
  if(req.url==='/api/mt-courts') {void mtcyRelay.handler('MT',req,res);return;}
  if(req.url==='/api/cy-sources') {void mtcyRelay.handler('CY',req,res);return;}
  if(req.method==='GET'&&diagnosticPath==='/malta')return json(res,200,mtcyRelay.status('MT'));
  if(req.method==='GET'&&diagnosticPath==='/cyprus')return json(res,200,mtcyRelay.status('CY'));
  if(req.url==='/api/lt-seimas') {void ltRelay.handler(req,res);return;}
  if(req.method==='GET'&&req.url.split('?')[0]==='/lithuania')return json(res,200,ltDiagnostics.report);
  if(req.url==='/api/hr-courts') {void hrCourtsRelay(req,res);return;}
  if(req.method==='GET'&&req.url.split('?')[0]==='/croatia')return json(res,200,{...hrReport,court_single_ip_confirmed:hrEgress.verified&&Date.now()-hrEgress.checkedAt<1800000,court_proxy_configured:Boolean(HR_COURT_PROXY),court_egress_status:hrEgress.status,court_egress_diagnostic:hrEgress.diagnostic,court_egress_checked_at:hrEgress.checkedAt?new Date(hrEgress.checkedAt).toISOString():null,source_blocked:hrBlocked,relay_configured:Boolean(TOKEN&&Buffer.byteLength(TOKEN,'utf8')>=32)});
  // New routes only; legacy routing remains byte-for-byte below.
  if(req.url==='/api/nl-courts') {void nlCourtsRelay(req,res);return;}
  if(req.url==='/netherlands')return json(res,200,{...nlReport,web_search_blocked:nlWebBlocked,relay_configured:Boolean(TOKEN&&Buffer.byteLength(TOKEN,'utf8')>=32)});
  if(req.url==='/api/bg-courts') {void bgCourtsRelay(req,res);return;}
  if(req.url==='/api/nssr') {void relay(req,res);return;}
  if(diagnosticPath==='/health')return json(res,200,{status:'ok',relay_configured:Boolean(TOKEN && Buffer.byteLength(TOKEN,'utf8')>=32)});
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
  void ltDiagnostics.start();
  void hrStartupProbes().catch(e=>{hrReport.status='error';hrReport.completed_at=new Date().toISOString();hrReport.error=String(e.message||e);});
  void nlStartupProbes().catch(e=>{nlReport.status='error';nlReport.completed_at=new Date().toISOString();nlReport.error=String(e.message||e);});
  report.dns=await resolveDns();
  report.bremen_dns=await resolveBremenDns();
  for(const [label,url] of targets) report.results.push(await probe(label,url));
  report.completed_at=new Date().toISOString();
  report.status='completed';
});