const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const code = readFileSync(path.join(__dirname, '../../frontend/app-sweep.js'), 'utf8');
const html = readFileSync(path.join(__dirname, '../../frontend/app-sweep.html'), 'utf8');
const helpers = vm.runInNewContext(code + '; SweepView', { URL });
const plain = x => JSON.parse(JSON.stringify(x));

test('sweep length choices count complete inclusive UTC dates across leap days and year boundaries', () => {
  const now = Date.parse('2024-03-01T00:01:00Z');
  const choices=html.match(/<select id="sweepLength"[^>]*>([\s\S]*?)<\/select>/)[1];
  assert.deepEqual(Array.from(choices.matchAll(/value="([^"]+)"/g),m=>m[1]),['1','3','7','14','30','60','90','custom']);
  assert.match(choices,/value="30" selected/);
  assert.equal(helpers.yesterday(now),'2024-02-29');
  for (const [days,start] of [[1,'2024-02-29'],[3,'2024-02-27'],[7,'2024-02-23'],[14,'2024-02-16'],
      [30,'2024-01-31'],[60,'2024-01-01'],[90,'2023-12-02']]) {
    assert.deepEqual(plain(helpers.range('2024-02-29',String(days),'ignored',now)),{start,end:'2024-02-29',days});
  }
  assert.deepEqual(plain(helpers.range('2024-02-29','custom','2023-11-01',now)),{start:'2023-11-01',end:'2024-02-29',days:121});
  assert.equal(helpers.range('2024-02-29','custom','2024-02-29',now).days,1);
});
test('new sweeps reject incomplete, future, invalid and reversed ranges', () => {
  const now = Date.parse('2024-03-01T00:01:00Z');
  for (const invalid of ['', '0001-12-31', '2024-03-01', '2024-03-02', '2023-02-29', '2024-2-01', 'not-a-date']) {
    assert.equal(helpers.range(invalid,'7','',now),null);
    assert.equal(helpers.range('2024-02-29','custom',invalid,now),null);
  }
  assert.equal(helpers.range('2024-02-28','custom','2024-02-29',now),null);
  assert.equal(helpers.range('0002-01-01','7','',now),null);
  assert.equal(helpers.range('2024-01-01','2','',now),null);
});
test('outputs page appends only new files for the same run and replaces a changed run', () => {
  let outputs = Array.from({length:30}, (_,i) => ({name:i+'.csv', app:i%2?'Books':'Payments', direction:'source'}));
  const same = {run:'one', after:30};
  assert.equal(helpers.mergeArtifacts(outputs, {run_id:'one'}, same), outputs);
  outputs = helpers.mergeArtifacts(outputs, {run_id:'one', artifacts:[{name:'new.csv', app:'Books', direction:'destination'}]}, same);
  assert.equal(outputs.length,31);
  assert.equal(helpers.outputPage(outputs,'',1,25).items.length,6);
  assert.equal(helpers.outputPage(outputs,'inbound',1,25).items[0].name,'new.csv');
  assert.equal(helpers.outputPage(outputs,'payments',0,25).total,15);
  const replacement=[{name:'sweep-coverage.json'}];
  assert.equal(helpers.mergeArtifacts(outputs,{run_id:'two',artifacts:replacement},same), replacement);
});
test('artifact URLs must point to the local sweep download endpoint', () => {
  const origin = 'http://localhost:18443';
  assert.equal(helpers.artifactURL('/api/app-sweep/artifact?name=x&run_id=1',origin), '/api/app-sweep/artifact?name=x&run_id=1');
  for (const bad of ['http://example.com/api/app-sweep/artifact', '/api/start','javascript:alert(1)','//evil.example/','http://evil@localhost:18443/api/app-sweep/artifact']) assert.equal(helpers.artifactURL(bad, origin),null);
});

test('shareable view filters by artifact kind before searching and paging, even with partial and similar filenames', () => {
  const rows = [
    {name:'Payments-source.traffic.csv', app:'Payments', direction:'source'},
    {name:'Payments-traffic_PARTIAL.csv', app:'Payments', direction:'both', kind:'app_report', coverage:'partial'},
    {name:'Billing-dependencies.csv', app:'Billing', direction:'both', kind:'app_report'},
    {name:'dependencies.csv'}, {name:'sweep-coverage.json'},
  ];
  assert.match(html, /<select id="fileView"><option value="app" selected>/);
  assert.equal(helpers.outputPage(rows, '', 0, 50, true).total, 2);
  assert.equal(helpers.outputPage(rows, '', 0, 50, false).total, 5);
  assert.deepEqual(plain(helpers.outputPage(rows,'payments',5,1,true).items), [rows[1]]);
  assert.deepEqual(plain(helpers.outputPage(rows,'',1,1,true).items), [rows[2]]);
});

test('profile selection never silently picks a different PCE from multiple options', () => {
  const names = ['A', 'B'];
  assert.equal(helpers.preferredProfile(names,'A','B'), 'A');
  assert.equal(helpers.preferredProfile(names,'','B'), 'B');
  assert.equal(helpers.preferredProfile(names,'deleted','other'), '');
  assert.equal(helpers.preferredProfile(['single'],'deleted','other'), 'single');
  assert.equal(helpers.preferredProfile([],'',''), '');
});

test('sweep form defaults to three concurrent queries, per-app order and one detailed owner CSV', () => {
  const limit = html.match(/<select id="concurrency"[^>]*>([\s\S]*?)<\/select>/)[1];
  const choices = Array.from({length:10}, (_,i) => i+1);
  assert.deepEqual(Array.from(limit.matchAll(/value="(\d+)"/g), m => +m[1]), choices);
  for (const choice of choices) assert.equal(helpers.concurrency(String(choice)), choice);
  assert.match(limit, /value="3" selected/);
  assert.match(html, /<input[^>]*id="detail"[^>]*\bchecked\b/);
  assert.match(html, /<option value="per_app" selected>/);
  const keep = html.match(/<input[^>]*id="keepDirectionalDetail"[^>]*>/)[0];
  assert.doesNotMatch(keep, /\bchecked\b/);
  for (const invalid of ['', 0, '11', '2.5', 'not-a-number']) assert.equal(helpers.concurrency(invalid), null);
});

const scanner = {kind:'label_group',name:'LG-SCANNERS',href:'/orgs/1/sec_policy/active/label_groups/3'};
const ad = {kind:'label',dimension:'app',name:'A-ACTIVEDIRECTORY',href:'/orgs/1/labels/2'};
const envelope = (entries,id='fixture-profile-key') => ({success:true,catalog_id:id,endpointObjects:entries});
const settle = ()=>new Promise(resolve=>setImmediate(resolve));
class Node {
    constructor(tag) {this.tag = tag; this.handlers = {}; this.dataset = {}; this.value = ''; this.children = []; this.checked=false; this.classList = {toggle(){}};}
    addEventListener(type, fn) {this.handlers[type] = fn;}
    dispatchEvent(event){return this.handlers[event.type]?.(event);}
    append(...children){this.children.push(...children);}
    appendChild(child){this.append(child);}
    add(child){this.append(child);}
    replaceChildren(...children){this.children = children;}
    setAttribute(){}
    removeAttribute(){}
}
function fakeDOM() {
  const nodes = new Map();
  const document = new Node('document');
  document.body = new Node('body'); document.body.dataset.theme='illumio-light';
  document.getElementById=id=>{if (!nodes.has(id)) nodes.set(id, new Node(id)); return nodes.get(id);};
  document.getElementById('sweepLength').value='30';
  document.querySelectorAll=()=>[]; document.createElement=tag=>new Node(tag); document.createDocumentFragment=()=>new Node('fragment');
  return {document,get:document.getElementById,window:new Node('window')};
}
const Option = class {constructor(text,value){this.text=text;this.value=value;}};

test('offline comparison streams text without a profile, and cancelling does not start a sweep',async()=>{
    const {document,get}=fakeDOM(), calls=[];
    let cancelNext=false;
    const fetch=async(url,opts)=>{
        calls.push([url,JSON.parse(opts.body)]); assert.equal(url,'/api/app-sweep/inspect');
        if(cancelNext) return new Promise((_,reject)=>opts.signal.addEventListener('abort',()=>reject(Error('stop'))));
        return {ok:true,body:new Blob(['Checking','\nCoverage leader for this plan: saved']).stream()};
    };
    const js=readFileSync(path.join(__dirname,'../../frontend/sweep-compare.js'),'utf8');
    vm.runInNewContext(js,{document,AbortController,TextDecoder,fetch});
    const run=()=>get('compareForm').dispatchEvent({type:'submit',preventDefault(){}});
    get('comparePath').value=' /saved '; await run();
    assert.match(get('compareReport').children.join(''),/Coverage leader/); assert.equal(get('compareBtn').disabled,false);
    cancelNext=true; const stopping=run(); assert.equal(get('compareBtn').disabled,true);
    get('cancelCompare').dispatchEvent({type:'click'}); await stopping;
    assert.match(get('compareStatus').textContent,/cancelled/);assert.equal(get('comparePath').disabled,false);
    assert.deepEqual(calls,Array(2).fill(['/api/app-sweep/inspect',{path:'/saved'}]));
});

test('PCE wait keeps the live run stoppable; browser disconnection is a different state', async () => {
  const {document,get,window} = fakeDOM();
  let state = {status:'waiting_for_pce', running:true, run_id:'one', output_dir:'/fixture/run',start_date:'2025-01-25',end_date:'2025-01-31',
    pce_wait_reason:'Billing outbound', pce_wait_since:'2026-01-01T10:30:00Z', pce_retry_at:'2026-01-01T10:31:00Z'};
  let poll;
  const fetch = async url => {
    if (url.startsWith('/api/app-sweep/status') && !state) throw Error('local service unreachable');
    const data = url.startsWith('/api/app-sweep/status') ? state : {};
    return {ok:true,status:200,json:async()=>data};
  };
  vm.runInContext(code,vm.createContext({document,window,fetch,location:{origin:'http://localhost'},URL,URLSearchParams,AbortController,Option,
    Event:class{constructor(type){this.type=type;}},localStorage:{setItem(){}},sessionStorage:{getItem(){return '';}},clearTimeout(){},
    setTimeout(fn){if(fn.name==='poll') poll=fn;return 1;}}));
  await settle();
  assert.equal(get('statusLabel').textContent,'Waiting for PCE connection');
  assert.equal(get('sweepLength').value,'7');
  assert.match(get('activity').textContent,/2025-01-25 through 2025-01-31 UTC \(7 complete days/);
  assert.match(get('pceWaitNotice').textContent,/without copying saved data again/);
  assert.match(get('pceWaitNotice').textContent,/Billing outbound.*Next attempt:/);
  assert.equal(get('cancelBtn').disabled,false); assert.equal(get('startBtn').disabled,true);
  assert.equal(get('connectionNotice').hidden,true);
  state=null; await poll();
  assert.equal(get('pceWaitNotice').hidden,true); assert.equal(get('connectionNotice').hidden,false);
  assert.equal(get('cancelBtn').disabled,true);
  state={status:'running',running:true,run_id:'one',output_dir:'/fixture/run'}; await poll();
  assert.equal(get('statusLabel').textContent,'Sweep in progress'); assert.equal(get('connectionNotice').hidden,true);
  assert.equal(get('pceWaitNotice').hidden,true); assert.equal(get('cancelBtn').disabled,false);
});

test('performance distinguishes assigned work, active jobs, throttling and final values across polls',async()=>{
  const {document,get,window}=fakeDOM();
  const metrics={active_queries:4,effective_concurrency:3,requests_last_minute:41,total_requests:212,
    rate_limit_events:2,cooldown_seconds:12,download_mib_per_second:7.25,completed_queries:17,average_query_seconds:9.4};
  let state={status:'running',running:true,run_id:'one',order:'sources_first',concurrency:6,performance:metrics,
    active_queries:Array.from({length:6},(_,i)=>({app:'A'+i,direction:'source',label_href:'/labels/'+i}))};
  let poll;
  const fetch=async url=>{
    if(!state) throw Error('disconnected');
    return {ok:true,status:200,json:async()=>url.startsWith('/api/app-sweep/status') ? state : {}};
  };
  vm.runInNewContext(code,{document,window,fetch,location:{origin:'http://localhost'},URL,URLSearchParams,AbortController,Option,
    Event:class{constructor(type){this.type=type;}},localStorage:{setItem(){}},sessionStorage:{getItem(){return '';}},clearTimeout(){},
    setTimeout(fn){if(fn.name==='poll') poll=fn;return 1;}});
  await settle();
  assert.equal(get('pceActivity').hidden,false);
  assert.equal(get('pceWaitNotice').hidden,true);
  assert.equal(get('cancelBtn').disabled,false);
  assert.equal(get('concurrency').value,'6');
  assert.match(get('activeQueryCount').textContent,/Assigned directions: 6/);
  assert.equal(get('activePCEQueries').textContent,'4');
  assert.equal(get('queryTarget').textContent,'Target: 3 · Max: 6');
  assert.equal(get('recentRequests').textContent,'41');
  assert.equal(get('totalRequests').textContent,'212 total requests');
  assert.equal(get('rateLimits').textContent,'2');
  assert.equal(get('downloadRate').textContent,(7.25).toLocaleString()+' MiB/s');
  assert.equal(get('queryTime').textContent,(9.4).toLocaleString()+' s');
  assert.equal(get('queryCount').textContent,'17 completed');
  assert.match(get('adaptiveNotice').textContent,/12s remaining.*HTTP 429/);
  const skip=get('activeQueries').children[0].children[0];
  metrics.cooldown_seconds=0;metrics.active_queries=2;metrics.effective_concurrency=4;await poll();
  assert.equal(skip,get('activeQueries').children[0].children[0]);
  assert.equal(skip.disabled,false);
  assert.doesNotMatch(get('adaptiveNotice').textContent,/retry delay:/);
  assert.match(get('adaptiveNotice').textContent,/HTTP 429/);
  metrics.effective_concurrency=6;await poll();
  assert.equal(get('adaptiveNotice').hidden,true);
  const previous=state;state=null;await poll();assert.equal(get('pceActivity').hidden,true);
  state={...previous,running:false,status:'complete',active_queries:[],performance:{...metrics,active_queries:0}};
  await poll();
  assert.equal(get('pceActivity').hidden,false);
  assert.match(get('pceActivityTitle').textContent,/end of run/);
  assert.equal(get('rateLimits').textContent,'2');
  state={...previous,run_id:'two',order:'per_app',performance:{...metrics,completed_queries:0,rate_limit_events:0,cooldown_seconds:5}};
  await poll();
  assert.equal(get('queryTime').textContent,'—');
  assert.equal(get('rateLimits').textContent,'0');
  assert.doesNotMatch(get('adaptiveNotice').textContent,/429/);
  state={status:'idle'};await poll();assert.equal(get('pceActivity').hidden,true);
});

test('picker validates addresses independently, never treats typed policy text as an address', () => {
  for (const value of ['192.0.2.1','192.0.2.1/0','2001:db8::','::1/128','::ffff:192.0.2.1/64']) assert.equal(helpers.address(value),true,value);
  for (const value of ['255.255.255.256','LG-SCANNERS','10.0.0.1/33','2001:db8::/129','2001::db8::1','fe80::1%eth0','127.01.0.1','127.1','::1]/host']) assert.equal(helpers.address(value),false,value);
});

test('resume previews are bound to the selected folder and profile; only reviewed scope can be submitted',async()=>{
  const {document,get,window}=fakeDOM(), previews=[], starts=[];
  get('concurrency').value='3';
  const reply=(data,status=200)=>({ok:status===200,status,json:async()=>data});
  const seed={resume_token:'reviewed',legacy_confirmation_required:true,start_date:'2026-01-10',end_date:'2026-02-08',
    apps_total:5,directions_total:10,reusable_directions:6,include_detail:true,exclude_src:'group:Scanners',
    exclude_dst:'app:Test',warnings:['Some entries require validation.'],pce_url:'https://one.test',org_id:'3'};
  const fetch=async(url,opts={})=>{
    const route=new URL(url,'http://localhost:18443').pathname;
    if(route==='/api/profiles/get') return reply({A:{pce_url:'https://one.test',org_id:'3'},B:{pce_url:'https://two.test',org_id:'4'}});
    if(route==='/api/app-sweep/status')return reply({running:false,status:'idle'});
    if(route==='/api/discovery/cached')return reply(null,204);
    if(route==='/api/app-sweep/resume/preview')return new Promise(resolve=>previews.push({body:JSON.parse(opts.body),resolve,signal:opts.signal}));
    if(route==='/api/app-sweep/resume'){starts.push(JSON.parse(opts.body));return reply({running:true,status:'running',run_id:'resumed',apps_total:5});}
    assert.fail('Unexpected fetch '+route);
  };
  const ctx=vm.createContext({document,window,fetch,location:{origin:'http://localhost:18443'},URL,URLSearchParams,AbortController,Option,
    Event:class{constructor(type){this.type=type;}},localStorage:{setItem(){}},sessionStorage:{getItem(){return '';}},setTimeout:()=>1,clearTimeout(){}});
  vm.runInContext(code,ctx); await settle();
  const fire=(id,type)=>get(id).dispatchEvent({type,preventDefault(){}});
  get('profile').value='A';fire('profile','change');get('sweepMode').value='resume';fire('sweepMode','change');
  assert.equal(get('previewResume').disabled,true);assert.equal(get('freshFields').disabled,true);
  assert.equal(get('scopeFields').hidden,true);assert.equal(get('detail').disabled,true);
  get('resumeFrom').value='/old';fire('resumeFrom','input');fire('previewResume','click');
  assert.deepEqual(previews[0].body,{profile_name:'A',resume_from:'/old'});assert.equal(get('previewResume').disabled,true);
  get('resumeFrom').value='/new';fire('resumeFrom','input');assert.equal(previews[0].signal.aborted,true);
  fire('previewResume','click');previews[1].resolve(reply(seed));await settle();
  assert.equal(get('resumePreview').hidden,false);assert.equal(get('startBtn').disabled,true);
  assert.match(get('resumeScope').textContent,/https:\/\/one.test · org 3 · 2026-01-10 through 2026-02-08/);
  assert.match(get('resumeCounts').textContent,/6 of 10 directions are candidates/);assert.match(get('resumeFilters').textContent,/group:Scanners/);
  assert.match(get('resumeWarnings').textContent,/require validation/);assert.equal(get('confirmLegacy').checked,false);
  previews[0].resolve(reply({...seed,resume_token:'stale',legacy_confirmation_required:false}));await settle();fire('runForm','submit');assert.equal(starts.length,0);
  get('confirmLegacy').checked=true;fire('confirmLegacy','change');assert.equal(get('startBtn').disabled,false);
  get('profile').value='B';fire('profile','change');assert.equal(get('resumePreview').hidden,true);assert.equal(get('confirmLegacy').checked,false);fire('runForm','submit');assert.equal(starts.length,0);
  fire('previewResume','click');previews.at(-1).resolve(reply({error:'Different PCE; choose the original profile.'},400));await settle();
  assert.match(get('previewStatus').textContent,/Different PCE/);assert.equal(get('startBtn').disabled,true);
  get('profile').value='A';fire('profile','change');fire('previewResume','click');
  previews.at(-1).resolve(reply({...seed,legacy_confirmation_required:undefined}));await settle();
  assert.match(get('previewStatus').textContent,/valid resume preview/);assert.equal(get('startBtn').disabled,true);
  fire('previewResume','click');previews.at(-1).resolve(reply(seed));await settle();get('confirmLegacy').checked=true;fire('confirmLegacy','change');
  get('resumeOutput').value='/alternate';fire('resumeOutput','input');
  assert.equal(get('startBtn').disabled,true);assert.equal(get('resumePreview').hidden,true);
  fire('previewResume','click');
  assert.equal(previews.at(-1).body.output_parent,'/alternate');
  previews.at(-1).resolve(reply({...seed,output_parent:'/alternate',start_date:'2026-02-02'}));await settle();
  assert.match(get('resumeScope').textContent,/2026-02-02 through 2026-02-08 UTC \(7 complete days/);
  assert.match(get('resumeTarget').textContent,/new folder under: \/alternate/);
  get('confirmLegacy').checked=true;fire('confirmLegacy','change');
  assert.equal(get('concurrencyWarning').hidden,true);
  get('concurrency').value='10';fire('concurrency','change');
  assert.equal(get('concurrencyWarning').hidden,false);
  // Today's date and unresolved fresh sweep selections cannot change resumed scope.
  get('savePath').value='';get('endDate').value='invalid';get('order').value='sources_first';get('detail').checked=false;
  get('sweepLength').value='custom';fire('sweepLength','change');
  assert.equal(get('startBtn').disabled,false);
  fire('runForm','submit');await settle();
  assert.deepEqual(starts,[{profile_name:'A',resume_from:'/new',output_parent:'/alternate',resume_token:'reviewed',confirm_legacy:true,concurrency:10}]);
  assert.equal(get('confirmLegacy').checked,false);assert.equal(get('resumePreview').hidden,true);assert.equal(get('startBtn').disabled,true);
});

test('same-folder resume requires an explicit matching preview and confirmation, and never sends an output parent',async()=>{
  const {document,get,window}=fakeDOM(), previews=[], starts=[], prompts=[];
  const toggle=html.match(/<input[^>]*id="resumeInPlace"[^>]*>/)[0];
  assert.doesNotMatch(toggle,/\bchecked\b/);
  let accept=false;
  window.confirm=message=>{prompts.push(message);return accept;};
  const reply=data=>({ok:true,status:200,json:async()=>data});
  const seed={resume_token:'bound',in_place:true,source_dir:'/resolved/old',legacy_confirmation_required:false,
    start_date:'2026-01-10',end_date:'2026-02-08',apps_total:1,directions_total:2,reusable_directions:1,
    skip_candidates:[{app:'Accounts',label_href:'/labels/1',started:true}]};
  const fetch=async(url,opts={})=>{
    const route=new URL(url,'http://localhost').pathname;
    if(route==='/api/profiles/get')return reply({A:{pce_url:'https://one.test',org_id:'3'}});
    if(route==='/api/app-sweep/status')return reply({running:false,status:'idle'});
    if(route==='/api/discovery/cached')return {ok:true,status:204};
    if(route==='/api/app-sweep/resume/preview')return new Promise(resolve=>previews.push({body:JSON.parse(opts.body),resolve,signal:opts.signal}));
    if(route==='/api/app-sweep/resume'){starts.push(JSON.parse(opts.body));return reply({running:true,status:'running',run_id:'resumed'});}
    assert.fail(route);
  };
  get('concurrency').value='2';
  vm.runInNewContext(code,{document,window,fetch,location:{origin:'http://localhost'},URL,URLSearchParams,AbortController,Option,
    Event:class{constructor(type){this.type=type;}},localStorage:{setItem(){}},sessionStorage:{getItem(){return '';}},setTimeout:()=>1,clearTimeout(){}});
  await settle();
  const fire=(id,type)=>get(id).dispatchEvent({type,preventDefault(){}});
  const setMode=on=>{get('resumeInPlace').checked=on;fire('resumeInPlace','change');};
  const check=async data=>{const ready=fire('previewResume','click');previews.at(-1).resolve(reply(data));await ready;};
  get('sweepMode').value='resume';fire('sweepMode','change');
  get('resumeFrom').value='/old';fire('resumeFrom','input');
  get('resumeOutput').value='/alternate';fire('resumeOutput','input');
  assert.equal(get('resumeOutput').disabled,false);
  const late=fire('previewResume','click'); setMode(true);
  assert.equal(previews[0].signal.aborted,true);
  assert.equal(get('resumeOutput').disabled,true);assert.equal(get('resumeCopyOptions').hidden,true);
  assert.equal(get('resumeInPlaceNotice').hidden,false);
  for(const invalid of [{in_place:undefined},{in_place:false},{source_dir:''},{source_dir:undefined},{legacy_confirmation_required:true}]) {
    await check({...seed,...invalid});
    assert.match(get('previewStatus').textContent,/did not confirm/);
    assert.equal(get('startBtn').disabled,true);
  }
  await check(seed);
  assert.equal(get('startBtn').disabled,false);
  setMode(false);
  assert.equal(get('resumeOutput').disabled,false);assert.equal(get('resumePreview').hidden,true);
  assert.equal(get('startBtn').disabled,true);
  await check({...seed,output_parent:'/alternate'});
  assert.equal(get('startBtn').disabled,true);
  setMode(true); await check(seed);
  previews[0].resolve(reply({...seed,in_place:false,output_parent:'/alternate',resume_token:'stale'}));await late;
  assert.deepEqual(previews.at(-1).body,{profile_name:'A',resume_from:'/old',in_place:true});
  assert.match(get('resumeTarget').textContent,/same folder: \/resolved\/old/);
  assert.match(get('startBtn').textContent,/same folder/);
  fire('runForm','submit');await settle();
  assert.equal(starts.length,0);assert.match(prompts[0],/same folder\?\n\/resolved\/old/);
  const skip=get('skipChoices').children[0].children[0];
  skip.checked=true;skip.dispatchEvent({type:'change'});
  accept=true;fire('runForm','submit');await settle();
  assert.match(prompts[1],/Skip remaining inbound and outbound queries for 1/);
  assert.deepEqual(starts,[{profile_name:'A',resume_from:'/old',in_place:true,resume_token:'bound',skip_app_hrefs:['/labels/1'],confirm_legacy:false,concurrency:2}]);
});

test('resume skips use selected label IDs, preserve filtered choices and never carry over to another preview',async()=>{
  const {document,get,window}=fakeDOM(), starts=[];
  let confirmation=false, poll;
  window.confirm=() => confirmation;
  const seed={resume_token:'preview',legacy_confirmation_required:false,start_date:'2026-01-10',end_date:'2026-02-08',
    apps_total:4,directions_total:8,reusable_directions:3,skip_candidates:[
      {app:'Billing',label_href:'/labels/2',started:false},
      {app:'Accounts',label_href:'/labels/3',started:false},
      {app:'Billing',label_href:'/labels/1',started:true,has_checkpoints:true,capped_windows:2}
    ]};
  const fetch=async(url,opts={})=>{
    const route=new URL(url,'http://localhost').pathname;
    let data;
    if (route==='/api/profiles/get') data={A:{pce_url:'https://one.test',org_id:'3'}};
    else if (route==='/api/app-sweep/status') data={running:false,status:'idle'};
    else if (route==='/api/discovery/cached') return {ok:true,status:204};
    else if (route==='/api/app-sweep/resume/preview') data=seed;
    else if (route==='/api/app-sweep/resume') {
        starts.push(JSON.parse(opts.body)); data={running:true,status:'running',run_id:'next',skipped_apps:1};
    } else assert.fail(route);
    return {ok:true,status:200,json:async()=>data};
  };
  get('concurrency').value='2';
  vm.runInNewContext(code,{document,window,fetch,location:{origin:'http://localhost'},URL,URLSearchParams,AbortController,Option,
    Event:class{constructor(type){this.type=type;}},localStorage:{setItem(){}},sessionStorage:{getItem(){return '';}},clearTimeout(){},
    setTimeout(fn){if(fn.name==='poll') poll=fn;return 1;}});
  await settle();
  const fire=(id,type)=>get(id).dispatchEvent({type,preventDefault(){}});
  get('sweepMode').value='resume';fire('sweepMode','change');
  get('resumeFrom').value='/old';fire('resumeFrom','input');await fire('previewResume','click');
  const rows=get('skipChoices').children;
  assert.equal(rows.length,3); assert.match(rows[0].children[1].textContent,/Billing.*Saved checkpoints.*Capped results.*labels\/1/);
  const select=row=>{row.children[0].checked=true;row.children[0].dispatchEvent({type:'change'});};
  select(rows[0]);
  get('skipSearch').value='/labels/2';fire('skipSearch','input');
  assert.equal(rows[0].hidden,true); assert.equal(rows[2].hidden,false);
  select(rows[2]); await poll(); assert.equal(get('skipCount').textContent,'2 selected');
  fire('clearSkips','click');assert.equal(get('skipCount').textContent,'0 selected');
  select(rows[2]);
  get('resumeFrom').value='/different';fire('resumeFrom','input');await fire('previewResume','click');
  assert.equal(get('skipCount').textContent,'0 selected'); assert.equal(get('skipSearch').value,'');
  select(get('skipChoices').children[0]);
  fire('runForm','submit');await settle();assert.equal(starts.length,0);
  confirmation=true;fire('runForm','submit');await settle();
  assert.deepEqual(starts,[{profile_name:'A',resume_from:'/different',resume_token:'preview',skip_app_hrefs:['/labels/1'],confirm_legacy:false,concurrency:2}]);
  assert.match(get('skipProgress').textContent,/this run: 1.*missing/);
});

for (const inPlace of [true,false]) test('missing saved files require explicit skips before resume (in_place='+inPlace+')',async()=>{
  const {document,get,window}=fakeDOM(), starts=[], prompts=[];
  let accept=false;
  window.confirm=message=>{prompts.push(message);return accept;};
  const seed={resume_token:'reviewed',legacy_confirmation_required:false,start_date:'2026-01-10',end_date:'2026-02-08',
    apps_total:923,directions_total:1846,reusable_directions:1842,in_place:inPlace,source_dir:'/saved',skip_candidates:[
      {app:'Accounts',label_href:'/labels/1',started:true},
      {app:'Reports',label_href:'/labels/2',started:true,missing_files:['023-Reports.csv','023-Reports.coverage.json']},
      {app:'Reports',label_href:'/labels/3',started:true,missing_files:['024-Reports.csv']},
    ]};
  const fetch=async(url,opts={})=>{
    const route=new URL(url,'http://localhost').pathname;
    let data;
    if(route==='/api/profiles/get') data={A:{pce_url:'https://one.test',org_id:'3'}};
    else if(route==='/api/app-sweep/status') data={running:false,status:'idle'};
    else if(route==='/api/discovery/cached') return {ok:true,status:204};
    else if(route==='/api/app-sweep/resume/preview') data=seed;
    else if(route==='/api/app-sweep/resume') {
      starts.push(JSON.parse(opts.body));
      data={running:false,status:'partial',run_id:'new',skipped_apps:2,skip_warnings:['Missing: 023-Reports.csv','Missing: 024-Reports.csv']};
    } else assert.fail(route);
    return {ok:true,status:200,json:async()=>data};
  };
  get('concurrency').value='3';
  vm.runInNewContext(code,{document,window,fetch,location:{origin:'http://localhost'},URL,URLSearchParams,AbortController,Option,
    Event:class{constructor(type){this.type=type;}},localStorage:{setItem(){}},sessionStorage:{getItem(){return '';}},setTimeout:()=>1,clearTimeout(){}});
  await settle();
  const fire=(id,type)=>get(id).dispatchEvent({type,preventDefault(){}});
  const check=index=>{const box=get('skipChoices').children[index].children[0];box.checked=!box.checked;box.dispatchEvent({type:'change'});};
  get('sweepMode').value='resume';fire('sweepMode','change');
  get('resumeFrom').value='/saved';fire('resumeFrom','input');
  get('resumeInPlace').checked=inPlace;fire('resumeInPlace','change');
  await fire('previewResume','click');
  const rows=get('skipChoices').children;
  assert.equal(get('skipOptions').open,true);
  assert.match(get('missingFilesNotice').textContent,/2 applications.*Restore.*preview again.*2 left to select/);
  assert.match(rows[0].children[1].textContent,/Reports.*Missing: 023-Reports.csv, 023-Reports.coverage.json.*labels\/2/);
  assert.equal(rows.some(row=>row.children[0].checked),false);
  check(2);check(0); // one affected and one ordinary app
  assert.equal(get('startBtn').disabled,true);
  get('skipSearch').value='023-reports.csv';fire('skipSearch','input');
  assert.equal(rows[0].hidden,false);assert.equal(rows[1].hidden,true);
  fire('runForm','submit');assert.equal(prompts.length,0);
  get('skipSearch').value='';fire('skipSearch','input');check(1);
  assert.equal(get('startBtn').disabled,false);
  fire('clearSkips','click');assert.equal(get('startBtn').disabled,true);
  check(0);check(1);assert.equal(get('startBtn').disabled,false);
  fire('runForm','submit');assert.equal(starts.length,0);
  assert.match(prompts[0],/Missing files for: Reports.*Combined totals.*partial/);
  await fire('previewResume','click');
  assert.equal(get('startBtn').disabled,true); // new preview clears selections
  check(0);check(1);accept=true;fire('runForm','submit');await settle();
  assert.equal(starts.length,1);
  assert.deepEqual(starts[0].skip_app_hrefs,['/labels/2','/labels/3']);
  assert.equal(!!starts[0].in_place,inPlace);
  assert.match(get('skipProgress').textContent,/023-Reports.csv.*024-Reports.csv/);
  assert.equal(get('missingFilesNotice').hidden,true);
});

test('live skip confirms the exact application, keeps other slots available and rejects stale controls',async()=>{
  const {document,get,window}=fakeDOM(), submissions=[];
  const active_queries=[{app:'Billing',label_href:'/labels/2',direction:'source'},{app:'Billing',label_href:'/labels/3',direction:'destination'}];
  const state={running:true,status:'running',run_id:'one',active_queries,apps_total:2};
  let poll, confirm=false;
  window.confirm=text=>{assert.match(text,/inbound and outbound.*\/labels\/3/);return confirm;};
  const fetch=async(url,opts={})=>{
      let data={};
      if(url.startsWith('/api/app-sweep/status')) data=state;
      else if(url==='/api/app-sweep/skip') {
          submissions.push(JSON.parse(opts.body));state.skipped_apps=1;active_queries[1].skip_requested=true;data=state;
      }
      return {ok:true,status:200,json:async()=>data};
  };
  vm.runInNewContext(code,{document,window,fetch,location:{origin:'http://localhost'},URL,URLSearchParams,AbortController,Option,
      Event:class{constructor(type){this.type=type;}},localStorage:{setItem(){}},sessionStorage:{getItem(){return '';}},clearTimeout(){},
      setTimeout(fn){if(fn.name==='poll')poll=fn;return 1;}});
  await settle();
  const buttons=()=>get('activeQueries').children.map(row=>row.children[0]);
  const second=buttons()[1]; await poll(); assert.equal(second,buttons()[1]);
  second.dispatchEvent({type:'click'});await settle();assert.equal(submissions.length,0);
  confirm=true;second.dispatchEvent({type:'click'});await settle();
  assert.deepEqual(submissions,[{run_id:'one',label_href:'/labels/3'}]);
  assert.equal(buttons()[1],undefined);assert.equal(buttons()[0].disabled,false);
  assert.match(get('activeQueries').children[1].textContent,/Skip requested/);
  second.dispatchEvent({type:'click'});await settle();assert.equal(submissions.length,1);
  const old=buttons()[0];state.run_id='two'; await poll();
  old.dispatchEvent({type:'click'});await settle();assert.equal(submissions.length,1);
  active_queries[0].saving=true;active_queries[0].direction='destination';await poll();
  assert.equal(buttons()[0],undefined);assert.match(get('activeQueries').children[0].textContent,/Saving files/);
  active_queries[0].direction='source'; await poll(); assert.equal(buttons()[0].disabled,false);
  state.status='cancelling';await poll();assert.equal(buttons()[0].disabled,true);
});

test('picker never applies a stale discovery response, silently skips a legacy exclusion, or guesses same-name objects', async () => {
  const {document,get} = fakeDOM(), requests=[];
  const fetch = (url,opts) => new Promise(resolve => requests.push({url,opts,resolve}));
  const ctx = vm.createContext({URL,AbortController,fetch,Option,setTimeout,clearTimeout});
  // Evaluate helpers without booting the full sweep controller.
  vm.runInContext(code,ctx); ctx.document=document;
  const picker = vm.runInContext('makeSweepPicker',ctx)(get,()=>{});
  const fire = (id,type='click') => get(id).dispatchEvent({type});
  const reply = (req,data,status=200) => req.resolve({ok:true,status,json:async()=>data});
  const scoped = {exclude_src:'LG-SCANNERS',exclude_dst:'ambiguous, 192.0.2.0/24'};
  picker.setProfile('one',scoped);picker.setProfile('two',scoped);
  const [old, fresh] = requests;
  assert.equal(old.opts.signal.aborted,true);
  assert.deepEqual(JSON.parse(fresh.opts.body),{profile_name:'two'});
  reply(fresh,null,204); await settle();
  reply(old,envelope([scanner],'old')); await settle();
  assert.equal(picker.blocked(),true); assert.match(get('catalogStatus').textContent,/No policy objects loaded/);
  assert.match(get('excludeSrc').children[0].children[0].textContent,/not verified/);
  const first = {kind:'label',dimension:'app',name:'ambiguous',href:'/labels/7'};
  const second = {...first,href:'/labels/8'};
  const punctuation = {kind:'ip_list',name:'servers, west: <hq>',href:'/ip_lists/1'};
  fire('loadObjects'); assert.equal(requests.at(-1).url,'/api/discovery?view=sweep');
  reply(requests.at(-1),envelope([scanner,first,second,punctuation]));await settle();
  assert.match(get('excludeDst').children[0].children[0].textContent,/ambiguous saved name/);
  assert(get('objectChoice').children.some(o=>o.text?.includes(first.href)));
  get('excludeDst').children[0].children[1].dispatchEvent({type:'click'}); assert.equal(picker.blocked(),false);
  get('objectSearch').value='west';fire('objectSearch','input');assert.equal(picker.blocked(),true);
  get('objectChoice').value=helpers.objectKey(punctuation);fire('objectChoice','change');fire('addBoth');
  assert.deepEqual(plain(picker.payload()),{exclude_src:'',exclude_dst:'192.0.2.0/24',exclude_src_objects:[scanner,punctuation],exclude_dst_objects:[punctuation],catalog_id:'fixture-profile-key'});
  // Renamed/recreated objects and a new credential binding require reselection.
  fire('loadObjects');reply(requests.at(-1),envelope([scanner,{...punctuation,name:'other'}]));await settle();
  assert.equal(picker.blocked(),true);assert.match(get('selectionIssue').textContent,/cannot be verified/);
  fire('loadObjects');reply(requests.at(-1),envelope([scanner,punctuation],'another-profile-key'));await settle();
  assert.equal(picker.blocked(),true);assert.match(get('excludeSrc').children[0].children[0].textContent,/changed or no longer available/);
  picker.setProfile('blank',{}); reply(requests.at(-1),null,204); await settle();
  assert.equal(picker.blocked(),false);assert.deepEqual(plain(picker.payload()),{exclude_src:'',exclude_dst:'',exclude_src_objects:[],exclude_dst_objects:[]});
  get('excludeMode').value='address';fire('excludeMode','change');get('addressDraft').value='10.2.3.4';fire('addressDraft','input');
  assert.equal(picker.blocked(),true); fire('addDestination');assert.equal(picker.blocked(),false);assert.equal(picker.payload().exclude_dst,'10.2.3.4');
});

test('controller handles concurrent active directions, progressive files, configurable payload and per-run cancellation', async () => {
  const {document,get,window}=fakeDOM(),calls=[];
  window.confirm = ()=>true;
  get('order').value='per_app';
  get('fileView').value='app';
  get('concurrency').value='3';get('detail').checked=true;
  let timerID=0;
  let status={status:'idle',running:false};
  const timers = new Map();
  let failPoll=false;
  const fetch = async (url,opts={}) => {
    calls.push({url,opts});
    const route=new URL(url,'http://localhost:18443').pathname;
    const app='A <script>';
    const artifacts=[{app,name:'out.overlap.traffic.csv',kind:'overlap_recovery',direction:'source',coverage:'partial',url:'/api/app-sweep/artifact?name=out.overlap.traffic.csv&run_id=c1'}];
    let data;
    if (route==='/api/profiles/get') data={other:{save_path:'/other/output'},fixture:{save_path:'/fixture/output',exclude_src:'LG-SCANNERS',exclude_dst:'A-ACTIVEDIRECTORY'}};
    else if (route==='/api/discovery/cached') data=envelope([scanner,ad]);
    else if (route==='/api/app-sweep/status'){
      if (failPoll) throw new Error('temporarily unreachable');
      data={...status,artifacts:url.includes('after=1')?[]:status.artifacts};
    }
    else if (route==='/api/app-sweep/start') data=status={...JSON.parse(opts.body),status:'running',running:true,run_id:'c1',app,apps_done:0,apps_total:2,directions_done:1,
      exclude_src:'group:LG-SCANNERS, app:A-ACTIVEDIRECTORY',exclude_dst:'',current_app:'stale',active_queries:[{app,direction:'destination'},{app:'Books',direction:'source'}],capped_windows:1,artifacts,output_dir:'/fixture/output/sweep'};
    else if (route==='/api/app-sweep/cancel') data=status={...status,status:'cancelled',running:false};
    else throw Error('unexpected route ' + url);
    return {ok:true,status:200,json:async()=>data};
  };
  const ctx = vm.createContext({document,window,fetch,location:{origin:'http://localhost:18443'}, URL,URLSearchParams,AbortController,
    Option,Event:class{constructor(type){this.type=type;}},localStorage:{setItem(){}},
    sessionStorage:{getItem:key=>key==='itt.extractor.profile.v1'?'fixture':null},
    setTimeout:(fn,ms)=>{timers.set(++timerID,{fn,ms});return timerID;},clearTimeout:id=>timers.delete(id)});
  vm.runInContext(code, ctx);
  const nextPoll=async () => {
    const timeout=Array.from(timers.entries()).find(([,v])=>v.ms===0 || v.ms===2000 || v.ms===5000);
    assert.ok(timeout,'missing scheduled poll');
    timers.delete(timeout[0]); await timeout[1].fn(); await settle();
  };
  await settle();
  assert.deepEqual(get('profile').children.map(x=>x.value),['','fixture','other']);
  assert.equal(get('startBtn').disabled,false);
  assert.equal(get('savePath').value,'/fixture/output');
  assert.match(get('excludeSrc').children[0].children[0].textContent,/Label group: LG-SCANNERS/);
  assert.match(get('excludeDst').children[0].children[0].textContent,/Label \(app\): A-ACTIVEDIRECTORY/);
  get('profile').value='other';get('profile').dispatchEvent({type:'change'});
  assert.equal(get('excludeSrc').children[0].textContent,'None');assert.equal(get('excludeDst').children[0].textContent,'None');
  get('profile').value='fixture';get('profile').dispatchEvent({type:'change'});
  await settle();
  get('excludeDst').children[0].children[1].dispatchEvent({type:'click'});
  get('objectSearch').value='misspelled AD';get('objectSearch').dispatchEvent({type:'input'});
  assert.equal(get('startBtn').disabled,true);assert.equal(get('addSource').disabled,true);assert.match(get('pickerHint').textContent,/No matching policy/);
  get('objectSearch').value='directory';get('objectSearch').dispatchEvent({type:'input'});
  get('objectChoice').value=helpers.objectKey(ad);get('objectChoice').dispatchEvent({type:'change'});get('addSource').dispatchEvent({type:'click'});
  window.dispatchEvent({type:'pageshow',persisted:true});await settle();
  assert.equal(get('excludeSrc').children.length,2);
  assert.equal(get('excludeDst').children[0].textContent,'None');
  get('runForm').dispatchEvent({type:'submit',preventDefault(){}});
  await settle();
  const payload=JSON.parse(calls.find(x=>x.url.endsWith('/start')).opts.body);
  assert.deepEqual(payload,{profile_name:'fixture',start_date:helpers.range(helpers.yesterday(),'30').start,end_date:helpers.yesterday(),save_path:'/fixture/output',order:'per_app',concurrency:3,include_detail:true,
    keep_directional_detail:false,exclude_src:'',exclude_dst:'',exclude_src_objects:[scanner,ad],exclude_dst_objects:[],catalog_id:'fixture-profile-key'});
  assert.equal(get('startBtn').disabled,true);
  assert.equal(get('runFields').disabled,true);
  assert.equal(get('scopeFields').disabled,true);
  assert.equal(get('keepDirectionalDetail').disabled,true);
  assert.equal(get('partialNotice').hidden,false);
  assert.match(get('progressText').textContent,/1 of 4 directions processed/);
  assert.match(get('activity').textContent,/Concurrency limit: 3/);
  assert.match(get('runScope').textContent,/Excluded sources: group:LG-SCANNERS, app:A-ACTIVEDIRECTORY · Excluded destinations: none/);
  assert.match(get('activeQueryCount').textContent,/2 of 3 slots/);
  assert.deepEqual(get('activeQueries').children.map(node=>node.textContent), ['A <script> · Destination (inbound)', 'Books · Source (outbound)']);
  assert.equal(get('outputList').children[0].children.length,0);
  assert.match(get('resultCount').textContent,/Select All files/);
  get('fileView').value='all'; get('fileView').dispatchEvent({type:'change'});
  assert.equal(get('outputList').children[0].children[0].children[0].href,'/api/app-sweep/artifact?name=out.overlap.traffic.csv&run_id=c1');
  assert.match(get('outputList').children[0].children[0].children[1].textContent,/Internal overlap recovery · Source \(outbound\)/);
  failPoll=true;await nextPoll(); assert.equal(get('connectionNotice').hidden,false);assert.equal(get('startBtn').disabled,true);assert.equal(get('activeQueryStatus').hidden,true);
  status.active_queries=[];
  status.cleanup_warnings=1;status.last_cleanup_warning='File in use';
  failPoll=false; window.dispatchEvent({type:'focus'});await nextPoll();
  assert.equal(get('connectionNotice').hidden,true);
  assert.match(get('cleanupNotice').textContent,/File cleanup warnings: 1 · File in use/);
  assert.match(get('activeQueryCount').textContent,/0 of 3 slots/);assert.equal(get('activeQueries').children.length,0);
  assert.ok(calls.some(x=>x.url.includes('run_id=c1&after=1')));
  assert.equal(get('cancelBtn').disabled,false);
  get('cancelBtn').dispatchEvent({type:'click'});await settle();
  assert.deepEqual(JSON.parse(calls.find(x=>x.url.endsWith('/cancel')).opts.body),{run_id:'c1'});
  assert.equal(get('statusLabel').textContent,'Sweep stopped');
  assert.equal(get('activeQueryStatus').hidden,true);
  assert.equal(get('outputList').children[0].children.length,1);
  const change=(id,value,type='input')=>{get(id).value=value;get(id).dispatchEvent({type});};
  change('endDate','2024-03-02');change('sweepLength','7','change');
  assert.equal(get('startDate').readOnly,true);assert.equal(get('startDate').value,'2024-02-25');
  assert.match(get('dateRange').textContent,/2024-02-25 through 2024-03-02 UTC \(7 complete days, inclusive\)/);
  assert.equal(get('startBtn').textContent,'Start 7-day sweep');
  get('order').value='sources_first';get('keepDirectionalDetail').checked=true;get('concurrency').value='10';
  get('concurrency').dispatchEvent({type:'change'});assert.equal(get('concurrencyWarning').hidden,false);
  get('runForm').dispatchEvent({type:'submit',preventDefault(){}});await settle();
  const original=JSON.parse(calls.filter(x=>x.url.endsWith('/start')).at(-1).opts.body);
  assert.equal(original.keep_directional_detail,true);assert.equal(original.include_detail,true);assert.equal(original.order,'sources_first');
  assert.equal(original.concurrency,10);
  assert.equal(original.start_date,'2024-02-25');assert.equal(original.end_date,'2024-03-02');
  get('cancelBtn').dispatchEvent({type:'click'});await settle();
  change('sweepLength','custom','change');
  assert.equal(get('startDate').readOnly,false);assert.equal(get('startDate').value,'2024-02-25');
  change('startDate','2024-03-03');
  assert.match(get('dateRange').textContent,/on or before/);assert.equal(get('startBtn').disabled,true);
  change('startDate','');assert.equal(get('startBtn').disabled,true);
  change('startDate','2024-02-29');change('endDate','');assert.equal(get('startBtn').disabled,true);
  change('endDate','2024-03-04');assert.equal(get('startBtn').disabled,false);
  assert.equal(get('startBtn').textContent,'Start 5-day sweep');
  get('concurrency').value='2';get('concurrency').dispatchEvent({type:'change'});assert.equal(get('concurrencyWarning').hidden,true);
  get('detail').checked=false;get('detail').dispatchEvent({type:'change'});
  assert.equal(get('keepDirectionalDetail').disabled,true);
  get('runForm').dispatchEvent({type:'submit',preventDefault(){}});await settle();
  const perApp=JSON.parse(calls.filter(x=>x.url.endsWith('/start')).at(-1).opts.body);
  assert.equal(perApp.start_date,'2024-02-29');assert.equal(perApp.end_date,'2024-03-04');
  assert.equal(perApp.keep_directional_detail,false);assert.equal(perApp.include_detail,false);assert.equal(perApp.concurrency,2);
});
