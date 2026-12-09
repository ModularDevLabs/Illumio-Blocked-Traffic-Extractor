const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const code = readFileSync(path.join(__dirname, '../../frontend/app-sweep.js'), 'utf8');
const html = readFileSync(path.join(__dirname, '../../frontend/app-sweep.html'), 'utf8');
const helpers = vm.runInNewContext(code + '; SweepView', { URL });
const plain = x => JSON.parse(JSON.stringify(x));

test('30 complete dates use UTC across leap days and year boundaries; future/incomplete days are rejected', () => {
  const now = Date.parse('2024-03-01T00:01:00Z');
  assert.deepEqual(plain(helpers.range('', now)), ['2024-01-31', '2024-02-29']);
  assert.deepEqual(plain(helpers.range('2024-01-12', now)), ['2023-12-14', '2024-01-12']);
  for (const invalid of ['2024-03-01', '2024-03-02', '2023-02-29', '2024-2-01', 'not-a-date']) {
    assert.equal(helpers.range(invalid, now), null);
  }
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

test('sweep form defaults to three concurrent queries with detailed traffic exports enabled', () => {
  const limit = html.match(/<select id="concurrency"[^>]*>([\s\S]*?)<\/select>/)[1];
  assert.deepEqual(Array.from(limit.matchAll(/value="(\d)"/g), m => m[1]), ['1', '2', '3']);
  assert.match(limit, /value="3" selected/);
  assert.match(html, /<input[^>]*id="detail"[^>]*\bchecked\b/);
  for (const invalid of ['', 0, '4', '2.5', 'not-a-number']) assert.equal(helpers.concurrency(invalid), null);
});

test('controller handles concurrent active directions, progressive files, configurable payload and per-run cancellation', async () => {
  const nodes = new Map(), calls = [];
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
  const document = new Node('document');
  document.body = new Node('body'); document.body.dataset.theme='illumio-light';
  document.getElementById=id=>{if (!nodes.has(id)) nodes.set(id, new Node(id)); return nodes.get(id);};
  document.querySelectorAll=()=>[]; document.createElement=tag=>new Node(tag); document.createDocumentFragment=()=>new Node('fragment');
  const get = document.getElementById, window = new Node('window');
  window.confirm = ()=>true;
  get('order').value='sources_first';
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
    const artifacts=[{app,name:'out.csv',direction:'source',coverage:'partial',url:'/api/app-sweep/artifact?name=out.csv&run_id=c1'}];
    let data;
    if (route==='/api/profiles/get') data={other:{save_path:'/other/output'},fixture:{save_path:'/fixture/output'}};
    else if (route==='/api/app-sweep/status'){
      if (failPoll) throw new Error('temporarily unreachable');
      data={...status,artifacts:url.includes('after=1')?[]:status.artifacts};
    }
    else if (route==='/api/app-sweep/start') data=status={status:'running',running:true,run_id:'c1',app,apps_done:0,apps_total:2,order:'sources_first',directions_done:1,
      concurrency:JSON.parse(opts.body).concurrency,include_detail:JSON.parse(opts.body).include_detail,
      current_app:'stale',active_queries:[{app,direction:'destination'},{app:'Books',direction:'source'}],capped_windows:1,artifacts,output_dir:'/fixture/output/sweep'};
    else if (route==='/api/app-sweep/cancel') data=status={...status,status:'cancelled',running:false};
    else throw Error('unexpected route ' + url);
    return {ok:true,status:200,json:async()=>data};
  };
  const ctx = vm.createContext({document,window,fetch,location:{origin:'http://localhost:18443'}, URL,URLSearchParams,AbortController,
    Option:class{constructor(text,value){this.text=text;this.value=value;}},Event:class{constructor(type){this.type=type;}},localStorage:{setItem(){}},
    sessionStorage:{getItem:key=>key==='itt.extractor.profile.v1'?'fixture':null},
    setTimeout:(fn,ms)=>{timers.set(++timerID,{fn,ms});return timerID;},clearTimeout:id=>timers.delete(id)});
  vm.runInContext(code, ctx);
  const settle = ()=>new Promise(resolve=>setImmediate(resolve));
  const nextPoll=async () => {
    const timeout=Array.from(timers.entries()).find(([,v])=>v.ms===0 || v.ms===2000 || v.ms===5000);
    assert.ok(timeout,'missing scheduled poll');
    timers.delete(timeout[0]); await timeout[1].fn(); await settle();
  };
  await settle();
  assert.deepEqual(get('profile').children.map(x=>x.value),['','fixture','other']);
  assert.equal(get('startBtn').disabled,false);
  assert.equal(get('savePath').value,'/fixture/output');
  get('runForm').dispatchEvent({type:'submit',preventDefault(){}});
  await settle();
  const payload=JSON.parse(calls.find(x=>x.url.endsWith('/start')).opts.body);
  assert.deepEqual(payload,{profile_name:'fixture',end_date:helpers.yesterday(),save_path:'/fixture/output',order:'sources_first',concurrency:3,include_detail:true});
  assert.equal(get('startBtn').disabled,true);
  assert.equal(get('runFields').disabled,true);
  assert.equal(get('partialNotice').hidden,false);
  assert.match(get('progressText').textContent,/1 of 4 directions processed/);
  assert.match(get('activity').textContent,/Concurrency limit: 3/);
  assert.match(get('activeQueryCount').textContent,/2 of 3 slots/);
  assert.deepEqual(get('activeQueries').children.map(node=>node.textContent), ['A <script> · Destination (inbound)', 'Books · Source (outbound)']);
  assert.equal(get('outputList').children[0].children.length,0);
  assert.match(get('resultCount').textContent,/Select All files/);
  get('fileView').value='all'; get('fileView').dispatchEvent({type:'change'});
  assert.equal(get('outputList').children[0].children[0].children[0].href,'/api/app-sweep/artifact?name=out.csv&run_id=c1');
  failPoll=true;await nextPoll(); assert.equal(get('connectionNotice').hidden,false);assert.equal(get('startBtn').disabled,true);assert.equal(get('activeQueryStatus').hidden,true);
  status.active_queries=[];
  failPoll=false; window.dispatchEvent({type:'focus'});await nextPoll();
  assert.equal(get('connectionNotice').hidden,true);
  assert.match(get('activeQueryCount').textContent,/0 of 3 slots/);assert.equal(get('activeQueries').children.length,0);
  assert.ok(calls.some(x=>x.url.includes('run_id=c1&after=1')));
  assert.equal(get('cancelBtn').disabled,false);
  get('cancelBtn').dispatchEvent({type:'click'});await settle();
  assert.deepEqual(JSON.parse(calls.find(x=>x.url.endsWith('/cancel')).opts.body),{run_id:'c1'});
  assert.equal(get('statusLabel').textContent,'Sweep stopped');
  assert.equal(get('activeQueryStatus').hidden,true);
  assert.equal(get('outputList').children[0].children.length,1);
  get('order').value='per_app';get('detail').checked=false;get('concurrency').value='2';
  get('runForm').dispatchEvent({type:'submit',preventDefault(){}});await settle();
  const perApp=JSON.parse(calls.filter(x=>x.url.endsWith('/start')).at(-1).opts.body);
  assert.equal(perApp.order,'per_app');assert.equal(perApp.include_detail,false);assert.equal(perApp.concurrency,2);
});
