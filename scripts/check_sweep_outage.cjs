// Black-box release check: only the packaged Linux binary and an isolated, loopback-only PCE.
// Usage: node scripts/check_sweep_outage.cjs path/to/RC10_Linux [path/to/RC9_Linux]
'use strict';
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const {createHash} = require('node:crypto');
const {once} = require('node:events');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {setTimeout: delay} = require('node:timers/promises');

const first = '2025-01-01T00:00:00Z', middle = '2025-01-16T00:00:00Z', last = '2025-01-31T00:00:00Z';
const labels = ['Alpha','Billing','Catalog'].map((value,i) => ({key:'app',value,href:'/orgs/1/labels/'+(i+1)}));
const ep = i => ({ip:'198.51.100.'+(i+1), workload:{href:'/orgs/1/workloads/'+(i+1),labels:[labels[i]]}});
const events = [[0,0,5],[0,1,9],[1,2,11],[1,0,18],[1,2,23],[2,1,28]].map(([src,dst,d],i)=>{
    const at = '2025-01-'+String(d).padStart(2,'0')+'T08:00:00Z';
    return {src,dst,at,row:{src:ep(src),dst:ep(dst),num_connections:11*(i+1),service:{proto:6,port:9300+i},
        policy_decision:'allowed',timestamp_range:{first_detected:at,last_detected:at}}};
});
const profile = 'Outage fixture';
function latch() { let resolve; const wait = new Promise(r => {resolve=r;}); return {wait,resolve}; }
async function poll(label, check, ms=20000) {
    const until = Date.now()+ms;
    do { const answer = await check(); if(answer) return answer; await delay(60); } while(Date.now()<until);
    throw Error('Timed out: '+label);
}
async function listen(s) { s.listen(0,'127.0.0.1'); await once(s,'listening'); return s.address().port; }
async function close(s) { if(s.listening) {const closed=once(s,'close'); s.close(); s.closeAllConnections(); await closed;} }
function fixture() {
    const f = {phase:'seed', jobs:[], requests:[], errors:[], onlineAgain:false, lost:false,
        secondStarted:latch(), secondWorker:latch(), probe:latch(), blockingSecond:false, probes:[]};
    const send=(res,code,data)=>{res.writeHead(code,{'Content-Type':'application/json'});res.end(JSON.stringify(data));};
    const server=http.createServer(async(req,res)=>{
        try {
            const p=new URL(req.url,'http://127.0.0.1').pathname;
            if(req.method==='GET' && p.endsWith('/labels')) return send(res,200,labels);
            if(req.method==='POST' && p.endsWith('/async_queries')) {
                const chunks=[]; for await (const chunk of req) chunks.push(chunk);
                const q=JSON.parse(Buffer.concat(chunks));
                const s=q.sources.include[0]?.[0]?.label?.href, d=q.destinations.include[0]?.[0]?.label?.href;
                assert.notEqual(!!s,!!d); assert.deepEqual(q.policy_decisions,[]);
                const app=labels.findIndex(l=>l.href===(s||d)); assert.ok(app>=0);
                const axis=s?'src':'dst';
                const j={app,axis,from:q.start_date,to:q.end_date,phase:f.phase};
                f.requests.push(j);
                j.rows=events.filter(e=>(s?e.src:e.dst)===app && e.at>=j.from && e.at<j.to).map(e=>e.row);
                j.capped=app===1 && s && j.from===first && j.to===last;
                if(f.phase==='permanent') return send(res,401,{error:'invalid key'});
                if(f.phase==='cancel' && app===1) return send(res,503,{error:'unavailable'});
                // Hold an already-started sibling during the first interrupted download.
                // Distinct workers may finish their in-flight work but must not fan out on reconnect.
                if(f.phase==='resume' && app===2 && !f.blockingSecond) {
                    f.blockingSecond=true; f.secondStarted.resolve(); await f.secondWorker.wait; return send(res,503,{error:'unavailable'});
                }
                if(f.phase==='resume' && f.lost && !f.onlineAgain) {
                    f.probes.push(j); await f.probe.wait;
                }
                f.jobs.push(j); return send(res,201,{href:'/orgs/1/traffic_flows/async_queries/q'+f.jobs.length});
            }
            const m=/\/async_queries\/q(\d+)(\/download)?$/.exec(p);
            assert.ok(m && f.jobs[Number(m[1])-1],p);
            const j=f.jobs[Number(m[1])-1];
            if(req.method==='DELETE') {res.writeHead(204);return res.end();}
            const target=j.app===1 && j.axis==='src' && j.from===middle && j.to===last;
            if(!m[2]) return send(res,200,{status:(f.phase==='seed'&&target)?'working':'completed',
                matches_count:j.capped?220000:j.rows.length,flows_count:j.rows.length});
            if(f.phase==='resume' && target && !f.onlineAgain) {
                await f.secondStarted.wait;
                f.lost=true;
                // One FULL row followed by a broken second row: none of this response may be committed.
                assert.ok(j.rows.length>=2);
                const body=JSON.stringify(j.rows);
                res.writeHead(200,{'Content-Type':'application/json','Content-Length':Buffer.byteLength(body)});
                res.write(body.slice(0,-19)); await delay(25); res.destroy(); return;
            }
            return send(res,200,j.rows);
        } catch(err) {f.errors.push(err); if(!res.headersSent) send(res,500,{error:String(err)});else res.destroy();}
    });
    return {f,server};
}
async function startTool(tmp,binary) {
    const reserver=http.createServer(), port=await listen(reserver); await close(reserver);
    // Avoid all real profiles, report templates, legacy files beside the exe, and system proxies.
    const exe=path.join(tmp,'extractor'); await fs.copyFile(binary,exe); await fs.chmod(exe,0o700);
    const tool=spawn(exe,['-port',String(port),'-open-browser=false'],{cwd:tmp,env:{
        PATH:process.env.PATH,TMPDIR:tmp,XDG_CONFIG_HOME:path.join(tmp,'config'),XDG_DATA_HOME:path.join(tmp,'data'),
        XDG_CACHE_HOME:path.join(tmp,'cache'),NO_PROXY:'127.0.0.1,localhost',
    },stdio:['ignore','pipe','pipe']});
    let closed=false, log='';
    const done=once(tool,'close').finally(()=>{closed=true;}); done.catch(()=>{});
    for(const stream of [tool.stdout,tool.stderr]) stream.on('data',d=>{log=(log+d).slice(-2000);});
    const origin='http://127.0.0.1:'+port;
    async function api(p,body) {
        const r=await fetch(origin+'/api/'+p,{method:body?'POST':'GET',headers:{Origin:origin,'Content-Type':'application/json'},
            body:body?JSON.stringify(body):undefined,signal:AbortSignal.timeout(5000)});
        const txt=await r.text(); assert.ok(r.ok,p+' HTTP '+r.status+': '+txt.slice(0,500));
        return txt?JSON.parse(txt):null;
    }
    async function shutdown() {
        if(!closed) tool.kill('SIGTERM');
        for(let i=0;!closed && i<50;i++) await delay(100);
        if(!closed) tool.kill('SIGKILL'); await done;
    }
    try {
        await poll('startup',async()=>{if(closed)throw Error(log);try{return await api('version');}catch{return false;}},10000);
    } catch(err) {await shutdown();throw err;}
    // Simulate a power loss after a committed window, without running the
    // orderly shutdown path. Only the isolated fixture's own process is killed.
    async function crash() {
        if (!closed) tool.kill('SIGKILL');
        await done;
    }
    return {api,shutdown,crash};
}
async function readHashes(dir,all=false) {
    const hashes={};
    async function walk(d) {
        for(const ent of await fs.readdir(d,{withFileTypes:true})) {
            const file=path.join(d,ent.name);
            if(ent.isDirectory()) await walk(file);
            else if(all || file.endsWith('.csv')) hashes[path.relative(dir,file)]=createHash('sha256').update(await fs.readFile(file)).digest('hex');
        }
    }
    await walk(dir); return hashes;
}
async function check(binary, seedBinary) {
    assert.equal(process.platform,'linux','This release check requires the Linux executable (isolated XDG settings).');
    const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'traffic-outage-check-'));
    const {f,server}=fixture(); let tool;
    try {
        const port=await listen(server); tool=await startTool(tmp,seedBinary || binary);
        const api=(...args)=>tool.api(...args), output=path.join(tmp,'runs'); await fs.mkdir(output);
        await api('profiles/save',{name:profile,pce_url:'http://127.0.0.1:'+port,org_id:'1',api_key:'mock',api_secret:'mock',save_path:output});
        const start=(folder,c=1)=>api('app-sweep/start',{profile_name:profile,end_date:'2025-01-30',include_detail:true,
            order:'per_app',concurrency:c,save_path:folder});
        const status=()=>api('app-sweep/status');
        async function waitFor(id,label,condition,ms) {
            return poll(label,async()=>{
                if(f.errors.length) throw f.errors[0];
                const s=await status(); assert.equal(s.run_id,id);
                if(condition(s)) return s;
                if(!s.running) throw Error(label+': run already ended ('+s.status+'): '+s.message);
                return false;
            },ms);
        }
        const end=id=>waitFor(id,'finish',s=>!s.running);
        const seed=await start(output);
        await waitFor(seed.run_id,'old half-window saved',()=>f.jobs.some(j=>j.app===1 && j.axis==='src' && j.from===middle));
        await api('app-sweep/cancel',{run_id:seed.run_id});
        const source=await end(seed.run_id);
        assert.equal(source.status,'cancelled'); const original=await readHashes(source.output_dir,true);

        if(seedBinary) { await tool.shutdown();tool=null;tool=await startTool(tmp,binary); }
        f.phase='resume';
        const resume={profile_name:profile,resume_from:source.output_dir,concurrency:2};
        const preview=await api('app-sweep/resume/preview',resume);
        const begun=await api('app-sweep/resume',{...resume,resume_token:preview.resume_token});
        const wait=await waitFor(begun.run_id,'paused for broken PCE result',s=>s.status==='waiting_for_pce',16000);
        assert.ok(wait.running && f.lost && wait.reused_directions>=2);
        assert.equal(wait.missing_windows,0);assert.ok(wait.output_dir && wait.output_dir!==source.output_dir);
        const priorOwner=Object.keys(original).find(n=>n.endsWith('-Alpha-traffic.csv'));assert.ok(priorOwner);
        const importedFile=path.join(wait.output_dir,priorOwner), priorStat=await fs.stat(importedFile,{bigint:true});
        const folders=(await fs.readdir(output)).sort();assert.equal(folders.length,2); // Source + manual resume destination.
        await poll('second active worker',()=>f.blockingSecond); f.secondWorker.resolve();
        await poll('retry probe',()=>f.probes.length>0,25000);await delay(350);
        assert.equal(f.probes.length,1,'parallel PCE probes during an outage');
        assert.equal((await status()).status,'waiting_for_pce');
        f.onlineAgain=true; f.probe.resolve();
        const recovered=await end(begun.run_id);
        assert.equal(recovered.status,'complete',recovered.message);
        assert.equal(recovered.output_dir,wait.output_dir);assert.equal(recovered.missing_windows,0);
        assert.deepEqual((await fs.readdir(output)).sort(),folders,'reconnect created another run folder');
        const postStat=await fs.stat(importedFile,{bigint:true});
        assert.equal(postStat.ino,priorStat.ino); assert.equal(postStat.mtimeNs,priorStat.mtimeNs,'imported owner report rewritten');
        assert.deepEqual(await readHashes(source.output_dir,true),original,'manual resume source was modified');
        const recoveredQueries=f.requests.filter(j=>j.phase==='resume');
        assert.ok(recoveredQueries.filter(j=>j.app===1 && j.axis==='src' && j.from===middle && j.to===last).length>=2,'did not retry identical failed window');
        for(const j of recoveredQueries) {
            assert.notEqual(j.app,0,'re-queried saved app'); assert.equal(j.to,last);
            assert.equal(j.from,j.app===1 && j.axis==='src'?middle:first,'re-queried saved half or changed window');
        }
        f.phase='control';
        const freshDir=path.join(tmp,'control'); await fs.mkdir(freshDir);
        const control=await end((await start(freshDir,2)).run_id);assert.equal(control.status,'complete');
        const expected=await readHashes(control.output_dir);
        assert.ok(expected['dependencies.csv'] && Object.keys(expected).filter(f=>f.endsWith('-traffic.csv')).length===3);
        assert.deepEqual(await readHashes(recovered.output_dir),expected,'CSV content/counts differ from an uninterrupted run');
        console.log('PASS: broken mid-download, two busy workers, one recovery probe; same window, run ID, and output folder. Saved owner file untouched; every CSV byte-identical to the uninterrupted run.');

        f.phase='cancel';
        const cancelDir=path.join(tmp,'cancel'); await fs.mkdir(cancelDir);
        const c=await start(cancelDir); await waitFor(c.run_id,'pause before Stop',s=>s.status==='waiting_for_pce');
        await api('app-sweep/cancel',{run_id:c.run_id});
        const stopped=await waitFor(c.run_id,'Stop while paused',s=>!s.running,4500);
        assert.equal(stopped.status,'cancelled'); assert.equal((await readHashes(stopped.output_dir))[priorOwner],expected[priorOwner]);
        f.phase='permanent';
        const badDir=path.join(tmp,'permanent'); await fs.mkdir(badDir);
        const bad=await end((await start(badDir)).run_id); assert.equal(bad.status,'failed'); assert.match(bad.message,/401|access denied/i);
        assert.equal(f.requests.filter(j=>j.phase==='permanent').length,1);
        assert.deepEqual(f.errors,[]);
        console.log('PASS: Stop works while offline and preserves completed app; invalid credentials fail without waiting for reconnection.');
    } finally {
        f.onlineAgain=true;f.secondStarted.resolve();f.secondWorker.resolve();f.probe.resolve();
        try {await tool?.shutdown();} finally {await close(server);await fs.rm(tmp,{recursive:true,force:true});} // Private mkdtemp fixture only.
    }
}
module.exports = {startTool, readHashes, listen, close, poll};
if (require.main === module) {
    if(process.argv.length!==3 && process.argv.length!==4) {console.error('Usage: node scripts/check_sweep_outage.cjs <RC10 Linux executable> [<RC9 Linux seed executable>]');process.exitCode=2;}
    else check(...process.argv.slice(2).map(s=>path.resolve(s))).catch(e=>{console.error(e);process.exitCode=1;});
}
