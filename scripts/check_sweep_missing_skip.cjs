// Packaged Linux regression check. Only a private fixture and a loopback mock PCE are used.
// node scripts/check_sweep_missing_skip.cjs /path/to/candidate_Linux /path/to/RC15_Linux
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {startTool, readHashes, listen, close, poll} = require('./check_sweep_outage.cjs');

const labels = ['Alpha', 'Busy', 'Catalog'].map((value,i)=>({value,key:'app',href:'/orgs/1/labels/'+(i+1)}));
const first='2025-01-01T00:00:00Z', middle='2025-01-16T00:00:00Z', last='2025-01-31T00:00:00Z';
const ep=i=>({ip:'192.0.2.'+(i+1),workload:{href:'/orgs/1/workloads/'+(i+1),labels:[labels[i]]}});
// Busy → Catalog appears in Catalog's inbound view. It must not count as
// verified Busy-owned traffic when Busy's own outbound file is missing.
const events=[[0,1,4],[1,2,7],[1,0,19],[2,1,25]].map(([src,dst,day],i)=>{
    const at='2025-01-'+String(day).padStart(2,'0')+'T10:00:00Z';
    return {src,dst,at,row:{src:ep(src),dst:ep(dst),service:{proto:6,port:9300+i},num_connections:11*(i+1),
        policy_decision:'allowed',timestamp_range:{first_detected:at,last_detected:at}}};
});

function fixture() {
    const state={seed:true,jobs:[]};
    const server=http.createServer(async (req,res)=>{
        const send=(code,data)=>{res.writeHead(code,{'Content-Type':'application/json'});res.end(JSON.stringify(data));};
        try {
            const p=new URL(req.url,'http://127.0.0.1').pathname;
            if (req.method==='GET' && p.endsWith('/labels')) return send(200,labels);
            if (req.method==='POST' && p.endsWith('/async_queries')) {
                const buf=[]; for await (const chunk of req) buf.push(chunk);
                const q=JSON.parse(Buffer.concat(buf));
                const src=q.sources.include[0]?.[0]?.label?.href, dst=q.destinations.include[0]?.[0]?.label?.href;
                assert.notEqual(!!src,!!dst);
                assert.deepEqual([q.sources.exclude,q.destinations.exclude,q.policy_decisions],[[],[],[]]);
                const app=labels.findIndex(l=>l.href===(src||dst));assert.ok(app>=0);
                const axis=src?'src':'dst', from=q.start_date, to=q.end_date;
                const rows=events.filter(e=>e[axis]===app && e.at>=from && e.at<to).map(e=>e.row);
                const capped=app===1 && src && from===first && to===last;
                const hold=state.seed && app===1 && src && from===middle;
                state.jobs.push({window:[app,axis,from,to],rows,capped,hold});
                return send(201,{href:'/orgs/1/traffic_flows/async_queries/q'+state.jobs.length});
            }
            const m=/\/async_queries\/q(\d+)(\/download)?$/.exec(p);
            const job=m && state.jobs[Number(m[1])-1];assert.ok(job,p);
            if (req.method==='DELETE') {res.writeHead(204);return res.end();}
            if (m[2]) return send(200,job.rows);
            if (job.hold) state.waiting=true;
            return send(200,{status:job.hold?'working':'completed',
                matches_count:job.capped?220000:job.rows.length,flows_count:job.rows.length});
        } catch(err) {state.error=err;send(500,{});}
    });
    return {server,state};
}

async function files(dir,app) {
    const result={};
    for (const [name,hash] of Object.entries(await readHashes(dir,true))) {
        if (!name.includes('-'+app+'-')) continue;
        const {ino,mtimeNs}=await fs.stat(path.join(dir,name),{bigint:true});
        result[name]={ino,mtimeNs,hash};
    }
    assert.ok(Object.keys(result).length>0,'expected saved files for '+app);
    return result;
}

async function check(binary,rc15) {
    assert.equal(process.platform,'linux','Linux executable required for isolated XDG settings');
    const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'sweep-missing-skip-'));
    const {server,state}=fixture();
    let tool;
    try {
        const port=await listen(server), parent=path.join(tmp,'runs');await fs.mkdir(parent);
        const profile='Missing skip fixture';
        tool=await startTool(tmp,rc15);
        const api=(...args)=>tool.api(...args);
        await api('profiles/save',{name:profile,org_id:'1',pce_url:'http://127.0.0.1:'+port,
            api_key:'fixture',api_secret:'fixture',save_path:parent});
        const start=folder=>api('app-sweep/start',{profile_name:profile,concurrency:1,order:'per_app',
            include_detail:true,save_path:folder,end_date:'2025-01-30'});
        const wait=(run,ready)=>poll('sweep '+run.run_id,async()=>{
            if (state.error) throw state.error;
            const s=await api('app-sweep/status');assert.equal(s.run_id,run.run_id);
            if (ready(s)) return s;
            if (!s.running) throw Error(s.status+': '+s.message);
        });
        const finish=async (run,status)=>{
            const s=await wait(run,x=>!x.running);assert.equal(s.status,status,s.message);return s;
        };
        const seed=await start(parent);
        await wait(seed,s=>s.apps_done===1 && state.waiting);
        await api('app-sweep/cancel',{run_id:seed.run_id});
        const {output_dir:dir}=await finish(seed,'cancelled');
        assert.equal(path.dirname(dir),parent);
        state.seed=false;
        const read=name=>fs.readFile(path.join(dir,name),'utf8');
        const manifest=async()=>JSON.parse(await read('sweep-coverage.json'));
        const original=await manifest();
        const busy=labels[1].href;
        const missing=original.directions.find(d=>d.label_href===busy && d.direction==='source').csv;
        assert.equal(missing,'000002-Busy-source_PARTIAL.csv');
        assert.ok(original.app_reports.some(r=>r.label_href===busy && r.coverage==='partial'));
        assert.match(await read(missing),/,9301,/);
        // Move only the mock data file aside. Restore it after the skip checks.
        const saved=path.join(tmp,missing);
        await fs.rename(path.join(dir,missing),saved);
        const alpha=await files(dir,'Alpha'), partial=await files(dir,'Busy');
        const request={profile_name:profile,resume_from:dir,concurrency:2,in_place:true};
        async function resume(skip,status,expected) {
            const count=state.jobs.length;
            const preview=await api('app-sweep/resume/preview',request);
            assert.ok(preview.skip_candidates.some(c=>c.label_href===busy));
            const run=await api('app-sweep/resume',{...request,resume_token:preview.resume_token,
                skip_app_hrefs:skip?[busy]:[]});
            const result=await finish(run,status);
            assert.equal(result.output_dir,dir);
            assert.deepEqual(await fs.readdir(parent),[path.basename(dir)]);
            assert.deepEqual(state.jobs.slice(count).map(j=>j.window),expected,'unexpected PCE traffic queries');
            assert.deepEqual(await files(dir,'Alpha'),alpha,'rewrote completed Alpha');
            if (skip) assert.deepEqual(await files(dir,'Busy'),partial,'changed existing Busy files');
            return result;
        }
        const failed=await resume(true,'failed',[]);
        assert.match(failed.message,/Could not verify saved results for Busy: .*No new traffic queries ran/);
        console.log('PASS: reproduced RC15 verification failure on a selected skip, before traffic requests.');
        await tool.shutdown();tool=null;
        tool=await startTool(tmp,binary);

        async function skip(expected) {
            const before=state.jobs.length;
            const preview=await api('app-sweep/resume/preview',request);
            const choice=preview.skip_candidates.find(c=>c.label_href===busy);
            assert.deepEqual(choice?.missing_files,[missing]);
            await assert.rejects(api('app-sweep/resume',{...request,resume_token:preview.resume_token}),/HTTP 400: .*Busy/);
            assert.equal(state.jobs.length,before,'started traffic without explicit consent to skip');
            const s=await resume(true,'partial',expected);
            assert.equal(s.skipped_apps,1);
            assert.ok(s.missing_windows>0);
            assert.ok(s.skip_warnings?.some(w=>w.includes(missing)),JSON.stringify(s.skip_warnings));
            assert.ok(!s.artifacts.some(a=>a.app==='Busy' || a.name.includes('-Busy-')),'advertised unverified data');
            const owner=original.app_reports.find(r=>r.label_href===busy);
            await assert.rejects(api('app-sweep/artifact?'+new URLSearchParams({run_id:s.run_id,name:owner.csv})),/HTTP 404/);
            const data=await manifest();
            assert.equal(data.status,'partial');
            assert.deepEqual(data.summary_omissions?.[busy]?.missing_files,[missing]);
            assert.equal(data.combined_csv,'dependencies_PARTIAL.csv');
            const summary=await read(data.combined_csv);
            assert.match(summary,/^Alpha,.*?,9300,/m);
            assert.match(summary,/^Catalog,.*?,9303,/m);
            assert.doesNotMatch(summary,/^Busy,|,930[12],/m);
            const catalog=data.app_reports.find(r=>r.application==='Catalog');
            assert.equal(catalog.coverage,'complete');
            assert.match(await read(catalog.csv),/,9301,/,'Busy must still be visible as a peer');
        }
        await skip([[2,'src',first,last],[2,'dst',first,last]]);
        const catalog=await files(dir,'Catalog');
        await skip([]);
        assert.deepEqual(await files(dir,'Catalog'),catalog);
        console.log('PASS: skip finished only Catalog, withheld Busy from totals and downloads, preserved other files and skipped again without queries.');

        const source=await readHashes(dir,true), count=state.jobs.length;
        const target=path.join(tmp,'copy');await fs.mkdir(target);
        const separate={...request,in_place:false,output_parent:target};
        const preview=await api('app-sweep/resume/preview',separate);
        const copy=await finish(await api('app-sweep/resume',{...separate,resume_token:preview.resume_token,skip_app_hrefs:[busy]}),'partial');
        assert.equal(path.dirname(copy.output_dir),target);
        assert.equal(state.jobs.length,count);
        assert.deepEqual(await readHashes(dir,true),source,'separate resume modified the original');
        const copied=JSON.parse(await fs.readFile(path.join(copy.output_dir,'sweep-coverage.json'),'utf8'));
        assert.deepEqual(copied.summary_omissions?.[busy]?.missing_files,[missing]);
        assert.ok(!copied.app_reports.some(r=>r.label_href===busy));
        const omitted=copied.directions.filter(d=>d.label_href===busy);
        assert.equal(omitted.length,2);
        for (const d of omitted) {
            assert.equal(d.status,'not started');
            assert.ok(!(d.csv || d.coverage || d.detail || d.detail_in_app_report || d.overlap_recovery_csv));
        }
        assert.deepEqual(await readHashes(copy.output_dir),Object.fromEntries(
            Object.entries(source).filter(([name])=>name.endsWith('.csv') && !name.includes('-Busy-'))));
        const next=await api('app-sweep/resume/preview',{...request,resume_from:copy.output_dir});
        assert.deepEqual(next.skip_candidates.map(c=>[c.label_href,c.started,c.missing_files]),[[busy,false,undefined]]);
        console.log('PASS: separate resume copied verified data only, left the original intact, and treated Busy as unstarted with no missing references.');

        await fs.rename(saved,path.join(dir,missing));
        const done=await resume(false,'complete',[[1,'src',middle,last],[1,'dst',first,last]]);
        assert.equal(done.missing_windows,0);
        assert.equal((await manifest()).summary_omissions,undefined);
        assert.deepEqual(await files(dir,'Catalog'),catalog);
        const controlParent=path.join(tmp,'control');await fs.mkdir(controlParent);
        const control=await finish(await start(controlParent),'complete');
        assert.deepEqual(await readHashes(dir),await readHashes(control.output_dir),'repaired run differs from uninterrupted sweep');
        console.log('PASS: restored the missing file, reused the saved Busy half and completed with byte-identical CSVs.');
    } finally {
        try {await tool?.shutdown();} finally {await close(server);await fs.rm(tmp,{recursive:true,force:true});} // private mkdtemp only
    }
}
if (process.argv.length!==4) {
    console.error('Usage: node scripts/check_sweep_missing_skip.cjs <candidate Linux> <RC15 Linux>');
    process.exitCode=2;
} else check(...process.argv.slice(2).map(s=>path.resolve(s))).catch(e=>{console.error(e);process.exitCode=1;});
