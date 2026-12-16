// Linux package-to-package check against a loopback-only PCE and isolated XDG settings.
// node scripts/check_sweep_in_place.cjs /path/to/candidate_Linux [/path/to/RC12_Linux]
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {startTool, readHashes, listen, close, poll} = require('./check_sweep_outage.cjs');

const first = '2025-01-01T00:00:00Z', middle = '2025-01-16T00:00:00Z';
const late = '2025-01-23T12:00:00Z', last = '2025-01-31T00:00:00Z';
const profile = 'In-place fixture';
const labels = ['Alpha','Busy','Catalog'].map((value,i) => ({value,key:'app',href:'/orgs/1/labels/'+(i+1)}));
const ep = i => ({ip:'192.0.2.'+(i+1),workload:{href:'/orgs/1/workloads/'+(i+1),labels:[labels[i]]}});
// Include internal traffic: recovering from a combined app CSV must account
// for the separate overlap-recovery file without counting either side twice.
const events = [[0,0,5],[0,1,7],[1,2,8],[1,0,18],[1,1,26],[2,1,29]].map(([src,dst,day],i)=>{
    const at = '2025-01-'+String(day).padStart(2,'0')+'T09:00:00Z';
    return {src,dst,at,row:{src:ep(src),dst:ep(dst),num_connections:11*(i+1),service:{proto:6,port:9300+i},
        policy_decision:'allowed',timestamp_range:{first_detected:at,last_detected:at}}};
});

function fixture() {
    const state = {phase:'seed',jobs:[],errors:[]};
    const send = (res,code,data) => {res.writeHead(code,{'Content-Type':'application/json'});res.end(JSON.stringify(data));};
    const server = http.createServer(async (req,res)=>{
        try {
            const p = new URL(req.url,'http://127.0.0.1').pathname;
            if (req.method==='GET' && p.endsWith('/labels')) return send(res,200,labels);
            if (req.method==='POST' && p.endsWith('/async_queries')) {
                const buf=[]; for await (const chunk of req) buf.push(chunk);
                const q=JSON.parse(Buffer.concat(buf));
                const src=q.sources.include[0]?.[0]?.label?.href, dst=q.destinations.include[0]?.[0]?.label?.href;
                assert.notEqual(!!src,!!dst);
                assert.deepEqual([q.sources.exclude,q.destinations.exclude,q.policy_decisions],[[],[],[]]);
                const app=labels.findIndex(l=>l.href===(src||dst)); assert.ok(app>=0);
                const {phase}=state, axis=src?'src':'dst', from=q.start_date, to=q.end_date;
                const rows=events.filter(e=>e[axis]===app && e.at>=from && e.at<to).map(e=>e.row);
                const capped=app===1 && src && to===last && (from===first || from===middle);
                const hold=app===1 && ((src && phase==='seed' && from===middle) ||
                    (src && phase==='crash' && from===late) || (dst && phase==='stop'));
                // Observe the checkpoints after restart and before the final
                // outbound query can complete and trigger normal file cleanup.
                if (phase==='stop' && src && from===late) await state.checkRestart();
                state.jobs.push({phase,app,axis,from,to,rows,capped,hold});
                return send(res,201,{href:'/orgs/1/traffic_flows/async_queries/q'+state.jobs.length});
            }
            const m=/\/async_queries\/q(\d+)(\/download)?$/.exec(p);
            const job=m && state.jobs[Number(m[1])-1]; assert.ok(job,p);
            if (req.method==='DELETE') {res.writeHead(204);return res.end();}
            if (m[2]) return send(res,200,job.rows);
            if (job.hold) job.waiting=true;
            return send(res,200,{status:job.hold?'working':'completed',
                matches_count:job.capped?220000:job.rows.length,flows_count:job.rows.length});
        } catch (err) {state.errors.push(err);send(res,500,{});}
    });
    return {state,server};
}

const manifest = async dir=>JSON.parse(await fs.readFile(path.join(dir,'sweep-coverage.json'),'utf8'));

// Check identities as well as bytes. Copying a completed app to a replacement
// file, even with its original mtime restored, would fail this assertion.
async function finishedFiles(dir,app) {
    const data=await manifest(dir);
    const owner=data.app_reports.find(r=>r.application===app);
    assert.equal(owner.coverage,'complete');
    const names=[owner.csv];
    for (const d of data.directions.filter(r=>r.application===app)) {
        assert.equal(d.status,'complete');
        names.push(d.csv,d.coverage,d.detail,d.overlap_recovery_csv);
    }
    const files=await identities(dir,names);
    assert.ok(Object.keys(files).length>=5);
    return files;
}
async function identities(dir,names) {
    const hashes=await readHashes(dir,true), files={};
    for (const name of names.filter(Boolean)) {
        const {ino,mtimeNs}=await fs.stat(path.join(dir,name),{bigint:true});
        files[name]={ino,mtimeNs,hash:hashes[name]};
    }
    return files;
}

async function check(binary,seedBinary) {
    assert.equal(process.platform,'linux','Linux executable required for isolated XDG settings');
    const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'sweep-in-place-'));
    const {server,state}=fixture();
    let tool;
    try {
        const port=await listen(server), parent=path.join(tmp,'runs'); await fs.mkdir(parent);
        tool=await startTool(tmp,seedBinary||binary);
        const api=(...args)=>tool.api(...args);
        const settings={name:profile,org_id:'1',pce_url:'http://127.0.0.1:'+port,api_key:'mock',api_secret:'mock',save_path:parent};
        await api('profiles/save',settings);
        const start=folder=>api('app-sweep/start',{profile_name:profile,save_path:folder,concurrency:1,order:'per_app',
            include_detail:true,end_date:'2025-01-30'});
        const jobs=()=>state.jobs.filter(j=>j.phase===state.phase);
        function assertQueries(expected) {
            assert.deepEqual(jobs().map(j=>[j.app,j.axis,j.from,j.to]),expected,state.phase+': queried saved work or skipped a gap');
        }
        const wait=(run,goal,ready)=>poll(goal,async()=>{
            if (state.errors.length) throw state.errors[0];
            const s=await api('app-sweep/status');assert.equal(s.run_id,run.run_id);
            if (ready(s)) return s;
            if (!s.running) throw Error(goal+': '+s.status+' '+s.message);
        });
        const blocked=run=>wait(run,'intentional interruption: '+state.phase,()=>jobs().some(j=>j.waiting));
        const end=(run,status)=>wait(run,'final reports',s=>!s.running).then(s=>{assert.equal(s.status,status,s.message);return s;});
        async function stop(run) {
            await blocked(run);
            await api('app-sweep/cancel',{run_id:run.run_id});
            return end(run,'cancelled');
        }
        const {output_dir:dir}=await stop(await start(parent));
        await tool.shutdown();tool=null;
        const alpha=await finishedFiles(dir,'Alpha');
        assert.ok(Object.keys(alpha).some(name=>name.endsWith('.overlap.traffic.csv')));
        const request={profile_name:profile,resume_from:dir,concurrency:2,in_place:true};
        const preview=()=>api('app-sweep/resume/preview',request);
        async function resume(phase,options={}) {
            state.phase=phase;
            const view=await preview();
            assert.equal(view.in_place,true);assert.equal(view.source_dir,dir);
            return api('app-sweep/resume',{...request,resume_token:view.resume_token,...options});
        }
        async function unchanged(s,catalog) {
            assert.equal(s.output_dir,dir);
            assert.deepEqual(await fs.readdir(parent),[path.basename(dir)],'unexpected sibling run');
            assert.deepEqual(await finishedFiles(dir,'Alpha'),alpha,'completed Alpha files changed');
            if (catalog) assert.deepEqual(await finishedFiles(dir,'Catalog'),catalog,'completed Catalog files changed');
        }

        tool=await startTool(tmp,binary);
        const before=await readHashes(dir,true), count=state.jobs.length;
        const view=await preview();
        assert.equal(view.in_place,true);assert.equal(view.source_dir,dir);
        assert.ok(view.skip_candidates.some(x=>x.label_href===labels[1].href && x.started));
        const separate={...request,in_place:false};
        const copy=await api('app-sweep/resume/preview',separate);
        await assert.rejects(api('app-sweep/resume',{...request,resume_token:copy.resume_token}),/HTTP 4\d\d/);
        await assert.rejects(api('app-sweep/resume',{...separate,resume_token:view.resume_token}),/HTTP 4\d\d/);
        await assert.rejects(api('app-sweep/resume/preview',{...request,output_parent:parent}),/HTTP 4\d\d/);
        assert.deepEqual(await readHashes(dir,true),before,'preview or rejected mode switch wrote files');
        assert.equal(state.jobs.length,count);

        const skipped=await end(await resume('skip',{skip_app_hrefs:[labels[1].href]}),'partial');
        await unchanged(skipped);
        assert.equal(skipped.skipped_apps,1);
        assertQueries([[2,'src',first,last],[2,'dst',first,last]]);
        const catalog=await finishedFiles(dir,'Catalog');
        const busy=(await manifest(dir)).app_reports.find(r=>r.application==='Busy');
        assert.equal(busy.coverage,'partial');
        assert.match(await fs.readFile(path.join(dir,busy.csv),'utf8'),/,33,/, 'lost saved Busy half-window');
        console.log('PASS: in-place preview bound the mode. Skipping Busy retained saved rows and completed only Catalog without rewriting Alpha.');

        // The old first half and the newly committed third quarter must both
        // survive loss of the process during Busy’s last quarter.
        const active=await resume('crash');
        await unchanged(await blocked(active),catalog);
        const competitorHome=path.join(tmp,'competitor');await fs.mkdir(competitorHome);
        const competitor=await startTool(competitorHome,binary);
        try {
            await competitor.api('profiles/save',settings);
            const prior=await readHashes(dir,true);
            let rejection;
            try {
                const competingView=await competitor.api('app-sweep/resume/preview',request);
                const other=await competitor.api('app-sweep/resume',{...request,resume_token:competingView.resume_token});
                const result=await poll('concurrent writer rejection',async()=>{
                    const s=await competitor.api('app-sweep/status');
                    return s.run_id===other.run_id && !s.running && s;
                },4000);
                assert.equal(result.status,'failed');
                rejection=result.message;
            } catch (err) {
                assert.match(err.message,/HTTP 4\d\d/);
                rejection=err.message;
            }
            assert.match(rejection,/another sweep|writing|lock|in use/i);
            assert.deepEqual(await readHashes(dir,true),prior,'second writer modified the active folder');
        } finally {await competitor.shutdown();}
        assert.equal((await api('app-sweep/status')).running,true);
        assertQueries([[1,'src',middle,last],[1,'src',middle,late],[1,'src',late,last]]);
        console.log('PASS: a second extractor could not write to the active folder or issue traffic queries.');
        const checkpointDir=path.join(dir,'.checkpoints-000002-source');
        const checkpoints=async()=>identities(checkpointDir,(await fs.readdir(checkpointDir)).filter(n=>n.endsWith('.zip')));
        const saved=await checkpoints();
        assert.equal(Object.keys(saved).length,2);
        state.checkRestart=async()=>assert.deepEqual(await checkpoints(),saved,'restart rewrote committed traffic checkpoints');
        await tool.crash();tool=null;
        tool=await startTool(tmp,binary);
        await unchanged(await stop(await resume('stop')),catalog);
        assertQueries([[1,'src',late,last],[1,'dst',first,last]]);
        await tool.shutdown();tool=null;
        console.log('PASS: process kill and restart reused unchanged checkpoint files. Stopped again during inbound work.');

        tool=await startTool(tmp,binary);
        const filled=await end(await resume('fill'),'complete');
        await unchanged(filled,catalog);
        assert.equal(filled.missing_windows,0);
        assertQueries([[1,'dst',first,last]]);
        state.phase='control';
        const controlParent=path.join(tmp,'control');await fs.mkdir(controlParent);
        const control=await end(await start(controlParent),'complete');
        assert.deepEqual(await readHashes(dir),await readHashes(control.output_dir),'CSV set differs from uninterrupted run');
        assert.deepEqual(state.errors,[]);
        console.log('PASS: after the second stop only Busy inbound ran. Same folder, same completed files, all CSVs byte-identical to control.');
    } finally {
        try {await tool?.shutdown();} finally {await close(server);await fs.rm(tmp,{recursive:true,force:true});} // private mkdtemp only
    }
}
if (process.argv.length!==3 && process.argv.length!==4) {
    console.error('Usage: node scripts/check_sweep_in_place.cjs <candidate Linux> [<RC12 Linux seed>]');
    process.exitCode=2;
} else check(...process.argv.slice(2).map(s=>path.resolve(s))).catch(e=>{console.error(e);process.exitCode=1;});
