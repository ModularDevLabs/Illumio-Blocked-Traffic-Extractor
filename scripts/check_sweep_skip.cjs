// Packaged Linux integration check. No real profiles or network traffic leave loopback.
// node scripts/check_sweep_skip.cjs /path/to/candidate_Linux [/path/to/RC11_Linux]
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {startTool, readHashes, listen, close, poll} = require('./check_sweep_outage.cjs');

const labels = ['Busy','Catalog','Payments'].map((value,i) => ({value,key:'app',href:'/orgs/1/labels/'+(i+1)}));
const busy = labels[0].href, start = '2025-01-01T00:00:00Z', afterCap = '2025-01-01T00:05:00Z', end = '2025-01-31T00:00:00Z';
const profile = 'Skip fixture';
const ep = i => ({ip:'192.0.2.'+(i+1),workload:{href:'/orgs/1/workloads/'+(i+1),labels:[labels[i]]}});
const events = [[0,1,'01T00:01',1111],[0,2,'01T00:06',2222],[1,0,'10T12:20',3333],[2,1,'26T10:05',4444]]
    .map(([src,dst,when,count],i) => {
        const time = '2025-01-'+when+':00Z';
        return {src,dst,time,row:{src:ep(src),dst:ep(dst),num_connections:count,service:{proto:6,port:9000+i},
            policy_decision:'allowed',timestamp_range:{first_detected:time,last_detected:time}}};
    });

function fixture() {
    const state = {phase:'seed',requests:[],errors:[]};
    const send=(res,code,value)=>{res.writeHead(code,{'Content-Type':'application/json'});res.end(JSON.stringify(value));};
    const server = http.createServer(async (req,res) => {
        try {
            const route = new URL(req.url,'http://127.0.0.1').pathname;
            if (req.method==='GET' && route.endsWith('/labels')) return send(res,200,labels);
            if (req.method==='POST' && route.endsWith('/async_queries')) {
                const bytes=[]; for await (const part of req) bytes.push(part);
                const q = JSON.parse(Buffer.concat(bytes));
                const src=q.sources.include[0]?.[0]?.label?.href, dst=q.destinations.include[0]?.[0]?.label?.href;
                assert.notEqual(!!src,!!dst);
                assert.deepEqual(q.policy_decisions,[]);
                assert.deepEqual(q.sources.exclude,[],'a skip became a source exclusion');
                assert.deepEqual(q.destinations.exclude,[],'a skip became a destination exclusion');
                const app=labels.findIndex(l=>l.href===(src||dst)); assert.ok(app>=0);
                const job={phase:state.phase,app,axis:src?'source':'destination',from:q.start_date,to:q.end_date};
                job.rows=events.filter(e=>(src?e.src:e.dst)===app && e.time>=job.from && e.time<job.to).map(e=>e.row);
                // Force repeated, identical cap counts down to the first five-minute terminal leaf.
                job.cap=app===0 && !!src && job.from===start;
                job.block=app===0 && !!src && job.from===afterCap;
                state.requests.push(job);
                if (job.block && job.phase==='outage') return send(res,503,{error:'fixture outage'});
                return send(res,201,{href:'/orgs/1/traffic_flows/async_queries/q'+state.requests.length});
            }
            const match=/\/async_queries\/q(\d+)(\/download)?$/.exec(route);
            const job=match && state.requests[Number(match[1])-1]; assert.ok(job,route);
            if (req.method==='DELETE') {job.deleted=true;res.writeHead(204);return res.end();}
            if (match[2] && job.block && job.phase==='download') {
                // Withhold the closing bracket: the decoder saw a valid row,
                // but the window was never fully downloaded or committed.
                assert.equal(job.rows.length,1);
                res.writeHead(200,{'Content-Type':'application/json'});
                res.write(JSON.stringify(job.rows).slice(0,-1));
                job.waiting=true;
                return;
            }
            if (match[2]) return send(res,200,job.rows);
            const hold=job.block && (job.phase==='seed'||job.phase==='live');
            if (hold) job.waiting=true;
            return send(res,200,{status:hold?'working':'completed',matches_count:job.cap?220000:job.rows.length,flows_count:job.rows.length});
        } catch (err) {state.errors.push(err);if (!res.headersSent) send(res,500,{}); else res.destroy();}
    });
    return {server,state};
}

async function assertPartial(status) {
    assert.equal(status.status,'partial',status.message);
    assert.equal(status.skipped_apps,1);
    assert.equal(status.capped_windows,1);
    assert.ok(status.missing_windows>=2);
    const read=async file=>fs.readFile(path.join(status.output_dir,file),'utf8');
    const manifest=JSON.parse(await read('sweep-coverage.json'));
    assert.equal(manifest.combined_csv,'dependencies_PARTIAL.csv');
    const owner=manifest.app_reports.find(r=>r.label_href===busy);
    assert.equal(owner.coverage,'partial');assert.match(owner.csv,/_PARTIAL\.csv$/);
    const report=await read(owner.csv);
    assert.equal(report.trim().split(/\r?\n/).length,2,'Busy should retain just its committed capped row');
    assert.match(report,/,1111,/);
    for (const rec of manifest.directions) {
        if (rec.label_href!==busy) {assert.equal(rec.status,'complete');continue;}
        assert.equal(rec.status,'partial');
        const source=rec.direction==='source';
        assert.equal(rec.retained_pce_rows,source?1:0);
        const cov=JSON.parse(await read(rec.coverage));
        if (source) {
            assert.equal(cov.capped_windows.length,1);
            assert.equal(cov.capped_windows[0].start,start);
            assert.equal(cov.capped_windows[0].end_exclusive,afterCap);
            assert.equal(cov.capped_windows[0].retained_rows,1);
        }
        let cursor=source?afterCap:start;
        for (const gap of cov.missing_windows) {
            assert.equal(gap.start,cursor);assert.match(gap.reason,/skip/i);cursor=gap.end_exclusive;
        }
        assert.equal(cursor,end,'skip did not account for entire uncovered range');
    }
    const catalog=manifest.app_reports.find(r=>r.application==='Catalog');
    assert.match(await read(catalog.csv),/,3333,/,'skipped app must remain visible as a peer');
}

async function check(binary,seedBinary) {
    assert.equal(process.platform,'linux','this harness isolates profiles via Linux XDG settings');
    const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'sweep-skip-'));
    const {server,state}=fixture();
    let tool;
    try {
        const port=await listen(server);
        tool=await startTool(tmp,seedBinary||binary);
        const api=(...args)=>tool.api(...args);
        const root=path.join(tmp,'runs'); await fs.mkdir(root);
        await api('profiles/save',{name:profile,org_id:'1',pce_url:'http://127.0.0.1:'+port,api_key:'fixture',api_secret:'fixture',save_path:root});
        const run=(phase,order='per_app',concurrency=1)=>{
            state.phase=phase;
            return api('app-sweep/start',{profile_name:profile,save_path:root,order,concurrency,include_detail:true,end_date:'2025-01-30'});
        };
        const jobs=phase=>state.requests.filter(j=>j.phase===phase);
        const wait=(id,goal,expect)=>poll(goal,async()=>{
            if (state.errors.length) throw state.errors[0];
            const s=await api('app-sweep/status'); assert.equal(s.run_id,id);
            if(expect(s))return s;
            if(!s.running)throw Error(goal+': '+s.status+' '+s.message);
        });
        const finish=id=>wait(id,'final reports',s=>!s.running);
        const preview=async src=>{
            const req={profile_name:profile,resume_from:src,concurrency:2};
            const view=await api('app-sweep/resume/preview',req);
            const choice=view.skip_candidates.find(c=>c.label_href===busy);
            assert.ok(choice?.started && choice.capped_windows===1,JSON.stringify(view.skip_candidates));
            return {...req,resume_token:view.resume_token};
        };
        const seed=await run('seed');
        await wait(seed.run_id,'saved first five minutes',()=>jobs('seed').some(j=>j.waiting));
        await api('app-sweep/cancel',{run_id:seed.run_id});
        const stopped=await finish(seed.run_id);assert.equal(stopped.status,'cancelled');
        assert.equal(stopped.capped_windows,1);
        const original=await readHashes(stopped.output_dir,true);
        if (seedBinary) {await tool.shutdown();tool=null;tool=await startTool(tmp,binary);}
        state.phase='skip';
        const req=await preview(stopped.output_dir);
        await assert.rejects(api('app-sweep/resume',{...req,skip_app_hrefs:['/orgs/1/labels/unknown']}),/HTTP 4\d\d/);
        assert.equal(jobs('skip').length,0);
        const skipped=await finish((await api('app-sweep/resume',{...req,skip_app_hrefs:[busy]})).run_id);
        await assertPartial(skipped);
        assert.equal(jobs('skip').length,4);assert.ok(jobs('skip').every(j=>j.app!==0));
        assert.deepEqual(await readHashes(stopped.output_dir,true),original,'resume modified the source');
        console.log('PASS: skip on resume retained the capped five-minute row, left explicit gaps, and ran only other apps.');

        for (const [phase,order,workers] of [['live','sources_first',1],['download','per_app',1],['outage','per_app',2]]) {
            const live=await run(phase,order,workers);
            const before=await wait(live.run_id,'Busy blocked',s=>phase==='outage'?s.status==='waiting_for_pce':jobs(phase).some(j=>j.waiting));
            const current=before.active_queries.find(a=>a.label_href===busy);assert.equal(current.direction,'source');
            await assert.rejects(api('app-sweep/skip',{run_id:seed.run_id,label_href:busy}),/HTTP 4\d\d/);
            const count=jobs(phase).filter(j=>j.app===0).length;
            const reply=await api('app-sweep/skip',{run_id:live.run_id,label_href:busy});
            assert.equal(reply.run_id,live.run_id);
            const after=await finish(live.run_id);
            assert.equal(after.output_dir,before.output_dir);
            await assertPartial(after);
            assert.equal(jobs(phase).filter(j=>j.app===0).length,count,'skip started another PCE job for Busy');
            if (phase!=='outage') assert.ok(jobs(phase).some(j=>j.waiting&&j.deleted),'active query was never released');
            console.log('PASS: '+phase+' skip ('+order+') stayed in the same run, stopped only Busy and preserved peer traffic.');
        }

        state.phase='fill';
        const fill=await finish((await api('app-sweep/resume',await preview(skipped.output_dir))).run_id);
        assert.equal(fill.missing_windows,0);assert.equal(fill.capped_windows,1);
        assert.ok(jobs('fill').every(j=>j.app===0),'re-queried complete app');
        assert.deepEqual(jobs('fill').filter(j=>j.axis==='destination').map(j=>[j.from,j.to]),[[start,end]]);
        let cursor=afterCap;
        for (const j of jobs('fill').filter(j=>j.axis==='source')) {assert.equal(j.from,cursor);cursor=j.to;}
        assert.equal(cursor,end);
        const control=await finish((await run('control')).run_id);
        assert.equal(control.capped_windows,1);assert.equal(control.missing_windows,0);
        assert.deepEqual(await readHashes(fill.output_dir),await readHashes(control.output_dir),'filled CSVs differ from uninterrupted sweep');
        assert.deepEqual(state.errors,[]);
        console.log('PASS: later resume queried exactly the skipped gaps; every CSV matched an uninterrupted sweep byte for byte.');
    } finally {
        try {await tool?.shutdown();} finally {await close(server);await fs.rm(tmp,{recursive:true,force:true});} // private mkdtemp fixture only
    }
}
if (process.argv.length!==3 && process.argv.length!==4) {console.error('Usage: node scripts/check_sweep_skip.cjs <candidate Linux> [<RC11 Linux seed>]');process.exitCode=2;}
else check(...process.argv.slice(2).map(s=>path.resolve(s))).catch(e=>{console.error(e);process.exitCode=1;});
