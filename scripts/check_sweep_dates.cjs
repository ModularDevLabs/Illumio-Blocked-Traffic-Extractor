// Linux package check with an isolated, loopback-only PCE.
// node scripts/check_sweep_dates.cjs /path/to/candidate_Linux
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {startTool, readHashes, listen, close, poll} = require('./check_sweep_outage.cjs');

const profile = 'Sweep dates fixture';
const app = {key:'app', value:'Orders', href:'/orgs/1/labels/1'};
const midnight = date => date + 'T00:00:00Z';
const week = {start_date:'2024-02-26', end_date:'2024-03-03'};
const first = midnight(week.start_date), middle = '2024-02-29T12:00:00Z', last = midnight('2024-03-04');
const floorEnd = '2024-02-26T00:05:00Z', dayEnd = midnight('2024-02-27');
const local = {ip:'192.0.2.1',workload:{href:'/orgs/1/workloads/1',labels:[app]}};
const peer = {ip:'198.51.100.2'};
const rows = [first, middle, '2024-03-03T23:59:59Z', last].map((at,i)=>({
    src:i===2?peer:local, dst:i===2?local:peer, service:{proto:6,port:9300+i},
    policy_decision:'allowed', num_connections:10+i, timestamp_range:{first_detected:at,last_detected:at}
}));

function fixture() {
    const state = {hold:true,jobs:[]};
    const server = http.createServer(async (req,res)=>{
        function send(code,data) {
            res.writeHead(code,{'Content-Type':'application/json'});
            res.end(JSON.stringify(data));
        }
        try {
            const p = new URL(req.url,'http://127.0.0.1').pathname;
            if (req.method==='GET' && p.endsWith('/labels')) return send(200,[app]);
            if (req.method==='GET' && p.endsWith('/label_groups')) return send(200,[]);
            if (req.method==='POST' && p.endsWith('/async_queries')) {
                const buf=[]; for await (const chunk of req) buf.push(chunk);
                const q=JSON.parse(Buffer.concat(buf));
                const src=q.sources.include[0]?.[0]?.label?.href, dst=q.destinations.include[0]?.[0]?.label?.href;
                assert.notEqual(!!src,!!dst);
                assert.equal(src||dst,app.href);
                const from=q.start_date, to=q.end_date, axis=src?'src':'dst';
                // Once for the week; for the one-day test, cap every left child to the five-minute floor.
                const capped=src && from===first && (to===last || to<=dayEnd);
                const hold=src && (state.holdLong || (state.hold && from===middle && to===last));
                const data=rows.filter(row=>row[axis]===local && row.timestamp_range.first_detected>=from && row.timestamp_range.first_detected<to);
                state.jobs.push({window:[axis,from,to],data,capped,hold});
                return send(201,{href:'/orgs/1/traffic_flows/async_queries/q'+state.jobs.length});
            }
            const m=/\/async_queries\/q(\d+)(\/download)?$/.exec(p);
            const job=m && state.jobs[Number(m[1])-1]; assert.ok(job,p);
            if (req.method==='DELETE') {res.writeHead(204);return res.end();}
            if (m[2]) {
                assert.ok((!job.capped || job.window[2]===floorEnd) && !job.hold,'downloaded a discarded or unfinished query');
                return send(200,job.data);
            }
            if (job.hold) state.waiting=true;
            return send(200,{status:job.hold?'working':'completed',
                matches_count:job.capped?220000:job.data.length,flows_count:job.data.length});
        } catch(err) {state.error=err;send(500,{});}
    });
    return {state,server};
}

async function check(binary) {
    assert.equal(process.platform,'linux','Linux executable required for isolated XDG settings');
    const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'sweep-dates-'));
    const {server,state}=fixture();
    let tool;
    try {
        const port=await listen(server), parent=path.join(tmp,'runs'); await fs.mkdir(parent);
        tool=await startTool(tmp,binary);
        const api=(...args)=>tool.api(...args);
        await api('profiles/save',{name:profile,org_id:'1',pce_url:'http://127.0.0.1:'+port,api_key:'mock',api_secret:'mock',save_path:parent});
        const start=dates=>api('app-sweep/start',{profile_name:profile,save_path:parent,order:'per_app',concurrency:1,include_detail:true,...dates});
        const wait=(run,ready)=>poll('sweep '+run.run_id,async()=>{
            const s=await api('app-sweep/status');
            if (state.error) throw state.error;
            assert.equal(s.run_id,run.run_id);
            if (ready(s)) return s;
            if (!s.running) throw Error(s.status+': '+s.message);
        });
        async function finish(run,expected='complete') {
            const s=await wait(run,x=>!x.running);
            assert.equal(s.status,expected,s.message);
            if (expected==='complete') assert.equal(s.missing_windows,0);
            return s;
        }
        const dates=s=>({start_date:s.start_date,end_date:s.end_date});
        let checked=0;
        function windows(want) {
            assert.deepEqual(state.jobs.slice(checked).map(j=>j.window),want);
            checked=state.jobs.length;
        }
        const seed=await start(week);
        assert.deepEqual(dates(seed),week);
        await wait(seed,s=>state.waiting && s.complete_windows===1);
        await api('app-sweep/cancel',{run_id:seed.run_id});
        const {output_dir:dir}=await finish(seed,'cancelled');
        const root=['src',first,last], left=['src',first,middle], right=['src',middle,last], inbound=['dst',first,last];
        windows([root,left,right]);

        await tool.shutdown();tool=null;
        state.hold=false;
        tool=await startTool(tmp,binary);
        const request={profile_name:profile,resume_from:dir,concurrency:1,in_place:true};
        const view=await api('app-sweep/resume/preview',request);
        assert.deepEqual(dates(view),week);
        await assert.rejects(api('app-sweep/resume',{...request,resume_token:view.resume_token,start_date:'2024-02-28'}),/HTTP 400/);
        const resumed=await finish(await api('app-sweep/resume',{...request,resume_token:view.resume_token}));
        assert.deepEqual(dates(resumed),week);
        assert.equal(resumed.output_dir,dir);
        assert.deepEqual(await fs.readdir(parent),[path.basename(dir)]);
        assert.equal(resumed.reused_windows,1);
        windows([right,inbound]); // The stopped right child must retry; parent and saved left child must not.
        const control=await finish(await start(week));
        windows([root,left,right,inbound]);
        const csv=await readHashes(dir);
        assert.ok(csv['dependencies.csv']);
        assert.deepEqual(csv,await readHashes(control.output_dir));
        const report=await fs.readFile(path.join(dir,'000001-Orders-traffic.csv'),'utf8');
        for (const port of [9300,9301,9302]) assert.equal(report.split(','+port+',').length,2,'missing or repeated boundary row: '+port);
        assert.doesNotMatch(report,/,9303,/,'included traffic on the following UTC day');
        console.log('PASS: 7 days across leap day, saved half reused after restart, same folder, byte-identical CSVs and no duplicate boundary rows.');

        const custom={start_date:'2024-01-01',end_date:'2024-03-01'};
        const long=await finish(await start(custom));
        assert.deepEqual(dates(long),custom);
        assert.deepEqual(dates(await api('app-sweep/resume/preview',{...request,resume_from:long.output_dir})),custom);
        const [jan,cut,febEnd,mar]=['2024-01-01','2024-01-31','2024-03-01','2024-03-02'].map(midnight);
        windows(['src','dst'].flatMap(axis=>[[axis,jan,cut],[axis,cut,febEnd],[axis,febEnd,mar]]));
        const old=await finish(await start({end_date:'2024-02-29'}));
        assert.deepEqual(dates(old),{start_date:'2024-01-31',end_date:'2024-02-29'});
        windows([['src',cut,febEnd],['dst',cut,febEnd]]);
        console.log('PASS: 61 days sent as contiguous 30 + 30 + 1 days each direction; end-date-only requests still cover 30 days.');

        state.waiting=false;
        state.holdLong=true;
        const filtered=await start({...custom,exclude_dst:'app:Orders'});
        await wait(filtered,()=>state.waiting);
        await api('app-sweep/cancel',{run_id:filtered.run_id});
        const stopped=await finish(filtered,'cancelled');
        windows([['src',jan,cut]]);
        state.holdLong=false;
        const again={...request,resume_from:stopped.output_dir};
        const preview=await api('app-sweep/resume/preview',again);
        const done=await finish(await api('app-sweep/resume',{...again,resume_token:preview.resume_token}));
        assert.equal(done.excluded_directions,1);
        windows([['src',jan,cut],['src',cut,febEnd],['src',febEnd,mar]]);
        console.log('PASS: long resume counts an excluded direction once, without requesting it.');

        const day=await finish(await start({start_date:week.start_date,end_date:week.start_date}),'partial');
        assert.equal(day.capped_windows,1);
        assert.equal(day.missing_windows,0);
        const leaves=state.jobs.slice(checked).filter(j=>!j.capped || j.window[2]===floorEnd).map(j=>j.window);
        assert.deepEqual(leaves[0],['src',first,floorEnd]);
        assert.deepEqual(leaves.pop(),['dst',first,dayEnd]);
        let cursor=first;
        for (const [axis,from,to] of leaves) {
            assert.equal(axis,'src');
            assert.equal(from,cursor);
            assert.ok(to>from);
            cursor=to;
        }
        assert.equal(cursor,dayEnd);
        const manifest=JSON.parse(await fs.readFile(path.join(day.output_dir,'sweep-coverage.json'),'utf8'));
        assert.match(await fs.readFile(path.join(day.output_dir,manifest.app_reports[0].csv),'utf8'),/,9300,/);
        console.log('PASS: 1 day split to a capped five-minute floor, kept the partial row and covered the rest without gaps.');
    } finally {
        try {await tool?.shutdown();} finally {await close(server);await fs.rm(tmp,{recursive:true,force:true});} // private mkdtemp only
    }
}
if (process.argv.length!==3) {
    console.error('Usage: node scripts/check_sweep_dates.cjs <candidate Linux>');
    process.exitCode=2;
} else check(path.resolve(process.argv[2])).catch(e=>{console.error(e);process.exitCode=1;});
