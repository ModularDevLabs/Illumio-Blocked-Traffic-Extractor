// Packaged Linux candidate vs. RC13. No credentials or external PCE required.
// node scripts/check_sweep_performance.cjs /path/to/candidate_Linux /path/to/RC13_Linux
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {startTool, readHashes, listen, close, poll} = require('./check_sweep_outage.cjs');

const first = '2025-01-01T00:00:00Z', last = '2025-01-31T00:00:00Z';
const labels = Array.from({length:12}, (_,i)=>({
    key:'app',value:'App'+String(i).padStart(2,'0'),href:'/orgs/1/labels/'+(i+1)
}));
const endpoint = i=>({ip:'192.0.2.'+(i+1),workload:{href:'/orgs/1/workloads/'+(i+1),labels:[labels[i]]}});
// Internal traffic, cross-app traffic and both halves of a split source window.
const events = labels.flatMap((_,src)=>[src,(src+1)%labels.length].map((dst,i)=>{
    const at=i?'2025-01-24T08:00:00Z':'2025-01-04T08:00:00Z';
    return {src,dst,at,row:{src:endpoint(src),dst:endpoint(dst),num_connections:10+src,
        policy_decision:i?'allowed':'blocked',service:{proto:6,port:9300+src},
        timestamp_range:{first_detected:at,last_detected:at}}};
}));

function fixture(slots) {
    const state={requests:0,windows:[],active:0,held:[],hold:true,errors:[]};
    const jobs=new Map();
    const send=(res,code,data)=>{res.writeHead(code,{'Content-Type':'application/json'});res.end(JSON.stringify(data));};
    const server=http.createServer(async (req,res)=>{
        try {
            state.requests++;
            const p=new URL(req.url,'http://127.0.0.1').pathname;
            if (req.method==='GET' && p.endsWith('/labels')) return send(res,200,labels);
            if (req.method==='POST' && p.endsWith('/async_queries')) {
                const buf=[]; for await (const chunk of req) buf.push(chunk);
                const q=JSON.parse(Buffer.concat(buf));
                const src=q.sources.include[0]?.[0]?.label?.href, dst=q.destinations.include[0]?.[0]?.label?.href;
                assert.notEqual(!!src,!!dst);
                assert.deepEqual([q.sources.exclude,q.destinations.exclude,q.policy_decisions],[[],[],[]]);
                const app=labels.findIndex(l=>l.href===(src||dst)); assert.ok(app>=0);
                const axis=src?'src':'dst', from=q.start_date, to=q.end_date;
                const key=[app,axis,from,to].join('|');
                if (state.throttleNext) {
                    state.throttleNext=false;
                    state.rejected=key;
                    state.retryAt=Date.now()+1000;
                    res.setHeader('Retry-After','1');
                    return send(res,429,{error:'fixture rate limit'});
                }
                // Track real outstanding PCE jobs (creation through deletion),
                // not the number of workers or HTTP requests in flight.
                if (state.rejected) assert.ok(Date.now()>=state.retryAt,'submitted during Retry-After');
                assert.ok(state.active<(state.rejected?5:slots),'new submission above effective limit');
                state.active++;
                state.windows.push(key);
                const rows=events.filter(e=>e[axis]===app && e.at>=from && e.at<to).map(e=>e.row);
                const capped=app===labels.length-1 && src && from===first && to===last;
                const id='q'+state.windows.length;
                jobs.set(id,{rows,capped});
                return send(res,201,{href:'/orgs/1/traffic_flows/async_queries/'+id});
            }
            const m=/\/async_queries\/(q\d+)(\/download)?$/.exec(p);
            const job=m && jobs.get(m[1]);assert.ok(job,p);
            if (req.method==='DELETE') {
                jobs.delete(m[1]); state.active--;
                res.writeHead(204); return res.end();
            }
            assert.equal(req.method,'GET');
            if (m[2]) {
                assert.ok(!job.capped,'discarded parent was downloaded');
                return send(res,200,job.rows);
            }
            const complete=()=>send(res,200,{status:'completed',matches_count:job.capped?220000:job.rows.length,
                flows_count:job.rows.length});
            if (state.hold) state.held.push(complete); else complete();
        } catch (err) {state.errors.push(err);send(res,500,{});}
    });
    return {server,state};
}

async function sweep(binary,slots) {
    const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'sweep-performance-'));
    const {server,state}=fixture(slots);
    let tool;
    try {
        const port=await listen(server), parent=path.join(tmp,'runs'); await fs.mkdir(parent);
        tool=await startTool(tmp,binary);
        const {api}=tool, profile='Performance fixture';
        await api('profiles/save',{name:profile,org_id:'1',pce_url:'http://127.0.0.1:'+port,
            api_key:'mock',api_secret:'mock',save_path:parent});
        const start=concurrency=>api('app-sweep/start',{profile_name:profile,save_path:parent,
            end_date:'2025-01-30',order:'per_app',include_detail:true,concurrency});
        if (slots===10) await assert.rejects(start(11),/HTTP 400: .*concurrency/i);
        const run=await start(slots);
        const wait=(goal,ready)=>poll(goal,async()=>{
            const s=await api('app-sweep/status');
            if (state.errors.length) throw state.errors[0];
            assert.equal(s.run_id,run.run_id);
            assert.equal(s.concurrency,slots);
            if (ready(s)) return s;
            if (!s.running) throw Error(goal+': '+s.status+' '+s.message);
        });
        const live=await wait('initial jobs',s=>state.held.length===slots && s.active_queries.length===slots &&
            (slots!==10 || s.performance.active_queries===slots));
        assert.equal(state.active,slots);
        if (slots===10) {
            assert.equal(live.performance.effective_concurrency,10);
            assert.equal(live.performance.rate_limit_events,0);
            // Finish just one source. Throttle its next submission while
            // the other nine jobs are still live and must be allowed to drain.
            state.throttleNext=true;
            state.held.shift()();
            const limited=await wait('HTTP 429',s=>s.performance.rate_limit_events===1);
            assert.equal(limited.performance.effective_concurrency,5);
            assert.ok(limited.performance.cooldown_seconds>0);
            assert.equal(state.active,9);
            for (const finish of state.held.splice(0)) finish();
            const {performance:p}=await wait('reduced parallelism',s=>state.held.length===5 &&
                s.performance.active_queries===5 && s.performance.completed_queries===10);
            assert.equal(state.active,5);
            assert.equal(p.effective_concurrency,5);
            assert.ok(p.average_query_seconds>0 && p.download_mib_per_second>0);
            assert.ok(p.requests_last_minute>0 && p.total_requests>=p.requests_last_minute);
            assert.equal(p.cooldown_seconds,0);
            console.log('PASS: ten live jobs, HTTP 429, Retry-After, drain and five-job limit.',p);
        }
        state.hold=false;
        for (const finish of state.held.splice(0)) finish();
        const end=await wait('finish',s=>!s.running);
        assert.equal(end.status,'complete',end.message);
        assert.equal(end.apps_done,labels.length);
        assert.equal(end.complete_windows,2*labels.length+1);
        assert.equal(end.missing_windows,0);
        assert.equal(state.active,0);
        assert.equal(state.windows.length,2*labels.length+2);
        if (slots===10) {
            assert.equal(state.windows.filter(key=>key===state.rejected).length,1,'rejected window must finish once');
            assert.equal(end.performance.active_queries,0);
            assert.equal(end.performance.rate_limit_events,1);
            assert.equal(end.performance.completed_queries,state.windows.length);
            assert.equal(end.performance.total_requests,state.requests);
        }
        const csv=await readHashes(end.output_dir);
        assert.ok(Object.keys(csv).length>=3*labels.length);
        return {windows:state.windows.sort(),csv};
    } finally {
        try {await tool?.shutdown();} finally {await close(server);await fs.rm(tmp,{recursive:true,force:true});} // private mkdtemp only
    }
}

async function check(candidate,control) {
    assert.equal(process.platform,'linux','Linux executable required for isolated XDG settings');
    const before=await sweep(control,3);
    console.log('PASS: RC13 control at three concurrent jobs.');
    const after=await sweep(candidate,10);
    assert.deepEqual(after.windows,before.windows,'accepted windows differ from RC13');
    assert.deepEqual(after.csv,before.csv,'CSV names or contents differ from RC13');
    console.log('PASS:',after.windows.length,'identical accepted query windows and',Object.keys(after.csv).length,
        'byte-identical CSVs vs. RC13.');
}
if (process.argv.length!==4) {
    console.error('Usage: node scripts/check_sweep_performance.cjs <candidate Linux> <RC13 Linux>');
    process.exitCode=2;
} else check(...process.argv.slice(2).map(s=>path.resolve(s))).catch(e=>{console.error(e);process.exitCode=1;});
