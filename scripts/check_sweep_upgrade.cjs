// Linux binary-to-binary handoff check. No external service or saved user profile is used.
// node scripts/check_sweep_upgrade.cjs /absolute/path/to/RC8 /absolute/path/to/RC9
// Add --disk-recovery when testing a build with alternate output and offline comparison.
'use strict';
const assert = require('node:assert/strict');
const {spawn,execFile} = require('node:child_process');
const {promisify} = require('node:util');
const {createHash} = require('node:crypto');
const {once} = require('node:events');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {setTimeout: delay} = require('node:timers/promises');

const first = '2025-01-01T00:00:00Z', middle = '2025-01-16T00:00:00Z', last = '2025-01-31T00:00:00Z';
const labels = ['Alpha', 'Billing', 'Catalog'].map((value, i) => ({key:'app', value, href:'/orgs/1/labels/' + (i+1)}));
const scanner = {name:'LG-SCANNERS', href:'/orgs/1/sec_policy/active/label_groups/1'};
const profile = 'Sweep upgrade fixture';
const endpoint = i => ({ip:'192.0.2.' + (i+1), workload:{href:'/orgs/1/workloads/' + (i+1), labels:[labels[i]]}});
const events = [[4,0,0],[8,0,1],[18,0,2],[10,1,2],[20,1,2],[5,1,0],[25,1,0]].map(([day, src, dst], i) => {
    const at = '2025-01-' + String(day).padStart(2,'0') + 'T10:00:00Z';
    return {at, src, dst, row:{src:endpoint(src), dst:endpoint(dst), policy_decision:'allowed', num_connections:2*i+1,
        service:{port:9300+i, proto:6}, timestamp_range:{first_detected:at,last_detected:at}}};
});

async function poll(label, fn, timeout = 45000) {
    const end = Date.now()+timeout;
    do {
        const value = await fn();
        if (value) return value;
        await delay(100);
    } while (Date.now() < end);
    throw new Error('Timed out: ' + label);
}
async function listen(server) { server.listen(0, '127.0.0.1'); await once(server, 'listening'); return server.address().port; }
async function close(server) { if (server.listening) {const done = once(server, 'close'); server.close(); server.closeAllConnections(); await done;} }
async function tempPort() { const s = http.createServer(); const port = await listen(s); await close(s); return port; }

function mockPCE() {
    const fixture = {phase:'rc8', jobs:[], errors:[]};
    function json(res, status, obj) { res.writeHead(status, {'Content-Type':'application/json'}); res.end(JSON.stringify(obj)); }
    const server = http.createServer(async (req,res) => {
        try {
            const p = new URL(req.url, 'http://127.0.0.1').pathname;
            if (req.method === 'GET' && p.endsWith('/labels')) return json(res,200,labels);
            if (req.method === 'GET' && p.endsWith('/sec_policy/active/label_groups')) return json(res,200,[scanner]);
            if (req.method === 'GET' && p.endsWith('/ip_lists')) return json(res,200,[]);
            if (req.method === 'POST' && p.endsWith('/traffic_flows/async_queries')) {
                const buf = []; for await (const part of req) buf.push(part);
                const q = JSON.parse(Buffer.concat(buf));
                assert.deepEqual(q.sources.exclude, [{label_group:{href:scanner.href}}], 'source exclusion lost');
                assert.deepEqual(q.destinations.exclude, []); assert.deepEqual(q.policy_decisions, []);
                const src = q.sources.include[0]?.[0]?.label?.href, dst = q.destinations.include[0]?.[0]?.label?.href;
                assert.notEqual(Boolean(src), Boolean(dst));
                const i = labels.findIndex(l => l.href === (src || dst)); assert.ok(i>=0);
                const job = {phase:fixture.phase, app:labels[i].value, axis:src?'src':'dst', start:q.start_date, end:q.end_date};
                job.rows = events.filter(e => (src?e.src:e.dst)===i && e.at>=job.start && e.at<job.end).map(e=>e.row);
                job.parent = i===1 && src && job.start===first && job.end===last;
                job.hold = fixture.phase==='rc8' && i===1 && src && job.start===middle;
                fixture.jobs.push(job);
                return json(res,201,{href:'/orgs/1/traffic_flows/async_queries/q'+fixture.jobs.length});
            }
            const id = /\/async_queries\/q(\d+)(\/download)?$/.exec(p);
            if (!id || !fixture.jobs[Number(id[1])-1]) throw new Error('Unexpected fixture endpoint: '+req.method+' '+p);
            const job = fixture.jobs[Number(id[1])-1];
            if (req.method==='DELETE') {res.writeHead(204); return res.end();}
            if (id[2]) return json(res,200,job.rows);
            return json(res,200,{status:job.hold?'working':'completed', matches_count:job.parent?220000:job.rows.length, flows_count:job.rows.length});
        } catch (e) { fixture.errors.push(e); json(res,500,{error:String(e)}); }
    });
    return {server,fixture};
}

async function launch(temp, binary, name) {
    // Copy, don't execute next to a real binary: old versions can migrate a legacy
    // credentials file stored beside the executable at process startup.
    const dir = path.join(temp,name), port = await tempPort();
    await fs.mkdir(dir); const exe = path.join(dir,'extractor'); await fs.copyFile(binary,exe); await fs.chmod(exe,0o700);
    const child = spawn(exe,['-port',String(port),'-open-browser=false'],{cwd:dir, env:{
        PATH:process.env.PATH, XDG_CONFIG_HOME:path.join(temp,'config'), XDG_DATA_HOME:path.join(temp,'data'),
        XDG_CACHE_HOME:path.join(temp,'cache'), TMPDIR:temp, NO_PROXY:'127.0.0.1,localhost',
    },stdio:['ignore','pipe','pipe']});
    let tail = '', ended = false;
    const end = once(child,'close').then(()=>{ended=true;}); end.catch(()=>{ended=true;});
    for (const stream of [child.stdout,child.stderr]) stream.on('data', d => {tail=(tail+d).slice(-1800);});
    const base = 'http://127.0.0.1:'+port;
    async function api(route, body, success=true, plain=false) {
        const res = await fetch(base+route,{method:body===undefined?'GET':'POST',headers:{Origin:base,'Content-Type':'application/json'},
            body:body===undefined?undefined:JSON.stringify(body),signal:AbortSignal.timeout(10000)});
        const raw = await res.text();
        if (success) assert.ok(res.ok, route+' HTTP '+res.status+' '+raw.slice(0,500));
        else assert.ok(!res.ok, route+' unexpectedly accepted unconfirmed RC8 data');
        return plain ? raw : raw ? JSON.parse(raw) : null;
    }
    async function stop() {
        if (!ended) child.kill('SIGTERM');
        for (let i=0;!ended && i<50;i++) await delay(100);
        if (!ended) child.kill('SIGKILL');
        await end;
    }
    try {
        await poll(name+' HTTP start', async ()=>{
            if (ended) throw Error('Extractor exited: '+tail);
            try { return await api('/api/version'); } catch { return false; }
        },12000);
    } catch (e) {await stop(); throw e;}
    return {api,stop};
}

async function fresh(tool, folder) {
    const catalog = await tool.api('/api/discovery?view=sweep',{profile_name:profile});
    const group = catalog.endpointObjects?.find(obj=>obj.href===scanner.href);
    assert.ok(group && catalog.catalog_id, 'no selectable scanner exclusion: '+JSON.stringify(catalog).slice(0,300));
    return tool.api('/api/app-sweep/start',{profile_name:profile, end_date:'2025-01-30', order:'per_app', concurrency:1,
        include_detail:true, save_path:folder, catalog_id:catalog.catalog_id, exclude_src_objects:[group]});
}
async function finished(tool, id) {
    return poll('run finalization', async ()=>{
        const s = await tool.api('/api/app-sweep/status');
        return s.run_id===id && !s.running && s;
    });
}
async function hashes(folder) {
    const out = {};
    async function walk(dir) {
        for (const entry of await fs.readdir(dir,{withFileTypes:true})) {
            const file = path.join(dir, entry.name);
            if (entry.isDirectory()) {await walk(file); continue;}
            assert.ok(entry.isFile());
            out[path.relative(folder,file)] = createHash('sha256').update(await fs.readFile(file)).digest('hex');
        }
    }
    await walk(folder); return out;
}
function sig(j) { return [j.app,j.axis,j.start,j.end].join(' '); }
async function check(oldBinary,newBinary,diskRecovery) {
    assert.equal(process.platform,'linux','Use Linux executables: XDG isolation in this check is Linux-specific.');
    const temp = await fs.mkdtemp(path.join(os.tmpdir(),'sweep-upgrade-check-'));
    const {server,fixture} = mockPCE(); let old, next;
    try {
        const pcePort = await listen(server);
        const output = path.join(temp,'output'); await fs.mkdir(output);
        old = await launch(temp,oldBinary,'rc8');
        await old.api('/api/profiles/save',{name:profile,org_id:'1',pce_url:'http://127.0.0.1:'+pcePort,api_key:'fixture',api_secret:'fixture',save_path:output});
        const begin = await fresh(old,output);
        await poll('RC8 has published Alpha and fetched Billing outbound first half', async ()=>{
            if (fixture.errors.length) throw fixture.errors[0];
            const s = await old.api('/api/app-sweep/status');
            if (!s.running) throw Error('RC8 finished before intentional stop: '+s.message);
            return fixture.jobs.some(j=>j.hold);
        });
        await old.api('/api/app-sweep/cancel',{run_id:begin.run_id});
        const previous = await finished(old,begin.run_id);
        assert.ok(previous.missing_windows>0, 'RC8 did not record a gap');
        assert.ok(previous.artifacts.some(a=>a.app==='Alpha' && a.kind==='app_report' && a.coverage==='complete'));
        await old.stop(); old=null;
        if (diskRecovery) await fs.writeFile(path.join(previous.output_dir,'.pending-legacy-unfinished'),'unpublished', {flag:'wx'});
        const original = await hashes(previous.output_dir);
        console.log('RC8 stopped with one complete app and one saved half-window. Source files:',Object.keys(original).length);

        fixture.phase='resume'; next=await launch(temp,newBinary,'candidate');
        const request = {profile_name:profile,resume_from:previous.output_dir};
        const alt = path.join(temp,'separate-output');
        if (diskRecovery) {
            await fs.mkdir(alt);
            request.output_parent=alt;
            const count=fixture.jobs.length;
            const report=await next.api('/api/app-sweep/inspect',{path:output},true,true);
            assert.match(report,/Fully covered app directions: 2\/6/);
            assert.match(report,/Direct \.pending files ignored: 1/);
            assert.ok(report.includes('Coverage leader for this plan: '+previous.output_dir),report);
            assert.doesNotMatch(report,/COMPLETE QUERY COVERAGE/);
            assert.equal(fixture.jobs.length,count,'inspection ran a traffic query');
        }
        const preview = await next.api('/api/app-sweep/resume/preview',request);
        if (diskRecovery) {
            assert.equal(preview.output_parent,alt); assert.deepEqual(await fs.readdir(alt),[],'preview wrote to destination');
        }
        assert.equal(preview.legacy_confirmation_required,true); assert.equal(preview.apps_total,3); assert.ok(preview.reusable_directions>=2);
        assert.equal(preview.start_date,'2025-01-01'); assert.equal(preview.end_date,'2025-01-30');
        assert.match(preview.exclude_src,/LG-SCANNERS/);
        const resume = {...request, resume_token:preview.resume_token, concurrency:2};
        await next.api('/api/app-sweep/resume',resume,false);
        assert.equal(fixture.jobs.filter(j=>j.phase==='resume').length,0);
        const started = await next.api('/api/app-sweep/resume',{...resume,confirm_legacy:true});
        const result = await finished(next,started.run_id);
        assert.equal(result.status,'complete', result.message);
        assert.ok(result.reused_directions>=2 && result.reused_windows>=1, JSON.stringify(result));
        assert.notEqual(result.output_dir,previous.output_dir);
        assert.equal(path.dirname(result.output_dir), diskRecovery ? alt : path.dirname(previous.output_dir));
        const queries = fixture.jobs.filter(j=>j.phase==='resume').map(sig).sort();
        assert.deepEqual(queries,[
            ['Billing','src',middle,last], ['Billing','dst',first,last],
            ['Catalog','src',first,last], ['Catalog','dst',first,last],
        ].map(a=>a.join(' ')).sort(), 'RC9 queried saved work or skipped missing work');
        assert.deepEqual(await hashes(previous.output_dir),original, 'Original RC8 folder changed');

        fixture.phase='control';
        const controlRoot=path.join(temp,'control'); await fs.mkdir(controlRoot);
        const controlRun = await fresh(next,controlRoot);
        const control = await finished(next,controlRun.run_id);
        assert.equal(control.status,'complete',control.message);
        const resultHashes=await hashes(result.output_dir), controlHashes=await hashes(control.output_dir);
        const owners = control.artifacts.filter(a=>a.kind==='app_report').map(a=>a.name);
        assert.equal(owners.length,3);
        for (const file of [...owners,'dependencies.csv']) {
            assert.ok(controlHashes[file],file); assert.equal(resultHashes[file],controlHashes[file],file+' differs from uninterrupted sweep');
        }
        assert.deepEqual(fixture.errors,[]);
        console.log('PASS: only four missing queries ran; three owner CSVs and dependencies.csv are byte-identical to an uninterrupted run. Original RC8 folder unchanged.');
        if (diskRecovery) {
            assert.deepEqual(await fs.readdir(output),[path.basename(previous.output_dir)],'an unexpected sibling was created under original parent');
            // Only fixture-sized synthetic data is copied here. Compare a complete successor and an older
            // partial backup as they would look if the operator kept both under the same parent.
            const backup=path.join(alt,'app-dependencies-older-backup');
            await fs.cp(previous.output_dir,backup,{recursive:true,errorOnExist:true,force:false});
            const before=await hashes(alt), jobs=fixture.jobs.length;
            const report=await next.api('/api/app-sweep/inspect',{path:alt},true,true);
            const exe=path.join(temp,'candidate','extractor');
            const {stdout}=await promisify(execFile)(exe,['--inspect-app-sweeps',alt],{cwd:temp,timeout:15000,env:{PATH:process.env.PATH,
                XDG_CONFIG_HOME:path.join(temp,'config'),XDG_DATA_HOME:path.join(temp,'data'),XDG_CACHE_HOME:path.join(temp,'cache'),TMPDIR:temp}});
            for (const comparison of [report,stdout]) {
                assert.match(comparison,/Plan 1 \(2 readable folder\(s\)\)/);
                assert.match(comparison,/COMPLETE QUERY COVERAGE/);
                assert.deepEqual(comparison.split('\n').filter(l=>l.startsWith('Coverage leader for this plan: ')),['Coverage leader for this plan: '+result.output_dir]);
                assert.match(comparison,/RC8 did not record its PCE identity/);
                assert.match(comparison,/Direct \.pending files ignored: 1/);
            }
            assert.deepEqual(await hashes(alt),before,'offline inspection changed output artifacts');
            assert.deepEqual(await hashes(previous.output_dir),original,'offline inspection changed old source');
            assert.equal(fixture.jobs.length,jobs,'offline inspection submitted traffic');
            console.log('PASS: alternate parent received the only new run; offline CLI and UI endpoint selected its complete coverage over the partial backup without issuing queries or changing files.');
        }
    } finally {
        await old?.stop(); await next?.stop(); await close(server);
        await fs.rm(temp,{recursive:true,force:true}); // Only this private mkdtemp fixture directory.
    }
}
const diskRecovery=process.argv.length===5 && process.argv[4]==='--disk-recovery';
if (process.argv.length!==4 && !diskRecovery) { console.error('Usage: node scripts/check_sweep_upgrade.cjs <Linux-RC8-executable> <Linux-candidate-executable> [--disk-recovery]'); process.exitCode=2; }
else check(path.resolve(process.argv[2]),path.resolve(process.argv[3]),diskRecovery).catch(e=>{console.error(e);process.exitCode=1;});
