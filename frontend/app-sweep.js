const SweepView = (() => {
    const day = 86400000;
    const dateOnly = time => new Date(time).toISOString().slice(0, 10);
    function yesterday(now = Date.now()) { return dateOnly(now - day); }
    const presets = ['1','3','7','14','30','60','90'];
    function validDate(value) {
        if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || value < '0002-01-01') return false;
        const time = Date.parse(value);
        return Number.isFinite(time) && dateOnly(time) === value;
    }
    // ISO date-only strings parse as UTC midnight, including across DST changes.
    function range(end, length, start, now = Date.now()) {
        if (!validDate(end) || end > yesterday(now)) return null;
        if (length !== 'custom') {
            if (!presets.includes(length)) return null;
            start = dateOnly(Date.parse(end) - (Number(length) - 1) * day);
        }
        if (!validDate(start) || start > end) return null;
        return {start, end, days:(Date.parse(end) - Date.parse(start)) / day + 1};
    }
    function describeRange({start,end,days}) {
        return start + ' through ' + end + ' UTC (' + days + ' complete day' + (days === 1 ? '' : 's') + ', inclusive)';
    }
    const direction = value => value === 'source' ? 'Source (outbound)' : value === 'destination' ? 'Destination (inbound)' : value === 'both' ? 'Both directions' : String(value || '');
    function artifactURL(value, origin) {
        if (typeof value !== 'string') return null;
        try {
            const link = new URL(value, origin);
            if (link.origin !== origin || link.pathname !== '/api/app-sweep/artifact' || link.username || link.password) return null;
            return link.pathname + link.search;
        } catch (_) { return null; }
    }
    // "after" is an offset into the server's append-only file list. On a
    // different run the server sends all new-run files instead of a delta.
    function mergeArtifacts(previous, reply, cursor) {
        const incoming = Array.isArray(reply.artifacts) ? reply.artifacts : [];
        if (cursor && reply.run_id === cursor.run && cursor.after === previous.length) {
            return incoming.length ? previous.concat(incoming) : previous;
        }
        return incoming;
    }
    function outputPage(outputs, search, page, size, appReportsOnly = false) {
        const needle = String(search).trim().toLowerCase();
        const visible = appReportsOnly ? outputs.filter(item => item.kind === 'app_report') : outputs;
        const matching = !needle ? visible : visible.filter(item => [item.app, direction(item.direction), item.name].some(value => String(value || '').toLowerCase().includes(needle)));
        const pages = Math.max(1, Math.ceil(matching.length / size));
        page = Math.min(Math.max(0, page), pages - 1);
        return {items: matching.slice(page * size, (page + 1) * size), total: matching.length, pages, page};
    }
    function preferredProfile(names, selected, extractorProfile) {
        if (selected && names.includes(selected)) return selected;
        if (extractorProfile && names.includes(extractorProfile)) return extractorProfile;
        return names.length === 1 ? names[0] : '';
    }
    const concurrency = value => /^(?:[1-9]|10)$/.test(value) ? Number(value) : null;
    const kinds = new Map([['label','Label'], ['label_group','Label group'], ['ip_list','IP list']]);
    const objectKey = item => JSON.stringify([item.kind, item.href]);
    const objectTitle = item => (item.kind === 'label' ? 'Label (' + item.dimension + ')' : kinds.get(item.kind)) + ': ' + item.name;
    const sameIdentity = (a, b) => a && b && a.kind === b.kind && a.href === b.href && a.name === b.name && (a.dimension || '') === (b.dimension || '');
    function address(value) {
        const parts = value.trim().split('/'), host = parts[0];
        if (parts.length > 2 || !host) return false;
        const v6 = host.includes(':');
        if (parts.length === 2 && (!/^(0|[1-9]\d{0,2})$/.test(parts[1]) || Number(parts[1]) > (v6 ? 128 : 32))) return false;
        if (!v6) return host.split('.').length === 4 && host.split('.').every(n => /^(0|[1-9]\d{0,2})$/.test(n) && Number(n) <= 255);
        if (!/^[0-9a-f:.]+$/i.test(host)) return false; // neither zone IDs nor URL syntax
        try { new URL('http://[' + host + ']/'); return true; } catch (_) { return false; }
    }
    function catalog(data) {
        if (!data?.success || typeof data.catalog_id !== 'string' || !data.catalog_id || !Array.isArray(data.endpointObjects)) throw new Error('The extractor returned an incomplete policy object list.');
        const byID = new Map(), byName = new Map(), titleCounts = new Map();
        for (const obj of data.endpointObjects) {
            if (!obj || !kinds.has(obj.kind) || typeof obj.name !== 'string' || !obj.name.trim() || typeof obj.href !== 'string' || !obj.href.trim() ||
                (obj.kind === 'label' && (typeof obj.dimension !== 'string' || !obj.dimension.trim()))) throw new Error('The extractor returned an invalid policy object.');
            const key = objectKey(obj), old = byID.get(key);
            if (old && !sameIdentity(old, obj)) throw new Error('The PCE returned conflicting policy object identities.');
            if (old) continue;
            byID.set(key, obj);
            const name = obj.name.trim().toLowerCase(), matches = byName.get(name) || [];
            matches.push(obj); byName.set(name, matches);
            const title = objectTitle(obj).toLowerCase();
            titleCounts.set(title, (titleCounts.get(title) || 0) + 1);
        }
        const caption = obj => objectTitle(obj) + (titleCounts.get(objectTitle(obj).toLowerCase()) > 1 ? ' · ' + obj.href : '');
        const choices = Array.from(byID.values(), obj => ({key:objectKey(obj), text:caption(obj)}))
            .sort((a,b) => a.text.localeCompare(b.text)).map(o => ({...o, search:o.text.toLowerCase()}));
        return {id:data.catalog_id, byID, byName, choices, caption};
    }
    function savedMatches(raw, objects) {
        const norm = raw.trim().toLowerCase(), literal = objects.byName.get(norm) || [];
        const cut = norm.indexOf(':');
        if (cut < 0) return literal;
        const type = norm.slice(0,cut).trim(), name = norm.slice(cut+1).trim();
        const qualified = (objects.byName.get(name) || []).filter(o =>
            (o.kind === 'label' && (type === 'label' || type === o.dimension.toLowerCase())) ||
            (o.kind === 'label_group' && (type === 'group' || type === 'label_group')) || (o.kind === 'ip_list' && type === 'ip_list'));
        // A colon may also occur in a literal object name. Never guess which was intended.
        return [...new Set([...literal, ...qualified])];
    }
    return {yesterday, presets, range, describeRange, direction, artifactURL, mergeArtifacts, outputPage, preferredProfile, concurrency, address, catalog, objectTitle, objectKey, sameIdentity, savedMatches};
})();

// The regular extractor's profile-scoped discovery and cache, with exact object
// identities instead of treating the user's search text as a policy selector.
function makeSweepPicker($, onChange) {
    let profile = '', scope = '', objects = null, loading = false, generation = 0, controller;
    const axes = ['src', 'dst'], ids = {src:'excludeSrc', dst:'excludeDst'};
    let picks = {src:[],dst:[]}, defaults = {}, edited = {};
    const isObject = () => $('excludeMode').value !== 'address';
    const current = item => item.object && objects?.id === item.catalogID && SweepView.sameIdentity(objects.byID.get(SweepView.objectKey(item.object)), item.object);
    const ready = item => !!item.ip || !!current(item);
    const hasDraft = () => !!($('objectSearch').value.trim() || $('objectChoice').value || $('addressDraft').value.trim());
    const blocked = () => loading || hasDraft() || axes.some(axis => picks[axis].some(item => !ready(item)));
    const setStatus = text => { $('catalogStatus').textContent = text; };
    function chips() {
        for (const axis of axes) {
            const list = $(ids[axis]); list.replaceChildren();
            if (!picks[axis].length) {
                const empty = document.createElement('li'); empty.className = 'muted'; empty.textContent = 'None'; list.append(empty);
            }
            for (const item of picks[axis]) {
                const chip = document.createElement('li'), title = document.createElement('span'), remove = document.createElement('button');
                const text = item.ip || (item.object ? (current(item) ? objects.caption(item.object) : SweepView.objectTitle(item.object)) : item.raw);
                const why = ready(item) ? '' : !objects ? 'not verified' : item.object ? 'changed or no longer available' :
                    SweepView.savedMatches(item.raw,objects).length > 1 ? 'ambiguous saved name' : 'saved name not found';
                chip.className = 'scope-chip' + (why ? ' unresolved' : '');
                title.textContent = text + (why ? ' — ' + why : '');
                remove.type = 'button'; remove.textContent = '×'; remove.setAttribute('aria-label','Remove ' + text + ' from excluded ' + (axis === 'src' ? 'sources' : 'destinations'));
                remove.addEventListener('click', () => {
                    edited[axis] = true; picks[axis] = picks[axis].filter(other => other !== item); chips(); onChange();
                });
                chip.append(title,remove); list.append(chip);
            }
        }
        const unresolved = axes.some(axis => picks[axis].some(item => !ready(item)));
        $('selectionIssue').hidden = !unresolved;
        $('selectionIssue').textContent = !unresolved ? '' : objects ?
            'Some exclusions cannot be verified. Remove the marked entries and choose their replacements before starting.' :
            'Some exclusions need verification. Load policy objects, or remove those entries to run without them.';
    }
    function draft() {
        const mode = isObject(), address = $('addressDraft').value.trim();
        const valid = mode ? objects?.byID.has($('objectChoice').value) : SweepView.address(address);
        for (const id of ['addSource','addDestination','addBoth']) $(id).disabled = !profile || loading || !valid;
        $('clearPick').hidden = !hasDraft();
        const matches = $('objectChoice').dataset.matches;
        $('pickerHint').textContent = !mode && address && !valid ? 'Enter a valid IPv4 or IPv6 address or CIDR.' :
            mode && $('objectSearch').value.trim() && matches === '0' ? 'No matching policy objects. Change or clear the search.' :
            hasDraft() ? 'Add this exclusion to a side, or clear the entry before starting.' :
            mode && Number(matches) > 100 ? 'Showing the first 100 matches; search to narrow the list.' : '';
    }
    function choices() {
        const search = $('objectSearch').value.trim().toLowerCase(), select = $('objectChoice');
        const matches = (objects?.choices || []).filter(o => o.search.includes(search));
        select.replaceChildren(new Option('Choose a policy object', ''));
        for (const item of matches.slice(0,100)) select.add(new Option(item.text, item.key));
        select.value = ''; select.dataset.matches = String(matches.length);
        select.disabled = !objects || !matches.length || loading; $('objectSearch').disabled = !objects || loading;
        $('loadObjects').disabled = !profile || loading;
        $('loadObjects').textContent = objects ? 'Refresh policy objects from PCE' : 'Load policy objects from PCE';
        draft(); onChange();
    }
    function resetDraft() {
        $('objectSearch').value = ''; $('addressDraft').value = ''; choices();
    }
    function reconcile() {
        if (!objects) return;
        for (const axis of axes) {
            const seen = new Set();
            picks[axis] = picks[axis].map(item => {
                if (!item.raw) return item;
                const matches = SweepView.savedMatches(item.raw,objects);
                return matches.length === 1 ? {object:matches[0],catalogID:objects.id} : item;
            }).filter(item => {
                const key = JSON.stringify([item.ip, item.raw, item.catalogID, item.object && SweepView.objectKey(item.object)]);
                return !seen.has(key) && seen.add(key);
            });
        }
    }
    async function discover(cached) {
        controller?.abort();
        const version = ++generation, name = profile;
        objects = null; loading = !!name;
        setStatus(name ? (cached ? 'Checking for previously loaded objects…' : 'Loading policy objects from the selected PCE…') : 'Choose a saved PCE profile first.');
        chips(); choices();
        if (!name) return;
        controller = new AbortController();
        const signal = controller.signal, active = controller;
        const timeout = setTimeout(() => active.abort(), cached ? 15000 : 16 * 60 * 1000);
        try {
            const res = await fetch((cached ? '/api/discovery/cached' : '/api/discovery') + '?view=sweep', {
                method:'POST', headers:{'Content-Type':'application/json'}, cache:'no-store', signal, body:JSON.stringify({profile_name:name})
            });
            if (version !== generation) return;
            if (cached && res.status === 204) { setStatus('No policy objects loaded for this profile yet.'); return; }
            const data = await res.json();
            if (version !== generation) return;
            if (!res.ok) throw new Error(data?.error || 'HTTP ' + res.status);
            objects = SweepView.catalog(data); reconcile();
            setStatus(objects.choices.length.toLocaleString() + ' endpoint objects ' + (cached ? 'restored from the extractor cache.' : 'loaded from the PCE.'));
        } catch (err) {
            if (version === generation) setStatus('Could not load policy objects: ' + (err.name === 'AbortError' ? 'request timed out.' : err.message) + ' Use Load policy objects to retry.');
        } finally {
            clearTimeout(timeout);
            if (version === generation) { loading = false; chips(); choices(); }
        }
    }
    function setProfile(name, data) {
        const newScope = JSON.stringify([name,data.pce_url,data.org_id]), changed = scope !== newScope;
        if (changed) { picks = {src:[],dst:[]}; edited = {}; defaults = {}; objects = null; $('objectSearch').value = ''; $('addressDraft').value = ''; }
        profile = name; scope = newScope;
        for (const axis of axes) {
            const raw = data['exclude_' + axis] || '';
            if (!edited[axis] && raw !== defaults[axis]) {
                picks[axis] = raw.split(/[,\n]/).map(s=>s.trim()).filter(Boolean).map(value => SweepView.address(value) ? {ip:value} : {raw:value});
            }
            defaults[axis] = raw;
        }
        if (changed || !loading) discover(true);
    }
    $('loadObjects').addEventListener('click', () => { if (profile && !loading) discover(false); });
    $('excludeMode').addEventListener('change', () => {
        $('addressField').hidden = isObject(); $('objectSelectField').hidden = !isObject(); $('objectSearchField').hidden = !isObject(); resetDraft();
    });
    $('objectSearch').addEventListener('input',choices);
    for (const [id,event] of [['objectChoice','change'],['addressDraft','input']]) $(id).addEventListener(event, () => { draft(); onChange(); });
    $('clearPick').addEventListener('click', resetDraft);
    for (const [id,targets] of [['addSource',['src']],['addDestination',['dst']],['addBoth',axes]]) {
        $(id).addEventListener('click', () => {
            if ($(id).disabled) return;
            const obj = objects?.byID.get($('objectChoice').value), ip = $('addressDraft').value.trim();
            if (isObject() ? !obj : !SweepView.address(ip)) return;
            for (const axis of targets) {
                edited[axis] = true;
                if (!picks[axis].some(item => isObject() ? current(item) && SweepView.objectKey(item.object) === SweepView.objectKey(obj) : item.ip === ip))
                    picks[axis].push(isObject() ? {object:obj,catalogID:objects.id} : {ip});
            }
            resetDraft(); chips(); onChange();
        });
    }
    function payload() {
        const out = {};
        for (const axis of axes) {
            out['exclude_'+axis] = picks[axis].filter(item=>item.ip).map(item=>item.ip).join(', ');
            out['exclude_'+axis+'_objects'] = picks[axis].filter(current).map(item=>item.object);
        }
        if (out.exclude_src_objects.length || out.exclude_dst_objects.length) out.catalog_id = objects.id;
        return out;
    }
    return {setProfile,blocked,payload};
}

(() => {
    if (typeof document === 'undefined') return;
    const $ = id => document.getElementById(id);
    let profiles = {}, profileRequest = 0, state = null, artifacts = [], page = 0, pending = false;
    let timer, polling = false, epoch = 0, reachable = false;
    let preview = null, previewRequest = null, previewGeneration = 0;
    let activeKey = '', skipButtons = [];
    const resuming = () => $('sweepMode').value === 'resume';
    const statusNames = {idle:'No sweep running', discovering:'Discovering application labels', running:'Sweep in progress', waiting_for_pce:'Waiting for PCE connection', cancelling:'Stopping sweep…', complete:'Sweep complete', partial:'Sweep finished with incomplete coverage', failed:'Sweep failed', cancelled:'Sweep stopped'};
    function pceWaitNotice(reply) {
        if (!reply.running || reply.status !== 'waiting_for_pce') return '';
        const localTime = stamp => Number.isFinite(Date.parse(stamp)) ? new Date(stamp).toLocaleTimeString() : '';
        const since = localTime(reply.pce_wait_since), next = localTime(reply.pce_retry_at);
        return [
            reply.output_dir ? 'Keep the extractor running. It will retry the interrupted query window in this output folder without copying saved data again.' :
                'Keep the extractor running. It will retry sweep setup automatically; no need to start another sweep.',
            reply.pce_wait_reason || '',
            since ? 'Waiting since ' + since + '.' : '',
            next ? 'Next attempt: ' + next + '.' : 'Retrying the PCE connection…',
        ].filter(Boolean).join(' ');
    }
    function show(id, text) {
        const node = $(id);
        node.textContent = text || '';
        node.hidden = !text;
    }
    async function request(url, body) {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 15000);
        try {
            const opts = {cache:'no-store', signal:controller.signal};
            if (body !== undefined) Object.assign(opts, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
            const response = await fetch(url, opts);
            const data = await response.json().catch(() => null);
            if (!response.ok || !data) throw new Error(data?.error || 'The local extractor returned HTTP ' + response.status + '.');
            return data;
        } finally { clearTimeout(timeout); }
    }
    function forgetPreview() {
        ++previewGeneration; previewRequest?.abort(); previewRequest = null;
        preview = null; $('confirmLegacy').checked = false;
        $('resumePreview').hidden = true; $('legacyConfirmation').hidden = true;
        $('skipOptions').hidden = true; $('skipOptions').open = false;
        $('skipSearch').value = ''; $('skipSelectedOnly').checked = false;
        $('skipChoices').replaceChildren();
        show('previewStatus', ''); show('resumeWarnings', ''); show('missingFilesNotice', '');
    }
    function filterSkipChoices() {
        if (!preview) return;
        const term = $('skipSearch').value.trim().toLowerCase();
        let matches = 0;
        for (const {row,search,checkbox} of preview.choices) {
            row.hidden = ($('skipSelectedOnly').checked && !checkbox.checked) || !search.includes(term);
            if (!row.hidden) matches++;
        }
        const selected = preview.skips.size;
        $('skipCount').textContent = selected.toLocaleString() + ' selected';
        $('clearSkips').disabled = !selected;
        $('skipChoices').hidden = !matches;
        const order = preview.missing.length ? 'Apps with missing files first' : 'Started apps first';
        $('skipMatches').textContent = matches ? matches.toLocaleString() + ' shown · ' + order : 'No matching applications.';
    }
    function updateSkipSelection() {
        filterSkipChoices();
        if (preview.missing.length) {
            const count = preview.missing.length;
            const unchecked = preview.missing.filter(app => !preview.skips.has(app.label_href)).length;
            const intro = count === 1 ? '1 application has missing files.' : count.toLocaleString() + ' applications have missing files.';
            show('missingFilesNotice', intro + (unchecked ?
                ' Restore the files and preview again, or select each affected app to skip it (' + unchecked.toLocaleString() + ' left to select).' :
                ' All affected apps are selected to skip.') +
                ' Their existing files stay in the original folder. This run’s combined totals will omit their unverified results.');
        }
        updateControls();
    }
    function renderSkipChoices(candidates) {
        if (!Array.isArray(candidates)) throw new Error('Invalid list of applications; preview again.');
        if (!candidates.length) return;
        const ids = new Set();
        for (const app of candidates) {
            if (!app || typeof app.label_href !== 'string' || !app.label_href.trim() || ids.has(app.label_href) ||
                typeof app.app !== 'string' || !app.app.trim() || (app.missing_files != null &&
                (!Array.isArray(app.missing_files) || app.missing_files.some(file => typeof file !== 'string' || !file.trim()))))
                throw new Error('Invalid list of applications or missing files; preview again.');
            ids.add(app.label_href);
        }
        const current = preview;
        candidates.sort((a,b) => Number(!!b.missing_files?.length) - Number(!!a.missing_files?.length) ||
            Number(!!b.started) - Number(!!a.started) || a.app.localeCompare(b.app));
        for (const app of candidates) {
            const row = document.createElement('label'), checkbox = document.createElement('input'), caption = document.createElement('span');
            checkbox.type = 'checkbox';
            checkbox.addEventListener('change', () => {
                if (preview !== current) return;
                if (checkbox.checked) current.skips.add(app.label_href); else current.skips.delete(app.label_href);
                updateSkipSelection();
            });
            const files = app.missing_files || [];
            if (files.length) {
                current.missing.push(app);
                row.dataset.missing = 'true';
            }
            caption.textContent = [app.app, files.length ? 'Missing: ' + files.join(', ') : app.started ? 'Started' : 'Not started', app.has_checkpoints ? 'Saved checkpoints' : '',
                app.capped_windows ? 'Capped results' : '', app.label_href].filter(Boolean).join(' · ');
            row.append(checkbox,caption); $('skipChoices').append(row);
            current.choices.push({row,checkbox,search:[app.app,app.label_href,...files].join(' ').toLowerCase()});
        }
        $('skipOptions').hidden = false;
        $('skipOptions').open = current.missing.length > 0;
        updateSkipSelection();
    }
    function reviewed() {
        return preview && preview.profile === $('profile').value && preview.folder === $('resumeFrom').value.trim() &&
            preview.inPlace === $('resumeInPlace').checked && (preview.inPlace || preview.output === $('resumeOutput').value.trim()) &&
            (!preview.legacy || $('confirmLegacy').checked) &&
            preview.missing.every(app => preview.skips.has(app.label_href));
    }
    async function previewSavedSweep() {
        if ($('previewResume').disabled || !resuming()) return;
        forgetPreview();
        const version = previewGeneration, profile = $('profile').value, folder = $('resumeFrom').value.trim();
        const inPlace = $('resumeInPlace').checked, output = inPlace ? '' : $('resumeOutput').value.trim();
        const locationFields = inPlace ? {in_place:true} : output ? {output_parent:output} : {};
        const controller = new AbortController(); previewRequest = controller; updateControls();
        const timeout = setTimeout(() => controller.abort(), 15 * 60 * 1000);
        show('actionNotice', ''); show('previewStatus', 'Checking the saved sweep…');
        try {
            const res = await fetch('/api/app-sweep/resume/preview', {method:'POST', headers:{'Content-Type':'application/json'},
                cache:'no-store', signal:controller.signal, body:JSON.stringify({profile_name:profile, resume_from:folder, ...locationFields})});
            const data = await res.json().catch(() => null);
            if (version !== previewGeneration) return;
            if (!res.ok) throw new Error(data?.error || 'The local extractor returned HTTP ' + res.status + '.');
            const count = x => Number.isSafeInteger(x) && x >= 0;
            const dates = SweepView.range(data?.end_date, 'custom', data?.start_date);
            if (!data || typeof data.resume_token !== 'string' || !data.resume_token ||
                typeof data.legacy_confirmation_required !== 'boolean' ||
                !dates ||
                ![data.apps_total,data.directions_total,data.reusable_directions].every(count) ||
                data.directions_total !== 2*data.apps_total || data.reusable_directions > data.directions_total)
                throw new Error('The extractor did not return a valid resume preview.');
            const connection = profiles[profile] || {};
            const target = [profile, data.pce_url || connection.pce_url, (data.org_id || connection.org_id) && 'org ' + (data.org_id || connection.org_id)].filter(Boolean).join(' · ');
            $('resumeScope').textContent = target + ' · ' + SweepView.describeRange(dates) +
                (typeof data.include_detail === 'boolean' ? ' · ' + (data.include_detail ? 'Detailed traffic CSVs' : 'Dependency summaries') : '');
            $('resumeFilters').textContent = 'Excluded sources: ' + (data.exclude_src || 'none') + ' · Excluded destinations: ' + (data.exclude_dst || 'none');
            if (inPlace) {
                if (data.in_place !== true || data.legacy_confirmation_required || typeof data.source_dir !== 'string' || !data.source_dir.trim())
                    throw new Error('The extractor did not confirm a same-folder resume. Use a new folder instead.');
                $('resumeTarget').textContent = 'Resume in the same folder: ' + data.source_dir;
            } else {
                if ((data.in_place !== undefined && data.in_place !== false) || (output && !data.output_parent))
                    throw new Error('The extractor did not confirm the selected output location.');
                $('resumeTarget').textContent = data.output_parent ? 'New results will be written in a new folder under: ' + data.output_parent : 'New results will be saved alongside the original sweep.';
            }
            $('resumeCounts').textContent = data.apps_total.toLocaleString() + ' applications · ' + data.reusable_directions.toLocaleString() +
                ' of ' + data.directions_total.toLocaleString() + ' directions are candidates for reuse. Saved files are validated before reuse.';
            show('resumeWarnings', Array.isArray(data.warnings) ? data.warnings.filter(s=>typeof s === 'string').join(' ') : '');
            $('legacyConfirmation').hidden = !data.legacy_confirmation_required;
            preview = {profile,folder,inPlace,output,locationFields,source:data.source_dir,token:data.resume_token,legacy:data.legacy_confirmation_required,choices:[],missing:[],skips:new Set()};
            renderSkipChoices(data.skip_candidates ?? []);
            $('resumePreview').hidden = false; show('previewStatus','Preview ready.');
        } catch (err) {
            if (version === previewGeneration) {
                preview = null;
                show('previewStatus', 'Could not preview this sweep: ' + (err.name === 'AbortError' ? 'timed out checking the saved files.' : err.message));
            }
        } finally {
            clearTimeout(timeout);
            if (version === previewGeneration) { previewRequest = null; updateControls(); }
        }
    }
    function selectedRange() {
        return SweepView.range($('endDate').value, $('sweepLength').value, $('startDate').value);
    }
    function updateControls() {
        const active = !!state?.running || ['discovering','running','waiting_for_pce','cancelling'].includes(state?.status);
        const resume = resuming(), inPlace = resume && $('resumeInPlace').checked;
        const dates = resume ? null : selectedRange();
        const limit = SweepView.concurrency($('concurrency').value);
        $('concurrencyWarning').hidden = limit <= 3;
        $('startBtn').disabled = pending || !reachable || active || !$('profile').value ||
            !limit || (resume ? !reviewed() :
                !$('savePath').value.trim() || !dates || picker.blocked());
        $('startBtn').textContent = inPlace ? 'Resume in the same folder' : resume ? 'Resume sweep' :
            dates ? 'Start ' + dates.days + '-day sweep' : 'Start sweep';
        $('runFields').disabled = active || pending;
        $('resumeFields').hidden = !resume;
        $('resumeFields').disabled = !resume || active || pending;
        $('resumeCopyOptions').hidden = inPlace;
        $('resumeOutput').disabled = inPlace;
        $('resumeInPlaceNotice').hidden = !inPlace;
        $('previewResume').disabled = !resume || active || pending || !reachable || !!previewRequest || !$('profile').value || !$('resumeFrom').value.trim();
        $('freshFields').hidden = $('scopeFields').hidden = $('freshOptions').hidden = resume;
        $('freshFields').disabled = $('scopeFields').disabled = active || pending || resume;
        $('detail').disabled = active || pending || resume;
        $('keepDirectionalDetail').disabled = active || pending || resume || !$('detail').checked;
        $('cancelBtn').hidden = !active;
        $('cancelBtn').disabled = pending || !reachable || state?.status === 'cancelling';
        for (const button of skipButtons) button.disabled = pending || !reachable || state?.status === 'cancelling';
    }
    function updateRange() {
        const custom = $('sweepLength').value === 'custom';
        const dates = selectedRange();
        $('startDate').max = $('endDate').max = SweepView.yesterday();
        $('startDate').readOnly = !custom;
        $('startDate').required = custom;
        $('startDateLabel').textContent = custom ? 'Start date (UTC, inclusive)' : 'Start date (UTC, calculated)';
        if (!custom) $('startDate').value = dates?.start || '';
        $('dateRange').textContent = dates ? 'Query range: ' + SweepView.describeRange(dates) + '.' :
            custom && $('endDate').value && $('startDate').value > $('endDate').value ?
                'Start date must be on or before the end date.' : 'Choose valid dates through yesterday (UTC) or earlier.';
        updateControls();
    }
    function renderFiles() {
        const appReportsOnly = $('fileView').value === 'app';
        const rows = SweepView.outputPage(artifacts, $('search').value, page, 25, appReportsOnly);
        page = rows.page;
        const nodes = document.createDocumentFragment();
        for (const item of rows.items) {
            const li = document.createElement('li');
            li.className = 'output';
            const url = SweepView.artifactURL(item.url, location.origin);
            const link = document.createElement(url ? 'a' : 'span');
            link.textContent = item.name || 'Saved file';
            if (url) { link.href = url; link.download = ''; }
            const description = document.createElement('span');
            description.className = 'muted text-sm';
            const purpose = item.kind === 'app_report' ? 'App report to share' : [item.kind === 'overlap_recovery' ? 'Internal overlap recovery' : '', SweepView.direction(item.direction)].filter(Boolean).join(' · ');
            description.textContent = [item.app, purpose, item.coverage].filter(Boolean).join(' · ');
            li.append(link, description);
            nodes.appendChild(li);
        }
        $('outputList').replaceChildren(nodes);
        $('outputTools').hidden = artifacts.length === 0;
        $('emptyOutputs').hidden = artifacts.length > 0;
        const empty = appReportsOnly && !$('search').value.trim() ?
            'No app reports available yet. Select All files to see the available directional exports and coverage.' : 'No matching files.';
        $('resultCount').textContent = !artifacts.length ? '' : (!rows.total ? empty :
            rows.total.toLocaleString() + ' file' + (rows.total === 1 ? '' : 's') + (rows.pages > 1 ? ' · Page ' + (page+1) + ' of ' + rows.pages : ''));
        $('pager').hidden = rows.pages <= 1;
        $('prevPage').disabled = page === 0;
        $('nextPage').disabled = page + 1 >= rows.pages;
    }
    function renderPCEActivity(reply, limit) {
        const stats = reply.performance;
        $('pceActivity').hidden = !stats || reply.status === 'idle';
        if ($('pceActivity').hidden) return;
        $('pceActivityTitle').textContent = reply.running ? 'PCE activity · this run only' : 'PCE activity · end of run';
        const count = n => (n ?? 0).toLocaleString();
        $('activePCEQueries').textContent = count(stats.active_queries);
        $('queryTarget').textContent = 'Target: ' + (stats.effective_concurrency ?? limit) + (limit ? ' · Max: ' + limit : '');
        $('recentRequests').textContent = count(stats.requests_last_minute);
        $('totalRequests').textContent = count(stats.total_requests) + ' total requests';
        $('rateLimits').textContent = count(stats.rate_limit_events);
        $('downloadRate').textContent = (stats.download_mib_per_second ?? 0).toLocaleString(undefined, {maximumFractionDigits:2}) + ' MiB/s';
        $('queryTime').textContent = stats.completed_queries ? (stats.average_query_seconds ?? 0).toLocaleString(undefined, {maximumFractionDigits:1}) + ' s' : '—';
        $('queryCount').textContent = count(stats.completed_queries) + ' completed';

        const notices = [];
        if (reply.running && reply.status !== 'cancelling') {
            if (stats.cooldown_seconds > 0) notices.push('PCE retry delay: ' + Math.ceil(stats.cooldown_seconds) + 's remaining.');
            if (stats.rate_limit_events && stats.effective_concurrency < limit) {
                notices.push('Concurrency reduced after HTTP 429. Running queries can finish. Successful queries raise the target by one at most every 60s after the retry delay ends.');
            }
        }
        show('adaptiveNotice', notices.join(' '));
    }
    function renderActiveQueries(reply, limit) {
        const queries = !reply.running ? [] : Array.isArray(reply.active_queries) ? reply.active_queries :
            reply.current_app ? [{app:reply.current_app, direction:reply.current_direction}] : [];
        // Preserve keyboard focus and the click target during status polling.
        const key = JSON.stringify([reply.run_id,queries]);
        if (activeKey !== key) {
            activeKey = key; skipButtons = [];
            const list = $('activeQueries');
            list.replaceChildren();
            for (const query of queries) {
                const item = document.createElement('li');
                item.textContent = [query.app, SweepView.direction(query.direction), query.label_href,
                    query.skip_requested ? 'Skip requested · keeping saved results' : '',
                    query.saving ? 'Saving files' : ''].filter(Boolean).join(' · ');
                if (reply.run_id && query.label_href && !query.skip_requested && !(query.saving && query.direction === 'destination')) {
                    const button = document.createElement('button');
                    button.type = 'button'; button.className = 'action'; button.textContent = 'Skip app';
                    button.setAttribute('aria-label','Skip remaining queries for ' + query.app + ' · ' + query.label_href);
                    button.addEventListener('click', () => {
                        if (button.disabled || activeKey !== key || !reachable || pending) return;
                        if (window.confirm('Skip remaining inbound and outbound queries for ' + query.app + ' (' + query.label_href + ') this run?\n\nSaved windows stay in the results. Unfinished intervals will be marked missing. The app may still appear in other apps’ traffic.')) {
                            action('skip', {run_id:reply.run_id, label_href:query.label_href});
                        }
                    });
                    item.append(button); skipButtons.push(button);
                }
                list.appendChild(item);
            }
        }
        $('activeQueryStatus').hidden = !reply.running;
        $('activeQueryCount').textContent = reply.running ? 'Assigned directions: ' + queries.length + (limit ? ' of ' + limit + ' slots' : '') : '';
    }
    function accept(reply, cursor) {
        const previousRun = state?.run_id;
        if (previousRun !== reply.run_id) { page = 0; $('search').value = ''; show('skipNotice',''); }
        const oldFiles = artifacts;
        artifacts = SweepView.mergeArtifacts(artifacts, reply, cursor);
        state = reply;
        reachable = true;
        show('connectionNotice', '');
        const hasRun = !!reply.run_id || (reply.status && reply.status !== 'idle');
        $('statusLabel').textContent = statusNames[reply.status] || 'No sweep running';
        show('pceWaitNotice', pceWaitNotice(reply));
        $('runProgress').hidden = !hasRun;
        const limit = SweepView.concurrency(reply.concurrency);
        const dates = SweepView.range(reply.end_date, 'custom', reply.start_date);
        if (reply.running && !resuming() && dates && (dates.start !== $('startDate').value || dates.end !== $('endDate').value)) {
            // A page reload should show the live sweep's dates, not the 30-day default.
            $('sweepLength').value = SweepView.presets.includes(String(dates.days)) ? String(dates.days) : 'custom';
            $('startDate').value = dates.start;
            $('endDate').value = dates.end;
            updateRange();
        }
        if (reply.running && limit) $('concurrency').value = String(limit);
        if (reply.running && typeof reply.include_detail === 'boolean') $('detail').checked = reply.include_detail;
        $('activity').textContent = hasRun ? [reply.profile_name, dates ? SweepView.describeRange(dates) : '',
            reply.order === 'per_app' ? 'Both directions per application' : reply.order === 'sources_first' ? 'All sources before destinations' : '',
            limit ? 'Concurrency limit: ' + limit : ''].filter(Boolean).join(' · ') : '';
        $('runScope').textContent = hasRun ? ['Excluded sources: ' + (reply.exclude_src || 'none'), 'Excluded destinations: ' + (reply.exclude_dst || 'none'),
            reply.excluded_apps ? reply.excluded_apps.toLocaleString() + ' apps omitted' : '', reply.excluded_directions ? reply.excluded_directions.toLocaleString() + ' directions skipped' : '',
            reply.include_detail ? (reply.keep_directional_detail ? 'Keeping separate traffic CSVs' : 'Removing redundant traffic CSVs after each app report') : 'Summary CSVs only'].filter(Boolean).join(' · ') : '';
        const total = reply.apps_total || 0, done = reply.apps_done || 0;
        $('progressText').textContent = [(reply.directions_done || 0).toLocaleString() + ' of ' + (total * 2).toLocaleString() + ' directions processed',
            done.toLocaleString() + ' of ' + total.toLocaleString() + ' applications processed in both directions'].join(' · ');
        show('resumeProgress', reply.reused_directions || reply.reused_windows ?
            'Reused from disk: ' + (reply.reused_directions || 0).toLocaleString() + ' directions · ' + (reply.reused_windows || 0).toLocaleString() + ' windows.' : '');
        show('skipProgress',reply.skipped_apps ? 'Apps selected to skip this run: ' + reply.skipped_apps.toLocaleString() +
            '. Skipped intervals are missing, not zero traffic.' +
            (reply.skip_warnings?.length ? ' ' + reply.skip_warnings.join(' ') : '') : '');
        renderPCEActivity(reply, limit);
        renderActiveQueries(reply, limit);
        const progress = $('appProgress');
        progress.max = Math.max(1, total * 2);
        if (!total && reply.running) progress.removeAttribute('value'); else progress.value = reply.directions_done || 0;
        $('windowCounts').textContent = 'Query windows: ' + (reply.complete_windows || 0).toLocaleString() + ' complete · ' +
            (reply.capped_windows || 0).toLocaleString() + ' capped · ' + (reply.missing_windows || 0).toLocaleString() + ' missing';
        show('runMessage', reply.status === 'waiting_for_pce' ? '' : reply.message);
        $('partialNotice').hidden = !(reply.capped_windows || reply.missing_windows || ['partial','failed','cancelled'].includes(reply.status));
        show('cleanupNotice', reply.cleanup_warnings ? 'File cleanup warnings: ' + reply.cleanup_warnings + (reply.last_cleanup_warning ? ' · ' + reply.last_cleanup_warning : '') : '');
        $('outputFolder').textContent = reply.output_dir ? 'Output folder: ' + reply.output_dir : '';
        if (oldFiles !== artifacts || previousRun !== reply.run_id) renderFiles();
        updateControls();
    }
    function schedule(ms) { clearTimeout(timer); timer = setTimeout(poll, ms); }
    async function poll() {
        if (polling || pending) return;
        polling = true;
        const version = epoch;
        const cursor = state?.run_id ? {run:state.run_id, after:artifacts.length} : null;
        const qs = cursor ? '?' + new URLSearchParams({run_id:cursor.run,after:String(cursor.after)}) : '';
        try {
            const result = await request('/api/app-sweep/status' + qs);
            if (version === epoch) accept(result, cursor);
        } catch (_) {
            if (version === epoch) {
                reachable = false; updateControls();
                $('activeQueryStatus').hidden = $('pceActivity').hidden = true;
                show('pceWaitNotice', '');
                $('statusLabel').textContent = 'Checking sweep status…';
                show('connectionNotice', 'Cannot reach the local extractor. The sweep may still be running. Reconnecting…');
            }
        } finally {
            polling = false;
            if (!pending) schedule(version !== epoch ? 0 : document.hidden ? 15000 : reachable && state?.running ? 2000 : 5000);
        }
    }
    async function action(path, body) {
        if (pending) return;
        const notice = path === 'skip' ? 'skipNotice' : 'actionNotice';
        ++epoch; pending = true; clearTimeout(timer); updateControls(); show(notice, '');
        try {
            const result = await request('/api/app-sweep/' + path, body);
            accept(result, null);
        } catch (err) {
            if (err.name === 'AbortError' || err instanceof TypeError) {
                reachable = false;
                $('activeQueryStatus').hidden = $('pceActivity').hidden = true;
                show(notice, 'The request could not be confirmed. Checking the current run before you try again…');
            } else show(notice, err.message);
        } finally {
            pending = false; updateControls(); schedule(0);
        }
    }
    function applyTheme(theme) {
        document.body.dataset.theme = theme;
        try { localStorage.setItem('ittTheme', theme); } catch (_) {}
        document.querySelectorAll('[data-theme-option]').forEach(button => {
            const selected = button.dataset.themeOption === theme;
            button.classList.toggle('active', selected);
            button.setAttribute('aria-pressed', String(selected));
        });
    }
    document.querySelectorAll('[data-theme-option]').forEach(button => button.addEventListener('click', () => applyTheme(button.dataset.themeOption)));
    const picker = makeSweepPicker($, updateControls);
    applyTheme(document.body.dataset.theme);
    $('endDate').value = SweepView.yesterday();
    $('sweepLength').addEventListener('change', updateRange);
    $('startDate').addEventListener('input', updateRange);
    $('endDate').addEventListener('input', updateRange);
    $('savePath').addEventListener('input', updateControls);
    $('concurrency').addEventListener('change', updateControls);
    $('detail').addEventListener('change', updateControls);
    $('sweepMode').addEventListener('change', () => { forgetPreview(); show('actionNotice',''); updateControls(); });
    $('resumeFrom').addEventListener('input', () => { forgetPreview(); updateControls(); });
    $('resumeInPlace').addEventListener('change', () => { forgetPreview(); show('actionNotice',''); updateControls(); });
    $('resumeOutput').addEventListener('input', () => { forgetPreview(); updateControls(); });
    $('previewResume').addEventListener('click', previewSavedSweep);
    $('skipSearch').addEventListener('input', filterSkipChoices);
    $('skipSearch').addEventListener('keydown', event => { if (event.key === 'Enter') event.preventDefault(); });
    $('skipSelectedOnly').addEventListener('change', filterSkipChoices);
    $('clearSkips').addEventListener('click', () => {
        if (!preview) return;
        for (const {checkbox} of preview.choices) checkbox.checked = false;
        preview.skips.clear(); $('skipSelectedOnly').checked = false; updateSkipSelection();
    });
    $('confirmLegacy').addEventListener('change', updateControls);
    $('profile').addEventListener('change', () => {
        forgetPreview();
        const name = $('profile').value;
        const profile = Object.hasOwn(profiles, name) ? profiles[name] : {};
        const path = profile.save_path || '';
        if (!$('savePath').value || $('savePath').value === $('savePath').dataset.suggested) $('savePath').value = path;
        $('savePath').dataset.suggested = path;
        picker.setProfile(name,profile);
        updateControls();
    });
    $('runForm').addEventListener('submit', event => {
        event.preventDefault();
        if ($('startBtn').disabled) return;
        if (resuming()) {
            if (!reviewed()) return;
            const skipped = [...preview.skips];
            const prompts = [];
            if (preview.inPlace) prompts.push('Resume in the same folder?\n' + preview.source +
                '\n\nCompleted reports stay in place. Partial app reports and the sweep summary may be replaced. Close other extractors using this folder and close its CSVs before continuing.');
            if (skipped.length) prompts.push('Skip remaining inbound and outbound queries for ' + skipped.length.toLocaleString() +
                ' selected application(s) this run? Skipped intervals will be marked missing.');
            if (preview.missing.length) prompts.push('Missing files for: ' +
                preview.missing.slice(0, 5).map(app => app.app).join(', ') +
                (preview.missing.length > 5 ? ' and ' + (preview.missing.length - 5).toLocaleString() + ' more' : '') +
                '. Existing files stay in the original folder. Combined totals will exclude these apps’ unverified results and coverage will be partial.');
            if (prompts.length && !window.confirm(prompts.join('\n\n'))) return;
            const body = {profile_name:preview.profile,resume_from:preview.folder,resume_token:preview.token,
                ...(skipped.length && {skip_app_hrefs:skipped}),
                ...preview.locationFields,
                confirm_legacy:preview.legacy && $('confirmLegacy').checked,concurrency:SweepView.concurrency($('concurrency').value)};
            forgetPreview();
            action('resume',body); return;
        }
        const dates = selectedRange();
        if (!dates) { updateRange(); return; }
        action('start', {profile_name:$('profile').value, start_date:dates.start, end_date:dates.end, save_path:$('savePath').value.trim(), order:$('order').value,
            concurrency:SweepView.concurrency($('concurrency').value), include_detail:$('detail').checked, keep_directional_detail:$('detail').checked && $('keepDirectionalDetail').checked,
            ...picker.payload()});
    });
    $('cancelBtn').addEventListener('click', () => {
        if (!$('cancelBtn').disabled && window.confirm('Stop this sweep? Files already saved will stay in the output folder.')) action('cancel', {run_id:state.run_id});
    });
    $('search').addEventListener('input', () => { page = 0; renderFiles(); });
    $('fileView').addEventListener('change', () => { page = 0; renderFiles(); });
    $('prevPage').addEventListener('click', () => { --page; renderFiles(); });
    $('nextPage').addEventListener('click', () => { ++page; renderFiles(); });
    document.addEventListener('visibilitychange', () => { if (!document.hidden) schedule(0); });
    window.addEventListener('focus', () => schedule(0));
    window.addEventListener('pageshow', event => {
        updateRange();
        if (event.persisted) loadProfiles();
        schedule(0);
    });
    updateRange(); renderFiles();
    async function loadProfiles() {
        const version = ++profileRequest;
        try {
            const list = await request('/api/profiles/get');
            if (version !== profileRequest) return;
            profiles = list;
            const names = Object.keys(profiles).sort((a,b) => a.localeCompare(b));
            const select = $('profile');
            let extractorProfile = '';
            try { extractorProfile = sessionStorage.getItem('itt.extractor.profile.v1'); } catch (_) {}
            const selected = SweepView.preferredProfile(names, select.value, extractorProfile);
            select.replaceChildren(new Option('Choose a saved profile', ''));
            for (const name of names) select.add(new Option(name, name));
            select.value = selected;
            $('profileHelp').hidden = names.length > 0;
            select.dispatchEvent(new Event('change'));
        } catch (_) {
            if (version === profileRequest) show('actionNotice', 'Could not load saved profiles. Check the local extractor and reload this page.');
        }
    }
    loadProfiles();
    poll();
})();
