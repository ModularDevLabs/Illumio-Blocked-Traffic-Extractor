const SweepView = (() => {
    const day = 86400000;
    const dateOnly = time => new Date(time).toISOString().slice(0, 10);
    function yesterday(now = Date.now()) { return dateOnly(now - day); }
    function range(endDate, now = Date.now()) {
        const end = endDate || yesterday(now);
        const time = Date.parse(end + 'T00:00:00Z');
        if (!/^\d{4}-\d{2}-\d{2}$/.test(end) || !Number.isFinite(time) || dateOnly(time) !== end || end < '0002-01-01' || end > yesterday(now)) return null;
        return [dateOnly(time - 29 * day), end];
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
    const concurrency = n => [1, 2, 3].includes(Number(n)) ? Number(n) : null;
    return {yesterday, range, direction, artifactURL, mergeArtifacts, outputPage, preferredProfile, concurrency};
})();

(() => {
    if (typeof document === 'undefined') return;
    const $ = id => document.getElementById(id);
    let profiles = {}, state = null, artifacts = [], page = 0, pending = false;
    let timer, polling = false, epoch = 0, reachable = false;
    const statusNames = {idle:'No sweep running', discovering:'Discovering application labels', running:'Sweep in progress', cancelling:'Stopping sweep…', complete:'Sweep complete', partial:'Sweep finished with incomplete coverage', failed:'Sweep failed', cancelled:'Sweep stopped'};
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
    function updateControls() {
        const active = !!state?.running || ['discovering','running','cancelling'].includes(state?.status);
        $('startBtn').disabled = pending || !reachable || active || !$('profile').value ||
            !$('savePath').value.trim() || !SweepView.range($('endDate').value) || !SweepView.concurrency($('concurrency').value);
        $('runFields').disabled = active || pending;
        $('detail').disabled = active || pending;
        $('cancelBtn').hidden = !active;
        $('cancelBtn').disabled = pending || !reachable || state?.status === 'cancelling';
    }
    function updateRange() {
        const range = SweepView.range($('endDate').value);
        $('dateRange').textContent = range ? 'Query range: ' + range.join(' through ') + ' (30 complete UTC dates, inclusive).' : 'Choose yesterday (UTC) or an earlier date.';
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
            description.textContent = [item.app, item.kind === 'app_report' ? 'App report to share' : SweepView.direction(item.direction), item.coverage].filter(Boolean).join(' · ');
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
    function renderActiveQueries(reply, limit) {
        const queries = !reply.running ? [] : Array.isArray(reply.active_queries) ? reply.active_queries :
            reply.current_app ? [{app:reply.current_app, direction:reply.current_direction}] : [];
        const list = $('activeQueries');
        list.replaceChildren();
        for (const query of queries) {
            const item = document.createElement('li');
            item.textContent = [query.app, SweepView.direction(query.direction)].filter(Boolean).join(' · ');
            list.appendChild(item);
        }
        $('activeQueryStatus').hidden = !reply.running;
        $('activeQueryCount').textContent = reply.running ? 'Active directions: ' + queries.length + (limit ? ' of ' + limit + ' slots' : '') : '';
    }
    function accept(reply, cursor) {
        const previousRun = state?.run_id;
        if (previousRun !== reply.run_id) { page = 0; $('search').value = ''; }
        const oldFiles = artifacts;
        artifacts = SweepView.mergeArtifacts(artifacts, reply, cursor);
        state = reply;
        reachable = true;
        show('connectionNotice', '');
        const hasRun = !!reply.run_id || (reply.status && reply.status !== 'idle');
        $('statusLabel').textContent = statusNames[reply.status] || 'No sweep running';
        $('runProgress').hidden = !hasRun;
        const limit = SweepView.concurrency(reply.concurrency);
        if (reply.running && limit) $('concurrency').value = String(limit);
        if (reply.running && typeof reply.include_detail === 'boolean') $('detail').checked = reply.include_detail;
        $('activity').textContent = hasRun ? [reply.profile_name, reply.start_date && reply.end_date ? reply.start_date + ' through ' + reply.end_date + ' UTC' : '',
            reply.order === 'per_app' ? 'Both directions per application' : reply.order === 'sources_first' ? 'All sources before destinations' : '',
            limit ? 'Concurrency limit: ' + limit : ''].filter(Boolean).join(' · ') : '';
        const total = reply.apps_total || 0, done = reply.apps_done || 0;
        $('progressText').textContent = [(reply.directions_done || 0).toLocaleString() + ' of ' + (total * 2).toLocaleString() + ' directions processed',
            done.toLocaleString() + ' of ' + total.toLocaleString() + ' applications processed in both directions'].join(' · ');
        renderActiveQueries(reply, limit);
        const progress = $('appProgress');
        progress.max = Math.max(1, total * 2);
        if (!total && reply.running) progress.removeAttribute('value'); else progress.value = reply.directions_done || 0;
        $('windowCounts').textContent = 'Query windows: ' + (reply.complete_windows || 0).toLocaleString() + ' complete · ' +
            (reply.capped_windows || 0).toLocaleString() + ' capped · ' + (reply.missing_windows || 0).toLocaleString() + ' missing';
        $('runMessage').textContent = reply.message || '';
        $('partialNotice').hidden = !(reply.capped_windows || reply.missing_windows || ['partial','failed','cancelled'].includes(reply.status));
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
                $('activeQueryStatus').hidden = true;
                show('connectionNotice', 'Cannot reach the local extractor. The sweep may still be running. Reconnecting…');
            }
        } finally {
            polling = false;
            if (!pending) schedule(version !== epoch ? 0 : document.hidden ? 15000 : reachable && state?.running ? 2000 : 5000);
        }
    }
    async function action(path, body) {
        if (pending) return;
        ++epoch; pending = true; clearTimeout(timer); updateControls(); show('actionNotice', '');
        try {
            const result = await request('/api/app-sweep/' + path, body);
            accept(result, null);
        } catch (err) {
            if (err.name === 'AbortError' || err instanceof TypeError) {
                reachable = false;
                $('activeQueryStatus').hidden = true;
                show('actionNotice', 'The request could not be confirmed. Checking the current run before you try again…');
            } else show('actionNotice', err.message);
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
    applyTheme(document.body.dataset.theme);
    $('endDate').max = SweepView.yesterday();
    $('endDate').value = $('endDate').max;
    $('endDate').addEventListener('input', updateRange);
    $('savePath').addEventListener('input', updateControls);
    $('concurrency').addEventListener('change', updateControls);
    $('profile').addEventListener('change', () => {
        const path = profiles[$('profile').value]?.save_path || '';
        if (!$('savePath').value || $('savePath').value === $('savePath').dataset.suggested) $('savePath').value = path;
        $('savePath').dataset.suggested = path;
        updateControls();
    });
    $('runForm').addEventListener('submit', event => {
        event.preventDefault();
        if ($('startBtn').disabled) return;
        action('start', {profile_name:$('profile').value, end_date:$('endDate').value, save_path:$('savePath').value.trim(), order:$('order').value, concurrency:SweepView.concurrency($('concurrency').value), include_detail:$('detail').checked});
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
        if (event.persisted) loadProfiles();
        schedule(0);
    });
    updateRange(); renderFiles();
    async function loadProfiles() {
        try {
            profiles = await request('/api/profiles/get');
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
            show('actionNotice', 'Could not load saved profiles. Check the local extractor and reload this page.');
        }
    }
    loadProfiles();
    poll();
})();
