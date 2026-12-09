// A draft belongs to this tab. Only explicitly listed fields may cross a
// navigation; credentials and the policy-object payload never enter storage.
const extractorProfileKey = 'itt.extractor.profile.v1';
const extractorDraftKey = 'itt.extractor.draft.v1';
const extractorDraftFields = [
    'profile_name', 'src_labels', 'dst_labels', 'exclude_src', 'exclude_dst',
    'services', 'exclude_services', 'traffic_scope', 'keep_capped_rows',
    'save_path', 'file_name', 'days', 'chunk_interval', 'start_date', 'end_date',
    'analysis_primary_label', 'analysis_secondary_label',
];
let extractorBaseline = null;
let extractorSessionReady = false;

function readDraftFields() {
    const fields = {};
    for (const id of extractorDraftFields) {
        const input = document.getElementById(id);
        fields[id] = id === 'keep_capped_rows' ? input.checked : input.value;
    }
    return fields;
}

function extractorProfileIdentity(name) {
    // A profile name can be reused for a different PCE or organization.
    return name ? [profiles[name].pce_url, profiles[name].org_id] : [];
}

function safeDraftOrigin(raw) {
    try {
        const url = new URL(raw);
        if (['https:', 'http:'].includes(url.protocol) && !url.username && !url.password &&
            url.pathname === '/' && !url.search && !url.hash) return url.origin;
    } catch (_) { /* A partial URL isn't a restorable connection. */ }
    return '';
}

function rememberExtractorDraft() {
    if (!extractorSessionReady || !extractorBaseline) return;
    const name = document.getElementById('profileSelect').value;
    if (name && !Object.hasOwn(profiles, name)) return;
    const fields = readDraftFields();
    // Save edits, not a second copy of the saved profile. Updated defaults
    // from a different tab should be visible on return.
    for (const id of extractorDraftFields) {
        if (fields[id] === extractorBaseline[id]) delete fields[id];
    }
    const draft = { name, identity: extractorProfileIdentity(name), fields };
    if (!name) {
        draft.origin = safeDraftOrigin(document.getElementById('pce_url').value);
        const org = document.getElementById('org_id').value;
        if (/^[1-9]\d*$/.test(org)) draft.org = org;
    }
    try {
        if (name) sessionStorage.setItem(extractorProfileKey, name);
        else sessionStorage.removeItem(extractorProfileKey);
        sessionStorage.setItem(extractorDraftKey, JSON.stringify(draft));
    } catch (_) { /* The extractor remains usable without browser storage. */ }
}

async function initializeExtractorSession() {
    // Don't overwrite a known-good draft if the local server is unavailable.
    extractorSessionReady = false;
    try { await fetchProfiles(); }
    catch (err) {
        log('Could not load saved PCE profiles. Reload the page to retry: ' + err.message);
        return;
    }
    let name = '', draft = null;
    try {
        name = sessionStorage.getItem(extractorProfileKey) || '';
        draft = JSON.parse(sessionStorage.getItem(extractorDraftKey));
    } catch (_) { /* Missing, malformed or inaccessible draft; use defaults. */ }
    if (!Object.hasOwn(profiles, name)) name = '';
    document.getElementById('profileSelect').value = name;
    applySelectedProfileFields();
    extractorBaseline = readDraftFields();
    if (draft && draft.name === name && Array.isArray(draft.identity) &&
        JSON.stringify(draft.identity) === JSON.stringify(extractorProfileIdentity(name)) &&
        draft.fields && typeof draft.fields === 'object') {
        const f = draft.fields;
        for (const id of extractorDraftFields) {
            if (!Object.hasOwn(f, id) || id.startsWith('analysis_')) continue;
            const input = document.getElementById(id);
            if (id === 'keep_capped_rows') {
                if (typeof f[id] === 'boolean') input.checked = f[id];
            } else if (typeof f[id] === 'string') input.value = f[id];
        }
        const dimension = id => typeof f[id] === 'string' ? f[id] : extractorBaseline[id];
        populateAnalysisLabelTypes(dimension('analysis_primary_label'), dimension('analysis_secondary_label'));
        if (!name) {
            document.getElementById('pce_url').value = safeDraftOrigin(draft.origin);
            document.getElementById('org_id').value = typeof draft.org === 'string' && /^[1-9]\d*$/.test(draft.org) ? draft.org : '';
        }
    }
    extractorSessionReady = true;
    rememberExtractorDraft();
    await restoreDiscoveryForProfile();
}

function loadSelectedProfile() {
    applySelectedProfileFields();
    extractorBaseline = readDraftFields();
    extractorSessionReady = true;
    rememberExtractorDraft();
    return restoreDiscoveryForProfile();
}
