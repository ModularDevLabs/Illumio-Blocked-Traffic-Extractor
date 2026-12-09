const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function page() {
    const html = readFileSync(path.join(__dirname, '../../frontend/index.html'), 'utf8');
    const elements = new Map();
    const element = (id) => {
        if (!elements.has(id)) elements.set(id, {value: '', listeners: [], addEventListener(event) { this.listeners.push(event); }});
        return elements.get(id);
    };
    const requests = [];
    const ui = vm.createContext({
        window: {}, document: {getElementById: element, querySelectorAll: () => [], addEventListener() {}},
        fetch: (url, init) => new Promise(resolve => requests.push({url, body: JSON.parse(init.body), resolve})),
    });
    const script = html.slice(html.lastIndexOf('<script>') + '<script>'.length, html.lastIndexOf('</script>'));
    vm.runInContext(script, ui);
    vm.runInContext('populateAnalysisLabelTypes = updateDiscoveryProgress = log = () => {};', ui);
    const run = (code) => vm.runInContext(code, ui);
    return {element, requests, run};
}

test('returning to Extractor reads only local objects; a late response cannot install another profile’s suggestions', async () => {
    const {element, requests, run} = page();
    const selected = element('profileSelect');
    selected.value = 'first';
    const a = run('restoreDiscoveryForProfile()');
    selected.value = 'second';
    const b = run('restoreDiscoveryForProfile()');
    assert.deepEqual(requests.map(x => [x.url, x.body]), [
        ['/api/discovery/cached', {profile_name: 'first'}], ['/api/discovery/cached', {profile_name: 'second'}]
    ]);
    const hit = (name) => ({ok: true, status: 200, json: async () => ({success: true, labels: [name], services: ['SSH'], labelTypes: ['bu']})});
    requests[1].resolve(hit('Second App'));
    await b;
    requests[0].resolve(hit('First App'));
    await a;
    assert.deepEqual(Array.from(run("autocompleteOptions.get(document.getElementById('src_labels'))")), ['Second App']);
    assert.deepEqual(Array.from(run("autocompleteOptions.get(document.getElementById('services'))")), ['SSH']);
    assert.deepEqual(Array.from(run('pceLabelTypes')), ['bu']);
    assert.deepEqual(element('services').listeners, ['input','keydown']);
    selected.value = 'third';
    const miss = run('restoreDiscoveryForProfile()');
    assert.equal(run('pceLabels.length'), 0);
    requests[2].resolve({ok:true, status:204});
    await miss;
    assert.equal(run('pceServices.length'), 0);
    selected.value = '';
    await run('restoreDiscoveryForProfile()');
    assert.equal(requests.length, 3);
});
