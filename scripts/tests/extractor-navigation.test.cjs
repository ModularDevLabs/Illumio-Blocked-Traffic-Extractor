'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const frontend = path.resolve(__dirname, '../../frontend');
const html = fs.readFileSync(path.join(frontend, 'index.html'), 'utf8');
const profiles = {
  West: { name: 'West', org_id: '1', pce_url: 'https://west.example.test', src_labels: 'app: west', save_path: '/west' },
  East: { name: 'East', org_id: '2', pce_url: 'https://east.example.test', src_labels: 'app: east', save_path: '/east' },
};

// Each invocation represents a newly loaded Extractor document. Only the tab's
// storage and the mock local profile service survive a trip to another page.
function newPage(stored, saved = profiles) {
  const elements = new Map();
  const events = new Map();
  const node = () => ({
    value: '', checked: false, dataset: {}, style: {}, children: [], events: new Map(),
    appendChild(child) { this.children.push(child); },
    replaceChildren(...children) { this.children = children; },
    addEventListener(name, fn) { this.events.set(name, fn); },
    classList: { add() {}, remove() {}, toggle() {} },
  });
  const el = id => {
    if (!elements.has(id)) elements.set(id, Object.assign(node(), { id }));
    return elements.get(id);
  };
  const sessionStorage = {
    getItem: key => stored.get(key) ?? null,
    setItem: (key, value) => stored.set(key, String(value)),
    removeItem: key => stored.delete(key),
  };
  const discoveries = [];
  const context = vm.createContext({
    sessionStorage, URL, console,
    addEventListener: (name, fn) => events.set(name, fn),
    document: { getElementById: el, createElement: node, querySelectorAll: () => [], addEventListener() {} },
    fetch: async url => {
      assert.equal(url, '/api/profiles/get', 'navigation must not query the PCE');
      return { ok: true, json: async () => structuredClone(await saved) };
    },
  });
  context.window = context;
  assert.match(html, /src="\/assets\/extractor-session\.js"/);
  vm.runInContext(fs.readFileSync(path.join(frontend, 'extractor-session.js'), 'utf8'), context);
  for (const [, code] of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) vm.runInContext(code, context);
  context.restoreDiscoveryForProfile = () => discoveries.push(el('profileSelect').value);
  context.loadSavedTheme = context.restoreLatestExtractionStatus = () => {};
  const initialize = context.initializeExtractorSession;
  let initialized;
  context.initializeExtractorSession = () => initialized = initialize();
  return {
    el, discoveries,
    open: () => { context.onload(); return initialized; },
    choose: name => { el('profileSelect').value = name; return el('profileSelect').events.get('change')(); },
    leave: () => events.get('pagehide')(),
  };
}

test('returning to Extractor restores this tab’s profile and edited filters, not just saved defaults', async () => {
  const stored = new Map();
  const first = newPage(stored);
  await first.open();
  await first.choose('West');
  assert.equal(first.el('src_labels').value, 'app: west');
  first.el('src_labels').value = 'app: billing';
  first.el('exclude_services').value = 'TCP:9300';
  first.el('traffic_scope').value = 'all';
  first.el('keep_capped_rows').checked = true;
  first.el('analysis_primary_label').value = 'bu';
  first.el('start_date').value = '2026-09-01';
  first.el('file_name').value = 'report.csv';
  first.leave();

  const back = newPage(stored, { ...profiles, West: { ...profiles.West, save_path: '/new-path' } });
  await back.open();
  assert.equal(back.el('profileSelect').value, 'West');
  assert.equal(back.el('src_labels').value, 'app: billing');
  assert.equal(back.el('exclude_services').value, 'TCP:9300');
  assert.equal(back.el('traffic_scope').value, 'all');
  assert.equal(back.el('keep_capped_rows').checked, true);
  assert.equal(back.el('analysis_primary_label').value, 'bu');
  assert.equal(back.el('start_date').value, '2026-09-01');
  assert.equal(back.el('file_name').value, 'report.csv');
  assert.equal(back.el('save_path').value, '/new-path', 'unchanged defaults come from the current saved profile');
  assert.equal(back.discoveries.at(-1), 'West');

  await back.choose('East');
  assert.equal(back.el('src_labels').value, 'app: east');
  assert.equal(back.el('exclude_services').value, '');
  assert.equal(back.el('file_name').value, '');
  back.leave();
  const switched = newPage(stored);
  await switched.open();
  assert.equal(switched.el('profileSelect').value, 'East');
  assert.equal(switched.el('src_labels').value, 'app: east');
});

test('a quick navigation while profiles are loading does not discard the previous draft', async () => {
  const stored = new Map();
  const original = newPage(stored);
  await original.open();
  await original.choose('East');
  original.el('services').value = 'TCP:443';
  original.leave();
  const snapshot = new Map(stored);

  let finish;
  const pending = newPage(stored, new Promise(resolve => { finish = resolve; }));
  const loading = pending.open();
  pending.leave();
  assert.deepEqual(stored, snapshot);
  finish(profiles);
  await loading;
  assert.equal(pending.el('services').value, 'TCP:443');
});

test('missing or repointed profiles cannot revive an old profile’s draft', async () => {
  const stored = new Map();
  const first = newPage(stored);
  await first.open();
  await first.choose('West');
  first.el('exclude_dst').value = 'not-for-another-pce';
  first.leave();

  const missing = newPage(new Map(stored), { East: profiles.East });
  await missing.open();
  assert.notEqual(missing.el('profileSelect').value, 'West');
  assert.equal(missing.el('exclude_dst').value, '');
  assert.ok(!missing.discoveries.includes('West'));

  const repointed = newPage(stored, { ...profiles, West: { ...profiles.West, pce_url: 'https://replacement.example.test' } });
  await repointed.open();
  assert.notEqual(repointed.el('pce_url').value, profiles.West.pce_url);
  assert.equal(repointed.el('exclude_dst').value, '');
});

test('unsaved API credentials are neither written to tab storage nor restored', async () => {
  const stored = new Map();
  const first = newPage(stored);
  await first.open();
  first.el('pce_url').value = 'https://manual.example.test';
  first.el('api_key').value = 'dummy-key-12345';
  first.el('api_secret').value = 'dummy-secret-67890';
  first.el('exclude_services').value = 'UDP:53';
  first.leave();
  assert.doesNotMatch(JSON.stringify([...stored]), /dummy-key|dummy-secret|api_secret|api_key/);

  const back = newPage(stored);
  await back.open();
  assert.equal(back.el('api_key').value, '');
  assert.equal(back.el('api_secret').value, '');
  assert.equal(back.el('exclude_services').value, 'UDP:53');
});
