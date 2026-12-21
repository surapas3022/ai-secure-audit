import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import osv from '../src/scanners/osv.js';
import { withAddresses } from '../src/scanners/npm-lock.js';

const at = (name, v) => `https://registry.npmjs.org/${name}/-/${name.split('/').pop()}-${v}.tgz`;

test('only libraries with no download address are copied, with the address filled in', () => {
  const r = withAddresses({ packages: {
    '': { name: 'app', version: '1.0.0' },
    'packages/own': { version: '1.0.0' },
    'node_modules/own': { resolved: 'packages/own', link: true },
    'node_modules/linked': { version: '1.0.0', link: true },
    'node_modules/has': { version: '2.0.0', resolved: at('has', '2.0.0') },
    'node_modules/tarball': { version: '2.0.0', resolved: 'file:tarball.tgz' },
    'node_modules/lodash': { version: '4.17.11' },
    'node_modules/a/node_modules/@s/b': { version: '1.0.0-rc.1', inBundle: true },
    'node_modules/alias': { name: 'real', version: '3.0.0' },
    'node_modules/no-version': {},
  } });
  assert.deepEqual(Object.keys(r.packages), ['', 'node_modules/lodash', 'node_modules/a/node_modules/@s/b', 'node_modules/alias']);
  assert.equal(r.packages['node_modules/lodash'].resolved, at('lodash', '4.17.11'));
  assert.equal(r.packages['node_modules/a/node_modules/@s/b'].resolved, at('@s/b', '1.0.0-rc.1'));
  assert.deepEqual(r.packages['node_modules/alias'], { name: 'real', version: '3.0.0', resolved: at('real', '3.0.0') });
});

test('the old lockfile format (version 1) is read too, nested libraries included', () => {
  const r = withAddresses({ lockfileVersion: 1, dependencies: {
    a: { version: '1.0.0', dependencies: { b: { version: '2.0.0' } } },
    local: { version: 'file:local' }, git: { version: 'git+ssh://x#abc' }, has: { version: '1.0.0', resolved: at('has', '1.0.0') },
  } });
  assert.deepEqual(Object.keys(r.packages), ['', 'node_modules/a', 'node_modules/a/node_modules/b']);
});

test('nothing to fill in: no copy', () => {
  assert.equal(withAddresses({ packages: { 'node_modules/x': { version: '1.0.0', resolved: at('x', '1.0.0') } } }), null);
  assert.equal(withAddresses({}), null);
  assert.equal(withAddresses(null), null);
});

test('a problem found in the copy is reported once, at the real lockfile; the lockfile itself is not changed', () => {
  const root = mkdtempSync(join(tmpdir(), 'asa-npm-'));
  const rawDir = join(root, '.audit', 'out', 'raw');
  mkdirSync(rawDir, { recursive: true });
  mkdirSync(join(root, 'api'));
  const lock = join(root, 'api', 'package-lock.json');
  const text = JSON.stringify({ packages: { 'node_modules/lodash': { version: '4.17.11' } } });
  writeFileSync(lock, text);
  writeFileSync(join(root, 'package-lock.json'), 'not json');
  const ctx = { root, rawDir };
  const passes = osv.passes(ctx, rawDir);
  assert.equal(readFileSync(lock, 'utf8'), text);
  const [copy] = [...ctx.npmCopies.keys()];
  assert.equal(ctx.npmCopies.size, 1);
  // The folder and the copies go in separate runs: together, osv-scanner fails.
  assert.deepEqual(passes.map((p) => [p.args.at(-1), p.args.includes('-L')]), [[root, false], [`package-lock.json:${copy}`, true]]);
  const pkg = { package: { name: 'lodash', version: '4.17.11', ecosystem: 'npm' }, vulnerabilities: [{ id: 'G-1', summary: 's' }], groups: [{ ids: ['G-1'], max_severity: '7.0' }] };
  const json = osv.merge({ results: [{ source: { path: copy }, packages: [pkg] }] }, { results: [{ source: { path: lock }, packages: [pkg] }] });
  assert.deepEqual(osv.parse(json, ctx).map((f) => f.evidence[0].location), ['api/package-lock.json']);
  // A lockfile osv-scanner skipped is still named as not read, although its copy was read.
  assert.deepEqual(osv.filesRead({ results: [json.results[0]] }, ctx), []);
});

test('no lockfile needs a copy: one run, as before', () => {
  const root = mkdtempSync(join(tmpdir(), 'asa-npm-'));
  assert.equal(osv.passes({ root }, root).length, 1);
  assert.deepEqual(osv.merge({ results: [1] }, null).results, [1]);
});
