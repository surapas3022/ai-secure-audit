import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import kics, { LOW_NOISE, skippedFolders } from '../src/scanners/kics.js';
import { coverageGaps } from '../src/coverage.js';
import { lockedTools } from '../src/tools.js';

const ctx = { root: '/tmp/asa-fixture' };

test('kics: never asks a server for descriptions, reads Compose only, keeps git-ignored files, writes the parsed list', () => {
  const [pass] = kics.passes(ctx, '/tmp/asa-fixture/.audit/raw', { assets: '/cache/kics/assets-pack' });
  const a = pass.args;
  assert.ok(a.includes('--disable-full-descriptions'), 'nothing about the project may leave the machine');
  assert.equal(a[a.indexOf('--type') + 1], 'DockerCompose');
  assert.ok(a.includes('--exclude-gitignore'));
  assert.ok(a[a.indexOf('-q') + 1].endsWith(join('assets', 'queries')));
  assert.ok(a[a.indexOf('--libraries-path') + 1].endsWith(join('assets', 'libraries')));
  assert.ok(a[a.indexOf('-d') + 1].endsWith(join('kics', 'payload.json')));
  assert.equal(pass.rawFile, join('/tmp/asa-fixture/.audit/raw', 'kics', 'results.json'));
  assert.deepEqual(kics.okExit, [0, 20, 30, 40, 50, 60]);
  assert.deepEqual(kics.env(ctx), { PWD: '/tmp/asa-fixture' }, 'KICS names files from $PWD');
});

test('kics: every folder to leave out is named, at any depth, without going inside it', () => {
  const root = mkdtempSync(join(tmpdir(), 'asa-kics-'));
  try {
    for (const d of ['node_modules/a/node_modules', 'web/node_modules', 'web/src', '.git/x', 'dist', 'api/vendor/y']) mkdirSync(join(root, d), { recursive: true });
    assert.deepEqual(skippedFolders(root), ['.git', 'api/vendor', 'dist', 'node_modules', 'web/node_modules']);
    const [pass] = kics.passes({ root }, join(root, '.audit'), { assets: '/a' });
    const excluded = pass.args.filter((x, i) => pass.args[i - 1] === '-e');
    assert.deepEqual(excluded, ['.git', 'api/vendor', 'dist', 'node_modules', 'web/node_modules'].map((f) => join(root, f)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('kics: findings with paths from the root, the three always-true checks as low, info as low, one per check and line', () => {
  const q = (id, name, severity, files) => ({ query_id: id, query_name: name, severity, cwe: '250', query_url: 'https://docs.kics.io/x', description: 'D', files });
  const f = (file_name, line, actual = 'a', expected = 'e') => ({ file_name, line, actual_value: actual, expected_value: expected });
  const json = { queries: [
    q('ae5b6871-7f45-42e0-bb4c-ab300c4d2026', 'Privileged Containers Enabled', 'HIGH', [f('compose.yaml', 4, "'privileged' is true", "'privileged' should be false")]),
    q('698ed579-b239-4f8f-a388-baa4bcb13ef8', 'Healthcheck Not Set', 'MEDIUM', [f('compose.yaml', 2), f('compose.yaml', 2), f('deploy/docker-compose.yml', 3)]),
    q('610e266e-6c12-4bca-9925-1ed0cd29742b', 'Security Opt Not Set', 'MEDIUM', [f('compose.yaml', 2)]),
    q('ce76b7d0-9e77-464d-b86f-c5c48e03e22d', 'Container Capabilities Unrestricted', 'MEDIUM', [f('compose.yaml', 2)]),
    q('451d79dc-0588-476a-ad03-3c7f0320abb3', 'Container Traffic Not Bound To Host Interface', 'MEDIUM', [f('compose.yaml', 10)]),
    q('bc2908f3-f73c-40a9-8793-c1b7d5544f79', 'Shared Volumes Between Containers', 'INFO', [f('compose.yaml', 18)]),
  ] };
  const got = kics.parse(json, ctx).map((x) => `${x.severity.normalized}/${x.severity.tool} ${x.title} @${x.evidence[0].location}`);
  assert.deepEqual(got, [
    'high/HIGH Privileged Containers Enabled @compose.yaml:4',
    'low/MEDIUM Healthcheck Not Set @compose.yaml:2',
    'low/MEDIUM Healthcheck Not Set @deploy/docker-compose.yml:3',
    'low/MEDIUM Security Opt Not Set @compose.yaml:2',
    'low/MEDIUM Container Capabilities Unrestricted @compose.yaml:2',
    'medium/MEDIUM Container Traffic Not Bound To Host Interface @compose.yaml:10',
    'low/INFO Shared Volumes Between Containers @compose.yaml:18',
  ]);
  const first = kics.parse(json, ctx)[0];
  assert.equal(first.evidence[0].detail, "'privileged' is true");
  assert.equal(first.fix, "'privileged' should be false");
  assert.equal(first.references.cwe, 'CWE-250');
  assert.deepEqual(Object.keys(LOW_NOISE).length, 3);
  assert.deepEqual(kics.parse(null, ctx), []);
});

test('kics: the Compose files it read come from the payload, as paths from the root', () => {
  const root = mkdtempSync(join(tmpdir(), 'asa-kics-'));
  try {
    mkdirSync(join(root, 'raw', 'kics'), { recursive: true });
    writeFileSync(join(root, 'raw', 'kics', 'payload.json'), JSON.stringify({ document: [
      { file: join(root, 'sub', 'docker-compose.yml') }, { file: join(root, 'compose.yaml') }, { file: join(root, 'compose.yaml') }] }));
    assert.deepEqual(kics.composeRead({ root }, join(root, 'raw')), ['compose.yaml', 'sub/docker-compose.yml']);
    assert.deepEqual(kics.composeRead({ root }, join(root, 'nothing')), []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('coverage: with KICS run, only Compose files it did not read are named; without it, all of them', () => {
  const base = { languages: [], lockfiles: [], compose: ['compose.yaml', 'deploy/docker-compose.prod.yml'] };
  assert.deepEqual(coverageGaps({ ...base, compose_read: ['compose.yaml', 'deploy/docker-compose.prod.yml', 'other.yml'] }), []);
  const one = coverageGaps({ ...base, compose_read: ['compose.yaml'] });
  assert.equal(one.length, 1);
  assert.match(one[0], /^Docker Compose: deploy\/docker-compose\.prod\.yml was not read by KICS/);
  const none = coverageGaps(base);
  assert.match(none[0], /^Docker Compose: compose\.yaml, deploy\/docker-compose\.prod\.yml were not checked: the Compose checker \(KICS\) did not run/);
});

test('kics: pinned binary for every platform the kit supports, and a pinned query pack', () => {
  const t = lockedTools().kics;
  assert.equal(t.version, '2.1.20');
  assert.deepEqual(Object.keys(t.platforms).sort(), Object.keys(lockedTools().trivy.platforms).sort());
  for (const p of Object.values(t.platforms)) assert.match(p.sha256, /^[0-9a-f]{64}$/);
  assert.match(t.assets.sha256, /^[0-9a-f]{64}$/);
});

// The case is a POSIX one (macOS /tmp is a symlink to /private/tmp); a relative path cannot cross Windows drives,
// so it is not built there. The end-to-end scan checks the paths on Windows.
test('kics: paths are from the root even when the root is reached through a symlink (macOS /tmp is /private/tmp)',
  { skip: process.platform === 'win32' && 'POSIX symlink case; the end-to-end scan covers Windows paths' }, async () => {
  const { realpathSync, symlinkSync, unlinkSync } = await import('node:fs');
  const real = realpathSync(mkdtempSync(join(tmpdir(), 'asa-kics-real-')));
  const link = `${real}-link`;
  symlinkSync(real, link, 'dir');
  try {
    // KICS names files relative to its working folder, worked out from the real path.
    const upToRoot = link.split(/[\\/]/).filter(Boolean).map(() => '..').join('/');
    const fileName = `${upToRoot}/${real.replace(/^[\\/]/, '').replace(/\\/g, '/')}/compose.yaml`;
    const json = { queries: [{ query_id: 'ae5b6871-7f45-42e0-bb4c-ab300c4d2026', query_name: 'Privileged Containers Enabled', severity: 'HIGH',
      files: [{ file_name: fileName, line: 4 }, { file_name: 'sub/compose.yaml', line: 2 }] }] };
    assert.deepEqual(kics.parse(json, { root: link }).map((x) => x.evidence[0].location), ['compose.yaml:4', 'sub/compose.yaml:2']);
  } finally {
    unlinkSync(link); // rmSync refuses a link to a folder on Node 23.9
    rmSync(real, { recursive: true, force: true });
  }
});
