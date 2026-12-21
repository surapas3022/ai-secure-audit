import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { AUDIT_IGNORE } from '../src/scan.js';
import { FILES, FOLDERS, RECORD, init, initSummary } from '../src/init.js';

const SKILLS = fileURLToPath(new URL('../skills', import.meta.url));
const put = (file, text) => { mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, text); };
function temp(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'asa init ทดสอบ '));
  const root = join(dir, 'app');
  mkdirSync(root);
  try { return fn(root, dir); } finally { rmSync(dir, { recursive: true, force: true }); }
}
const tree = (dir) => readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => join(e.parentPath ?? e.path, e.name)).sort();
const snapshot = (dir) => tree(dir).map((f) => [f, readFileSync(f, 'utf8')]);
const states = (r) => r.folders.map((f) => f.state);
const skill = (root, i = 0) => join(root, FOLDERS[i][0], 'quick-audit', 'SKILL.md');

test('both folders get the same files, only one skill is offered, and nothing else changes', () => temp((root) => {
  put(join(root, 'CLAUDE.md'), 'mine');
  put(join(root, '.claude', 'skills', 'other', 'SKILL.md'), 'mine too');
  assert.deepEqual(states(init(root, { version: '1' })), ['installed', 'installed']);
  for (const [folder] of FOLDERS) {
    for (const f of FILES) assert.equal(readFileSync(join(root, folder, f), 'utf8'), readFileSync(join(SKILLS, f), 'utf8'));
    assert.deepEqual(readdirSync(join(root, folder)).filter((d) => existsSync(join(root, folder, d, 'SKILL.md')) && d !== 'other'), ['quick-audit']);
  }
  assert.equal(tree(root).length, 2 + 2 * (FILES.length + 1));
  assert.equal(readFileSync(join(root, 'CLAUDE.md'), 'utf8'), 'mine');
}));

test('every file the skill imports or links to is installed', () => temp((root) => {
  init(root, { version: '1' });
  const base = join(root, FOLDERS[0][0]);
  for (const f of FILES) {
    const text = readFileSync(join(base, f), 'utf8');
    const uses = f.endsWith('.md') ? /\]\((?!https?:)([^)#]+)\)/g : /from '(\.[^']+)'/g;
    for (const [, use] of text.matchAll(uses)) assert.ok(existsSync(resolve(base, dirname(f), use)), `${f} needs ${use}`);
  }
}));

test('the installed scripts run from both folders and do not list themselves', () => temp((root) => {
  init(root, { version: '1' });
  put(join(root, 'server.js'), "const express = require('express');\nconst app = express();\napp.get('/x', h);\n");
  for (const [folder] of FOLDERS) {
    const run = (s) => spawnSync(process.execPath, [join(folder, 'quick-audit', 'scripts', s), '.'], { cwd: root, encoding: 'utf8' });
    const p = run('prepare.mjs');
    assert.equal(p.status, 0, p.stderr);
    assert.match(p.stdout, /ways in: 1 .* files to read: 1 /);
    assert.match(run('finish.mjs').stdout, /^NOT DONE/);
    assert.equal(readFileSync(join(root, '.audit', '.gitignore'), 'utf8'), AUDIT_IGNORE, 'the skill and the CLI must write the same file');
  }
}));

test('the installed scripts cover Next.js with Supabase, and name a table that is in no .sql file', () => temp((root) => {
  init(root, { version: '1' });
  put(join(root, 'app', 'api', 'notes', 'route.ts'), "import { NextResponse } from 'next/server';\nimport { createClient } from '@supabase/supabase-js';\nexport async function GET() {\n  return NextResponse.json(await createClient(a, b).from('notes').select());\n}\n");
  const p = spawnSync(process.execPath, [join(FOLDERS[0][0], 'quick-audit', 'scripts', 'prepare.mjs'), '.'], { cwd: root, encoding: 'utf8' });
  assert.equal(p.status, 0, p.stderr);
  const list = readFileSync(join(root, '.audit', 'quick', 'read.md'), 'utf8');
  assert.match(list, /GET \/api\/notes @ app\/api\/notes\/route\.ts:3/);
  assert.match(list, /table: notes .*NOT IN ANY \.sql FILE/);
}));

test('a second run changes nothing, also after git rewrote the line endings', () => temp((root) => {
  init(root, { version: '1' });
  const before = snapshot(root);
  assert.deepEqual(states(init(root, { version: '1' })), ['unchanged', 'unchanged']);
  assert.deepEqual(snapshot(root), before);
  writeFileSync(skill(root), readFileSync(skill(root), 'utf8').replace(/\r?\n/g, '\r\n'));
  assert.deepEqual(states(init(root, { version: '1' })), ['unchanged', 'unchanged']);
}));

test('a new version replaces its own old files, and removes one it no longer has', () => temp((root, dir) => {
  const old = join(dir, 'old');
  for (const f of FILES) put(join(old, f), f === FILES[0] ? 'an older text' : readFileSync(join(SKILLS, f), 'utf8'));
  init(root, { version: '1', source: old });
  const base = join(root, FOLDERS[0][0]);
  const record = JSON.parse(readFileSync(join(base, RECORD), 'utf8'));
  put(join(base, 'quick-audit', 'gone.md'), readFileSync(join(base, FILES[1]), 'utf8'));
  put(join(base, RECORD), JSON.stringify({ ...record, files: { ...record.files, 'quick-audit/gone.md': record.files[FILES[1]] } }));
  assert.deepEqual(states(init(root, { version: '2' })), ['updated', 'updated']);
  assert.equal(readFileSync(skill(root), 'utf8'), readFileSync(join(SKILLS, FILES[0]), 'utf8'));
  assert.ok(!existsSync(join(base, 'quick-audit', 'gone.md')));
  assert.equal(JSON.parse(readFileSync(join(base, RECORD), 'utf8')).version, '2');
}));

test('a file the user changed or wrote stops everything, and is named', () => temp((root) => {
  put(skill(root, 1), 'my own quick-audit');
  const before = snapshot(root);
  const r = init(root, { version: '1' });
  assert.deepEqual(r.problems, [{ file: '.agents/skills/quick-audit/SKILL.md', why: 'changed' }]);
  assert.deepEqual(snapshot(root), before, 'the other folder must stay empty too');
  for (const lang of ['en', 'th']) assert.match(initSummary(r, lang), /\.agents\/skills\/quick-audit\/SKILL\.md/);
}));

test('a record made to point elsewhere cannot delete a file of the app', () => temp((root) => {
  init(root, { version: '1' });
  const file = join(root, FOLDERS[0][0], RECORD);
  const record = JSON.parse(readFileSync(file, 'utf8'));
  put(join(root, 'app.js'), readFileSync(skill(root), 'utf8'));
  put(join(root, FOLDERS[0][0], 'other', 'x.md'), readFileSync(skill(root), 'utf8'));
  for (const f of ['../../app.js', 'quick-audit/../../../app.js', 'quick-audit\\..\\..\\..\\app.js', 'other/x.md', join(root, 'app.js')]) record.files[f] = record.files[FILES[0]];
  writeFileSync(file, JSON.stringify(record));
  init(root, { version: '2' });
  assert.ok(existsSync(join(root, 'app.js')) && existsSync(join(root, FOLDERS[0][0], 'other', 'x.md')));
}));

test('a link that leads out of the project is not written through; one inside is fine', () => temp((root, dir) => {
  const shared = join(dir, 'app-shared'); // starts with the project's own name on purpose
  mkdirSync(shared);
  mkdirSync(join(root, '.claude'));
  symlinkSync(shared, join(root, '.claude', 'skills'), 'junction');
  const r = init(root, { version: '1' });
  assert.ok(r.problems.length && r.problems.every((p) => p.why === 'link' && p.file.startsWith('.claude/')));
  assert.deepEqual(readdirSync(shared), []);
  assert.ok(!existsSync(join(root, '.agents')));

  rmSync(join(root, '.claude', 'skills'), { recursive: true });
  mkdirSync(join(root, '.agents', 'skills'), { recursive: true });
  symlinkSync(join(root, '.agents', 'skills'), join(root, '.claude', 'skills'), 'junction');
  assert.deepEqual(init(root, { version: '1' }).problems, []);
  assert.ok(existsSync(skill(root)));
  assert.deepEqual(init(root, { version: '1' }).problems, []);
}));

test('a folder that does not exist is an error, not a new folder', () => temp((root) => {
  assert.throws(() => init(join(root, 'nope'), { version: '1' }), /folder not found/);
  assert.ok(!existsSync(join(root, 'nope')));
}));
