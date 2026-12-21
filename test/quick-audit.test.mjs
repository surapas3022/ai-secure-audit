import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { prepare, readList } from '../skills/quick-audit/scripts/prepare.mjs';

const cli = fileURLToPath(new URL('../skills/quick-audit/scripts/prepare.mjs', import.meta.url));
const finish = fileURLToPath(new URL('../skills/quick-audit/scripts/finish.mjs', import.meta.url));
const profile = readFileSync(new URL('../skills/quick-audit/profiles/express.md', import.meta.url), 'utf8');
function project(files, fn) {
  const root = mkdtempSync(join(tmpdir(), 'asa-quick-'));
  try {
    for (const [f, text] of Object.entries(files)) { mkdirSync(dirname(join(root, f)), { recursive: true }); writeFileSync(join(root, f), text); }
    return fn(root);
  } finally { rmSync(root, { recursive: true, force: true }); }
}
const router = "const express = require('express');\r\nconst router = express.Router();\r\nrouter.get('/', (req, res) => res.json(all()));\r\nmodule.exports = router;\r\n";

test('an Express app gets the express profile, and equal paths in two routers stay two routes', () => {
  project({ 'routes/a.js': router, 'routes/b.js': router }, (root) => {
    const r = prepare(root);
    assert.deepEqual(r.plan.profiles, [{ id: 'express', because: 'routes/a.js' }]);
    assert.deepEqual(r.items.filter((i) => !i.startsWith('topic: ')), ['GET / @ routes/a.js:3', 'GET / @ routes/b.js:3']);
  });
});

test('ES module and TypeScript imports count', () => {
  project({ 'src/app.ts': "import express, { Request } from 'express';\nconst app = express();\napp.post('/x', h);\n" }, (root) => {
    assert.equal(prepare(root).plan.profiles[0].id, 'express');
  });
});

test('express only in package.json, or only in a test, is not an Express app', () => {
  project({ 'package.json': '{"dependencies":{"express":"4"}}', 'server.js': "require('node:http');\n", 'test/a.test.js': "require('express');\n" }, (root) => {
    assert.deepEqual(prepare(root).plan.profiles, []);
    const r = spawnSync(process.execPath, [cli, root], { encoding: 'utf8' });
    assert.equal(r.status, 1);
    assert.match(r.stdout, /NO PROFILE/);
  });
});

test('the profile explains every topic on the list', () => {
  project({ 'a.js': router }, (root) => {
    const topics = prepare(root).items.filter((i) => i.startsWith('topic: ')).map((i) => i.slice(7));
    assert.equal(topics.length, 10);
    for (const t of topics) assert.ok(profile.includes(`| ${t} |`), t);
  });
});

const finding = { id: 'AUD-501', title: 'Anyone can delete', status: 'Open', verification: 'unverified', source: { kind: 'manual-review' }, severity: { contextual: 'High' }, evidence: [{ location: 'routes/a.js:3' }], impact: 'lost data', fix: 'check the owner' };
// Runs prepare, ticks the list with `note(item)`, saves the findings and runs finish.
function audit(root, note, findings, ...args) {
  assert.equal(spawnSync(process.execPath, [cli, root]).status, 0);
  const list = join(root, '.audit', 'quick', 'read.md');
  writeFileSync(list, readFileSync(list, 'utf8').replace(/^- \[ \] (.+) ::$/gm, (line, item) => { const n = note(item); return n === null ? line : `- [x] ${item} :: ${n}`; }));
  if (findings !== undefined) writeFileSync(join(root, '.audit', 'ai-findings.json'), typeof findings === 'string' ? findings : JSON.stringify(findings));
  return spawnSync(process.execPath, [finish, root, ...args], { encoding: 'utf8' });
}
const reportOf = (root) => readFileSync(join(root, '.audit', 'out', 'report-quick.md'), 'utf8');

test('finish: no report until every line is ticked and the findings are written', () => {
  project({ 'routes/a.js': router, 'routes/b.js': router }, (root) => {
    const none = audit(root, () => null, undefined);
    assert.equal(none.status, 1);
    assert.match(none.stdout, /NOT DONE: 13 left/);
    assert.match(none.stdout, /ai-findings\.json cannot be read/);
    const half = audit(root, (i) => (i.includes('routes/b.js') ? null : 'signed-in only'), []);
    assert.equal(half.status, 1);
    assert.match(half.stdout, /NOT DONE: 1 left[^]*not read: GET \/ @ routes\/b\.js:3/);
    assert.throws(() => reportOf(root));
    const all = audit(root, () => 'signed-in only', []); // prepare runs again here and keeps the ticked lines
    assert.equal(all.status, 0, all.stdout);
    assert.match(all.stdout, /DONE: 12 lines/);
    assert.match(reportOf(root), /scanners did not run/);
    rmSync(join(root, '.audit', 'ai-findings.json'));
    assert.equal(spawnSync(process.execPath, [finish, root]).status, 1);
    assert.throws(() => reportOf(root), 'an older report must not stay behind');
  });
});

test('finish: a place that does not exist, an unknown id and an empty note are named', () => {
  project({ 'routes/a.js': router }, (root) => {
    const bad = [{ ...finding, evidence: [{ location: 'routes/a.js:99' }, { location: 'nope.js:1' }, { location: '../x' }] }, { ...finding, id: 'AUD-001' }, { ...finding, id: 'AUD-502', fix: '', severity: { contextual: 'Severe' } }];
    const r = audit(root, (i) => (i.startsWith('topic: CORS') ? 'ok' : i.startsWith('GET') ? 'AUD-777' : 'nothing found here'), bad);
    assert.equal(r.status, 1);
    for (const t of [/a\.js:99 has only 4 lines/, /nope\.js:1 does not exist/, /\.\.\/x is not a file/, /AUD-001: ids of your own/, /AUD-502: "fix" is empty/, /severity\.contextual must be/, /no note: topic: CORS/, /AUD-777 is not in/]) assert.match(r.stdout, t);
  });
});

test('finish: the report keeps scanner and AI results apart, most serious first, and lists what could not be checked', () => {
  project({ 'routes/a.js': router }, (root) => {
    mkdirSync(join(root, '.audit', 'out'), { recursive: true });
    const lib = (id) => ({ id, title: `lib ${id}`, category: 'dependency', severity: { normalized: 'high' }, evidence: [{ location: 'package-lock.json' }] });
    writeFileSync(join(root, '.audit', 'out', 'findings.json'), JSON.stringify({ findings: [lib('AUD-001'), lib('AUD-002'), { id: 'AUD-003', title: 'No limit', category: 'code', severity: { normalized: 'medium' }, evidence: [{ location: 'routes/a.js:3' }] }] }));
    const r = audit(root, (i) => (i.includes('versions') ? 'CANNOT CHECK: no Node.js version is written' : 'AUD-502'), [{ ...finding, id: 'AUD-502', title: 'Small one', severity: { contextual: 'Low' } }, finding], '--lang', 'th');
    assert.equal(r.status, 0, r.stdout);
    const text = reportOf(root);
    const at = (t) => { assert.ok(text.includes(t), t); return text.indexOf(t); };
    assert.ok(at('No limit') < at('## 2.') && at('2 รายการ') < at('## 2.') && at('## 2.') < at('Anyone can delete') && at('Anyone can delete') < at('Small one') && at('Small one') < at('## 3.') && at('## 3.') < at('no Node.js version is written'));
  });
});

test('a serious library problem is a line to answer, and one a stranger can use comes first in the report', () => {
  project({ 'routes/a.js': router }, (root) => {
    mkdirSync(join(root, '.audit', 'out'), { recursive: true });
    const lib = (id, title, normalized) => ({ id, title, category: 'dependency', severity: { normalized }, evidence: [{ location: 'package-lock.json' }] });
    writeFileSync(join(root, '.audit', 'out', 'findings.json'), JSON.stringify({ findings: [
      lib('AUD-001', 'bundler 5.0.0: bundler: runs code', 'critical'), lib('AUD-002', 'parser 1.2.0: one request stops the app', 'high'), lib('AUD-003', 'bundler 5.0.0: reads files', 'high'), lib('AUD-004', 'tiny 1.0.0: slow', 'medium'),
      { id: 'AUD-005', title: 'No limit', category: 'code', severity: { normalized: 'high' }, evidence: [{ location: 'routes/a.js:3' }] }] }));
    const note = (parser) => (i) => (i.startsWith('library: parser') ? parser : i.startsWith('library: ') ? 'only used to build' : 'signed-in only');
    const skipped = audit(root, note(null), [finding]);
    assert.match(skipped.stdout, /NOT DONE: 1 left[^]*not read: library: parser 1\.2\.0 \(high, AUD-002\)/);
    assert.match(audit(root, note('AUD-002'), [finding]).stdout, /no note: library: parser/, "the scanner's own id is not an answer");
    const list = join(root, '.audit', 'quick', 'read.md');
    assert.ok(readFileSync(list, 'utf8').includes('library: bundler 5.0.0 (critical, AUD-001 AUD-003) ::') && !readFileSync(list, 'utf8').includes('tiny'));
    rmSync(list);
    const r = audit(root, note('AUD-501, runs before sign-in'), [finding]);
    assert.equal(r.status, 0, r.stdout);
    const text = reportOf(root);
    const at = (t) => { assert.ok(text.includes(t), t); return text.indexOf(t); };
    assert.ok(at('parser 1.2.0') < at('bundler 5.0.0') && at('bundler 5.0.0') < at('No limit') && at('No limit') < at('4 known problems'));
    assert.match(text, /one request stops the app\. \*\*A stranger can use this one/);
    assert.ok(!/runs code[^\n]*A stranger can/.test(text));
  });
});

test('a ticked line survives a second prepare, a changed route does not', () => {
  const first = readList(['A', 'B']).replace('- [ ] A ::', '- [x] A :: owner is checked');
  assert.match(readList(['A', 'C'], first), /- \[x\] A :: owner is checked\n- \[ \] C ::/);
});

test('a route written over two lines is named with its line; app.use and comments are not', () => {
  project({ 'a.js': "const express = require('express');\nconst app = express();\napp.use('/api', guard);\n// app.get('/old', h);\napp.post(\n  '/split', h);\napp.get('/ok', h);\n" }, (root) => {
    const r = prepare(root);
    assert.deepEqual(r.plan.listByHand, [{ file: 'a.js', lines: [5] }]);
    assert.equal(r.plan.routes, 1);
  });
});

test('the installed skills and pages that call the API are not taken for the app', () => {
  project({ 'a.js': router, 'public/app.js': "api.get('/tasks').then(show);\naxios.post('/tasks', x);\n", '.claude/skills/x/s.mjs': "import express from 'express';\n" }, (root) => {
    const r = prepare(root);
    assert.ok(!r.plan.read.some((f) => f.path.startsWith('.claude/')));
    assert.ok(!r.plan.listByHand.some((u) => u.file === 'public/app.js'), JSON.stringify(r.plan.listByHand));
  });
});

test('what app.use serves is named, and the profile only gives ASVS numbers that are in level 1', () => {
  project({ 'a.js': "const express = require('express');\nconst app = express();\napp.use(helmet());\napp.use('/docs', ui.serve);\napp.use(express.static('public'));\nWebApp.connectHandlers.use(router);\n" }, (root) => {
    assert.deepEqual(prepare(root).plan.mounted.map((m) => m.line), [4, 5, 6]);
  });
  const table = profile.slice(profile.indexOf('## ASVS numbers'));
  const used = [...table.matchAll(/\| (\d+\.\d+\.\d+) \|/g)].map((m) => m[1]);
  assert.equal(used.length, 18);
  // copied from profiles/asvs-5.0.0.json (the 70 level 1 requirements) on 2026-12-21
  const level1 = ['1.2.1', '1.2.4', '1.2.5', '1.3.2', '2.2.1', '3.2.2', '3.3.1', '3.4.2', '5.3.2', '6.2.1', '6.3.1', '6.3.2', '6.4.1', '8.2.1', '8.2.2', '8.3.1', '9.1.1', '15.2.1', '15.3.1'];
  for (const n of used) assert.ok(level1.includes(n), n);
});

test('what the AI writes stays out of git; the hosts file does not, and a .gitignore of the user is kept', () => {
  project({ 'a.js': router, '.audit/targets.yml': 'targets: []\n' }, (root) => {
    const git = (...a) => spawnSync('git', a, { cwd: root, encoding: 'utf8' }).stdout;
    git('init', '-q');
    audit(root, () => 'signed-in only', []);
    assert.deepEqual(git('ls-files', '--others', '--exclude-standard').trim().split('\n'), ['.audit/targets.yml', 'a.js']);
    writeFileSync(join(root, '.audit', '.gitignore'), 'mine\n');
    spawnSync(process.execPath, [cli, root]);
    assert.equal(readFileSync(join(root, '.audit', '.gitignore'), 'utf8'), 'mine\n');
  });
});

test('old versions are a topic of their own, and the dates say when they were read', () => {
  project({ 'a.js': router }, (root) => {
    assert.ok(prepare(root).items.includes('topic: versions past end of support'));
  });
  assert.match(profile, /endoflife\.date, read \d{4}-\d{2}-\d{2}/);
});

test('no script ends silently when the skills folder is a symlink', () => {
  project({}, (root) => {
    const link = join(root, 'skills');
    symlinkSync(fileURLToPath(new URL('../skills', import.meta.url)), link, 'junction');
    for (const skill of ['quick-audit', 'audit-coverage', 'finding-challenge'].filter((s) => existsSync(join(link, s)))) {
      for (const f of readdirSync(join(link, skill, 'scripts')).filter((x) => x.endsWith('.mjs') && !['lib.mjs', 'stacks.mjs'].includes(x))) {
        const r = spawnSync(process.execPath, [join(link, skill, 'scripts', f)], { encoding: 'utf8', cwd: root });
        assert.ok(r.status !== 0 && (r.stdout + r.stderr).trim(), `${f}: exit ${r.status}, no output`);
      }
    }
  });
});
