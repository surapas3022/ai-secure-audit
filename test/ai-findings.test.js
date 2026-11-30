import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { aiFromRecords, readAiFindings } from '../src/ai-findings.js';
import { assess, clientMarkdown, loadCoverageMap, loadProfile } from '../src/report-client.js';

const profile = loadProfile();
const map = loadCoverageMap();
const profileTh = loadProfile('th');
const mapTh = loadCoverageMap('th');
const ok = (id) => ({ id, version: '1.0', license: 'x', status: 'ok', findings: 0 });
const scanOf = (tools, findings = []) => ({ generator: 'ai-secure-audit 0.0.20', target: { commit: 'abc1234' }, tools, findings, coverage: { lockfiles: [], gaps: [] }, notes: [] });
const run = (scan, ai, p = profile, m = map) => assess({ profile: p, map: m, scan, live: [], stacks: { express: false, nestjs: false }, ai });
const row = (md, id) => md.split('\n').find((l) => l.startsWith(`| ${id} |`)) ?? '';

const tried = (n, result = 'does-not-stop-it', where = 'none found') =>
  Array.from({ length: n }, (_, i) => ({ looked_for: `defence ${i + 1}`, result, where }));
// An AI observation in the finding-triage schema. V7.4.2 is a Level 1 requirement no tool in the kit checks.
const obs = (id, o = {}) => ({
  id, title: `claim ${id}`, status: 'Open', verification: 'confirmed', source: { kind: 'manual-review' },
  evidence: [{ location: 'server.js:10' }], severity: { contextual: 'Medium' }, references: { asvs: ['v5.0.0-7.4.2'] },
  challenge: { result: 'survived', challenger: { independent: true, how: 'fresh sub-agent' }, attempts: tried(3) }, ...o,
});

test('only a confirmed observation whose independent challenge survived is counted; the others are listed apart', () => {
  const ai = aiFromRecords([
    obs('AUD-001'),
    obs('AUD-002', { verification: 'false-positive', challenge: { result: 'refuted', challenger: { independent: true, how: 'x' }, attempts: [...tried(1, 'stops-it', 'auth.js:4')] } }),
    obs('AUD-003', { verification: 'needs-human', challenge: { result: 'inconclusive', challenger: { independent: true, how: 'x' }, attempts: tried(2), reason: 'needs production config' } }),
    obs('AUD-004', { challenge: undefined }),
    obs('AUD-005', { challenge: { result: 'survived', challenger: { independent: false, how: 'same session' }, attempts: tried(3) } }),
    obs('AUD-006', { challenge: { result: 'survived', challenger: { independent: true, how: 'x' }, attempts: tried(2) } }),
    obs('AUD-007', { verification: 'unverified', challenge: undefined }),
    { ...obs('AUD-008'), source: { kind: 'tool', tool: 'opengrep' } },
  ]);
  assert.deepEqual(ai.confirmed.map((f) => f.id), ['AI AUD-001']);
  assert.deepEqual(ai.refuted.map((f) => f.id), ['AI AUD-002']);
  assert.deepEqual(ai.needsHuman.map((f) => f.id), ['AI AUD-003']);
  assert.deepEqual(ai.notCounted.map((f) => f.id).sort(), ['AI AUD-004', 'AI AUD-005', 'AI AUD-006', 'AI AUD-007']);
  assert.equal(ai.errors.length, 3, ai.errors.join('\n'));
  assert.ok(ai.errors.some((e) => /^AUD-004: confirmed by an AI .* without a challenge/.test(e)));
  assert.ok(ai.errors.some((e) => /^AUD-005: .*not independent/.test(e)));
  assert.ok(ai.errors.some((e) => /^AUD-006: survived needs at least 3/.test(e)));
});

test('a refuted observation kept as confirmed is listed as disproved, never counted', () => {
  const ai = aiFromRecords([obs('AUD-001', { challenge: { result: 'refuted', challenger: { independent: true, how: 'x' }, attempts: tried(1, 'stops-it', 'a.js:1') } })]);
  assert.equal(ai.confirmed.length, 0);
  assert.deepEqual(ai.refuted.map((f) => f.id), ['AI AUD-001']);
  assert.equal(ai.notCounted.length, 0);
  assert.match(ai.errors[0], /must be false-positive/);
});

test('ASVS ids: the OWASP form and the profile form of 5.0.0 are read; another version is not used', () => {
  const ai = aiFromRecords([obs('AUD-001', { references: { asvs: ['v5.0.0-7.4.2', 'V6.3.1', 'v4.0.3-2.1.1', 'v5.0.0-V7.2.1'] } })]);
  assert.deepEqual(ai.confirmed[0].asvs, ['V7.4.2', 'V6.3.1', 'V7.2.1']);
});

test('a counted observation makes its row "problem found" and says it came from an AI, not a tool', () => {
  const scan = scanOf([ok('gitleaks')]);
  const a = run(scan, aiFromRecords([obs('AUD-001')]));
  const r = a.rows.find((x) => x.id === 'V7.4.2');
  assert.equal(r.status, 'issues_found');
  assert.deepEqual(r.findings, ['AI AUD-001']);
  const md = clientMarkdown(a, { profile, scan, date: 'd' });
  assert.match(row(md, 'V7.4.2'), /\*\*Problem found\*\* \(AI AUD-001\) \| One of these comes from an AI review that a second AI could not disprove, not from a tool\. \|$/);
  assert.match(md, /## AI observations \(not from a tool\)/);
  assert.match(md, /\| AI AUD-001 \| medium \| claim AUD-001 \| server\.js:10 \| V7\.4\.2 \| not disproved: 3 kinds of defence looked for, none stops it \|/);
  // The "may say" sentence is about tools: the row only the AI found is not counted as covered by a tool.
  assert.match(md, /They covered 0 of the 70 .* The other 70 were not checked by a tool/);
});

test('an observation that is not counted changes no row', () => {
  const scan = scanOf([ok('gitleaks')]);
  const none = run(scan, null);
  for (const ai of [aiFromRecords([obs('AUD-001', { challenge: undefined })]),
    aiFromRecords([obs('AUD-001', { challenge: { result: 'survived', challenger: { independent: false, how: 'x' }, attempts: tried(3) } })])]) {
    assert.deepEqual(run(scan, ai).rows.map((r) => r.status), none.rows.map((r) => r.status));
  }
});

test('a critical AI observation, or a record that fails the check, stops the report being presented as clean', () => {
  const scan = scanOf([ok('gitleaks')]);
  const md = (ai) => clientMarkdown(run(scan, ai), { profile, scan, date: 'd' });
  assert.doesNotMatch(md(aiFromRecords([obs('AUD-001')])), /Do not present this as a clean check/);
  assert.match(md(aiFromRecords([obs('AUD-001', { severity: { contextual: 'Critical' } })])), /Do not present this as a clean check.*1 critical or high finding to fix first/);
  const broken = md(aiFromRecords([obs('AUD-001', { challenge: undefined })]));
  assert.match(broken, /Do not present this as a clean check.*1 AI observation record does not pass the challenge check/);
  assert.match(broken, /### What the challenge check found wrong in the records\n\n- AI AUD-001: confirmed by an AI/);
});

test('the disproved ones stay in the report with where the defence is; the undecided ones go to a person', () => {
  const scan = scanOf([]);
  const ai = aiFromRecords([
    obs('AUD-002', { verification: 'false-positive', challenge: { result: 'refuted', challenger: { independent: true, how: 'x' }, attempts: [{ looked_for: 'auth middleware', result: 'stops-it', where: 'server.js:1164' }] } }),
    obs('AUD-003', { verification: 'needs-human', challenge: { result: 'inconclusive', challenger: { independent: true, how: 'x' }, attempts: tried(2), reason: 'needs production config' } }),
  ]);
  const md = clientMarkdown(run(scan, ai), { profile, scan, date: 'd' });
  assert.match(md, /- AI AUD-002: claim AUD-002\. Stopped by: auth middleware \(server\.js:1164\)/);
  assert.match(md, /- AI AUD-003: claim AUD-003\. needs production config/);
  assert.match(md, /No AI observation is counted\./);
  assert.match(md, /AI observations: \*\*0 counted\*\* .* 1 disproved · 1 for a person to decide · 0 not counted/);
});

test('no file, or a file that cannot be read: the report says so and counts nothing', () => {
  const dir = mkdtempSync(join(tmpdir(), 'asa-ai-'));
  assert.equal(readAiFindings(dir), null);
  const scan = scanOf([]);
  assert.match(clientMarkdown(run(scan, null), { profile, scan, date: 'd' }), /AI observations: none were given \(no `\.audit\/ai-findings\.json`\)/);
  mkdirSync(join(dir, '.audit'));
  writeFileSync(join(dir, '.audit', 'ai-findings.json'), '{ not json');
  const bad = readAiFindings(dir);
  assert.ok(bad.error);
  const md = clientMarkdown(run(scan, bad), { profile, scan, date: 'd' });
  assert.match(md, /could not be read .* no AI observation is counted/);
  assert.match(md, /Do not present this as a clean check/);
  writeFileSync(join(dir, '.audit', 'ai-findings.json'), '{"something": 1}');
  assert.match(readAiFindings(dir).error, /expected an array/);
  writeFileSync(join(dir, '.audit', 'ai-findings.json'), JSON.stringify({ findings: [obs('AUD-001')] }));
  assert.deepEqual(readAiFindings(dir).confirmed.map((f) => f.id), ['AI AUD-001']);
});

test('Thai: the same rows and lists as English, and no English template sentence left', () => {
  const scan = scanOf([ok('gitleaks')]);
  const records = [obs('AUD-001'), obs('AUD-002', { challenge: undefined }),
    obs('AUD-003', { verification: 'false-positive', challenge: { result: 'refuted', challenger: { independent: true, how: 'x' }, attempts: tried(1, 'stops-it', 'a.js:1') } })];
  const en = run(scan, aiFromRecords(records));
  const th = run(scan, aiFromRecords(records), profileTh, mapTh);
  assert.deepEqual(th.rows.map((r) => [r.id, r.status, r.findings ?? null]), en.rows.map((r) => [r.id, r.status, r.findings ?? null]));
  const md = clientMarkdown(th, { profile: profileTh, scan, date: 'd', lang: 'th' });
  assert.match(row(md, 'V7.4.2'), /\*\*พบปัญหา\*\* \(AI AUD-001\) \| 1 ข้อในนี้มาจาก AI/);
  assert.match(md, /## ข้อสังเกตของ AI \(ไม่ได้มาจากเครื่องมือ\)/);
  for (const english of ['AI observations', 'not disproved', 'Stopped by', 'Not counted', 'A person has to decide', 'from a tool', 'second AI'])
    assert.ok(!md.includes(english), `English text left over: ${english}`);
});

test('the trial record format from the finding-challenge skill is read as written', () => {
  // Shape copied from a real challenged record (contest-vote trial, 24/11): survived with four attempts, dated where.
  const real = [{
    id: 'AUD-001', title: 'Deleting printed codes leaves the sessions made with them able to vote', status: 'Open', verification: 'confirmed',
    source: { kind: 'test' }, evidence: [{ location: 'server.js:1396-1402' }], severity: { contextual: 'Medium' },
    references: { cwe: ['CWE-613'], asvs: ['v5.0.0-7.4.2'] },
    challenge: { result: 'survived', challenger: { independent: true, how: 'fresh sub-agent, read-only copy', model: 'opus' },
      attempts: [{ looked_for: 'session cleanup', result: 'does-not-stop-it', where: 'none found' }, { looked_for: 'vote-time code check', result: 'does-not-stop-it', where: 'server.js:1210' },
        { looked_for: 'session expiry', result: 'does-not-stop-it' }, { looked_for: 'a test', result: 'not-applicable' }], reason: 'r' },
  }];
  const ai = aiFromRecords(JSON.parse(JSON.stringify(real)));
  assert.equal(ai.errors.length, 0);
  assert.deepEqual(ai.confirmed.map((f) => [f.id, f.asvs, f.severity.normalized]), [['AI AUD-001', ['V7.4.2'], 'medium']]);
  const md = clientMarkdown(run(scanOf([]), ai), { profile, scan: scanOf([]), date: 'd' });
  assert.match(md, /not disproved: 3 kinds of defence looked for/);
});

test('an AI-only row never shows what a tool would have looked at when that tool did not run', () => {
  // V6.3.1 has an opengrep check for Express; here opengrep did not run, so its text must not appear in the row.
  const scan = scanOf([ok('gitleaks')]);
  const md = clientMarkdown(run(scan, aiFromRecords([obs('AUD-001', { references: { asvs: ['V6.3.1'] } })])), { profile, scan, date: 'd' });
  assert.match(row(md, 'V6.3.1'), /\| \*\*Problem found\*\* \(AI AUD-001\) \| One of these comes from an AI review/);
});

test('without a triage severity the tool scale is used, so a high one still has to be fixed first', () => {
  const ai = aiFromRecords([obs('AUD-001', { severity: { normalized: 'high' } })]);
  assert.equal(ai.confirmed[0].severity.normalized, 'high');
  const scan = scanOf([ok('gitleaks')]);
  assert.match(clientMarkdown(run(scan, ai), { profile, scan, date: 'd' }), /1 critical or high finding to fix first/);
  assert.equal(aiFromRecords([obs('AUD-001', { severity: {} })]).confirmed[0].severity.normalized, 'medium');
});
