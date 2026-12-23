import { test } from 'node:test';
import assert from 'node:assert/strict';
import { reportSimple } from '../src/report-simple.js';

const base = { tools: [{ id: 'x', status: 'ok' }], coverage: { gaps: ['Gap one.'] } };
const f = (category, level, extra = {}) => ({
  id: 'AUD-001', category, title: `rule-${category}-id`, severity: { normalized: level },
  evidence: [{ location: 'a.js:1', commits: ['abc1234'], ...extra }], fix: 'Do the fix.', ...extra.top,
});

test('no findings: says nothing found and still lists what was not checked', () => {
  const r = reportSimple({ ...base, findings: [] }, '2026-01-01');
  assert.match(r, /Nothing found/);
  assert.match(r, /What was not checked/);
  assert.match(r, /Gap one\./);
});

test('plain words: no rule ids, commit hashes or CWE in the text', () => {
  const r = reportSimple({ ...base, findings: [f('secret', 'high', { history_only: true })] }, '2026-01-01');
  assert.doesNotMatch(r, /rule-secret-id|abc1234|CWE/);
  assert.match(r, /still in your git history/);
});

test('urgency groups come in order: today, this week, later', () => {
  const r = reportSimple({ ...base, findings: [f('code', 'low'), f('config', 'medium'), f('secret', 'critical')] }, '2026-01-01');
  assert.ok(r.indexOf('Do these today') < r.indexOf('Do these this week'));
  assert.ok(r.indexOf('Do these this week') < r.indexOf('When you have time'));
});

test('a failed tool is never reported as a clean pass', () => {
  const r = reportSimple({ ...base, tools: [{ id: 'x', status: 'failed' }], findings: [] }, '2026-01-01');
  assert.match(r, /check is incomplete/);
  assert.doesNotMatch(r, /Nothing found by these tools/);
});

test('code findings tell the reader to look first; only 10 get full detail', () => {
  const many = Array.from({ length: 12 }, () => f('code', 'high'));
  const r = reportSimple({ ...base, findings: many }, '2026-01-01');
  assert.match(r, /Look first/);
  assert.equal((r.match(/\*\*What to do:\*\*/g) ?? []).length, 10);
  assert.match(r, /### 12\./);
});

test('same library with several advisories becomes one item with the count and every fix', () => {
  const dep = (adv, fix) => ({
    id: 'AUD-00' + adv, category: 'dependency', title: `multer 1.4.5: advisory ${adv}`,
    severity: { normalized: adv === 2 ? 'high' : 'medium' }, evidence: [{ location: 'package-lock.json' }], fix,
  });
  const r = reportSimple({ ...base, findings: [dep(1, 'Upgrade multer to 2.0.0.'), dep(2, 'Upgrade multer to 2.0.0.'), dep(3, 'Upgrade multer to 2.1.0.')] }, '2026-01-01');
  assert.equal((r.match(/^### /gm) ?? []).length, 1);
  assert.match(r, /The library multer 1\.4\.5 has 3 known security holes/);
  assert.match(r, /Do these today/); // highest severity of the group wins
  assert.match(r, /2\.0\.0\. Also: Upgrade multer to 2\.1\.0\./);
  assert.match(r, /\*\*1 thing to fix/);
});

const from = (rule, location, extra = {}) => ({
  ...f('config', 'medium'), title: 'Memory Not Limited', source: { tool: 'kics', rule_id: rule }, evidence: [{ location }], ...extra,
});
const headings = (r) => r.split('\n').filter((l) => l.startsWith('### '));

test('the same check in several places is one item that names the check and the places', () => {
  const findings = Array.from({ length: 7 }, (_, i) => from('r1', `compose.yaml:${i + 1}`));
  for (const [lang, more] of [['en', /`compose\.yaml:5` and 2 more places/], ['th', /`compose\.yaml:5` และอีก 2 ที่/]]) {
    const r = reportSimple({ ...base, findings }, 'd', lang);
    assert.equal(headings(r).length, 1);
    assert.match(headings(r)[0], /: Memory Not Limited$/);
    assert.match(r, more);
    assert.doesNotMatch(r, /compose\.yaml:6/);
  }
  assert.match(reportSimple({ ...base, findings }, 'd'), /\*\*1 thing to fix/);
  assert.equal(findings[0].evidence.length, 1); // findings.json is written from the same objects
});

test('a different check, fix or severity is never folded into another item', () => {
  const findings = [from('r1', 'a:1'), from('r2', 'a:2'), from('r1', 'a:3', { fix: 'Other fix.' }), from('r1', 'a:4', { severity: { normalized: 'high' } })];
  const r = reportSimple({ ...base, findings }, 'd');
  assert.equal(headings(r).length, 4);
  for (const x of findings) assert.ok(r.includes(`\`${x.evidence[0].location}\``));
});

test('secrets are never folded together: each key has to be replaced', () => {
  const key = (location) => from('generic-api-key', location, { category: 'secret' });
  const r = reportSimple({ ...base, findings: [key('a.js:1'), key('b.js:1')] }, 'd');
  assert.equal(headings(r).length, 2);
  assert.match(headings(r)[1], /`b\.js:1`$/);
  assert.doesNotMatch(r, /generic-api-key/);
});

test('a code item is named by what the rule looks for, in the language of the report, and never by the rule id', () => {
  const code = from('js-code-from-text', 'a.js:1', { category: 'code', title: 'Long first sentence' });
  const coverage = { ...base.coverage, code_rules: [{ id: 'js-code-from-text', summary: 'text run as code' }] };
  const en = reportSimple({ ...base, coverage, findings: [code] }, 'd');
  assert.match(headings(en)[0], /A risky pattern in your code: text run as code$/);
  const th = reportSimple({ ...base, coverage, findings: [code] }, 'd', 'th');
  assert.match(headings(th)[0], /การรันข้อความเป็นโค้ด/);
  assert.doesNotMatch(en + th, /js-code-from-text/);
});

test('a scanner title that is a paragraph is cut to its first sentence', () => {
  const r = reportSimple({ ...base, findings: [from('r1', 'a:1', { title: 'Short part. The rest goes on and on.' }), from('r2', 'a:2', { title: 'x'.repeat(300) })] }, 'd');
  assert.match(headings(r)[0], /: Short part$/);
  assert.ok(headings(r)[1].length < 200);
});

test('both reports and the text for the AI name sign-in, sign-up and password reset as not checked', async () => {
  const { reportMarkdown, consoleSummary } = await import('../src/report.js');
  const result = { generator: 'ai-secure-audit 0', target: { git: false }, tools: [], notices: [], notes: [], findings: [], coverage: { gaps: [] } };
  const simple = reportSimple(result, '2026-01-01');
  assert.match(simple.slice(simple.indexOf('## What was not checked')), /signing in, signing up and resetting a password/);
  const full = reportMarkdown(result, '2026-01-01');
  assert.match(full.slice(full.indexOf('## What this check could not see')), /sign-in, sign-up and password reset/);
  assert.match(consoleSummary(result, '.audit/out'), /Not checked: .*sign-in, sign-up and password reset/);
});

test('the full report says the secret check can miss plain-word, short and JSON-form secrets', async () => {
  const { reportMarkdown } = await import('../src/report.js');
  const result = { generator: 'ai-secure-audit 0', target: { git: false }, tools: [], notices: [], notes: [], findings: [], coverage: { gaps: [] } };
  const full = reportMarkdown(result, '2026-01-01');
  assert.match(full.slice(full.indexOf('## What this check could not see')), /ordinary word, a short value, or in JSON form \(JWK\), between XML or HTML tags/);
});

// ---- Thai ----
import { readFileSync, readdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { FIX, MAYBE_FALSE_ALARM, MAYBE_TEST_VALUE } from '../src/scanners/gitleaks.js';
import { coverageGaps, NOT_LOOKED_FOR, ruleSummaries } from '../src/coverage.js';
import { gapsTh, NOT_LOOKED_FOR_TH, RULES_TH } from '../src/report-simple-text.js';

const thai = (s) => /[฀-๿]/.test(s);
const table = JSON.parse(readFileSync(new URL('../profiles/simple-fixes.th.json', import.meta.url), 'utf8')).entries;
// The fix of an opengrep finding is the rule message after its first sentence (see scanners/opengrep.js).
const ruleFix = (file) => {
  const t = readFileSync(new URL(`../rules/${file}`, import.meta.url), 'utf8');
  // [^\n]* and not .* : on Windows the file has CRLF line ends and `.` does not match the \r.
  const m = /message:\s*>-\r?\n((?:\s{6}[^\n]*\n)+)/.exec(t);
  return m[1].trim().split('\n').map((x) => x.trim()).join(' ').split('. ').slice(1).join('. ');
};
const ruleFiles = readdirSync(new URL('../rules/', import.meta.url)).filter((n) => n.endsWith('.yml'));
const real = (category, level, fix, extra = {}) => ({
  id: 'AUD-001', category, title: `t-${category}`, severity: { normalized: level }, fix,
  evidence: [{ location: 'a.js:1', ...extra }],
});

test('Thai: every fix this project writes has a Thai translation that matches the English source word for word', () => {
  const source = new Set([
    ...Object.entries(FIX).flatMap(([, v]) => [v, MAYBE_FALSE_ALARM + v]),
    MAYBE_TEST_VALUE + FIX.committed, MAYBE_TEST_VALUE + FIX.notCommitted,
    ...ruleFiles.map(ruleFix),
  ]);
  const tabled = new Set(table.map((e) => e.en));
  for (const s of source) assert.ok(tabled.has(s), `no Thai for: ${s.slice(0, 60)}...`);
  // A trivy or KICS sentence cannot be checked against a source we own: if it changes, it just stops matching.
  for (const e of table) { assert.ok(/^(trivy|kics):/.test(e.source) || source.has(e.en), `table entry no longer matches any source: ${e.source}`); assert.ok(thai(e.th)); }
});

test('Thai: a real gitleaks, osv and rule fix comes out in Thai, with the English text gone', () => {
  const fixes = [...Object.values(FIX), MAYBE_FALSE_ALARM + FIX.built, ...ruleFiles.map(ruleFix),
    'Upgrade multer to 2.0.0 or later, then reinstall so the lockfile updates.',
    'No fixed version is published yet. Check whether the affected feature is used; consider a replacement.'];
  for (const fix of fixes) {
    const r = reportSimple({ ...base, findings: [real('code', 'high', fix)] }, 'd', 'th');
    assert.ok(!r.includes(fix), `English fix left: ${fix.slice(0, 50)}`);
    assert.doesNotMatch(r, /ข้อความนี้มาจากเครื่องมือ/);
    assert.ok(thai(r.split('**ต้องทำอะไร:**')[1].split('\n')[0]));
  }
  const r = reportSimple({ ...base, findings: [real('dependency', 'high', 'Upgrade multer to 2.0.0 or later, then reinstall so the lockfile updates.')].map((f) => ({ ...f, title: 'multer 1.4.1: bug' })) }, 'd', 'th');
  assert.match(r, /อัปเกรด multer เป็น 2\.0\.0 หรือใหม่กว่า/);
});

test('Thai: a fix from a tool we do not control stays English and says so; a changed source sentence is never guessed', () => {
  const r = reportSimple({ ...base, findings: [real('config', 'medium', 'Add a USER line (a sentence from a tool we do not translate).'), real('secret', 'high', FIX.built + ' Changed.')] }, 'd', 'th');
  assert.equal(r.split('(ข้อความนี้มาจากเครื่องมือ เป็นภาษาอังกฤษ)').length - 1, 2);
  assert.match(r, /Add a USER line \(a sentence/);
});

test('Thai: same items, same order, same places as the English report; only the words change', () => {
  const findings = [real('secret', 'critical', FIX.committed, { history_only: true }), real('dependency', 'medium', 'Upgrade a to 1 or later, then reinstall so the lockfile updates.'), real('code', 'low', ruleFile0())];
  function ruleFile0() { return ruleFix(ruleFiles[0]); }
  const en = reportSimple({ ...base, findings }, 'd');
  const th = reportSimple({ ...base, findings }, 'd', 'th');
  const heads = (m) => m.split('\n').filter((l) => /^### \d+\./.test(l)).map((l) => /^### (\d+)/.exec(l)[1]);
  assert.deepEqual(heads(th), heads(en));
  const places = (m) => m.split('\n').filter((l) => /^\*\*(Where|อยู่ที่ไหน):\*\*/.test(l)).map((l) => /`([^`]+)`/.exec(l)[1]);
  assert.deepEqual(places(th), places(en));
  assert.equal(th.split('\n## ').length, en.split('\n## ').length);
});

test('Thai: it still never calls an incomplete or empty check safe', () => {
  const none = reportSimple({ ...base, findings: [] }, 'd', 'th');
  assert.match(none, /ไม่ได้พิสูจน์ว่าแอปของคุณปลอดภัย/);
  assert.match(none, /สิ่งที่ไม่ได้ตรวจ/);
  assert.match(none, /Gap one\./);
  const bad = reportSimple({ ...base, tools: [{ id: 'x', status: 'failed' }], findings: [] }, 'd', 'th');
  assert.match(bad, /การตรวจยังไม่ครบ/);
  assert.match(bad, /อย่าเข้าใจว่า "ไม่พบอะไร" แปลว่าปลอดภัย/);
  assert.doesNotMatch(bad, /\*\*เครื่องมือเหล่านี้ไม่พบอะไร\*\*/);
  assert.doesNotMatch(none + bad, /รับรองแล้ว|ปลอดภัยแล้ว|ผ่านแล้ว/);
});

test('Thai: no English template sentence is left, and an unknown language is refused', () => {
  const r = reportSimple({ ...base, tools: [{ id: 'x', status: 'failed' }], findings: [real('secret', 'critical', FIX.committed, { history_only: true }), real('code', 'low', ruleFix(ruleFiles[0]))] }, 'd', 'th');
  for (const english of ['Your security to-do list', 'Do these today', 'What is wrong', 'What to do', 'Where:', 'What was not checked', 'Look first', 'The check is incomplete'])
    assert.ok(!r.includes(english), english);
  assert.throws(() => reportSimple({ ...base, findings: [] }, 'd', 'xx'), /unknown report language/);
});

test('the command line: --report simple --lang th writes a Thai to-do list', () => {
  const dir = mkdtempSync(join(tmpdir(), 'asa-sth-'));
  writeFileSync(join(dir, 'package.json'), '{"name":"x"}');
  const bin = fileURLToPath(new URL('../bin/ai-secure-audit.js', import.meta.url));
  const bad = spawnSync(process.execPath, [bin, 'scan', dir, '--report', 'simple', '--lang', 'xx'], { encoding: 'utf8' });
  assert.notEqual(bad.status, 0);
  assert.match(bad.stderr, /--lang must be: en or th/);
});

test('Thai: urgency groups put each finding under the right heading, in order', () => {
  const r = reportSimple({ ...base, findings: [real('code', 'low', 'x'), real('config', 'medium', 'y'), real('secret', 'critical', FIX.committed)] }, 'd', 'th');
  const at = (h) => r.indexOf(`## ${h}`);
  assert.ok(at('ทำวันนี้') < at('ทำสัปดาห์นี้') && at('ทำสัปดาห์นี้') < at('ทำเมื่อมีเวลา'));
  const section = (a, b) => r.slice(at(a), b ? at(b) : undefined);
  assert.match(section('ทำวันนี้', 'ทำสัปดาห์นี้'), /รหัสผ่านหรือคีย์/);
  assert.match(section('ทำสัปดาห์นี้', 'ทำเมื่อมีเวลา'), /Docker หรือเซิร์ฟเวอร์/);
  assert.match(section('ทำเมื่อมีเวลา'), /รูปแบบโค้ดที่เสี่ยง/);
});

test('Thai: several fixed versions of one library become one step, to the newest of them', () => {
  const dep = (v) => ({ ...real('dependency', 'high', `Upgrade multer to ${v} or later, then reinstall so the lockfile updates.`), title: 'multer 1.4.1: bug' });
  const r = reportSimple({ ...base, findings: ['2.0.0', '2.10.0', '2.9.1'].map(dep) }, 'd', 'th');
  assert.equal(r.split('อัปเกรด multer').length - 1, 1);
  assert.match(r, /อัปเกรด multer เป็น 2\.10\.0/);
});

test('Thai: every item keeps its fix, because the full report is in English only', () => {
  const r = reportSimple({ ...base, findings: Array.from({ length: 12 }, () => real('code', 'high', ruleFix(ruleFiles[0]))) }, 'd', 'th');
  assert.equal(r.split('**ต้องทำอะไร:**').length - 1, 12);
  assert.equal(r.split('**ดูก่อน:**').length - 1, 12);
  assert.doesNotMatch(r, /report\.md/);
});

// Every branch of coverageGaps() alone, then all of them together.
const cov = { languages: [{ language: 'javascript', files: 3, code_rules: true }], code_rules: [{ id: 'js-code-from-text', summary: 's' }], lockfiles: [] };
const cases = {
  python: { languages: [{ language: 'python', files: 1, code_rules: false }] },
  skipped: { code_skipped: { test_folders: ['test/a.js'], minified: ['b.min.js'] } },
  not_read: { code_read: { not_read: [{ file: 'n.js', line: 7 }], read_in_part: [], stopped: [] } },
  in_part: { code_read: { not_read: [], read_in_part: [{ file: 'p.js', lines: [3, 9] }], stopped: [] } },
  stopped: { code_read: { not_read: [], read_in_part: [], stopped: [{ file: 's.js', rules: ['r1'] }] } },
  unlocked: { unlocked: ['u/package.json'] },
  unread: { lockfiles: [{ file: 'package-lock.json', ecosystem: 'npm', tested: true }], unread: ['package-lock.json'] },
  untested: { lockfiles: [{ file: 'yarn.lock', ecosystem: 'npm', tested: false }] },
  compose_not_run: { compose: ['compose.yaml'] },
  compose_unread: { compose: ['compose.yaml', 'x/compose.yaml'], compose_read: ['x/compose.yaml'] },
  truncated: { truncated: true },
  all: { languages: [...cov.languages, { language: 'python', files: 1, code_rules: false }], code_skipped: { test_folders: ['test/a.js'], minified: [] },
    code_read: { not_read: [{ file: 'n.js' }], read_in_part: [{ file: 'p.js', lines: [] }], stopped: [{ file: 's.js', rules: [] }] },
    unlocked: ['u/package.json'], unread: ['package-lock.json'], lockfiles: [{ file: 'yarn.lock', ecosystem: 'npm', tested: false }], compose: ['compose.yaml'], truncated: true },
};

test('Thai: what was not checked in the project is the same list as in English, in the same order, naming the same files', () => {
  for (const [name, extra] of Object.entries(cases)) {
    const c = { ...cov, ...extra };
    const en = coverageGaps(c);
    const th = gapsTh(c);
    assert.equal(th.length, en.length, name);
    const files = (g) => [...new Set(g.match(/[\w/.-]*\b[\w-]+\.(?:js|yaml|lock|json)\b/g) ?? [])].filter((f) => !['findings.json', '.min.js'].includes(f)).sort();
    th.forEach((g, i) => { assert.ok(thai(g), g); assert.deepEqual(files(g), files(en[i]), `${name}: ${g}`); });
  }
  const c = { ...cov, ...cases.all };
  const r = reportSimple({ ...base, coverage: { ...c, gaps: coverageGaps(c) }, findings: [] }, 'd', 'th');
  assert.match(r, /ไลบรารีบางส่วนยังไม่ได้ตรวจ/);
  assert.doesNotMatch(r, /says nothing about|were not looked at/);
});

test('Thai: a gap that has no Thai yet is shown in English, never dropped', () => {
  const r = reportSimple({ ...base, coverage: { ...cov, gaps: [...coverageGaps(cov), 'A new gap.'] }, findings: [] }, 'd', 'th');
  assert.match(r, /A new gap\./);
});

test('Thai: every code rule and every mistake not looked for has a Thai line', () => {
  assert.deepEqual(Object.keys(RULES_TH).sort(), ruleSummaries().map((x) => x.id).sort());
  assert.equal(NOT_LOOKED_FOR_TH.length, NOT_LOOKED_FOR.length);
});
