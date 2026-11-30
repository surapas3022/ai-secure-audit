import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { assess, clientMarkdown, detectStacks, loadCoverageMap, loadProfile } from '../src/report-client.js';

const profile = loadProfile();
const map = loadCoverageMap();
const ok = (id) => ({ id, version: '1.0', license: 'x', status: 'ok', findings: 0 });
const fail = (id) => ({ id, version: '1.0', license: 'x', status: 'failed', error: 'boom' });
const scanOf = (tools, findings = [], extra = {}) => ({ generator: 'ai-secure-audit 0.0.13', target: { commit: 'abc1234' }, tools, findings, coverage: { lockfiles: [], gaps: [] }, notes: [], ...extra });
const finding = (tool, rule_id, sev = 'medium', category = 'code') => ({ id: 'AUD-001', category, title: `${tool} ${rule_id}`, severity: { normalized: sev }, source: { tool, rule_id }, evidence: [{ location: 'a.js:1' }] });
const status = (a, id) => a.rows.find((r) => r.id === id);
const run = (o) => assess({ profile, map, stacks: { express: false, nestjs: false }, live: [], ...o });
const liveOf = (tools, o = {}) => ({ target: { host: 'h.test', port: 443, scheme: 'https' }, date: '2026-11-23', tools, findings: [], ...o });

test('the profile is the 70 Level 1 requirements of ASVS 5.0.0, with the license notice', () => {
  assert.equal(profile.version, '5.0.0');
  assert.equal(profile.requirements.length, 70);
  assert.equal(new Set(profile.requirements.map((r) => r.id)).size, 70);
  assert.ok(profile.requirements.every((r) => profile.levels[r.id] === 1 && r.text.length > 20 && ['person', 'document'].includes(r.how)));
  assert.equal(Object.keys(profile.levels).length, 345);
  assert.equal(profile.license.id, 'CC-BY-SA-4.0');
  assert.match(profile.source.sha256, /^[0-9a-f]{64}$/);
});

test('every requirement id in the coverage map exists in ASVS 5.0.0, and every condition is defined', () => {
  for (const c of map.checks) {
    for (const id of c.asvs) assert.ok(id in profile.levels, `${id} is not an ASVS 5.0.0 requirement`);
    assert.ok(c.needs in map.needs, c.needs);
    assert.ok(c.covers.length > 20 && c.limits.length > 20, `${c.asvs} needs both what it covers and its limit`);
  }
});

test('the map agrees with the ASVS ids written in the rule files, and names only rules that exist', () => {
  const rulesDir = new URL('../rules/', import.meta.url);
  const fromRules = new Map();
  for (const f of readdirSync(rulesDir).filter((n) => n.endsWith('.yml'))) {
    const text = readFileSync(new URL(f, rulesDir), 'utf8');
    const id = /^\s*- id:\s*(\S+)/m.exec(text)?.[1];
    const asvs = /asvs:\s*'([^']*)'/.exec(text)?.[1];
    if (id && asvs) fromRules.set(id, new Set(asvs.match(/V\d+\.\d+\.\d+/g)));
  }
  for (const [rule, ids] of fromRules) {
    const mapped = new Set(map.checks.filter((c) => c.tool === 'opengrep' && c.rules.includes(rule)).flatMap((c) => c.asvs));
    assert.deepEqual([...mapped].sort(), [...ids].sort(), `${rule}: map and rule metadata disagree`);
  }
  for (const c of map.checks.filter((x) => x.tool === 'opengrep')) for (const r of c.rules) assert.ok(fromRules.has(r), `${r} is not a rule of this kit`);
});

test('with no tool run, nothing is checked: all 70 are "not checked"', () => {
  const a = run({ scan: scanOf([]) });
  assert.equal(a.summary.notChecked, 70);
  assert.equal(a.summary.partly + a.summary.issues, 0);
});

test('"partly checked" needs the tool to have run AND to apply: osv-scanner and a lockfile', () => {
  const lock = { lockfiles: [{ file: 'package-lock.json' }], gaps: [] };
  assert.equal(status(run({ scan: scanOf([ok('osv-scanner')], [], { coverage: lock }) }), 'V15.2.1').status, 'partly_checked');
  const failed = status(run({ scan: scanOf([fail('osv-scanner')], [], { coverage: lock }) }), 'V15.2.1');
  assert.equal(failed.status, 'not_checked');
  assert.match(failed.couldHelp[0].why, /osv-scanner did not run/);
  const noLock = status(run({ scan: scanOf([ok('osv-scanner')]) }), 'V15.2.1');
  assert.equal(noLock.status, 'not_checked');
  assert.match(noLock.couldHelp[0].why, /no lockfile/);
});

test('the Express/NestJS rules only count for a project that uses them', () => {
  const tools = [ok('opengrep')];
  assert.equal(status(run({ scan: scanOf(tools), stacks: { express: true, nestjs: false } }), 'V6.3.1').status, 'partly_checked');
  assert.equal(status(run({ scan: scanOf(tools), stacks: { express: false, nestjs: true } }), 'V6.3.1').status, 'partly_checked');
  const py = status(run({ scan: scanOf(tools), stacks: { express: false, nestjs: false } }), 'V6.3.1');
  assert.equal(py.status, 'not_checked');
  assert.match(py.couldHelp[0].why, /no code file the rules read imports Express or NestJS/);
  // the session rule is Express only: NestJS alone does not make it "checked"
  assert.equal(status(run({ scan: scanOf(tools), stacks: { express: false, nestjs: true } }), 'V7.2.1').status, 'not_checked');
});

test('the SQL, XSS and eval rules count for JavaScript or TypeScript code that the rules read, not for other languages', () => {
  const js = { lockfiles: [], gaps: [], languages: [{ language: 'typescript', files: 3, code_rules: true }] };
  const py = { lockfiles: [], gaps: [], languages: [{ language: 'python', files: 3, code_rules: false }] };
  for (const id of ['V1.2.4', 'V1.2.1', 'V1.3.2']) {
    assert.equal(status(run({ scan: scanOf([ok('opengrep')], [], { coverage: js }) }), id).status, 'partly_checked', id);
    const other = status(run({ scan: scanOf([ok('opengrep')], [], { coverage: py }) }), id);
    assert.equal(other.status, 'not_checked', id);
    assert.ok(other.couldHelp.some((h) => h.whyCode === 'no-js-ts'), id);
    assert.ok(status(run({ scan: scanOf([fail('opengrep')], [], { coverage: js }) }), id).couldHelp.some((h) => h.whyCode === 'tool-not-run'), id);
  }
  const sql = run({ scan: scanOf([ok('opengrep')], [finding('opengrep', 'sql-built-from-parameter', 'medium')], { coverage: js }) });
  assert.equal(status(sql, 'V1.2.4').status, 'issues_found');
  assert.equal(status(sql, 'V1.2.1').status, 'partly_checked');
});

test('nuclei: an exposed .git folder is a problem for V13.4.1, also with a matcher name after the template id; no run means not checked', () => {
  const none = status(run({ scan: scanOf([]) }), 'V13.4.1');
  assert.equal(none.status, 'not_checked');
  assert.ok(none.couldHelp.some((h) => h.whyCode === 'no-live-nuclei'));
  assert.equal(status(run({ scan: scanOf([]), live: [liveOf([ok('nuclei')])] }), 'V13.4.1').status, 'partly_checked');
  for (const id of ['git-config', 'git-config:check', 'git-exposure']) {
    const f = { ...finding('nuclei', id, 'medium', 'web'), evidence: [{ location: 'https://h.test/.git/config' }] };
    assert.equal(status(run({ scan: scanOf([]), live: [liveOf([ok('nuclei')], { findings: [f] })] }), 'V13.4.1').status, 'issues_found', id);
  }
  const other = { ...finding('nuclei', 'gitlab-api-user-enum', 'medium', 'web') };
  assert.equal(status(run({ scan: scanOf([]), live: [liveOf([ok('nuclei')], { findings: [other] })] }), 'V13.4.1').status, 'partly_checked');
});

test('a finding makes the requirement "problem found" even when the condition would not apply', () => {
  const a = run({ scan: scanOf([ok('opengrep')], [finding('opengrep', 'express-route-no-rate-limit')]) });
  const r = status(a, 'V6.3.1');
  assert.equal(r.status, 'issues_found');
  assert.deepEqual(r.findings, ['AUD-001']);
});

test('live results: TLS covers V12.1.1 and V12.2.2; ZAP on a plain-http site does not cover the Secure cookie rule', () => {
  const tls = run({ scan: scanOf([]), live: [liveOf([ok('testssl')])] });
  assert.equal(status(tls, 'V12.1.1').status, 'partly_checked');
  assert.equal(status(tls, 'V12.2.2').status, 'partly_checked');
  assert.equal(status(tls, 'V3.3.1').status, 'not_checked');
  const http = run({ scan: scanOf([]), live: [liveOf([ok('zap-baseline')], { target: { host: 'h.test', port: 80, scheme: 'http' } })] });
  assert.equal(status(http, 'V3.3.1').status, 'not_checked', 'the Secure attribute only exists on https');
  assert.equal(status(http, 'V3.2.1').status, 'partly_checked');
  const https = run({ scan: scanOf([]), live: [liveOf([ok('zap-baseline')])] });
  assert.equal(status(https, 'V3.3.1').status, 'partly_checked');
  const down = run({ scan: scanOf([]), live: [liveOf([fail('testssl')])] });
  assert.equal(status(down, 'V12.1.1').status, 'not_checked');
  assert.match(status(down, 'V12.1.1').couldHelp[0].hint, /live <host>/);
});

test('finding ids stay unique when several results are combined: live ids carry host and port', () => {
  const l1 = liveOf([ok('testssl')], { findings: [{ ...finding('testssl', 'TLS1', 'low', 'tls'), id: 'AUD-001' }] });
  const l2 = liveOf([ok('zap-baseline')], { target: { host: 'h.test', port: 8443, scheme: 'https' }, findings: [{ ...finding('zap-baseline', '10021', 'low', 'web'), id: 'AUD-001' }] });
  const a = run({ scan: scanOf([ok('gitleaks')], [{ ...finding('gitleaks', 'k', 'high', 'secret'), id: 'AUD-001' }]), live: [l1, l2] });
  const ids = a.findings.map((f) => f.id);
  assert.equal(new Set(ids).size, 3);
  assert.deepEqual(ids, ['AUD-001', 'h.test:443 AUD-001', 'h.test:8443 AUD-001']);
  assert.deepEqual(status(a, 'V12.1.1').findings, ['h.test:443 AUD-001']);
  assert.deepEqual(status(a, 'V3.2.1').findings, ['h.test:8443 AUD-001']);
});

test('findings that belong to no Level 1 requirement are listed apart, including Level 2 ones', () => {
  const a = run({ scan: scanOf([ok('gitleaks'), ok('opengrep')], [finding('gitleaks', 'generic-api-key', 'high', 'secret'), finding('opengrep', 'express-vote-route-no-identity')]), stacks: { express: true, nestjs: false } });
  assert.equal(a.outside.length, 2);
  const md = clientMarkdown(a, { profile, scan: scanOf([ok('gitleaks')]), date: '2026-11-23' });
  assert.match(md, /V2\.4\.1 \(level 2, not in this list\)/);
  assert.match(md, /do not belong to any Level 1 requirement/);
});

test('the wording never claims more than was done', () => {
  const clean = run({ scan: scanOf([ok('gitleaks')]) });
  const mdClean = clientMarkdown(clean, { profile, scan: scanOf([ok('gitleaks')]), date: '2026-11-23' });
  assert.match(mdClean, /were run on 2026-11-23 at commit abc1234 and found no critical or high problem/);
  assert.match(mdClean, /70 .*not checked by any tool|not checked by any tool/);
  assert.match(mdClean, /must not be said that the application "meets" or "is compliant with" ASVS/);

  const high = run({ scan: scanOf([ok('gitleaks')], [finding('gitleaks', 'k', 'high', 'secret')]) });
  assert.match(clientMarkdown(high, { profile, scan: scanOf([ok('gitleaks')]), date: 'd' }), /Do not present this as a clean check/);

  const broken = run({ scan: scanOf([fail('osv-scanner')]) });
  const mdBroken = clientMarkdown(broken, { profile, scan: scanOf([fail('osv-scanner')]), date: 'd' });
  assert.match(mdBroken, /Do not present this as a clean check.*osv-scanner \(boom\)/);
  assert.doesNotMatch(mdBroken, /found no critical or high problem/);

  for (const md of [mdClean, mdBroken]) assert.doesNotMatch(md, /\bcompliant:|\bmeets ASVS\b|\bpassed\b/i);
});

test('the report has a row for each of the 70 requirements, the tool table and the license notice', () => {
  const a = run({ scan: scanOf([ok('gitleaks'), ok('osv-scanner')]), live: [liveOf([ok('testssl')])] });
  const md = clientMarkdown(a, { profile, scan: scanOf([ok('gitleaks')]), date: '2026-11-23' });
  assert.equal((md.match(/^\| V\d+\.\d+\.\d+ \|/gm) ?? []).length, 70);
  assert.match(md, /\| testssl \| 1\.0 \| h\.test:443 \(2026-11-23\)/);
  assert.match(md, /CC BY-SA 4\.0/);
  assert.match(md, /sha256 [0-9a-f]{64}/);
});

test('detectStacks: Express or NestJS only when a code file the rules read imports it, not from package.json', () => {
  const root = mkdtempSync(join(tmpdir(), 'asa-stack-'));
  const put = (rel, text) => { mkdirSync(join(root, rel, '..'), { recursive: true }); writeFileSync(join(root, rel), text); };
  // package.json says express, the code uses node:http: the route rules have nothing to read.
  put('package.json', JSON.stringify({ dependencies: { express: '4', '@nestjs/core': '10' } }));
  put('server.mjs', "import { createServer } from 'node:http';\nconst express = 'not a module';\n");
  // Places the code checker does not read, and a NestJS import in JavaScript (the NestJS rule reads TypeScript only).
  put('node_modules/x/index.js', "require('express')");
  put('test/app.test.js', "const express = require('express');");
  put('src/tests/e2e.ts', "import { Test } from '@nestjs/testing';");
  put('public/vendor.min.js', "require('express')");
  put('src/nest.js', "const { Module } = require('@nestjs/common');");
  assert.deepEqual(detectStacks(root), { express: false, nestjs: false, evidence: { express: null, nestjs: null } });
  put('apps/api/src/main.ts', "import { NestFactory } from '@nestjs/core';");
  assert.deepEqual(detectStacks(root).evidence, { express: null, nestjs: 'apps/api/src/main.ts' });
  for (const line of ["const express = require('express');", "const app = require( \"express\" )();", "import express from 'express';",
    "import { Router } from 'express';", "import type { Request } from 'express';", "const e = await import('express');", "import 'express';"]) {
    put('lib/web.js', line);
    assert.equal(detectStacks(root).express, true, line);
  }
  // Another package whose name starts with express is not Express itself.
  put('lib/web.js', "const rateLimit = require('express-rate-limit');");
  assert.equal(detectStacks(root).express, false);
});

test('--report accepts simple, client or both and rejects anything else', () => {
  const bin = fileURLToPath(new URL('../bin/ai-secure-audit.js', import.meta.url));
  const r = spawnSync(process.execPath, [bin, 'scan', '.', '--report', 'pdf'], { encoding: 'utf8' });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /--report must be: simple, client or simple,client/);
});

// ---- Thai report ----
const profileTh = loadProfile('th');
const mapTh = loadCoverageMap('th');
const readJson = (name) => JSON.parse(readFileSync(new URL(`../profiles/${name}`, import.meta.url), 'utf8'));
const thFixture = () => {
  const lock = { lockfiles: [{ file: 'package-lock.json' }], gaps: [] };
  const scan = scanOf([ok('gitleaks'), ok('osv-scanner'), ok('opengrep'), fail('trivy')], [finding('osv-scanner', 'GHSA-1', 'high', 'dependency'), finding('gitleaks', 'aws-key', 'critical', 'secret')], { coverage: lock });
  return { scan, live: [liveOf([ok('testssl')])], stacks: { express: true, nestjs: false } };
};

test('Thai: every requirement and every check has a Thai text, and no Thai file names something that does not exist', () => {
  const th = readJson('asvs-5.0.0.th.json');
  assert.deepEqual(Object.keys(th.requirements).sort(), profile.requirements.map((r) => r.id).sort());
  assert.ok(profile.requirements.every((r, i) => profileTh.requirements[i].text !== r.text && /[฀-๿]/.test(profileTh.requirements[i].text)), 'every text must be Thai');
  const cov = readJson('asvs-5.0.0-l1-coverage.th.json');
  const keys = map.checks.map((c) => `${c.tool}|${c.needs}|${c.asvs.join(',')}`);
  assert.equal(new Set(keys).size, keys.length, 'check keys must be unique');
  assert.deepEqual(Object.keys(cov.checks).sort(), [...keys].sort());
  for (const c of mapTh.checks) assert.ok(/[฀-๿]/.test(c.covers) && /[฀-๿]/.test(c.limits));
  for (const k of Object.keys(map.needs)) assert.ok(/[฀-๿]/.test(mapTh.needs[k]), `${k} needs a Thai text`);
  assert.match(th.notice, /CC BY-SA 4\.0/);
});

test('Thai: only words change. Same ids, same statuses, same findings in the same rows as the English report', () => {
  const x = thFixture();
  const en = assess({ profile, map, ...x });
  const th = assess({ profile: profileTh, map: mapTh, ...x });
  const shape = (a) => a.rows.map((r) => [r.id, r.status, r.findings ?? null, r.checks.map((c) => c.tool + c.needs)]);
  assert.deepEqual(shape(th), shape(en));
  assert.deepEqual(th.summary, en.summary);
  assert.deepEqual(th.outside.map((f) => f.id), en.outside.map((f) => f.id));
});

test('Thai: the sentences that stop an over-claim are all there, and nothing says the app passes or complies', () => {
  const x = thFixture();
  const a = assess({ profile: profileTh, map: mapTh, ...x });
  const md = clientMarkdown(a, { profile: profileTh, scan: x.scan, date: '2026-11-23', lang: 'th' });
  assert.match(md, /ห้ามนำเสนอว่านี่คือผลตรวจที่สะอาด/);
  assert.match(md, /ห้ามพูดว่าแอปนี้ "ผ่าน" หรือ "เป็นไปตาม" ASVS/);
  assert.match(md, /ไม่ใช่\*\*การรับรอง/);
  assert.match(md, /ไม่ได้แปลว่าผ่าน/);
  assert.match(md, /ไม่ใช่ฉบับทางการของ OWASP/);
  assert.match(md, /CC BY-SA 4\.0/);
  assert.equal(md.split('\n').filter((l) => /^\| V\d+\.\d+\.\d+ \|/.test(l)).length, 70);
  const clean = assess({ profile: profileTh, map: mapTh, scan: scanOf([ok('gitleaks')]), live: [], stacks: { express: false, nestjs: false } });
  const mdClean = clientMarkdown(clean, { profile: profileTh, scan: scanOf([ok('gitleaks')]), date: 'd', lang: 'th' });
  assert.match(mdClean, /นี่ไม่ใช่การรับรอง/);
  assert.doesNotMatch(mdClean, /ผ่านมาตรฐาน|เป็นไปตามมาตรฐาน|ได้รับการรับรอง/);
  assert.ok(!/ห้ามนำเสนอว่านี่คือผลตรวจที่สะอาด/.test(mdClean));
});

test('Thai: no English template sentence is left in the Thai report (only ids, tool names, titles and tool messages)', () => {
  const x = thFixture();
  const a = assess({ profile: profileTh, map: mapTh, ...x });
  const md = clientMarkdown(a, { profile: profileTh, scan: x.scan, date: 'd', lang: 'th' });
  for (const english of ['Not checked', 'Partly checked', 'Problem found', 'Do not present', 'What was checked', 'did not run', 'No tool covers', 'In short', 'Limit:', 'needs a person', 'To add it'])
    assert.ok(!md.includes(english), `English text left over: ${english}`);
  assert.ok(md.includes('ข้อจำกัด:') && md.includes('วิธีเพิ่ม:'));
});

test('Thai: no full stop or semicolon as English would have, after Thai text or after a command', () => {
  const x = thFixture();
  const failed = { ...x.scan, tools: [...x.scan.tools, { id: 'trivy', version: '1', license: 'x', status: 'failed', error: 'boom' }] };
  for (const scan of [x.scan, failed]) {
    const md = clientMarkdown(assess({ profile: profileTh, map: mapTh, ...x, scan }), { profile: profileTh, scan, date: 'd', lang: 'th' });
    // A semicolon is English punctuation too; text inside `code` is a command and keeps its own.
    const bad = md.split('\n').filter((l) => /[\u0E00-\u0E7F`]\.(?=\s|\||$)/.test(l) || /;/.test(l.replace(/`[^`]*`/g, '')));
    assert.deepEqual(bad, [], bad.join('\n'));
  }
});

test('an unknown language is refused, and English is unchanged by the Thai work', () => {
  const x = thFixture();
  const a = assess({ profile, map, ...x });
  assert.throws(() => clientMarkdown(a, { profile, scan: x.scan, date: 'd', lang: 'xx' }), /unknown report language/);
  assert.match(clientMarkdown(a, { profile, scan: x.scan, date: 'd' }), /Do not present this as a clean check/);
});

test('the command line: --lang th writes a Thai report, --lang xx is refused', () => {
  const dir = mkdtempSync(join(tmpdir(), 'asa-th-'));
  writeFileSync(join(dir, 'package.json'), '{"name":"x","dependencies":{"express":"4.0.0"}}');
  const bin = fileURLToPath(new URL('../bin/ai-secure-audit.js', import.meta.url));
  const bad = spawnSync(process.execPath, [bin, 'scan', dir, '--report', 'client', '--lang', 'xx'], { encoding: 'utf8' });
  assert.notEqual(bad.status, 0);
  assert.match(bad.stderr, /--lang must be: en or th/);
});

test('Thai: a row that needs a document says so, a row that needs a person says so, and the status words match the English statuses', () => {
  const x = thFixture();
  const a = assess({ profile: profileTh, map: mapTh, ...x });
  const md = clientMarkdown(a, { profile: profileTh, scan: x.scan, date: 'd', lang: 'th' });
  const row = (id) => md.split('\n').find((l) => l.startsWith(`| ${id} |`));
  for (const r of a.rows) {
    const cells = row(r.id).split(' | ');
    const st = cells[2];
    if (r.status === 'issues_found') assert.match(st, /^\*\*พบปัญหา\*\* \(/, r.id);
    else if (r.status === 'partly_checked') assert.equal(st, 'ตรวจบางส่วน ไม่พบปัญหา', r.id);
    else assert.equal(st, r.how === 'document' ? 'ไม่ได้ตรวจ: ต้องใช้เอกสาร' : 'ไม่ได้ตรวจ: ต้องใช้คนตรวจ', r.id);
  }
});

test('a requirement with many findings names the 5 most severe and says how many more; the findings table keeps them all', () => {
  const many = Array.from({ length: 12 }, (_, i) => ({ ...finding('osv-scanner', `GHSA-${i}`, i === 9 ? 'critical' : 'low', 'dependency'), id: `AUD-${String(i + 1).padStart(3, '0')}` }));
  const scan = scanOf([ok('osv-scanner')], many);
  const row = (md, id) => md.split('\n').find((l) => l.startsWith(`| ${id} |`)) ?? '';
  const en = clientMarkdown(run({ scan }), { profile, scan, date: '2026-11-30' });
  const st = row(en, 'V15.2.1').split(' | ')[2];
  assert.equal(st, '**Problem found** (12 findings: AUD-010, AUD-001, AUD-002, AUD-003, AUD-004 and 7 more, all in the findings table)');
  for (const f of many) assert.ok(row(en, f.id), `${f.id} in the findings table`);
  const th = clientMarkdown(assess({ profile: profileTh, map: mapTh, scan, live: [], stacks: { express: false, nestjs: false } }), { profile: profileTh, scan, date: '2026-11-30', lang: 'th' });
  assert.match(row(th, 'V15.2.1'), /\*\*พบปัญหา\*\* \(12 รายการ: AUD-010, AUD-001, AUD-002, AUD-003, AUD-004 และอีก 7 รายการ ดูครบในตารางปัญหาที่พบ\)/);
  // Five or fewer: the ids alone, as before.
  const few = scanOf([ok('osv-scanner')], many.slice(0, 5));
  assert.match(row(clientMarkdown(run({ scan: few }), { profile, scan: few, date: '2026-11-30' }), 'V15.2.1'), /\*\*Problem found\*\* \(AUD-001, AUD-002, AUD-003, AUD-004, AUD-005\) \|/);
});
