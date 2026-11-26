import { test } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { NUCLEI_NOT_CHECKED, nucleiArgs, nucleiEnv, nucleiUrl, parseNuclei } from '../src/live/nuclei.js';
import { liveTools } from '../src/tools.js';

test('nuclei: stays on this machine and the target, runs only the pinned exposures and misconfiguration folders, gently', () => {
  const a = nucleiArgs({ url: 'http://127.0.0.1:3000', templates: '/c/tpl', out: '/o/n.jsonl' });
  for (const flag of ['-duc', '-ni', '-or', '-silent']) assert.ok(a.includes(flag), flag);
  for (const banned of ['-dast', '-fuzz', '-headless', '-code', '-file', '-pd', '-dashboard', '-cloud-upload', '-ut', '-up']) assert.ok(!a.includes(banned), banned);
  assert.deepEqual(a.filter((x, i) => a[i - 1] === '-t'), [join('/c/tpl', 'http', 'exposures'), join('/c/tpl', 'http', 'misconfiguration')]);
  assert.equal(a[a.indexOf('-u') + 1], 'http://127.0.0.1:3000');
  assert.equal(a[a.indexOf('-rl') + 1], '25');
  assert.equal(a[a.indexOf('-ept') + 1], 'code,headless,file,javascript');
  assert.equal(a[a.indexOf('-etags') + 1], 'dos,fuzz,intrusive,brute-force');
  assert.equal(a[a.indexOf('-jle') + 1], '/o/n.jsonl');
});

test('nuclei: config and caches go to the kit\'s own folder, not the user\'s home', () => {
  const e = nucleiEnv('/cache/live/nuclei/home');
  assert.equal(e.HOME, '/cache/live/nuclei/home');
  assert.equal(e.USERPROFILE, '/cache/live/nuclei/home');
  // join() gives \\ on Windows, so compare with join() too.
  for (const k of ['XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'APPDATA', 'LOCALAPPDATA']) assert.ok(e[k].startsWith(join('/cache/live/nuclei/home')), k);
});

test('nuclei: the URL follows the target scheme and leaves out the default port', () => {
  assert.equal(nucleiUrl({ scheme: 'https', host: 'example.com', port: 443 }), 'https://example.com');
  assert.equal(nucleiUrl({ scheme: 'http', host: '127.0.0.1', port: 3000 }), 'http://127.0.0.1:3000');
  assert.equal(nucleiUrl({ scheme: 'http', host: '::1', port: 8080 }), 'http://[::1]:8080');
});

test('nuclei: rated results are findings, one per check and matcher; info is kept apart', () => {
  const row = (id, sev, at, extra = {}) => JSON.stringify({ 'template-id': id, 'matched-at': at, info: { name: `N ${id}`, severity: sev, ...extra.info }, ...extra.top });
  const jsonl = [
    row('prometheus-metrics', 'medium', 'http://h/metrics', { info: { remediation: 'Restrict access to /metrics.', classification: { 'cwe-id': ['cwe-200'] }, reference: ['https://prometheus.io', 'not a url'] }, top: { 'extracted-results': ['process_cpu_seconds_total'] } }),
    row('prometheus-metrics', 'medium', 'http://h/metrics'),
    row('git-config', 'high', 'http://h/.git/config'),
    row('http-missing-security-headers', 'info', 'http://h', { top: { 'matcher-name': 'x-frame-options' } }),
    row('http-missing-security-headers', 'info', 'http://h', { top: { 'matcher-name': 'content-security-policy' } }),
    row('swagger-api', 'info', 'http://h/api-docs/swagger.json'),
    'not json',
    '',
  ].join('\n');
  const { findings, nucleiInfo } = parseNuclei(jsonl, { url: 'http://h' });
  assert.deepEqual(findings.map((f) => `${f.severity.normalized} ${f.source.rule_id} ${f.evidence.map((e) => e.location).join(',')}`),
    ['high git-config http://h/.git/config', 'medium prometheus-metrics http://h/metrics']);
  const m = findings[1];
  assert.equal(m.category, 'web');
  assert.equal(m.source.tool, 'nuclei');
  assert.equal(m.fix, 'Restrict access to /metrics.');
  assert.deepEqual(m.references, { cwe: ['CWE-200'], urls: ['https://prometheus.io'] });
  assert.match(m.evidence[0].detail, /Seen: process_cpu_seconds_total/);
  assert.match(findings[0].fix, /^N git-config If this should not be public, block it/);
  assert.deepEqual(nucleiInfo.map((i) => i.id), ['http-missing-security-headers:content-security-policy', 'http-missing-security-headers:x-frame-options', 'swagger-api']);
  assert.deepEqual(parseNuclei('', { url: 'http://h' }), { findings: [], notices: [], nucleiInfo: [] });
});

test('nuclei: the report says what it cannot find', () => {
  assert.match(NUCLEI_NOT_CHECKED, /does not find XSS, injection, broken login or access control/);
});

test('nuclei: pinned binary per platform (no Windows arm64 build) and pinned templates', () => {
  const t = liveTools().nuclei;
  assert.equal(t.version, '3.11.1');
  assert.ok(!t.platforms['win32-arm64']);
  for (const p of Object.values(t.platforms)) assert.match(p.sha256, /^[0-9a-f]{64}$/);
  assert.equal(t.templates.version, '10.5.2');
  assert.match(t.templates.sha256, /^[0-9a-f]{64}$/);
});
