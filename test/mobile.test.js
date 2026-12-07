import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mobsfFindings } from '../src/mobile/mobsf.js';
import { apiCall, mobileReport, mobileSource, mobsfStartArgs, MOBILE_NOT_CHECKED } from '../src/mobile.js';
import { dockerTools } from '../src/tools.js';

// Shaped like MobSF 4.7.1 /api/v1/report_json (trimmed).
const report = {
  package_name: 'com.example.shop',
  version_name: '1.0.0',
  min_sdk: '24',
  binary_analysis: [{ name: 'lib/arm64-v8a/libapp.so' }],
  appsec: {
    high: [
      { title: 'Application signed with debug certificate', description: 'Production application must not be shipped with a debug certificate.', section: 'certificate' },
      { title: 'Clear text traffic is Enabled For App[android:usesCleartextTraffic=true]', description: 'The app sends plain http.', section: 'manifest' },
    ],
    warning: [
      { title: 'Base config is configured to trust system certificates', description: 'Android default.', section: 'network' },
      { title: 'Activity (com.example.shop.PayActivity) is not Protected. [android:exported=true]', description: 'Any app can open it.', section: 'manifest' },
      { title: 'Broadcast Receiver (androidx.profileinstaller.ProfileInstallReceiver) is Protected by a permission', description: 'x', section: 'manifest' },
      { title: 'The App uses an insecure Random Number Generator.', description: 'Use SecureRandom.\nhttps://x\n\nFiles:\ndefpackage/tk.java\n', section: 'code' },
      { title: 'App uses SQLite Database and execute raw SQL query.', description: 'Raw SQL.\n\nFiles:\ncom/example/shop/Db.java\nokhttp3/a.java\n', section: 'code' },
    ],
    info: [{ title: 'The App logs information.', description: 'x\n\nFiles:\ncom/example/shop/Main.java\n', section: 'code' }],
  },
  secrets: ['"google_api_key" : "' + 'AIza' + 'SyD4fakeKeyForAsaFixture0123456789a"', '"google_api_key" : "' + 'AIza' + 'SyD4fakeKeyForAsaFixture0123456789a"'],
};

test('mobile: library code and library components are left out and counted, the app\'s own are kept', () => {
  const r = mobsfFindings(report);
  const titles = r.findings.map((f) => f.title);
  assert.equal(r.library, 2, 'the androidx receiver and the random warning in defpackage/');
  assert.ok(titles.some((t) => t.includes('PayActivity')));
  assert.ok(!titles.some((t) => t.includes('ProfileInstallReceiver')));
  assert.ok(!titles.some((t) => t.includes('Random')));
  const sql = r.findings.find((f) => f.title.startsWith('App uses SQLite'));
  assert.equal(sql.evidence[0].location, 'com/example/shop/Db.java', 'only the app\'s own file is named');
  assert.equal(sql.fix, 'Raw SQL.');
  assert.equal(sql.severity.normalized, 'medium');
  assert.ok(!titles.includes('The App logs information.'), 'info items are not findings');
  assert.ok(!titles.some((t) => t.includes('trust system certificates')), 'Android\'s default is not a finding');
  assert.equal(r.findings.find((f) => f.title.startsWith('Application signed')).severity.normalized, 'high');
  assert.equal(r.flutter, true);
});

test('mobile: a key is reported once by name, its value is never copied', () => {
  const r = mobsfFindings(report);
  const keys = r.findings.filter((f) => f.category === 'secret');
  assert.equal(keys.length, 1);
  assert.equal(keys[0].title, 'A key in the app: google_api_key');
  assert.ok(!JSON.stringify(r).includes('AIzaSy'));
});

test('mobile: no report gives nothing', () => {
  const r = mobsfFindings(null);
  assert.deepEqual(r.findings, []);
  assert.equal(r.library, 0);
});

test('mobile: MobSF runs pinned, with no way out to the internet and no open port', () => {
  const lock = dockerTools().mobsf;
  assert.match(lock.image, /@sha256:[0-9a-f]{64}$/);
  const a = mobsfStartArgs('n', 'k', lock.image);
  assert.deepEqual(a.network, ['network', 'create', '--internal', 'n']);
  assert.equal(a.run[a.run.indexOf('--network') + 1], 'n');
  assert.ok(!a.run.some((x) => x === '-p' || x.startsWith('--publish')), 'no published port');
  assert.ok(apiCall('k', 'scan', []).at(-1).startsWith('http://localhost:8000/'));
});

test('mobile: only an existing .apk file', () => {
  assert.throws(() => mobileSource(''), /needs an Android app file/);
  assert.throws(() => mobileSource('app.ipa', { exists: () => true, isFile: () => true }), /only \.apk/);
  assert.throws(() => mobileSource('app.apk', { exists: () => false }), /no such file/);
  assert.match(mobileSource('app.apk', { exists: () => true, isFile: () => true }), /app\.apk$/);
});

test('mobile: the report says what it did not see and when MobSF did not run', () => {
  const md = mobileReport({ generator: 'ai-secure-audit 0', target: { app: '/x/app.apk', package: null, version: null }, notes: ['n1'],
    not_checked: MOBILE_NOT_CHECKED, findings: [], tools: [{ id: 'mobsf', version: '1', license: 'GPL-3.0', checks: 'x', status: 'failed', error: 'no docker' }] }, '2026-12-07');
  assert.match(md, /Some checks did not run:\*\* mobsf \(no docker\)/);
  assert.doesNotMatch(md, /No problems found/);
  assert.match(md, /- n1/);
  for (const n of MOBILE_NOT_CHECKED) assert.ok(md.includes(n));
  assert.match(md, /Dart code in a Flutter app/);
});
