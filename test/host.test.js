import { test } from 'node:test';
import assert from 'node:assert/strict';
import { lynisFindings, readReport } from '../src/host/lynis.js';
import { readSshdT, sshdFindings } from '../src/host/sshd.js';
import { LYNIS_PROFILE, host, hostReport, lynisArgs } from '../src/host.js';
import { liveTools } from '../src/tools.js';

const REPORT = [
  'lynis_version=3.1.7', 'os_fullname=Debian 12', 'hardening_index=56', 'lynis_tests_done=232',
  'firewall_active=0', 'firewall_empty_ruleset=1', 'vulnerable_packages_found=0',
  'warning[]=LOGG-2138|klogd is not running, which could lead to missing kernel messages in log files|-|-|',
  'warning[]=PKGS-7392|Found one or more vulnerable packages.|-|-|',
  'suggestion[]=SSH-7408|Consider hardening SSH configuration|PermitRootLogin (set YES to (FORCED-COMMANDS-ONLY|NO|PROHIBIT-PASSWORD|WITHOUT-PASSWORD))|-|',
  'suggestion[]=SSH-7408|Consider hardening SSH configuration|X11Forwarding (set YES to NO)|-|',
  'suggestion[]=SSH-7408|Consider hardening SSH configuration|Port (set 22 to )|-|',
  'suggestion[]=FILE-6310|To decrease the impact of a full /tmp file system, place /tmp on a separate partition|-|-|',
  'firewall_software[]=iptables', 'not a key line', '',
].join('\n');

test('host: lynis report lines are read into values, warnings and suggestions', () => {
  const r = readReport(REPORT);
  assert.equal(r.values.hardening_index, '56');
  assert.equal(r.values.firewall_empty_ruleset, '1');
  assert.ok(!('firewall_software' in r.values), 'list keys other than warning and suggestion are not values');
  assert.deepEqual(r.warnings.map((w) => w.id), ['LOGG-2138', 'PKGS-7392']);
  assert.equal(r.suggestions.length, 4);
  assert.equal(r.suggestions[0].details.startsWith('PermitRootLogin (set YES'), true);
  assert.equal(r.warnings[0].details, '');
});

test('host: only the short list becomes findings, with this kit\'s severity', () => {
  const f = lynisFindings(readReport(REPORT));
  assert.deepEqual(f.map((x) => `${x.severity.normalized} ${x.title}`), [
    'high Installed packages have security updates waiting',
    'medium No firewall rules are active on this machine',
    'high SSH lets root log in',
    'low SSH allows X11 forwarding',
  ]);
  const quiet = readReport('firewall_active=1\nfirewall_empty_ruleset=0\nsuggestion[]=SSH-7408|x|PermitRootLogin (set PROHIBIT-PASSWORD to NO)|-|\n');
  assert.deepEqual(lynisFindings(quiet), []);
  assert.equal(lynisFindings(readReport('vulnerable_packages_found=3\n'))[0].title, 'Installed packages have security updates waiting');
  assert.deepEqual(lynisFindings(readReport('firewall_active=1\nfirewall_empty_ruleset=1\n')).map((x) => x.title), ['No firewall rules are active on this machine']);
});

test('host: sshd -T password login is a finding; key-only login is not', () => {
  const yes = readSshdT('permitrootlogin yes\npasswordauthentication yes\nkbdinteractiveauthentication no\n');
  assert.equal(yes.passwordauthentication, 'yes');
  assert.deepEqual(sshdFindings(yes).map((x) => `${x.severity.normalized} ${x.title}`), ['high SSH accepts passwords']);
  assert.match(sshdFindings(yes)[0].evidence[0].detail, /passwordauthentication yes/);
  assert.match(sshdFindings(readSshdT('passwordauthentication no\nkbdinteractiveauthentication yes\n'))[0].evidence[0].detail, /kbdinteractiveauthentication yes/);
  assert.deepEqual(sshdFindings(readSshdT('passwordauthentication no\nkbdinteractiveauthentication no\n')), []);
  assert.deepEqual(sshdFindings({}), []);
});

test('host: runs only on Linux, and says where to run it', async () => {
  await assert.rejects(host({ platform: 'darwin', version: '0' }), /Linux machine it runs on/);
  await assert.rejects(host({ platform: 'win32', version: '0' }), /npx ai-secure-audit host/);
});

test('host: the report counts lynis items it does not rate, and names what was not run', () => {
  const result = { generator: 'ai-secure-audit 0', target: { hostname: 'vps', root: false, os: 'Debian 12' },
    tools: [{ id: 'lynis', version: '3.1.7', license: 'GPL-3.0', status: 'ok', findings: 0 }, { id: 'sshd -T', version: 'system', license: '-', status: 'failed', error: 'needs root' }],
    lynis: { hardening_index: 56, warnings_not_rated: [{ id: 'LOGG-2138' }], suggestions_not_rated: [{}, {}, {}] }, notes: ['n1'], findings: [] };
  const r = hostReport(result, '2026-01-01');
  assert.match(r, /not root/);
  assert.match(r, /Some checks did not run:\*\* sshd -T \(needs root\)/);
  assert.match(r, /1 warning and 3 suggestions that are not rated here/);
  assert.match(r, /56 of 100 \(lynis's scale, not a pass mark\)/);
  assert.doesNotMatch(r, /No problems found/);
});

test('host: lynis pinned by a content hash, Linux only, its symlink left out', () => {
  const t = liveTools().lynis;
  assert.equal(t.version, '3.1.7');
  assert.match(t.tree_sha256, /^[0-9a-f]{64}$/);
  assert.equal(t.skip_symlinks, true);
  assert.ok(t.platforms.every((p) => p.startsWith('linux-')));
});

test('host: lynis never refreshes package lists (that would change the machine and go online)', () => {
  assert.match(LYNIS_PROFILE, /^refresh-repositories=no$/m);
  const a = lynisArgs({ reportFile: '/o/r.dat', logFile: '/o/l.log', profile: '/o/p.prf' });
  assert.equal(a[a.indexOf('--profile') + 1], '/o/p.prf');
  assert.equal(a[a.indexOf('--report-file') + 1], '/o/r.dat');
  assert.equal(a[a.indexOf('--log-file') + 1], '/o/l.log');
  assert.ok(a.includes('--quick') && a.includes('--no-colors'));
});
