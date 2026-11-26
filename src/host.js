import { spawnSync } from 'node:child_process';
import { chownSync, cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { hostname, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { ensureFolderTool, liveTools } from './tools.js';
import { countBySeverity, sortAndNumber } from './findings.js';
import { lynisFindings, readReport } from './host/lynis.js';
import { runSshdT, sshdFindings } from './host/sshd.js';

// `host` checks the Linux machine it runs on (a VPS, a server): lynis for the system's settings, and sshd -T for
// password login over SSH, which lynis does not report. It reads settings and changes nothing.

export const HOST_NOT_CHECKED =
  'This checks the settings of this one machine. It does not check the apps that run on it, other machines, or ' +
  'what the cloud provider\'s firewall allows; a result inside a container says little about the real server.';

// refresh-repositories=no: by default lynis runs `apt-get update` (or `apk update`) for its security-update test,
// which changes the machine's package lists and goes online. This check changes nothing: lynis reads the lists the
// machine already has, and the report says they may be out of date.
export const LYNIS_PROFILE = '# Written by ai-secure-audit: change nothing on this machine.\nrefresh-repositories=no\n';

export function lynisArgs({ reportFile, logFile, profile }) {
  return ['./lynis', 'audit', 'system', '--quick', '--no-colors', '--profile', profile, '--report-file', reportFile, '--log-file', logFile];
}

// lynis refuses or asks questions when its own files belong to another user than the one running it, so it runs
// from a copy owned by the current user.
function ownedCopy(src) {
  const dir = join(tmpdir(), `asa-lynis-${process.pid}`);
  rmSync(dir, { recursive: true, force: true });
  cpSync(src, dir, { recursive: true });
  const uid = process.getuid?.();
  const gid = process.getgid?.();
  if (uid !== undefined) {
    const walk = (p) => {
      chownSync(p, uid, gid);
      if (statSync(p).isDirectory()) for (const e of readdirSync(p)) walk(join(p, e));
    };
    walk(dir);
  }
  return dir;
}

export async function host({ log = () => {}, version, cwd = process.cwd(), platform = process.platform } = {}) {
  if (platform !== 'linux') {
    throw new Error('host checks the Linux machine it runs on (your server or VPS). Run it there: npx ai-secure-audit host (sudo recommended)');
  }
  const lock = liveTools().lynis;
  const root = process.getuid?.() === 0;
  const name = hostname();
  const out = resolve(cwd, '.audit', 'out', 'host', name.replace(/[^A-Za-z0-9._-]/g, '_'));
  mkdirSync(out, { recursive: true });

  const runs = [];
  let findings = [];
  const notices = [];
  let report = null;

  const lynisRun = { id: 'lynis', version: lock.version, license: lock.license, status: 'ok' };
  runs.push(lynisRun);
  try {
    const script = await ensureFolderTool('lynis', log);
    const copy = ownedCopy(dirname(script));
    const reportFile = join(out, 'lynis-report.dat');
    rmSync(reportFile, { force: true });
    log(`checking this machine with lynis ${lock.version}${root ? '' : ' (not root: fewer checks; sudo gives a fuller result)'} (about 1 minute) ...`);
    const profile = join(out, 'ai-secure-audit.prf');
    writeFileSync(profile, LYNIS_PROFILE, { mode: 0o600 });
    const r = spawnSync('sh', lynisArgs({ reportFile, logFile: join(out, 'lynis.log'), profile }),
      { cwd: copy, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 20 * 60 * 1000 });
    rmSync(copy, { recursive: true, force: true });
    if (r.error) throw r.error;
    if (!existsSync(reportFile)) throw new Error(`lynis wrote no report: ${(r.stdout || r.stderr || '').trim().split('\n').slice(-2).join(' ')}`);
    report = readReport(readFileSync(reportFile, 'utf8'));
    const found = lynisFindings(report).map((f) => ({ ...f, source: { ...f.source, tool_version: lock.version } }));
    findings = findings.concat(found);
    lynisRun.findings = found.length;
  } catch (err) {
    lynisRun.status = 'failed';
    lynisRun.error = err.message;
  }

  const sshRun = { id: 'sshd -T', version: 'system', license: '-', status: 'ok' };
  runs.push(sshRun);
  const s = runSshdT();
  if (s.status === 'ok') {
    const found = sshdFindings(s.cfg);
    findings = findings.concat(found);
    sshRun.findings = found.length;
  } else if (s.status === 'absent') {
    sshRun.status = 'skipped';
    sshRun.note = 'no sshd on this machine';
  } else {
    sshRun.status = 'failed';
    sshRun.error = `sshd -T did not run (${s.error}); it usually needs root`;
  }

  const rated = new Set(findings.filter((f) => f.source.tool === 'lynis').map((f) => f.source.rule_id));
  const notes = [HOST_NOT_CHECKED,
    'Security updates: lynis read the package lists already on this machine and did not refresh them (that would change the machine), so updates published since the last apt update or apk update are not seen.'];
  if (!root) notes.push('Not run as root: lynis skipped the checks that need root, and sshd -T may not have run. Run with sudo for a fuller result.');
  const result = {
    generator: `ai-secure-audit ${version}`,
    check: 'host',
    target: { hostname: name, root, os: report ? `${report.values.os_fullname ?? report.values.os_name ?? ''}`.trim() : null },
    tools: runs,
    notices,
    ...(report ? {
      lynis: {
        hardening_index: Number(report.values.hardening_index) || null,
        tests_done: Number(report.values.lynis_tests_done) || null,
        // lynis's own items that are not findings here: kept so nothing is lost, counted in the report.
        warnings_not_rated: report.warnings.filter((w) => !rated.has(w.id)),
        suggestions_not_rated: report.suggestions.filter((x) => !rated.has(x.id)),
      },
    } : {}),
    notes,
    findings: sortAndNumber(findings),
  };
  writeFileSync(join(out, 'findings.json'), JSON.stringify(result, null, 2) + '\n');
  writeFileSync(join(out, 'report.md'), hostReport(result, new Date().toISOString().slice(0, 10)));
  return { out, result };
}

export function hostReport(result, date) {
  const { findings, tools } = result;
  const c = countBySeverity(findings);
  const L = [`# Host check: ${result.target.hostname}`, '', `${result.generator} · host · ${date}${result.target.os ? ` · ${result.target.os}` : ''}${result.target.root ? '' : ' · not root'}`, '',
    'This is a self-check with free open-source tools. It is not a certification and does not prove the machine is secure.', ''];
  const failed = tools.filter((t) => t.status === 'failed');
  if (failed.length) {
    L.push('> **Some checks did not run:** ' + failed.map((t) => `${t.id} (${t.error})`).join('; '), '', 'Do not read this as "no problems" for the parts that did not run.', '');
  }
  L.push(`**${c.critical} critical · ${c.high} high · ${c.medium} medium · ${c.low} low**`, '');
  if (!findings.length && !failed.length) L.push('No problems found by these checks. That does not cover what is listed under "What this check did not see".', '');
  for (const f of findings) {
    L.push(`### ${f.id}: ${f.title} (${f.severity.normalized})`, '', `**Found by:** ${f.source.tool}`, '', `**What was seen:** ${f.evidence.map((e) => e.detail).join('; ')}`, '', `**How to fix it:** ${f.fix}`, '');
  }
  if (result.lynis) {
    const w = result.lynis.warnings_not_rated.length;
    const s = result.lynis.suggestions_not_rated.length;
    L.push('## Other lynis items (not rated)', '',
      `lynis also gave ${w} ${w === 1 ? 'warning' : 'warnings'} and ${s} ${s === 1 ? 'suggestion' : 'suggestions'} that are not rated here (most are general hardening advice). They are in findings.json under lynis, and in lynis-report.dat.` +
      (result.lynis.hardening_index ? ` lynis's own hardening index for this machine: ${result.lynis.hardening_index} of 100 (lynis's scale, not a pass mark).` : ''), '');
  }
  L.push('## What this check did not see', '', ...result.notes.map((n) => `- ${n}`), '', '## Tools', '', '| Tool | Version | License | Result |', '|---|---|---|---|');
  for (const t of tools) {
    const res = t.status === 'ok' ? `${t.findings} findings` : t.status === 'skipped' ? `skipped: ${t.note}` : `did not run: ${t.error}`;
    L.push(`| ${t.id} | ${t.version} | ${t.license} | ${res} |`);
  }
  L.push('');
  return L.join('\n');
}
