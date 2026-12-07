import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { dockerTools } from './tools.js';
import { countBySeverity, sortAndNumber } from './findings.js';
import { mobsfFindings } from './mobile/mobsf.js';

// `mobile` checks an Android APK with MobSF (static analysis only). MobSF runs in Docker on a network with no way
// out: by default it would look the app's package name up on Google Play, fetch tracker and malware-domain lists,
// and call any Firebase database it finds in the app. The APK goes in with `docker cp`; no port is opened.

export const MOBILE_NOT_CHECKED = [
  'Dart code in a Flutter app (compiled into libapp.so): keys written in the code, where tokens are kept (shared_preferences is plain text on the device, flutter_secure_storage is not), and code that turns off certificate checks. MobSF cannot read compiled Dart, and `scan` has no rules for Dart yet.',
  'Code from libraries inside the app (AndroidX, Flutter, Google and other SDKs): findings that point only at library code are left out.',
  'What the app does when it runs, and the server API it talks to.',
  'Google Play details, trackers and known bad domains: those need the internet, which MobSF is not given here.',
  'iOS apps (.ipa).',
];

export function mobileSource(ref, { exists = existsSync, isFile = (p) => statSync(p).isFile() } = {}) {
  if (!ref) throw new Error('mobile needs an Android app file: npx ai-secure-audit mobile <app.apk>');
  if (!/\.apk$/i.test(ref)) throw new Error(`only .apk files are checked for now: ${ref}`);
  if (!exists(ref) || !isFile(ref)) throw new Error(`no such file: ${ref}`);
  return resolve(ref);
}

function docker(args, opts = {}) {
  return spawnSync('docker', args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, ...opts });
}

function must(r, what) {
  if (r.error) throw r.error;
  if (r.status !== 0) throw new Error(`${what} failed: ${(r.stderr || r.stdout || '').trim().split('\n').at(-1)}`);
  return r.stdout;
}

// The container's own curl talks to MobSF on localhost inside the container.
export function apiCall(key, path, data) {
  return ['curl', '-sS', '--fail-with-body', '-H', `Authorization: ${key}`, ...data, `http://localhost:8000/api/v1/${path}`];
}

// A network with no route out, and no published port: the API is reached only through `docker exec`.
export function mobsfStartArgs(name, key, image) {
  return { network: ['network', 'create', '--internal', name], run: ['run', '-d', '--name', name, '--network', name, '-e', `MOBSF_API_KEY=${key}`, image] };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function runMobsf(apk, rawFile, log) {
  const lock = dockerTools().mobsf;
  must(docker(['version', '--format', '{{.Server.Version}}']), 'Docker (is it installed and running?)');
  if (docker(['image', 'inspect', '--format', '{{.Id}}', lock.image]).status !== 0) {
    log(`downloading MobSF ${lock.version} (about 750 MB, once) ...`);
    must(docker(['pull', lock.image], { timeout: 60 * 60 * 1000 }), 'docker pull');
  }
  const name = `asa-mobsf-${process.pid}-${randomBytes(3).toString('hex')}`;
  const key = randomBytes(24).toString('hex');
  try {
    const start = mobsfStartArgs(name, key, lock.image);
    must(docker(start.network), 'docker network create');
    must(docker(start.run), 'starting MobSF');
    log(`starting MobSF ${lock.version} with no internet (about a minute) ...`);
    const until = Date.now() + 5 * 60 * 1000;
    for (;;) {
      if (docker(['exec', name, ...apiCall(key, 'scans', [])]).status === 0) break;
      if (Date.now() > until) throw new Error('MobSF did not start within 5 minutes');
      await sleep(2000);
    }
    must(docker(['cp', apk, `${name}:/tmp/app.apk`]), 'copying the app into MobSF');
    log('MobSF is reading the app (about a minute) ...');
    const up = JSON.parse(must(docker(['exec', name, ...apiCall(key, 'upload', ['-F', 'file=@/tmp/app.apk'])]), 'upload'));
    must(docker(['exec', name, ...apiCall(key, 'scan', ['--data', `hash=${up.hash}`])], { timeout: 30 * 60 * 1000 }), 'scan');
    must(docker(['exec', name, ...apiCall(key, 'report_json', ['--data', `hash=${up.hash}`, '-o', '/tmp/report.json'])]), 'report');
    must(docker(['cp', `${name}:/tmp/report.json`, rawFile]), 'copying the report out');
  } finally {
    docker(['rm', '-f', name]);
    docker(['network', 'rm', name]);
  }
}

export async function mobile(ref, { log = () => {}, version, cwd = process.cwd() } = {}) {
  const apk = mobileSource(ref);
  const out = resolve(cwd, '.audit', 'out', 'mobile', basename(apk).replace(/[^A-Za-z0-9._-]/g, '_'));
  const raw = join(out, 'raw');
  mkdirSync(raw, { recursive: true });
  writeFileSync(join(resolve(cwd, '.audit', 'out'), '.gitignore'), '*\n');

  const lock = dockerTools().mobsf;
  const run = { id: 'mobsf', version: lock.version, license: lock.license, status: 'ok', checks: 'Android settings, signing, keys (static, offline)' };
  let r = null;
  try {
    const file = join(raw, 'mobsf.json');
    rmSync(file, { force: true });
    await runMobsf(apk, file, log);
    r = mobsfFindings(JSON.parse(readFileSync(file, 'utf8')));
    run.findings = r.findings.length;
  } catch (err) {
    run.status = 'failed';
    run.error = err.message;
  }
  const notes = [];
  if (r?.library) notes.push(`${r.library} MobSF ${r.library === 1 ? 'finding points' : 'findings point'} only at library code or a component a library adds, and ${r.library === 1 ? 'is' : 'are'} left out.`);
  if (r?.flutter) notes.push('This is a Flutter app: its own code is Dart inside libapp.so, which this check cannot read (see "What this check did not see").');
  const result = {
    generator: `ai-secure-audit ${version}`,
    check: 'mobile',
    target: { app: apk, package: r?.package ?? null, version: r?.version ?? null, min_sdk: r?.minSdk ?? null },
    tools: [run],
    notes,
    not_checked: MOBILE_NOT_CHECKED,
    findings: sortAndNumber((r?.findings ?? []).map((f) => ({ ...f, source: { ...f.source, tool_version: lock.version } }))),
  };
  writeFileSync(join(out, 'findings.json'), JSON.stringify(result, null, 2) + '\n');
  writeFileSync(join(out, 'report.md'), mobileReport(result, new Date().toISOString().slice(0, 10)));
  return { out, result };
}

export function mobileReport(result, date) {
  const { findings, tools } = result;
  const c = countBySeverity(findings);
  const t = result.target;
  const L = [`# App check: ${basename(t.app)}`, '',
    `${result.generator} · mobile · ${date}${t.package ? ` · ${t.package}` : ''}${t.version ? ` ${t.version}` : ''}`, '',
    'This is a self-check with free open-source tools. It is not a certification and does not prove the app is secure.', ''];
  const failed = tools.filter((x) => x.status === 'failed');
  if (failed.length) L.push('> **Some checks did not run:** ' + failed.map((x) => `${x.id} (${x.error})`).join('; '), '', 'Do not read this as "no problems" for the parts that did not run.', '');
  L.push(`**${c.critical} critical · ${c.high} high · ${c.medium} medium · ${c.low} low**`, '');
  for (const n of result.notes) L.push(`- ${n}`);
  if (result.notes.length) L.push('');
  if (!findings.length && !failed.length) L.push('No problems found by these checks. That does not cover what is listed under "What this check did not see".', '');
  for (const f of findings) {
    L.push(`### ${f.id}: ${f.title} (${f.severity.normalized})`, '', `**Found by:** ${f.source.tool}`, '', `**Where:** ${f.evidence[0].location}`, '',
      `**How to fix it:** ${f.fix}`, '');
  }
  L.push('## What this check did not see', '', ...result.not_checked.map((n) => `- ${n}`), '', '## Tools', '', '| Tool | Version | License | Checks | Result |', '|---|---|---|---|---|');
  for (const x of tools) L.push(`| ${x.id} | ${x.version} | ${x.license} | ${x.checks} | ${x.status === 'ok' ? `${x.findings} findings` : `did not run: ${x.error}`} |`);
  L.push('');
  return L.join('\n');
}
