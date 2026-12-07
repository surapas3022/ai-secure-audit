import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { cacheDir, ensureTool, lockedTools } from './tools.js';
import { countBySeverity, sortAndNumber } from './findings.js';
import { osPackageFindings, osvImageArgs } from './image/os-packages.js';
import { secretFindings, trivySecretArgs } from './image/secrets.js';

// `image` checks a built container image: OS packages with a published fix (osv-scanner) and secrets left in any
// layer (trivy, secret scanner only). It reads a `docker save` file, or exports a local image to one first. It never
// pulls from a registry and never runs the image.

export const IMAGE_NOT_CHECKED = [
  'Whether the base image\'s OS still gets security updates. An old release (for example Debian 11) shows fewer fixes than really exist, often without a severity; move to a supported release.',
  'Libraries inside the image (npm, pip and others). Run `npx ai-secure-audit scan` on the source: it checks the app\'s libraries from its lockfile.',
  'The Dockerfile and Compose settings (run as root, open ports): `scan` checks those.',
  'What the running container does, its network, and the server it runs on.',
];

export function imageSource(ref, { exists = existsSync, isFile = (p) => statSync(p).isFile() } = {}) {
  if (!ref) throw new Error('image needs a local image name or a `docker save` file: npx ai-secure-audit image <name[:tag] | file.tar>');
  if (exists(ref) && isFile(ref)) return { kind: 'tar', path: resolve(ref) };
  if (ref.startsWith('-')) throw new Error(`not an image name: ${ref}`);
  return { kind: 'docker', name: ref };
}

function docker(args) {
  return spawnSync('docker', args, { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
}

// Exports a local image with `docker save`. `docker image inspect` first: save would not pull, but this gives a
// clear message, and it never reaches a registry.
function exportImage(name, log) {
  const v = docker(['version', '--format', '{{.Server.Version}}']);
  if (v.error || v.status !== 0) throw new Error('Docker is not running (or not installed). Start it, or pass a file made with `docker save <image> -o image.tar`.');
  const i = docker(['image', 'inspect', '--format', '{{.Id}}', name]);
  if (i.status !== 0) throw new Error(`no local image called ${name}. Build or pull it first (this check never pulls), or pass a \`docker save\` file.`);
  const tar = join(tmpdir(), `asa-image-${process.pid}.tar`);
  log(`exporting ${name} with docker save ...`);
  const s = docker(['save', name, '-o', tar]);
  if (s.status !== 0) throw new Error(`docker save failed: ${(s.stderr || '').trim().split('\n').at(-1)}`);
  return { tar, id: i.stdout.trim() };
}

function runTool(bin, args, okExit, env = {}) {
  const r = spawnSync(bin, args, { encoding: 'utf8', env: { ...process.env, ...env }, maxBuffer: 64 * 1024 * 1024, timeout: 30 * 60 * 1000 });
  if (r.error) throw r.error;
  if (!okExit.includes(r.status)) throw new Error(`exit code ${r.status}: ${(r.stderr || r.stdout || '').trim().split('\n').slice(-3).join(' ')}`);
}

export async function image(ref, { log = () => {}, version, cwd = process.cwd() } = {}) {
  const src = imageSource(ref);
  const label = src.kind === 'tar' ? src.path.split(/[\\/]/).at(-1) : src.name;
  const out = resolve(cwd, '.audit', 'out', 'image', label.replace(/[^A-Za-z0-9._-]/g, '_'));
  const raw = join(out, 'raw');
  mkdirSync(raw, { recursive: true });
  writeFileSync(join(resolve(cwd, '.audit', 'out'), '.gitignore'), '*\n');

  let tar = src.path;
  let id = null;
  if (src.kind === 'docker') ({ tar, id } = exportImage(src.name, log));

  const tools = lockedTools();
  const runs = [];
  let findings = [];
  let os = null;
  let counts = null;
  const cache = cacheDir();
  try {
    const osvRun = { id: 'osv-scanner', version: tools['osv-scanner'].version, license: tools['osv-scanner'].license, status: 'ok', checks: 'OS packages' };
    runs.push(osvRun);
    try {
      const bin = await ensureTool('osv-scanner', log);
      const file = join(raw, 'osv-scanner.json');
      rmSync(file, { force: true });
      log(`checking OS packages with osv-scanner ${osvRun.version} (first run downloads the OS's public vulnerability database) ...`);
      runTool(bin, osvImageArgs(tar, file), [0, 1], { OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: join(cache, 'osv-db') });
      const r = osPackageFindings(JSON.parse(readFileSync(file, 'utf8')));
      os = r.os;
      counts = { unfixed: r.unfixed, unrated: r.unrated, osResults: r.osResults, libraryPackages: r.libraryPackages };
      const found = r.findings.map((f) => ({ ...f, source: { ...f.source, tool_version: osvRun.version } }));
      findings = findings.concat(found);
      osvRun.findings = found.length;
    } catch (err) {
      osvRun.status = 'failed';
      osvRun.error = err.message;
    }

    const trivyRun = { id: 'trivy', version: tools.trivy.version, license: tools.trivy.license, status: 'ok', checks: 'secrets in every layer' };
    runs.push(trivyRun);
    try {
      const bin = await ensureTool('trivy', log);
      const file = join(raw, 'trivy-secrets.json');
      rmSync(file, { force: true });
      log(`looking for secrets in every layer with trivy ${trivyRun.version} ...`);
      runTool(bin, trivySecretArgs(tar, file, join(cache, 'trivy')), [0]);
      const found = secretFindings(JSON.parse(readFileSync(file, 'utf8'))).map((f) => ({ ...f, source: { ...f.source, tool_version: trivyRun.version } }));
      findings = findings.concat(found);
      trivyRun.findings = found.length;
    } catch (err) {
      trivyRun.status = 'failed';
      trivyRun.error = err.message;
    }
  } finally {
    if (src.kind === 'docker') rmSync(tar, { force: true });
  }

  const notes = [];
  if (counts) {
    if (!counts.osResults) notes.push('No OS package list was found in the image (for example an image built FROM scratch, or a distroless image osv-scanner cannot read), so no OS package was checked.');
    if (counts.unfixed) notes.push(`${counts.unfixed} more known ${counts.unfixed === 1 ? 'vulnerability' : 'vulnerabilities'} in OS packages ${counts.unfixed === 1 ? 'has' : 'have'} no fix for ${os ?? 'this OS release'} yet. They are not listed: there is nothing to install. Rebuild from time to time so fixes arrive.`);
    if (counts.unrated) notes.push(`${counts.unrated} of the OS findings ${counts.unrated === 1 ? 'has' : 'have'} no severity in the database and ${counts.unrated === 1 ? 'is' : 'are'} shown as medium.`);
  }
  const result = {
    generator: `ai-secure-audit ${version}`,
    check: 'image',
    target: { image: src.kind === 'tar' ? src.path : src.name, source: src.kind, id, os },
    tools: runs,
    notes,
    not_checked: IMAGE_NOT_CHECKED,
    findings: sortAndNumber(findings),
  };
  writeFileSync(join(out, 'findings.json'), JSON.stringify(result, null, 2) + '\n');
  writeFileSync(join(out, 'report.md'), imageReport(result, new Date().toISOString().slice(0, 10)));
  return { out, result };
}

export function imageReport(result, date) {
  const { findings, tools } = result;
  const c = countBySeverity(findings);
  const L = [`# Image check: ${result.target.image}`, '',
    `${result.generator} · image · ${date}${result.target.os ? ` · ${result.target.os}` : ''}${result.target.id ? ` · ${result.target.id.slice(0, 19)}` : ''}`, '',
    'This is a self-check with free open-source tools. It is not a certification and does not prove the image is secure.', ''];
  const failed = tools.filter((t) => t.status === 'failed');
  if (failed.length) L.push('> **Some checks did not run:** ' + failed.map((t) => `${t.id} (${t.error})`).join('; '), '', 'Do not read this as "no problems" for the parts that did not run.', '');
  L.push(`**${c.critical} critical · ${c.high} high · ${c.medium} medium · ${c.low} low**`, '');
  for (const n of result.notes) L.push(`- ${n}`);
  if (result.notes.length) L.push('');
  if (!findings.length && !failed.length) L.push('No problems found by these checks. That does not cover what is listed under "What this check did not see".', '');
  for (const f of findings) {
    L.push(`### ${f.id}: ${f.title} (${f.severity.normalized})`, '', `**Found by:** ${f.source.tool}`, '', `**Where:** ${f.evidence[0].location}`, '',
      `**What was seen:** ${f.evidence.map((e) => e.detail).join('; ')}`, '', `**How to fix it:** ${f.fix}`, '');
  }
  L.push('## What this check did not see', '', ...result.not_checked.map((n) => `- ${n}`), '', '## Tools', '', '| Tool | Version | License | Checks | Result |', '|---|---|---|---|---|');
  for (const t of tools) L.push(`| ${t.id} | ${t.version} | ${t.license} | ${t.checks} | ${t.status === 'ok' ? `${t.findings} findings` : `did not run: ${t.error}`} |`);
  L.push('');
  return L.join('\n');
}
