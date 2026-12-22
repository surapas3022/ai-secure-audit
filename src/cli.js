import { copyFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { scan, outDir } from './scan.js';
import { reportMarkdown, consoleSummary } from './report.js';
import { live, liveSummary } from './live.js';
import { host } from './host.js';
import { image } from './image.js';
import { mobile } from './mobile.js';
import { init, initSummary } from './init.js';
import { countBySeverity } from './findings.js';
import { reportSimple } from './report-simple.js';
import { readAiFindings } from './ai-findings.js';
import { assess, clientMarkdown, detectStacks, LANGS, loadCoverageMap, loadProfile, readLiveResults } from './report-client.js';
import { atOrAbove, SEVERITY_ORDER } from './findings.js';
import { cacheDir, lockedTools, platformKey } from './tools.js';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

const HELP = `ai-secure-audit ${pkg.version}: free security check for apps built with AI

Usage: npx ai-secure-audit [command] [path] [options]

Commands
  scan [path]     basic check of a project folder (default command, default path ".")
  retest [path]   run the check again and compare with the last result
  live <host>     check the TLS of one host from your targets file (about 2 minutes; see docs/cli.md)
  host            run on your Linux server or VPS: check its settings with lynis and SSH password login (sudo recommended; changes nothing)
  image <name|file.tar>  check a built container image: OS packages that have a fix, and secrets left in any layer
                  (a local image is exported with docker save; never pulled, never run)
  mobile <app.apk>  check an Android app with MobSF in Docker: settings, signing, keys (offline, the app never runs)
  tools           list pinned tool versions, licenses and the cache folder
  init [path]     put the quick-audit skill into this project, so your AI assistant can check the app and explain the result
                  (Claude Code, Codex, Cursor, Antigravity; Express, Next.js and Supabase apps so far; --lang th for Thai; run again to update)
  mcp             run as an MCP server (not available yet)

Options
  --json               print findings.json to stdout instead of the summary
  --report simple      also write report-simple.md: a short to-do list in plain words
  --report client      also write report-client.md: a hand-over report against OWASP ASVS 5.0 Level 1 that says,
                       for each of its 70 requirements, whether a tool found a problem, checked part of it, or did not check it
                       (it also reads any "live" results already saved in .audit/out/live/, and AI observations in
                       .audit/ai-findings.json: only those a second AI could not disprove are counted, and they never
                       change the exit code). Use both: --report simple,client
  --lang th            for --report (simple and client) and init: write in Thai (default: en). Finding titles, and fixes
                       that have no translation, stay in English
  --targets <file>     for live: the list of hosts you may check (default: targets.yml)
  --zap                for live: also run the ZAP baseline web check in Docker (passive: reads responses only)
  --nuclei             for live: also look for known exposures and misconfigurations with nuclei (no Docker; many ordinary requests, 25 a second)
  --ports              for live: also check well-known risky ports (databases, Docker, remote desktop, dev servers): connect and close, nothing is sent
  --no-tls             for live: skip the TLS check (it takes about 2 minutes), for example when you only want --ports
  --allow-prod         for live: also allow hosts marked prod in the targets file
  --fail-on <level>    exit 1 if a finding is at or above: ${SEVERITY_ORDER.slice(0, 4).join(', ')}
  --advanced           add the Docker-based advanced tools (not available yet)
  -h, --help           show this help
  -v, --version        show the version

Results are written to <path>/.audit/out/ (git-ignored automatically).`;

function parseArgs(argv) {
  const opts = { command: 'scan', path: '.', json: false, failOn: null, advanced: false, report: null, lang: 'en', targets: 'targets.yml', allowProd: false, zap: false, nuclei: false, ports: false, noTls: false };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') opts.json = true;
    else if (a === '--advanced') opts.advanced = true;
    else if (a === '--allow-prod') opts.allowProd = true;
    else if (a === '--zap') opts.zap = true;
    else if (a === '--nuclei') opts.nuclei = true;
    else if (a === '--ports') opts.ports = true;
    else if (a === '--no-tls') opts.noTls = true;
    else if (a === '--targets') opts.targets = argv[++i];
    else if (a === '--report') opts.report = argv[++i];
    else if (a.startsWith('--report=')) opts.report = a.slice(9);
    else if (a === '--lang') opts.lang = argv[++i];
    else if (a.startsWith('--lang=')) opts.lang = a.slice(7);
    else if (a === '--fail-on') opts.failOn = argv[++i];
    else if (a.startsWith('--fail-on=')) opts.failOn = a.slice(10);
    else if (a === '-h' || a === '--help') opts.command = 'help';
    else if (a === '-v' || a === '--version') opts.command = 'version';
    else if (a.startsWith('-')) throw new Error(`unknown option: ${a}`);
    else rest.push(a);
  }
  if (opts.command === 'scan' && ['scan', 'retest', 'live', 'host', 'image', 'mobile', 'tools', 'init', 'mcp', 'help'].includes(rest[0])) opts.command = rest.shift();
  if (rest[0]) opts.path = rest[0];
  if (!LANGS.includes(opts.lang)) throw new Error(`--lang must be: ${LANGS.join(' or ')}`);
  opts.reports = opts.report ? opts.report.split(',') : [];
  if (opts.reports.some((r) => !['simple', 'client'].includes(r))) throw new Error('--report must be: simple, client or simple,client');
  if (opts.failOn && !SEVERITY_ORDER.slice(0, 4).includes(opts.failOn)) throw new Error(`--fail-on must be one of ${SEVERITY_ORDER.slice(0, 4).join(', ')}`);
  return opts;
}

function compare(prev, curr) {
  const before = new Map(prev.findings.map((f) => [f.fingerprint, f]));
  const after = new Map(curr.findings.map((f) => [f.fingerprint, f]));
  return {
    fixed: [...before.values()].filter((f) => !after.has(f.fingerprint)),
    still: [...after.values()].filter((f) => before.has(f.fingerprint)),
    added: [...after.values()].filter((f) => !before.has(f.fingerprint)),
  };
}

async function runScan(opts, { retest }) {
  const log = opts.json ? () => {} : (m) => process.stderr.write(`${m}\n`);
  let prev = null;
  const prevFile = join(outDir(opts.path), 'findings.json');
  if (retest) {
    if (!existsSync(prevFile)) throw new Error('no previous result to compare with: run `npx ai-secure-audit` first');
    prev = JSON.parse(readFileSync(prevFile, 'utf8'));
    copyFileSync(prevFile, join(outDir(opts.path), 'findings.prev.json'));
  }

  const { root, out, result } = await scan(opts.path, { log, version: pkg.version });
  writeFileSync(join(out, 'report.md'), reportMarkdown(result, new Date().toISOString().slice(0, 10)));
  const date = new Date().toISOString().slice(0, 10);
  if (opts.reports.includes('simple')) writeFileSync(join(out, 'report-simple.md'), reportSimple(result, date, opts.lang));
  let ai = null;
  if (opts.reports.includes('client')) {
    const profile = loadProfile(opts.lang);
    ai = readAiFindings(root);
    const a = assess({ profile, map: loadCoverageMap(opts.lang), scan: result, live: readLiveResults(root), stacks: detectStacks(root), ai });
    writeFileSync(join(out, 'report-client.md'), clientMarkdown(a, { profile, scan: result, date, lang: opts.lang }));
  }
  const r = relative(process.cwd(), out);
  const outRel = (r && !r.startsWith('..') ? r : out).split('\\').join('/');

  if (opts.json) process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  else {
    process.stdout.write(consoleSummary(result, outRel) + '\n');
    if (opts.reports.includes('simple')) process.stdout.write(`\nPlain to-do list: ${outRel}/report-simple.md\n`);
    if (opts.reports.includes('client')) {
      process.stdout.write(`\nClient report: ${outRel}/report-client.md\n`);
      if (ai?.error) process.stdout.write(`AI observations: ${ai.file} could not be read (${ai.error}); none counted\n`);
      else if (ai) {
        process.stdout.write(`AI observations: ${ai.confirmed.length} counted, ${ai.refuted.length} disproved, ${ai.needsHuman.length} for a person, ${ai.notCounted.length} not counted\n`);
        if (ai.errors.length) process.stdout.write(`  ${ai.errors.length} record${ai.errors.length === 1 ? '' : 's'} failed the challenge check (listed in the report)\n`);
      }
    }
    if (prev) {
      const d = compare(prev, result);
      writeFileSync(join(out, 'retest.json'), JSON.stringify({
        fixed: d.fixed.map((f) => f.fingerprint), still_open: d.still.map((f) => f.fingerprint), new: d.added.map((f) => f.fingerprint),
      }, null, 2) + '\n');
      process.stdout.write(`\nRetest: ${d.fixed.length} fixed · ${d.still.length} still open · ${d.added.length} new\n`);
      for (const f of d.fixed) process.stdout.write(`  fixed: ${f.title} (${f.evidence[0].location})\n`);
      for (const f of d.added) process.stdout.write(`  new:   ${f.title} (${f.evidence[0].location})\n`);
    }
  }

  if (result.tools.some((t) => t.status !== 'ok')) return 2;
  if (opts.failOn && atOrAbove(result.findings, opts.failOn).length) return 1;
  return 0;
}

export async function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`${err.message}\n\n${HELP}\n`);
    return 2;
  }
  try {
    switch (opts.command) {
      case 'help': process.stdout.write(HELP + '\n'); return 0;
      case 'version': process.stdout.write(pkg.version + '\n'); return 0;
      case 'tools': {
        for (const [id, t] of Object.entries(lockedTools())) process.stdout.write(`${id.padEnd(12)} ${t.version.padEnd(8)} ${t.license.padEnd(11)} ${t.repo}\n`);
        process.stdout.write(`\nplatform: ${platformKey()}\ncache:    ${cacheDir()}\n`);
        return 0;
      }
      case 'live': {
        if (opts.path === '.') throw new Error('live needs a host: npx ai-secure-audit live <host[:port]>');
        const log = opts.json ? () => {} : (m) => process.stderr.write(`${m}\n`);
        const { out, result } = await live(opts.path, { targetsFile: opts.targets, allowProd: opts.allowProd, zap: opts.zap, nuclei: opts.nuclei, ports: opts.ports, noTls: opts.noTls, log, version: pkg.version });
        const r = relative(process.cwd(), out).split('\\').join('/');
        process.stdout.write(opts.json ? JSON.stringify(result, null, 2) + '\n' : liveSummary(result, r) + '\n');
        if (result.tools.some((t) => t.status === 'failed')) return 2;
        return opts.failOn && atOrAbove(result.findings, opts.failOn).length ? 1 : 0;
      }
      case 'host': {
        const log = opts.json ? () => {} : (m) => process.stderr.write(`${m}\n`);
        const { out, result } = await host({ log, version: pkg.version });
        const r = relative(process.cwd(), out).split('\\').join('/');
        const c = countBySeverity(result.findings);
        process.stdout.write(opts.json ? JSON.stringify(result, null, 2) + '\n'
          : `${result.generator} · host · ${result.target.hostname}${result.target.root ? '' : ' (not root)'}\n${c.critical} critical · ${c.high} high · ${c.medium} medium · ${c.low} low     report: ${r}/report.md\n` +
            result.tools.filter((t) => t.status === 'failed').map((t) => `NOT RUN: ${t.id}: ${t.error}\n`).join(''));
        if (result.tools.some((t) => t.status === 'failed')) return 2;
        return opts.failOn && atOrAbove(result.findings, opts.failOn).length ? 1 : 0;
      }
      case 'image': {
        if (opts.path === '.') throw new Error('image needs a local image name or a `docker save` file: npx ai-secure-audit image <name[:tag] | file.tar>');
        const log = opts.json ? () => {} : (m) => process.stderr.write(`${m}\n`);
        const { out, result } = await image(opts.path, { log, version: pkg.version });
        const r = relative(process.cwd(), out).split('\\').join('/');
        const c = countBySeverity(result.findings);
        process.stdout.write(opts.json ? JSON.stringify(result, null, 2) + '\n'
          : `${result.generator} · image · ${result.target.image}${result.target.os ? ` · ${result.target.os}` : ''}\n${c.critical} critical · ${c.high} high · ${c.medium} medium · ${c.low} low     report: ${r}/report.md\n` +
            result.tools.filter((t) => t.status === 'failed').map((t) => `NOT RUN: ${t.id}: ${t.error}\n`).join(''));
        if (result.tools.some((t) => t.status === 'failed')) return 2;
        return opts.failOn && atOrAbove(result.findings, opts.failOn).length ? 1 : 0;
      }
      case 'mobile': {
        if (opts.path === '.') throw new Error('mobile needs an Android app file: npx ai-secure-audit mobile <app.apk>');
        const log = opts.json ? () => {} : (m) => process.stderr.write(`${m}\n`);
        const { out, result } = await mobile(opts.path, { log, version: pkg.version });
        const r = relative(process.cwd(), out).split('\\').join('/');
        const c = countBySeverity(result.findings);
        process.stdout.write(opts.json ? JSON.stringify(result, null, 2) + '\n'
          : `${result.generator} · mobile · ${result.target.package ?? result.target.app}\n${c.critical} critical · ${c.high} high · ${c.medium} medium · ${c.low} low     report: ${r}/report.md\n` +
            result.tools.filter((t) => t.status === 'failed').map((t) => `NOT RUN: ${t.id}: ${t.error}\n`).join(''));
        if (result.tools.some((t) => t.status === 'failed')) return 2;
        return opts.failOn && atOrAbove(result.findings, opts.failOn).length ? 1 : 0;
      }
      case 'init': {
        const r = init(opts.path, { version: pkg.version });
        process[r.problems.length ? 'stderr' : 'stdout'].write(`${initSummary(r, opts.lang)}\n`);
        return r.problems.length ? 2 : 0;
      }
      case 'mcp':
        process.stderr.write(`\`${opts.command}\` is not available yet. See docs/cli.md.\n`);
        return 2;
      default:
        if (opts.advanced) {
          process.stderr.write('`--advanced` is not available yet. Running the basic check only is the default.\n');
          return 2;
        }
        return await runScan(opts, { retest: opts.command === 'retest' });
    }
  } catch (err) {
    process.stderr.write(`error: ${err.message}\n`);
    return 2;
  }
}
