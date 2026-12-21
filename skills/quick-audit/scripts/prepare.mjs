#!/usr/bin/env node
// Picks the profiles that match the code and lists every route, so the AI does not decide for itself what there is to read.
// Same input, same output; no dependencies.
//   node prepare.mjs <project>
// Writes <project>/.audit/quick/plan.json and read.md, a list to tick that finish.mjs checks. Lines already ticked are kept.
// Exit 0: a profile matched. 1: none did (nothing written). 2: cannot run.
import { existsSync, mkdirSync, writeFileSync, realpathSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inventory } from '../../audit-coverage/scripts/inventory.mjs';
import { listEndpoints } from '../../audit-coverage/scripts/endpoints.mjs';
import { PATTERNS, looksLikeTest } from '../../audit-coverage/scripts/cross-check.mjs';
import { readFileSync, splitLines } from '../../audit-coverage/scripts/lib.mjs';
import { callableFunctions, nextEntries, supabaseEntries } from './stacks.mjs';

const JS_TS = /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i;
const importOf = (name) => new RegExp(`(?:\\brequire\\s*\\(|\\bimport\\s*\\(|\\bfrom|^\\s*import)\\s*['"\`]${name}['"\`]`, 'm');

// One entry per profile file, and a project can match several. A profile is chosen by what the code imports, not by package.json: a listed package may be unused.
const PROFILES = [{
  id: 'express', files: JS_TS, imports: importOf('express'),
  app: ['sign-in and tokens', 'password storage', 'secrets and default values', 'starter accounts', 'CORS', 'security headers and cookies',
    'errors and logs', 'what the page shows (XSS)', 'container and deployment', 'versions past end of support'],
}, {
  id: 'nextjs', files: JS_TS, imports: importOf('next(?:/[\\w./-]+)?'), entries: nextEntries,
  app: ['proxy, middleware and layouts', 'sign-in and tokens', 'secrets and NEXT_PUBLIC values', 'props sent to client components',
    'redirects and outside addresses', 'CORS', 'security headers and cookies', 'what the page shows (XSS)', 'limits', 'errors and logs', 'versions past end of support'],
}, {
  // Also "npm:@supabase/..." and "https://esm.sh/@supabase/...", which edge functions use.
  id: 'supabase', files: JS_TS, imports: importOf('[^\'"`]*@supabase/[^\'"`]*'), entries: supabaseEntries,
  app: ['secret key', 'columns a user can change about themselves', 'sign-in settings', 'live updates (realtime)', 'database match'],
}];

// Lines that look like a route but were not read as one, with their numbers. `app.use(...)` mounts a router or middleware: it is not
// a route to answer for (what it guards shows in the `caller` question), so it is left out, as are comments.
const ROUTE_MARKS = PATTERNS.filter((p) => p.cat === 'entry' && p.id !== 'path-literal');
const NOT_A_ROUTE = /^\s*(?:\/\/|\*|\/\*)|\.use\s*\(/;
function unreadRoutes(root, file, endpoints) {
  const read = new Set(endpoints.filter((e) => e.file === file).map((e) => e.line));
  return splitLines(readFileSync(join(root, file), 'utf8'))
    .flatMap((t, i) => (!read.has(i + 1) && t.length <= 400 && !NOT_A_ROUTE.test(t) && ROUTE_MARKS.some((p) => p.re.test(t)) ? [i + 1] : []));
}

export function prepare(root) {
  const inv = inventory(resolve(root));
  // The kit's own skills, once installed in the project, are not part of the user's app.
  const kit = (path) => /^\.(?:claude|agents|cursor)\//.test(path);
  inv.files = inv.files.filter((f) => !kit(f.path));
  // Database files are often kept in scripts/: they are the app's rules, not a helper script.
  const own = inv.files.filter((f) => !looksLikeTest(f.path) || (/\.sql$/i.test(f.path) && !looksLikeTest(f.path.replace(/(^|\/)scripts?\//gi, '$1'))));
  const chosen = PROFILES.map((p) => ({ ...p, because: own.find((f) => p.files.test(f.path) && p.imports.test(readFileSync(join(inv.root, f.path), 'utf8')))?.path }))
    .filter((p) => p.because);
  const { endpoints, unparsed } = listEndpoints(inv);
  // A page that calls the API (`fetch('/api/x')`) looks like a route too. Only server files can hold one: they import the framework.
  const serves = (file) => chosen.some((p) => p.files.test(file) && p.imports.test(readFileSync(join(inv.root, file), 'utf8'))) || endpoints.some((e) => e.file === file);
  // `app.use('/docs', x)`: a guard, a router (its routes are listed) or something served as it is. Named so a person looks at it.
  const mounted = own.filter((f) => serves(f.path)).flatMap((f) => splitLines(readFileSync(join(inv.root, f.path), 'utf8'))
    .flatMap((t, i) => { const m = /^\s*[\w$.]+\.use\s*\(\s*(?:(['"`])(\/[^'"`]*)\1|express\.static|\w*(?:[Rr]oute(?:r|s)|[Aa]pp)\w*\s*\))/.exec(t); return m ? [{ file: f.path, line: i + 1, code: t.trim().slice(0, 120) }] : []; }));
  // Routers mounted in different files repeat the same path ("GET /"), so the place is part of the id: one answer cannot cover two routes.
  const texts = chosen.some((p) => p.entries) ? own.map((f) => ({ path: f.path, lines: splitLines(readFileSync(join(inv.root, f.path), 'utf8')) })) : [];
  const more = [...chosen.flatMap((p) => p.entries?.(texts) ?? []), ...callableFunctions(texts)];
  const taken = new Set(more.map((e) => `${e.file}:${e.line}`));
  const routes = [...endpoints.filter((e) => !taken.has(`${e.file}:${e.line}`)).map((e) => ({ ...e, id: `${e.id} @ ${e.file}:${e.line}` })), ...more];
  return {
    plan: {
      profiles: chosen.map((p) => ({ id: p.id, because: p.because })),
      routes: routes.length,
      listByHand: unparsed.filter((u) => serves(u.file)).map((u) => ({ file: u.file, lines: unreadRoutes(inv.root, u.file, endpoints) })).filter((u) => u.lines.length),
      read: own.map((f) => ({ path: f.path, lines: f.lines })),
      mounted,
      leftOut: inv.skipped.filter((f) => !kit(f.path)),
    },
    items: [...new Set([...routes.map((r) => r.id), ...chosen.flatMap((p) => p.app.map((t) => `topic: ${t}`))])],
  };
}

// One entry per library version with a critical or high problem in the scan. A report that only counts libraries hides the one that
// lets a stranger stop the app. Whether this app can be reached through it is for the AI to answer, so each is a line to tick.
export function seriousLibraries(root) {
  const file = join(resolve(root), '.audit', 'out', 'findings.json');
  if (!existsSync(file)) return [];
  const byName = new Map();
  for (const f of JSON.parse(readFileSync(file, 'utf8')).findings ?? []) {
    const severity = f.severity?.normalized;
    if (f.category !== 'dependency' || !['critical', 'high'].includes(severity)) continue;
    const [name, ...rest] = f.title.replace(/\s+/g, ' ').split(': '); // "body-parser 2.3.0: what is wrong"
    const lib = byName.get(name) ?? { name, severity, ids: [], problems: [] };
    if (severity === 'critical') lib.severity = severity;
    lib.ids.push(f.id); lib.problems.push(rest.join(': '));
    byName.set(name, lib);
  }
  return [...byName.values()].map((l) => ({ ...l, item: `library: ${l.name} (${l.severity}, ${l.ids.join(' ')})` }));
}

// One line per item: `- [ ] <item> :: <note>`. finish.mjs reads the same shape.
export const LINE = /^- \[([ xX])\] (.+?) ::[ \t]*(.*?)[ \t]*$/;
export function readList(items, old = '') {
  const done = new Map(splitLines(old).map((t) => LINE.exec(t)).filter((m) => m && m[1] !== ' ').map((m) => [m[2], m[0]]));
  return `# Read list\n\nTick a line ([x]) after reading it, and write after :: what stops a stranger, or the AUD-5xx of the problem.\n\n${items.map((i) => done.get(i) ?? `- [ ] ${i} ::`).join('\n')}\n`;
}

// realpath: the skills folder is often a symlink, and without it the script would end silently, as if it had worked.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = process.argv[2];
  if (!root) { console.error('usage: node prepare.mjs <project>'); process.exit(2); }
  let r;
  let libraries;
  try { r = prepare(root); libraries = seriousLibraries(root); } catch (err) { console.error(`cannot read ${root}: ${err.message}`); process.exit(2); }
  if (!r.plan.profiles.length) { console.log(`NO PROFILE: this skill has no profile for this project yet (it has: ${PROFILES.map((p) => p.id).join(', ')}). Do not run it as if one matched.`); process.exit(1); }
  const out = join(resolve(root), '.audit', 'quick');
  mkdirSync(out, { recursive: true });
  // What the AI finds is a list of ways in: keep it out of git. A file that is already there is the user's own. The CLI writes the same one.
  try { writeFileSync(join(out, '..', '.gitignore'), '# Written by ai-secure-audit: results can show where the app is weak.\n.gitignore\nout/\nquick/\nai-findings.json\n', { flag: 'wx' }); } catch (err) { if (err.code !== 'EEXIST') throw err; }
  // Places that look like a route but could not be read go on the list too, so they cannot be passed over.
  const items = [...r.items, ...r.plan.listByHand.flatMap((u) => u.lines.map((n) => `look: ${u.file}:${n} (may be a route)`)), ...libraries.map((l) => l.item)];
  const list = join(out, 'read.md');
  writeFileSync(join(out, 'plan.json'), `${JSON.stringify({ ...r.plan, libraries, items }, null, 1)}\n`);
  writeFileSync(list, readList(items, existsSync(list) ? readFileSync(list, 'utf8') : ''));
  for (const p of r.plan.profiles) console.log(`profile: ${p.id} (${p.because} imports it)`);
  console.log(`ways in: ${r.plan.routes} · lines to tick in .audit/quick/read.md: ${items.length} · files to read: ${r.plan.read.length} (${r.plan.read.reduce((n, f) => n + f.lines, 0)} lines)`);
  for (const l of libraries) console.log(`LIBRARY: ${l.name} (${l.severity}, ${l.ids.join(' ')}): ${l.problems.join(' | ')}`);
  for (const m of r.plan.mounted) console.log(`MOUNTED: ${m.file}:${m.line} ${m.code}`);
  for (const u of r.plan.listByHand) console.log(`LOOK: ${u.file} line ${u.lines.join(', ')}: look like routes but could not be read. They are on the list as "look:"`);
}
