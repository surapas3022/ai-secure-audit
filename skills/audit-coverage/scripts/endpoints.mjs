#!/usr/bin/env node
// Lists the endpoints (routes) of a project from its inventory, for the languages and frameworks it knows how to read,
// and says which files have route markers it could NOT turn into endpoints, so those are listed by hand, not skipped.
//   node endpoints.mjs <inventory.json> [--root <project>] [--group 8] [--out endpoints.json]
// It is lexical: a line is an endpoint when it matches one of the patterns below. Check the list; regroup by feature.
import { writeFileSync, realpathSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFileSync, readJson, splitLines } from './lib.mjs';
import { PATTERNS, looksLikeTest } from './cross-check.mjs';

const VERB = (s) => s.toUpperCase();
const STORE = /^[a-z0-9_.-]*(?:app|router|route|routes|server|fastify|koa|hono)[a-z0-9_.-]*$/i;

// Order matters: the first reader that matches a line wins, so the decorator reader (which knows router prefixes) goes before
// the Express one (which would also match `@router.get('/x')`).
// { id, re, method(m), path(m) }: method null means "any". Paths must look like paths, so app.get('port') is not a route.
const READERS = [
  { id: 'flask', re: /@([\w.]+)\.(route|get|post|put|patch|delete)\s*\(\s*(['"])([^'"]*)\3(?:[^)]*methods\s*=\s*\[([^\]]*)\])?/, method: (m) => (m[2] === 'route' ? (m[5] ? m[5].replace(/['"\s]/g, '').toUpperCase().split(',').join('|') : 'GET') : VERB(m[2])), path: (m) => m[4], owner: (m) => m[1], prefixed: true },
  { id: 'express', re: /\b([\w$]+)\.(get|post|put|patch|delete|all|head|options)\s*\(\s*(['"`])(\/[^'"`]*)\3/i, ok: (m) => STORE.test(m[1]), method: (m) => VERB(m[2]), path: (m) => m[4] },
  { id: 'nest-decorator', re: /^\s*@(Get|Post|Put|Patch|Delete|Head|Options|All)\s*\(\s*(?:(['"`])([^'"`]*)\2)?\s*\)/, method: (m) => VERB(m[1]), path: (m) => m[3] ?? '', prefixed: true },
  { id: 'spring', re: /@(Get|Post|Put|Patch|Delete)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?(?:(["'])([^"']*)\2)?/, method: (m) => VERB(m[1]), path: (m) => m[3] ?? '', prefixed: true },
  { id: 'laravel', re: /\bRoute::(get|post|put|patch|delete|any|match|resource|apiResource)\s*\(\s*(['"])([^'"]+)\2/, method: (m) => (['resource', 'apiResource'].includes(m[1]) ? 'RESOURCE' : m[1] === 'match' || m[1] === 'any' ? 'ANY' : VERB(m[1])), path: (m) => (m[3].startsWith('/') ? m[3] : `/${m[3]}`) },
  // Lumen / Laravel with a router object: `$router->get('/x', 'Ctl@m')`, `$app->router->post(...)`. Group prefixes are applied (see below).
  { id: 'lumen', re: /\$[\w>-]*router\s*->\s*(get|post|put|patch|delete|options|head)\s*\(\s*(['"])([^'"]*)\2/, method: (m) => VERB(m[1]), path: (m) => m[3], grouped: true },
  { id: 'rails', re: /^\s*(get|post|put|patch|delete|match)\s+(['"])([^'"]+)\2/, method: (m) => (m[1] === 'match' ? 'ANY' : VERB(m[1])), path: (m) => (m[3].startsWith('/') ? m[3] : `/${m[3]}`) },
  { id: 'rails-resources', re: /^\s*resources?\s+:(\w+)/, method: () => 'RESOURCE', path: (m) => `/${m[1]}` },
  { id: 'aspnet', re: /\[Http(Get|Post|Put|Patch|Delete)(?:\(\s*"([^"]*)")?/, method: (m) => VERB(m[1]), path: (m) => m[2] ?? '', prefixed: true },
  { id: 'go-http', re: /\b(?:HandleFunc|Handle)\s*\(\s*"(\/[^"]*)"/, method: () => 'ANY', path: (m) => m[1] },
  { id: 'go-gin', re: /\b[\w$]+\.(GET|POST|PUT|PATCH|DELETE|Any)\s*\(\s*"(\/[^"]*)"/, method: (m) => VERB(m[1]), path: (m) => m[2] },
];
// Python routers and blueprints: `name = APIRouter(prefix="/x")` / `Blueprint('n', __name__, url_prefix='/x')`. A prefix given
// later, where the router is mounted (`include_router(x, prefix=...)`, `register_blueprint(x, url_prefix=...)`), is in
// another file and is NOT applied: the listed paths then lack it, which is why the file is named in the output.
// `->group(['prefix' => 'x', ...], function ...)` or `Route::group(...)`: the prefix holds for every route inside the braces.
const GROUP_PREFIX = /(?:->|::)group\s*\(.*?['"]prefix['"]\s*=>\s*(['"])([^'"]*)\1/;
const GROUP_ANY = /(?:->|::)group\s*\(/;
const braceDelta = (t) => { const c = t.replace(/(['"])(?:\\.|(?!\1).)*\1/g, '').replace(/\/\/.*$|#.*$/, ''); return (c.match(/\{/g) || []).length - (c.match(/\}/g) || []).length; };
const ROUTER_PREFIX = /^\s*(\w+)\s*=\s*(?:\w+\.)?(?:APIRouter|Blueprint)\s*\(.*?(?:url_)?prefix\s*=\s*(['"])([^'"]*)\2/;
// A class-level prefix some frameworks put before the method paths.
const PREFIX = [/^\s*@Controller\s*\(\s*(['"`])([^'"`]*)\1/, /^\s*@RequestMapping\s*\(\s*(?:(?:value|path)\s*=\s*)?(["'])([^"']*)\1/, /^\s*\[Route\(\s*"([^"]*)"\s*\)\]/];

export function readEndpoints(lines, file) {
  const out = [];
  let prefix = '';
  const routerPrefix = new Map();
  const groups = []; // { prefix, depth }: groups still open, depth = brace depth outside the group
  let depth = 0;
  lines.forEach((raw, i) => {
    // A decorator written over several lines (`@router.post(` then the path on the next line) is read as one.
    const text = /^\s*@[\w.]+\.\w+\(\s*$/.test(raw) && i + 1 < lines.length ? `${raw.trimEnd()}${lines[i + 1].trim()}` : raw;
    if (text.length > 400) return;
    // A route that is commented out is not an endpoint (`//`, `#` but not the `#[` attribute, `*` and `/*` comment lines).
    const isComment = /^\s*(?:\/\/|#(?!\[)|\*|\/\*)/.test(raw);
    if (isComment) return;
    const rp = ROUTER_PREFIX.exec(text);
    if (rp) routerPrefix.set(rp[1], rp[3].replace(/^\/|\/$/g, ''));
    for (const p of PREFIX) { const m = p.exec(text); if (m) prefix = (m[2] ?? m[1] ?? '').replace(/^\/|\/$/g, ''); }
    const gm = GROUP_ANY.test(raw) ? GROUP_PREFIX.exec(raw) : null;
    if (GROUP_ANY.test(raw)) groups.push({ prefix: gm ? gm[2].replace(/^\/|\/$/g, '') : '', depth });
    for (const r of READERS) {
      const m = r.re.exec(text);
      if (!m || (r.ok && !r.ok(m))) continue;
      let path = r.path(m);
      if (r.grouped) path = `/${[...groups.map((g) => g.prefix), path.replace(/^\//, '')].filter(Boolean).join('/')}`;
      const own = r.owner ? routerPrefix.get(r.owner(m)) : undefined;
      if (r.prefixed) path = `/${[own ?? prefix, path.replace(/^\//, '')].filter(Boolean).join('/')}`;
      out.push({ id: `${r.method(m)} ${path}`, file, line: i + 1, reader: r.id });
      break;
    }
    depth += braceDelta(raw);
    while (groups.length && depth <= groups[groups.length - 1].depth && !GROUP_ANY.test(raw)) groups.pop();
  });
  return out;
}

export function listEndpoints(inv, root = inv.root, { skipTests = true } = {}) {
  const endpoints = [];
  const unparsed = [];
  for (const f of inv.files) {
    if (skipTests && looksLikeTest(f.path)) continue;
    const lines = splitLines(readFileSync(join(root, f.path), 'utf8'));
    const found = readEndpoints(lines, f.path);
    endpoints.push(...found);
    // Route-looking lines that no reader turned into an endpoint are a gap the person has to list by hand: a whole file
    // read as nothing, or a file where only some of the routes were read.
    const markers = lines.reduce((n, t) => n + (t.length <= 400 && PATTERNS.some((p) => p.cat === 'entry' && p.id !== 'path-literal' && p.re.test(t)) ? 1 : 0), 0);
    if (markers > found.length) unparsed.push({ file: f.path, markerLines: markers, read: found.length });
  }
  return { endpoints, unparsed };
}

// A starting split into groups of at most `size`, in file order. Regroup by feature before using it.
export function groupEndpoints(endpoints, size = 8) {
  const groups = {};
  for (let i = 0, n = 1; i < endpoints.length; i += size, n++) groups[`G${n}`] = { title: 'regroup by feature', endpoints: endpoints.slice(i, i + size).map((e) => ({ id: e.id, line: e.line, file: e.file })) };
  return groups;
}

// realpath: the skills folder is often a symlink, and without it the script would end silently, as if it had worked.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const opt = (n, d) => { const i = args.indexOf(n); return i >= 0 ? args.splice(i, 2)[1] : d; };
  const rootOpt = opt('--root', null);
  const size = parseInt(opt('--group', '8'), 10);
  const out = opt('--out', null);
  const [invFile] = args;
  if (!invFile || !(size > 0)) { console.error('usage: node endpoints.mjs <inventory.json> [--root <project>] [--group 8] [--out endpoints.json]'); process.exit(2); }
  let r;
  try { const inv = readJson(invFile); r = listEndpoints(inv, rootOpt ? resolve(rootOpt) : inv.root); } catch (err) { console.error(err.message); process.exit(2); }
  const groups = groupEndpoints(r.endpoints, size);
  if (out) writeFileSync(out, JSON.stringify(groups, null, 1) + '\n'); else console.log(JSON.stringify(groups, null, 1));
  console.error(`${r.endpoints.length} endpoints from ${new Set(r.endpoints.map((e) => e.file)).size} files, ${Object.keys(groups).length} starting groups (regroup by feature)`);
  for (const u of r.unparsed) console.error(u.read ? `NOT LISTED: ${u.file} has ${u.markerLines} route-looking lines but only ${u.read} endpoint${u.read === 1 ? '' : 's'} could be read from it: compare by hand` : `NOT LISTED: ${u.file} has ${u.markerLines} route-looking lines but no endpoint could be read from it: list them by hand`);
  process.exit(0);
}
