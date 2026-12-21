// Lists the ways into a Next.js app and into a Supabase database. In these apps most of them are not written as routes: a folder
// is a path, a function marked "use server" can be called by anyone, and the browser talks to the database itself.
// Lexical, no dependencies; the same input gives the same output. Every function takes [{ path, lines }] and returns
// [{ id, file, line }], where id is the text of a line to tick.

const CODE = /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i;
const METHODS = 'GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS';
const isComment = (t) => /^\s*(?:\/\/|\*|\/\*)/.test(t);
const directive = (name) => new RegExp(`^\\s*(['"])use ${name}\\1\\s*;?\\s*(?:\\/\\/.*)?$`);
const USE_SERVER = directive('server');
const USE_CLIENT = directive('client');

// A directive counts for the whole file only above the first statement.
function fileDirective(lines, re) {
  let block = false;
  for (const t of lines) {
    if (block) { block = !t.includes('*/'); continue; }
    if (re.test(t)) return true;
    if (/^\s*\/\*/.test(t)) { block = !t.includes('*/'); continue; }
    if (t.trim() && !isComment(t) && !/^\s*(['"])use [\w ]+\1\s*;?\s*$/.test(t)) return false;
  }
  return false;
}

// "src/app/(shop)/api/orders/[id]/route.ts" -> "/api/orders/[id]". Groups "(x)" and slots "@x" are not part of the address.
function appPath(path, leaf) {
  const m = new RegExp(`(?:^|/)app/(?:(.*)/)?${leaf}\\.(?:jsx?|tsx?|mjs)$`).exec(path);
  if (!m) return null;
  return `/${(m[1] ?? '').split('/').filter((s) => s && !/^\([^.)][^)]*\)$/.test(s) && !s.startsWith('@')).join('/')}`;
}
const pagesPath = (path) => { const m = /(?:^|\/)pages\/(api\/.*?)(?:\/index)?\.(?:jsx?|tsx?|mjs)$/.exec(path); return m ? `/${m[1]}` : null; };

export function nextEntries(files) {
  const out = [];
  const add = (id, file, line) => out.push({ id: `${id} @ ${file}:${line}`, file, line });
  for (const { path, lines } of files) {
    if (!CODE.test(path)) continue;
    const route = appPath(path, 'route');
    if (route) {
      const before = out.length;
      lines.forEach((t, i) => {
        if (isComment(t)) return;
        const own = new RegExp(`^\\s*export\\s+(?:async\\s+)?(?:function\\s*\\*?|const|let|var)\\s+(${METHODS})\\b`).exec(t);
        if (own) { add(`${own[1]} ${route}`, path, i + 1); return; }
        // export const { GET, POST } = handlers · export { handler as GET, POST } · either one over several lines
        if (/^\s*export\s+(?:const\s*|let\s*|var\s*)?\{/.test(t)) {
          let text = '';
          for (let k = i; k < Math.min(lines.length, i + 12); k++) { text += ` ${lines[k]}`; if (lines[k].includes('}')) break; }
          for (const m of text.slice(0, text.indexOf('}') + 1 || undefined).matchAll(new RegExp(`(?<![\\w$])(${METHODS})(?=\\s*[,}]|\\s*$)`, 'g'))) add(`${m[1]} ${route}`, path, i + 1);
        }
      });
      if (out.length === before) add(`look: ${route} (a route file, no method could be read)`, path, 1);
      continue;
    }
    if (pagesPath(path)) { add(`ANY ${pagesPath(path)}`, path, Math.max(1, lines.findIndex((t) => /export\s+default|module\.exports/.test(t)) + 1)); continue; }

    if (fileDirective(lines, USE_SERVER)) {
      const before = out.length;
      lines.forEach((t, i) => {
        if (isComment(t)) return;
        const m = /^\s*export\s+(?:default\s+)?(?:(?:async\s+)?function\s*\*?\s*(\w+)?|(?:const|let|var)\s+(\w+))/.exec(t);
        if (m) add(`ACTION ${m[1] ?? m[2] ?? 'default'}`, path, i + 1);
        else if (/^\s*export\s*(?:\{|\*)/.test(t)) add(`look: exports of a "use server" file`, path, i + 1);
      });
      if (out.length === before) add('look: a "use server" file, no exported function could be read', path, 1);
      continue;
    }
    // "use server" inside one function: named after the nearest function above it.
    lines.forEach((t, i) => {
      if (isComment(t) || !/(?:^|[{;]\s*)\s*(['"])use server\1/.test(t)) return;
      let name = 'inline';
      for (let k = i; k >= Math.max(0, i - 8); k--) {
        const m = /(?:function\s+(\w+)|(?:const|let|var)\s+(\w+)\s*=|(\w+)\s*=\s*\{?\s*async)/.exec(lines[k]);
        if (m) { name = m[1] ?? m[2] ?? m[3]; break; }
      }
      add(`ACTION ${name}`, path, i + 1);
    });
    // A page or layout made on the server that waits for something: it can put one user's data in another user's page.
    const page = appPath(path, 'page');
    if (page !== null && !fileDirective(lines, USE_CLIENT)) {
      const at = lines.findIndex((t) => !isComment(t) && /\bawait\b/.test(t));
      if (at >= 0) add(`PAGE ${page}`, path, at + 1);
    }
    if (/(?:^|\/)pages\/(?!api\/)/.test(path)) {
      const at = lines.findIndex((t) => /export\s+(?:async\s+)?(?:function|const)\s+(?:getServerSideProps|getStaticProps)\b/.test(t));
      if (at >= 0) add(`PAGE /${path.replace(/^.*?pages\//, '').replace(/\.\w+$/, '')}`, path, at + 1);
    }
  }
  return out;
}

// Functions the browser can call that no path shows: every tRPC procedure sits behind one route, and TanStack Start (used by newer
// Lovable apps) makes an address for each createServerFn.
export function callableFunctions(files) {
  const out = [];
  for (const { path, lines } of files) {
    if (!CODE.test(path)) continue;
    const trpc = lines.some((t) => /\b(?:router|createTRPCRouter|createRouter)\s*\(/.test(t));
    lines.forEach((t, i) => {
      if (isComment(t) || t.length > 400) return;
      const p = trpc ? /^\s*(\w+)\s*:\s*(?:\w+\.)?(\w*[pP]rocedure)\b/.exec(t) : null;
      if (p) out.push({ id: `TRPC ${p[1]} (${p[2]}) @ ${path}:${i + 1}`, file: path, line: i + 1 });
      const f = /(?:const|let|var)\s+(\w+)\s*=\s*createServerFn\b/.exec(t);
      if (f) out.push({ id: `SERVER FUNCTION ${f[1]} @ ${path}:${i + 1}`, file: path, line: i + 1 });
    });
  }
  return out;
}

const IDENT = '(?:"[^"]+"|[\\w$]+)';
const NAME = `(${IDENT}(?:\\s*\\.\\s*${IDENT})?)`;
const clean = (s) => s.replace(/["\s]/g, '').replace(/^public\./, '').toLowerCase();
// Schemas the browser cannot reach, or that Supabase itself looks after.
const OUT_OF_REACH = /^(?:auth|storage|private|extensions|vault|cron|net|pgmq|graphql|realtime|supabase_\w+|pg_\w+)\./;

// SQL with comments blanked out, so the places stay right: a policy that is commented out protects nothing.
function sqlText(lines) {
  return lines.join('\n').replace(/\/\*[\s\S]*?\*\/|--[^\n]*/g, (m) => m.replace(/[^\n]/g, ' '));
}

export function supabaseEntries(files) {
  const out = [];
  const lineAt = (text, i) => text.slice(0, i).split('\n').length;
  const tables = new Map();
  const views = new Map();
  const functions = new Map();
  const buckets = new Map();
  const secured = new Set();
  const policies = new Map();
  let dynamic = false;
  const sql = files.filter((f) => /\.sql$/i.test(f.path)).sort((a, b) => (a.path < b.path ? -1 : 1));
  for (const { path, lines } of sql) {
    const text = sqlText(lines);
    const each = (re, fn) => { for (const m of text.matchAll(re)) fn(m, { file: path, line: lineAt(text, m.index) }); };
    each(new RegExp(`\\bcreate\\s+table\\s+(?:if\\s+not\\s+exists\\s+)?${NAME}`, 'gi'), (m, at) => { if (!tables.has(clean(m[1]))) tables.set(clean(m[1]), at); });
    each(new RegExp(`\\balter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?${NAME}\\s+enable\\s+row\\s+level\\s+security`, 'gi'), (m) => secured.add(clean(m[1])));
    each(new RegExp(`\\balter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?${NAME}\\s+disable\\s+row\\s+level\\s+security`, 'gi'), (m) => secured.delete(clean(m[1])));
    if (/execute\b[^;]*enable\s+row\s+level\s+security/i.test(text)) dynamic = true;
    each(new RegExp(`\\bcreate\\s+policy\\s+${IDENT}\\s+on\\s+${NAME}`, 'gi'), (m) => policies.set(clean(m[1]), (policies.get(clean(m[1])) ?? 0) + 1));
    each(new RegExp(`\\bcreate\\s+(?:or\\s+replace\\s+)?(?:materialized\\s+)?view\\s+(?:if\\s+not\\s+exists\\s+)?${NAME}([^;]*?)\\bas\\b`, 'gi'), (m, at) => views.set(clean(m[1]), { ...at, invoker: /security_invoker\s*(?:=\s*(?:true|on|1))?\s*[,)]/i.test(m[2]) }));
    // Up to the body and the options after it: `security definer` can stand on either side of $$ ... $$.
    each(new RegExp(`\\bcreate\\s+(?:or\\s+replace\\s+)?function\\s+${NAME}\\s*\\(`, 'gi'), (m, at) => {
      const rest = text.slice(m.index);
      const open = /\$(\w*)\$/.exec(rest);
      const close = open ? rest.indexOf(open[0], open.index + open[0].length) : -1;
      const head = open && close > 0 ? rest.slice(0, open.index) + rest.slice(close + open[0].length).split(';')[0] : rest.split(';')[0];
      functions.set(clean(m[1]), { ...at, definer: /security\s+definer/i.test(head), trigger: /returns\s+(?:event_)?trigger\b/i.test(head) });
    });
    each(/\binsert\s+into\s+storage\.buckets\b[^;]*/gi, (m, at) => {
      for (const v of m[0].split(/\bvalues\b/i).slice(1).join(' ').matchAll(/\(\s*'([^']+)'/g)) buckets.set(v[1], { ...at, inSql: true });
    });
  }
  const at = (p) => `${p.file}:${p.line}`;
  const push = (id, p) => out.push({ id, file: p.file, line: p.line });
  for (const [name, p] of tables) {
    if (OUT_OF_REACH.test(name)) continue;
    const n = policies.get(name) ?? 0;
    push(`table: ${name} @ ${at(p)} (${secured.has(name) ? `row security on, ${n} ${n === 1 ? 'policy' : 'policies'}` : dynamic ? 'row security: turned on by a script, check it' : 'NO ROW SECURITY LINE FOUND'})`, p);
  }
  for (const [name, p] of views) if (!OUT_OF_REACH.test(name)) push(`view: ${name} @ ${at(p)} (${p.invoker ? 'follows the row policies' : 'NO security_invoker: row policies do not apply'})`, p);
  for (const [name, p] of functions) if (p.definer && !p.trigger && !OUT_OF_REACH.test(name)) push(`function: ${name} @ ${at(p)} (security definer: skips the row policies)`, p);

  // What the code asks for that no SQL file explains: made in the dashboard, so its rules cannot be seen here.
  const used = { table: new Map(), rpc: new Map() };
  for (const { path, lines } of files) {
    if (!CODE.test(path)) continue;
    lines.forEach((t, i) => {
      if (isComment(t) || t.length > 400) return;
      const place = { file: path, line: i + 1 };
      for (const m of t.matchAll(/(\w*)\s*\)?\s*\.from\(\s*(['"`])([\w.-]+)\2/g)) {
        const before = `${lines.slice(Math.max(0, i - 2), i).join(' ')} ${t.slice(0, m.index)}${m[1]}`.trimEnd();
        if (/\.storage\s*$/.test(before)) { if (!buckets.has(m[3])) buckets.set(m[3], place); } else if (!/\b(?:Array|Buffer|Uint8Array)$/.test(before) && !used.table.has(clean(m[3]))) used.table.set(clean(m[3]), place);
      }
      for (const m of t.matchAll(/\.rpc\(\s*(['"`])([\w.]+)\1/g)) if (!used.rpc.has(clean(m[2]))) used.rpc.set(clean(m[2]), place);
      for (const m of t.matchAll(/\.createBucket\(\s*(['"`])([\w.-]+)\1/g)) if (!buckets.has(m[2])) buckets.set(m[2], place);
    });
    const edge = /(?:^|\/)supabase\/functions\/([\w-]+)\/index\.[jt]s$/.exec(path);
    if (edge && !edge[1].startsWith('_')) push(`EDGE FUNCTION ${edge[1]} @ ${path}:1`, { file: path, line: 1 });
  }
  for (const [name, p] of used.table) if (!tables.has(name) && !views.has(name)) push(`table: ${name} @ ${at(p)} (used here, NOT IN ANY .sql FILE)`, p);
  for (const [name, p] of used.rpc) if (!functions.has(name)) push(`function: ${name} @ ${at(p)} (called here, NOT IN ANY .sql FILE)`, p);
  for (const [name, p] of buckets) push(`file storage: ${name} @ ${at(p)}${p.inSql ? '' : ' (used here, NOT IN ANY .sql FILE)'}`, p);
  return out;
}
