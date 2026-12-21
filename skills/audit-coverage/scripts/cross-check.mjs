#!/usr/bin/env node
// A second, dumb way to find the places that matter: words that mark where outside input arrives, where it is used
// dangerously, and where identity or secrets are handled. It knows no language and no framework, so it is noisy and
// can miss; its job is to say "this range has such words and nobody read it", not to decide anything.
//   node cross-check.mjs <inventory.json> [<ledger.json>] [--root <project>] [--top 25] [--strict] [--json]
import { realpathSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readJson, readFileSync, splitLines } from './lib.mjs';
import { verifyReads } from './check-coverage.mjs';

// Each pattern: category, short id, regular expression over one line. Lexical on purpose.
export const PATTERNS = [
  // where outside input arrives (an entry point or an input read)
  { cat: 'entry', id: 'http-verb-call', re: /\b(?:get|post|put|patch|delete|any|match)\s*[(\s]\s*['"`]\/|\b(?:router|app|route|r)\.(?:get|post|put|patch|delete|all|use)\s*\(|\bRoute::(?:get|post|put|patch|delete|any|match|resource)\b|\bresources?\s+:\w+/i },
  { cat: 'entry', id: 'route-attribute', re: /\[\s*(?:Http(?:Get|Post|Put|Patch|Delete)|Route|ApiController|Authorize|AllowAnonymous)\b|^\s*@(?:Get|Post|Put|Patch|Delete|Controller|RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|RestController|app\.route|route)\b|@\w+\.route\(/ },
  { cat: 'entry', id: 'path-literal', re: /['"`]\/(?:api|admin|auth|login|logout|user|users|account|upload|download|export|import|webhook|graphql|v\d+)\b[^'"`]*['"`]/i },
  { cat: 'input', id: 'request-input', re: /\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\bparams\s*\[|\brequest\.(?:params|query|body|form|args|files|headers|cookies|GET|POST|data)\b|\breq\.(?:params|query|body|headers|cookies|files)\b|\bRequest\.(?:Form|QueryString|Cookies|Headers|Query)\b|\bgetParameter\s*\(|\bHttpContext\b|\[\s*FromBody\s*\]|\[\s*FromQuery\s*\]/ },
  // where input is used dangerously (a sink)
  { cat: 'sink', id: 'run-command', re: /\b(?:exec|execSync|spawn|system|popen|shell_exec|passthru|proc_open|Runtime\.getRuntime\(\)\.exec|Process\.Start|os\.system|subprocess\.(?:run|call|Popen))\s*\(|%x\{/ },
  { cat: 'sink', id: 'eval-code', re: /\b(?:eval|assert|create_function|instance_eval|class_eval|Function)\s*\(|\bexec\s*\(\s*(?:\$|["'])|\bInvoke-Expression\b/ },
  { cat: 'sink', id: 'sql-text', re: /\b(?:select|insert\s+into|update|delete\s+from)\b[^;\n]*\b(?:from|set|values|where)\b[^;\n]*(?:["'`]\s*[+.]|\+\s*["'`]|#\{|\$\{|\{\w+\}|%s|\bformat\s*\()|\b(?:raw|query|execute|FromSqlRaw|ExecuteSqlRaw)\s*\(\s*(?:f?["'`]|\$)/i },
  { cat: 'sink', id: 'file-access', re: /\b(?:fopen|file_get_contents|file_put_contents|readFile|readFileSync|writeFile|createReadStream|File\.(?:open|read|write|Open|ReadAll|WriteAll)|send_file|sendFile|Path\.Combine|os\.path\.join|include|require|require_once)\s*\(?\s*[^)\n]*(?:\$_|req\.|params|request|input|\+)/i },
  { cat: 'sink', id: 'deserialize', re: /\b(?:unserialize|Marshal\.load|YAML\.load|yaml\.load|pickle\.loads?|BinaryFormatter|ObjectInputStream|readObject|TypeNameHandling|JsonConvert\.DeserializeObject)\b/ },
  { cat: 'sink', id: 'html-raw', re: /\.innerHTML\s*=|\bdangerouslySetInnerHTML\b|\bv-html\b|<%=\s*raw\b|\braw\s*\(|\bhtml_safe\b|@Html\.Raw|\{!!|\|\s*safe\b|echo\s+\$_/ },
  { cat: 'sink', id: 'outbound-request', re: /\b(?:curl_init|HttpClient\.\w+|WebClient\.\w+|requests\.(?:get|post)|urllib\.request\.\w+|fetch|axios(?:\.\w+)?|Net::HTTP\.\w+|http\.Get|new URL|file_get_contents)\s*\(\s*(?:\$|req\.|params|request|input|[^)\n]*\+)/ },
  // identity, sessions, secrets, privileged areas
  { cat: 'auth', id: 'auth-word', re: /\b(?:password|passwd|login|logout|session|jwt|bearer|csrf|xsrf|authenticate|authorize|current_user|is_admin|isAdmin|role|permission|admin|owner)\b/i },
  { cat: 'auth', id: 'secret-word', re: /\b(?:secret|api[_-]?key|private[_-]?key|access[_-]?token|client[_-]?secret|credential)s?\b/i },
  { cat: 'auth', id: 'weak-crypto', re: /\b(?:md5|sha1|DES|RC4|ECB)\b|\brand\s*\(|\bMath\.random\b|\bmt_rand\b/ },
  { cat: 'auth', id: 'upload', re: /\b(?:multipart|upload(?:ed)?|\$_FILES|IFormFile|multer|FileField|send_file)\b/i },
];

const WEIGHT = { entry: 3, input: 2, sink: 4, auth: 1 };
// Test and script folders hold calls to the app, not the app: they rank low and an unread one is not counted as a gap.
export const looksLikeTest = (p) => /(^|\/)(tests?|specs?|__tests__|scripts?|e2e|fixtures?|mocks?)\//i.test(p) || /\.(test|spec)\.[a-z]+$/i.test(p) || /(^|\/)test[_-][^/]*$|[_-](test|spec)s?\.[a-z]+$/i.test(p);

export function scanText(lines) {
  const hits = [];
  lines.forEach((text, i) => {
    if (text.length > 400) return;                    // a minified or generated line tells nothing
    for (const p of PATTERNS) if (p.re.test(text)) hits.push({ line: i + 1, cat: p.cat, id: p.id, text: text.trim().slice(0, 110) });
  });
  return hits;
}

export function crossCheck(inv, ledger, root = inv.root) {
  const covered = ledger ? verifyReads(inv, ledger, root).covered : new Map();
  const isRead = (file, s, e) => (covered.get(file) ?? []).some(([a, b]) => a <= s && b >= e) || mergedCovers(covered.get(file) ?? [], s, e);
  const units = [];
  let hitsTotal = 0;
  for (const f of inv.files) {
    const lines = splitLines(readFileSync(join(root, f.path), 'utf8'));
    const hits = scanText(lines);
    hitsTotal += hits.length;
    for (const u of f.units) {
      const inUnit = hits.filter((h) => h.line >= u.start && h.line <= u.end);
      if (!inUnit.length) continue;
      const cats = {};
      for (const h of inUnit) cats[h.cat] = (cats[h.cat] ?? 0) + 1;
      const isTest = looksLikeTest(f.path);
      const score = Math.round(Object.entries(cats).reduce((n, [c, k]) => n + WEIGHT[c] * Math.min(k, 10), 0) * (isTest ? 0.25 : 1));
      units.push({ unit: u.id, file: f.path, start: u.start, end: u.end, score, cats, isTest, read: ledger ? isRead(f.path, u.start, u.end) : null, examples: inUnit.filter((h) => h.cat !== 'auth').slice(0, 3).concat(inUnit.filter((h) => h.cat === 'auth').slice(0, 1)) });
    }
  }
  units.sort((a, b) => b.score - a.score || a.unit.localeCompare(b.unit));
  const gaps = ledger ? units.filter((u) => !u.read && !u.isTest) : [];
  const testsUnread = ledger ? units.filter((u) => !u.read && u.isTest).length : 0;
  return { hitsTotal, units, gaps, testsUnread, hasLedger: Boolean(ledger) };
}

function mergedCovers(ranges, s, e) {
  const m = [];
  for (const [a, b] of [...ranges].sort((x, y) => x[0] - y[0])) { if (m.length && a <= m[m.length - 1][1] + 1) m[m.length - 1][1] = Math.max(m[m.length - 1][1], b); else m.push([a, b]); }
  return m.some(([a, b]) => a <= s && b >= e);
}

// realpath: the skills folder is often a symlink, and without it the script would end silently, as if it had worked.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const flag = (n) => { const i = args.indexOf(n); if (i < 0) return false; args.splice(i, 1); return true; };
  const opt = (n, d) => { const i = args.indexOf(n); return i >= 0 ? args.splice(i, 2)[1] : d; };
  const strict = flag('--strict');
  const asJson = flag('--json');
  const rootOpt = opt('--root', null);
  const top = parseInt(opt('--top', '25'), 10);
  const [invFile, ledgerFile] = args;
  if (!invFile) { console.error('usage: node cross-check.mjs <inventory.json> [<ledger.json>] [--root <project>] [--top 25] [--strict] [--json]'); process.exit(2); }
  let r;
  try {
    const inv = readJson(invFile);
    r = crossCheck(inv, ledgerFile ? readJson(ledgerFile) : null, rootOpt ? resolve(rootOpt) : inv.root);
  } catch (err) { console.error(err.message); process.exit(2); }
  if (asJson) console.log(JSON.stringify(r, null, 2));
  else {
    console.log(`${r.hitsTotal} lines with marker words in ${r.units.length} units. These are leads from a word list, not findings.`);
    for (const u of r.units.slice(0, top)) {
      const c = Object.entries(u.cats).map(([k, n]) => `${k}:${n}`).join(' ');
      console.log(`${r.hasLedger ? (u.read ? 'read      ' : 'NOT READ  ') : ''}score ${String(u.score).padStart(3)}  ${u.unit}  (${c})`);
      for (const h of u.examples) console.log(`             ${h.cat}/${h.id} line ${h.line}: ${h.text}`);
    }
    if (r.hasLedger && r.testsUnread) console.log(`(${r.testsUnread} unread unit${r.testsUnread === 1 ? '' : 's'} are test or script files and are not counted as gaps)`);
    if (r.hasLedger) console.log(r.gaps.length ? `GAPS: ${r.gaps.length} unit${r.gaps.length === 1 ? '' : 's'} with marker words that nobody read: ${r.gaps.slice(0, 10).map((g) => g.unit).join(', ')}${r.gaps.length > 10 ? ', ...' : ''}` : 'no unit with marker words is unread');
  }
  process.exit(strict && r.gaps.length ? 1 : 0);
}
