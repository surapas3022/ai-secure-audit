// Shared by inventory, check-coverage and cross-check. No dependencies; the same input gives the same output.
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { spawnSync } from 'node:child_process';

export const sha256 = (s) => createHash('sha256').update(s).digest('hex');

// Directories that hold generated or third-party code. They are listed in the inventory as skipped, never silently dropped.
export const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', '.audit', 'coverage', 'target', '.next', '.nuxt',
  '.venv', 'venv', '__pycache__', 'Pods', '.gradle', 'obj']);

const NOT_CODE = new Set(['.md', '.markdown', '.txt', '.rst', '.csv', '.tsv', '.svg', '.png', '.jpg', '.jpeg', '.gif', '.ico', '.webp', '.pdf',
  '.woff', '.woff2', '.ttf', '.eot', '.zip', '.gz', '.tar', '.map', '.log', '.lock', '.sum']);
const LOCKFILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'composer.lock', 'Gemfile.lock', 'poetry.lock', 'Cargo.lock', 'go.sum', 'packages.lock.json']);
const CONFIG = new Set(['.json', '.yml', '.yaml', '.toml', '.ini', '.env', '.xml', '.properties', '.conf', '.cfg', '.config', '.tf']);

export const MAX_BYTES = 1_000_000;
export const MAX_AVG_LINE = 500;   // a file whose lines are this long on average is minified or generated

export const extOf = (p) => { const b = p.split('/').pop(); const i = b.lastIndexOf('.'); return i <= 0 ? '' : b.slice(i).toLowerCase(); };
export const posix = (p) => p.split(sep).join('/');
// Lines of a text, counted the way an editor, `wc -l` and the Read tool count them: a line ends at "\n", and one "\r"
// before it (CRLF) is not part of the line. Reviewers quote line numbers they were shown, so ours must be the same.
// A file with "\r\r\n" endings (seen in the wild after repeated conversions) has one line per "\n", with a stray "\r"
// left at the end of each; quotes are compared with whitespace collapsed, so that does not matter.
// A file of lone "\r" (old Mac) is one line, as every one of those tools shows it.
export const splitLines = (text) => {
  const lines = text.split('\n').map((l) => (l.endsWith('\r') ? l.slice(0, -1) : l));
  if (lines.length > 1 && lines[lines.length - 1] === '') lines.pop();
  return lines;
};

export function isGitRepo(root) {
  return spawnSync('git', ['-C', root, 'rev-parse', '--is-inside-work-tree'], { encoding: 'utf8' }).status === 0;
}

// Files to consider: tracked and untracked-but-not-ignored in a git repo (so .gitignore is respected), else a plain walk.
export function listFiles(root) {
  if (isGitRepo(root)) {
    const r = spawnSync('git', ['-C', root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard'], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
    if (r.status === 0) return { mode: 'git', files: [...new Set(r.stdout.split('\0').filter(Boolean))].sort() };
  }
  const out = [];
  const walk = (dir) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, e.name);
      if (e.isDirectory()) { if (e.name !== '.git') walk(full); } else out.push(posix(relative(root, full)));
    }
  };
  walk(root);
  return { mode: 'walk', files: out.sort() };
}

// Decides what to do with one file: { skip: reason } or { kind, lines, text }.
export function classify(root, rel) {
  const parts = rel.split('/');
  const dir = parts.slice(0, -1).find((d) => SKIP_DIRS.has(d));
  if (dir) return { skip: `directory excluded (${dir})`, dir };
  const full = join(root, rel);
  if (!existsSync(full)) return { skip: 'listed by git but not on disk' };
  const st = lstatSync(full);
  if (st.isSymbolicLink()) return { skip: 'symbolic link' };
  if (!st.isFile()) return { skip: 'not a regular file' };
  const base = parts[parts.length - 1];
  const ext = extOf(rel);
  if (LOCKFILES.has(base)) return { skip: 'lockfile (osv-scanner covers it)' };
  if (NOT_CODE.has(ext)) return { skip: `not code (${ext})` };
  if (st.size === 0) return { skip: 'empty' };
  if (st.size > MAX_BYTES) return { skip: `too large (${st.size} bytes): needs a person` };
  const buf = readFileSync(full);
  if (buf.subarray(0, 8000).includes(0)) return { skip: 'binary' };
  const text = buf.toString('utf8');
  const lines = splitLines(text);
  if (text.length / lines.length > MAX_AVG_LINE) return { skip: 'minified or generated (very long lines): needs a person' };
  const kind = CONFIG.has(ext) || /^(Dockerfile|Makefile|compose\.ya?ml|\.env.*)$/i.test(base) ? 'config' : 'code';
  return { kind, lines, text };
}

// Splits n lines into ranges of `size`; a last range shorter than half of `size` joins the one before it.
export function chunk(n, size) {
  const out = [];
  for (let s = 1; s <= n; s += size) out.push([s, Math.min(n, s + size - 1)]);
  if (out.length > 1) {
    const [a, b] = out[out.length - 1];
    if (b - a + 1 < size / 2) { out.pop(); out[out.length - 1][1] = b; }
  }
  return out;
}

// The proof of reading is checked block by block: a range is cut into blocks of BAND lines from its first line, the last
// one may be short, and every block that has a line worth quoting needs an anchor inside it.
export const BAND = 100;
export const blocks = (start, end) => {
  const out = [];
  for (let s = start; s <= end; s += BAND) out.push([s, Math.min(end, s + BAND - 1)]);
  return out;
};

export const unitId = (file, s, e) => `${file}#L${s}-${e}`;

export function readJson(path) {
  try { return JSON.parse(readFileSync(path, 'utf8')); } catch (err) { throw new Error(`cannot read ${path}: ${err.message}`); }
}
export { existsSync, readFileSync, statSync };
