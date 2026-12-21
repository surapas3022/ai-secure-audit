#!/usr/bin/env node
// Checks a review ledger against an inventory. A line counts as read only if a read entry covers it AND that entry
// proves it with quotes of real lines of the file. No entry, no coverage: a range nobody reported is "not checked".
//   node check-coverage.mjs <inventory.json> <ledger.json> [--root <project>] [--allow-incomplete] [--json]
//
// Ledger: { "reads": [ { "file": "app/a.rb", "start": 1, "end": 180, "by": "packet-3",
//                        "anchors": [ { "line": 12, "quote": "def create" }, { "line": 150, "quote": "render json:" } ] } ] }
// Rule: every consecutive band of 100 lines of the range needs at least one anchor whose quote is found on that line
// (a band with no line worth quoting is exempt).
import { writeFileSync, realpathSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readJson, readFileSync, existsSync, sha256, splitLines, BAND, blocks } from './lib.mjs';

export { BAND };
const norm = (s) => String(s).replace(/\s+/g, ' ').trim();
// Text worth quoting: not a lone brace, not blank. The same test decides what a quote must be and which lines can be quoted.
export const meaningful = (q) => q.length >= 6 && /[\p{L}\p{N}]/u.test(q);

// Returns { errors: [...], covered: Map(file -> [[s,e]...]) } for the valid entries only.
export function verifyReads(inv, ledger, root) {
  const byPath = new Map(inv.files.map((f) => [f.path, f]));
  const errors = [];
  const covered = new Map();
  const cache = new Map();
  const textOf = (rel) => {
    if (!cache.has(rel)) cache.set(rel, existsSync(join(root, rel)) ? splitLines(readFileSync(join(root, rel), 'utf8')) : null);
    return cache.get(rel);
  };
  (ledger.reads ?? []).forEach((r, i) => {
    const tag = `read #${i + 1} (${r.file ?? '?'} ${r.start ?? '?'}-${r.end ?? '?'}${r.by ? `, by ${r.by}` : ''})`;
    const fail = (m) => errors.push(`${tag}: ${m}`);
    const f = byPath.get(r.file);
    if (!f) return fail('this file is not in the inventory');
    if (!Number.isInteger(r.start) || !Number.isInteger(r.end) || r.start < 1 || r.end < r.start) return fail('start and end must be whole line numbers, start <= end');
    if (r.end > f.lines) return fail(`the file has only ${f.lines} lines`);
    const lines = textOf(r.file);
    if (!lines) return fail('the file is not on disk any more');
    if (sha256(lines.join('\n')) !== f.sha256) return fail('the file changed after the inventory was made: make a new inventory');
    const anchors = Array.isArray(r.anchors) ? r.anchors : [];
    const ok = new Set();
    for (const a of anchors) {
      if (!Number.isInteger(a?.line) || a.line < r.start || a.line > r.end) { fail(`anchor at line ${a?.line} is outside the range read`); return; }
      const q = norm(a.quote ?? '');
      if (!meaningful(q)) { fail(`anchor at line ${a.line} quotes nothing recognisable ("${q}")`); return; }
      if (!norm(lines[a.line - 1]).includes(q)) { fail(`anchor at line ${a.line} quotes text that is not on that line`); return; }
      ok.add(a.line);
    }
    for (const [s, e] of blocks(r.start, r.end)) {
      // A stretch with nothing worth quoting (blank lines, closing braces) cannot be anchored and does not need to be.
      const quotable = lines.slice(s - 1, e).some((t) => meaningful(norm(t)));
      if (quotable && ![...ok].some((l) => l >= s && l <= e)) return fail(`no anchor in lines ${s}-${e}: reading is shown with at least one quoted line in every ${BAND} lines`);
    }
    covered.set(r.file, [...(covered.get(r.file) ?? []), [r.start, r.end]]);
  });
  return { errors, covered };
}

const union = (ranges) => {
  const out = [];
  for (const [s, e] of [...ranges].sort((a, b) => a[0] - b[0])) {
    if (out.length && s <= out[out.length - 1][1] + 1) out[out.length - 1][1] = Math.max(out[out.length - 1][1], e); else out.push([s, e]);
  }
  return out;
};
const isCovered = (u, s, e) => u.some(([a, b]) => a <= s && b >= e);
const countLines = (u, s, e) => u.reduce((n, [a, b]) => n + Math.max(0, Math.min(b, e) - Math.max(a, s) + 1), 0);

export function checkCoverage(inv, ledger, root = inv.root) {
  const { errors, covered } = verifyReads(inv, ledger, root);
  const unread = [];
  let readLines = 0;
  let readUnits = 0;
  const perFile = [];
  for (const f of inv.files) {
    const u = union(covered.get(f.path) ?? []);
    const lines = countLines(u, 1, f.lines);
    readLines += lines;
    let units = 0;
    for (const unit of f.units) {
      if (isCovered(u, unit.start, unit.end)) { units++; readUnits++; } else unread.push(unit.id);
    }
    perFile.push({ path: f.path, lines: f.lines, readLines: lines, units: f.units.length, readUnits: units });
  }
  const totalLines = inv.totals.lines;
  const totalUnits = inv.totals.units;
  const complete = unread.length === 0 && errors.length === 0;
  // `rejected` is the record of entries that were refused and then read again by a valid one. It is kept, never counted.
  const earlierRejected = Array.isArray(ledger.rejected) ? ledger.rejected.length : 0;
  return {
    complete, errors, unread, perFile, earlierRejected,
    skipped: inv.skipped,
    summary: { files: inv.totals.files, lines: totalLines, readLines, linesPct: totalLines ? Math.round((readLines / totalLines) * 1000) / 10 : 100, units: totalUnits, readUnits, unreadUnits: unread.length, skipped: inv.skipped.length, invalidReads: errors.length },
  };
}

// realpath: the skills folder is often a symlink, and without it the script would end silently, as if it had worked.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const flag = (n) => { const i = args.indexOf(n); if (i < 0) return false; args.splice(i, 1); return true; };
  const opt = (n, d) => { const i = args.indexOf(n); return i >= 0 ? args.splice(i, 2)[1] : d; };
  const allow = flag('--allow-incomplete');
  const asJson = flag('--json');
  const rootOpt = opt('--root', null);
  const [invFile, ledgerFile] = args;
  if (!invFile || !ledgerFile) { console.error('usage: node check-coverage.mjs <inventory.json> <ledger.json> [--root <project>] [--allow-incomplete] [--json]'); process.exit(2); }
  let r;
  try {
    const inv = readJson(invFile);
    r = checkCoverage(inv, readJson(ledgerFile), rootOpt ? resolve(rootOpt) : inv.root);
  } catch (err) { console.error(err.message); process.exit(2); }
  if (asJson) console.log(JSON.stringify(r, null, 2));
  else {
    const s = r.summary;
    console.log(`lines read:  ${s.readLines} of ${s.lines} (${s.linesPct}%)`);
    console.log(`units read:  ${s.readUnits} of ${s.units}`);
    console.log(`left out:    ${s.skipped} (not part of these numbers; see "skipped" in the inventory)`);
    for (const e of r.errors) console.log(`INVALID ${e}`);
    for (const u of r.unread.slice(0, 40)) console.log(`NOT CHECKED ${u}`);
    if (r.unread.length > 40) console.log(`NOT CHECKED ... and ${r.unread.length - 40} more`);
    if (r.earlierRejected) console.log(`earlier rejected entries kept as a record: ${r.earlierRejected} (they earn no coverage)`);
    if (r.complete) console.log('COMPLETE: every unit was read, with proof');
    else if (s.unreadUnits === 0) console.log(`UNRESOLVED: every unit is covered, but ${s.invalidReads} read entr${s.invalidReads === 1 ? 'y was' : 'ies were'} rejected and still in the ledger. Once the range has been read again by a valid entry, move each rejected entry into the ledger's "rejected" list; do not delete it.`);
    else console.log(`INCOMPLETE: ${s.unreadUnits} unit${s.unreadUnits === 1 ? '' : 's'} not checked${s.invalidReads ? `, ${s.invalidReads} read entr${s.invalidReads === 1 ? 'y' : 'ies'} rejected` : ''}. Do not report this as a full check.`);
  }
  process.exit(r.complete || (allow && r.errors.length === 0) ? 0 : 1);
}
