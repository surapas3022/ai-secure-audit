#!/usr/bin/env node
// Lists every file of a project that a person or an AI has to read, cut into line ranges ("units"), plus everything
// that was left out and why. It knows no language and no framework. Usage:
//   node inventory.mjs <project> [--chunk 200] [--out inventory.json]
import { writeFileSync, realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chunk, classify, listFiles, sha256, unitId } from './lib.mjs';

export function inventory(root, { chunkSize = 200 } = {}) {
  const abs = resolve(root);
  const { mode, files: listed } = listFiles(abs);
  const files = [];
  const skipped = [];
  const dirs = new Map();
  for (const rel of listed) {
    const c = classify(abs, rel);
    if (c.skip) {
      if (c.dir) dirs.set(c.dir, (dirs.get(c.dir) ?? 0) + 1);
      else skipped.push({ path: rel, reason: c.skip });
      continue;
    }
    const units = chunk(c.lines.length, chunkSize).map(([s, e]) => ({ id: unitId(rel, s, e), start: s, end: e, sha256: sha256(c.lines.slice(s - 1, e).join('\n')) }));
    files.push({ path: rel, kind: c.kind, lines: c.lines.length, sha256: sha256(c.lines.join('\n')), units });
  }
  for (const [dir, n] of [...dirs].sort()) skipped.push({ path: `${dir}/`, reason: `directory excluded: ${n} file${n === 1 ? '' : 's'} not read`, files: n });
  skipped.sort((a, b) => a.path.localeCompare(b.path));
  const totals = { files: files.length, lines: files.reduce((n, f) => n + f.lines, 0), units: files.reduce((n, f) => n + f.units.length, 0), skipped: skipped.length };
  return { version: 1, root: abs, listedBy: mode, chunk: chunkSize, totals, files, skipped };
}

// realpath: the skills folder is often a symlink, and without it the script would end silently, as if it had worked.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const opt = (name, dflt) => { const i = args.indexOf(name); return i >= 0 ? args.splice(i, 2)[1] : dflt; };
  const size = parseInt(opt('--chunk', '200'), 10);
  const out = opt('--out', null);
  const root = args[0];
  if (!root || !(size > 0)) { console.error('usage: node inventory.mjs <project> [--chunk 200] [--out inventory.json]'); process.exit(2); }
  let inv;
  try { inv = inventory(root, { chunkSize: size }); } catch (err) { console.error(`cannot read ${root}: ${err.message}`); process.exit(2); }
  const text = JSON.stringify(inv, null, 2) + '\n';
  if (out) writeFileSync(out, text); else process.stdout.write(text);
  console.error(`${inv.totals.files} files, ${inv.totals.lines} lines, ${inv.totals.units} units of about ${size} lines; ${inv.totals.skipped} left out (listed in "skipped"): ${inv.listedBy === 'git' ? 'git ignore rules applied' : 'not a git repository, every file considered'}`);
}
