import { existsSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { rel } from '../paths.js';
import { SKIP_DIRS } from '../coverage.js';

// Docker Compose files, checked by KICS (trivy has no Compose scanner). KICS decides by content, not by file name,
// so it also reads Compose files with other names.

// Checks that are true of almost every Compose file and are not a way in on their own: reported as low, whatever
// KICS rates them, so the open docker.sock or privileged container stays on top.
export const LOW_NOISE = {
  '698ed579-b239-4f8f-a388-baa4bcb13ef8': 'Healthcheck Not Set',
  '610e266e-6c12-4bca-9925-1ed0cd29742b': 'Security Opt Not Set',
  'ce76b7d0-9e77-464d-b86f-c5c48e03e22d': 'Container Capabilities Unrestricted',
};

// KICS's -e takes a path, not a pattern that matches at any depth, so every folder to leave out is named.
export function skippedFolders(root) {
  const out = [];
  const walk = (dir, relDir) => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (!e.isDirectory()) continue;
      const path = relDir ? `${relDir}/${e.name}` : e.name;
      if (SKIP_DIRS.has(e.name)) out.push(path);
      else walk(join(dir, e.name), path);
    }
  };
  walk(root, '');
  return out.sort();
}

// KICS names a file relative to its working folder (the root), worked out from the real path, so a root reached
// through a symlink (macOS /tmp is /private/tmp) gives ../../private/tmp/... Resolve from the root as given, then
// take the path from whichever of the root or its real path holds the file.
export function fromRoot(root, file) {
  const abs = isAbsolute(file) ? file : resolve(root, file);
  let real = root;
  try { real = realpathSync(root); } catch { /* a root that does not exist has no other name */ }
  for (const base of [root, real]) {
    const r = relative(base, abs);
    if (r && !r.startsWith('..') && !isAbsolute(r)) return rel(base, abs);
  }
  return rel(root, abs);
}

const SEVERITY = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', INFO: 'low', TRACE: 'low' };

export default {
  id: 'kics',
  category: 'config',
  // The query pack (assets/queries, assets/libraries) is downloaded beside the binary.
  assets: true,

  // --disable-full-descriptions: without it KICS asks a Checkmarx server for descriptions; nothing about the
  // project may leave the machine. --exclude-gitignore: a Compose file git ignores (an override) still runs.
  // -d writes the parsed files, the only list of every Compose file KICS read (results.json has counts only).
  passes(ctx, rawDir, prep) {
    const dir = join(rawDir, 'kics');
    const assets = join(prep.assets, 'assets');
    return [{
      rawFile: join(dir, 'results.json'),
      args: ['scan', '-p', ctx.root, '-o', dir, '--output-name', 'results', '--report-formats', 'json',
        '--type', 'DockerCompose', '--disable-full-descriptions', '--no-progress', '--ci', '--exclude-gitignore',
        '-q', join(assets, 'queries'), '--libraries-path', join(assets, 'libraries'), '-d', join(dir, 'payload.json'),
        ...skippedFolders(ctx.root).flatMap((f) => ['-e', join(ctx.root, f)])],
    }];
  },

  // KICS is written in Go, which takes its working folder from $PWD when $PWD names the same folder: a shell that
  // was in /tmp/x hands over PWD=/tmp/x while the real folder is /private/tmp/x, and KICS then names files from
  // /tmp/x. Setting PWD to the root makes the names relative to the root.
  env(ctx) {
    return { PWD: ctx.root };
  },

  // KICS exits with the highest severity it found (20 info, 30 low, 40 medium, 50 high, 60 critical); 70 and up,
  // and 126, are failures.
  okExit: [0, 20, 30, 40, 50, 60],

  // Compose files KICS parsed, from the payload it wrote.
  composeRead(ctx, rawDir) {
    const payload = join(rawDir, 'kics', 'payload.json');
    if (!existsSync(payload)) return [];
    try {
      const docs = JSON.parse(readFileSync(payload, 'utf8'))?.document ?? [];
      return [...new Set(docs.map((d) => d?.file).filter(Boolean).map((f) => fromRoot(ctx.root, f)))].sort();
    } catch {
      return [];
    }
  },

  parse(json, ctx) {
    const findings = [];
    const seen = new Set();
    for (const q of json?.queries ?? []) {
      for (const f of q.files ?? []) {
        const file = fromRoot(ctx.root, f.file_name);
        const location = f.line ? `${file}:${f.line}` : file;
        const fingerprint = `kics:${q.query_id}:${location}`;
        if (seen.has(fingerprint)) continue;
        seen.add(fingerprint);
        const tool = String(q.severity ?? 'MEDIUM').toUpperCase();
        findings.push({
          fingerprint,
          category: 'config',
          title: q.query_name,
          severity: { tool, normalized: LOW_NOISE[q.query_id] ? 'low' : SEVERITY[tool] ?? 'medium' },
          source: { kind: 'tool', tool: 'kics', rule_id: q.query_id },
          evidence: [{ location, detail: f.actual_value ?? '' }],
          fix: f.expected_value ?? q.description ?? '',
          references: { cwe: q.cwe ? `CWE-${q.cwe}` : null, urls: q.query_url ? [q.query_url] : [] },
        });
      }
    }
    return findings;
  },
};
