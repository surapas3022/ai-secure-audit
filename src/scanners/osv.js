import { join, resolve } from 'node:path';
import { rel } from '../paths.js';
import { writeCopies } from './npm-lock.js';

export function cvssBand(score) {
  const s = Number.parseFloat(score);
  if (Number.isNaN(s)) return null;
  if (s >= 9) return 'critical';
  if (s >= 7) return 'high';
  if (s >= 4) return 'medium';
  if (s > 0) return 'low';
  return 'info';
}

export function compareVersions(a, b) {
  const pa = a.split(/[.\-+]/).map((x) => (/^\d+$/.test(x) ? Number(x) : x));
  const pb = b.split(/[.\-+]/).map((x) => (/^\d+$/.test(x) ? Number(x) : x));
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? 0, y = pb[i] ?? 0;
    if (x === y) continue;
    if (typeof x === 'number' && typeof y === 'number') return x - y;
    return String(x).localeCompare(String(y));
  }
  return 0;
}

function fixedVersion(vulns, pkgName) {
  const fixed = [];
  for (const v of vulns) {
    for (const a of v.affected ?? []) {
      if (a.package?.name !== pkgName) continue;
      // GIT ranges give commit hashes, not versions a user can install.
      for (const r of a.ranges ?? []) {
        if (r.type === 'GIT') continue;
        for (const e of r.events ?? []) if (e.fixed) fixed.push(e.fixed);
      }
    }
  }
  return fixed.sort(compareVersions).at(-1) ?? null;
}

// The lockfile a copy stands for (see npm-lock.js), or undefined for any other file.
const original = (ctx, path) => (path ? ctx.npmCopies?.get(resolve(path)) ?? ctx.npmCopies?.get(path) : undefined);

export default {
  id: 'osv-scanner',
  category: 'dependency',

  // Offline databases: the dependency list never leaves the machine. Only the public databases are downloaded.
  env(ctx) {
    return { OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: join(ctx.cache, 'osv-db') };
  },

  // A second pass reads the copies: given together with the folder they are in, osv-scanner refuses them.
  passes(ctx, rawDir) {
    ctx.npmCopies = writeCopies(ctx.root, rawDir);
    const args = (out) => ['scan', 'source', '--offline-vulnerabilities', '--download-offline-databases', '--allow-no-lockfiles',
      '--all-packages', '--format', 'json', '--output-file', out, '--verbosity', 'error'];
    const main = join(rawDir, 'osv-scanner.json');
    const more = join(rawDir, 'osv-scanner-npm.json');
    const copies = [...ctx.npmCopies.keys()].flatMap((copy) => ['-L', `package-lock.json:${copy}`]);
    return [{ rawFile: main, args: [...args(main), '-r', ctx.root] }, ...(copies.length ? [{ rawFile: more, args: [...args(more), ...copies] }] : [])];
  },

  merge: (a, b) => ({ ...(a ?? b), results: [...(a?.results ?? []), ...(b?.results ?? [])] }),

  okExit: [0, 1],

  // The files libraries were really read from. A lockfile on disk that is not here was skipped. A copy does not count:
  // it holds only some of the libraries.
  filesRead(json, ctx) {
    return (json?.results ?? []).filter((r) => r.packages?.length && !original(ctx, r.source?.path)).map((r) => rel(ctx.root, r.source?.path));
  },

  parse(json, ctx) {
    const findings = [];
    const seen = new Set(); // a library can be in a lockfile both with and without its address
    for (const result of json?.results ?? []) {
      const file = original(ctx, result.source?.path) ?? rel(ctx.root, result.source?.path);
      for (const pkg of result.packages ?? []) {
        const { name, version, ecosystem } = pkg.package;
        const vulns = pkg.vulnerabilities ?? [];
        for (const group of pkg.groups ?? []) {
          const ids = [...group.ids].sort();
          const fingerprint = `osv:${ecosystem}:${name}@${version}:${ids[0]}`;
          if (seen.has(`${file}|${fingerprint}`)) continue;
          seen.add(`${file}|${fingerprint}`);
          const main = vulns.find((v) => ids.includes(v.id)) ?? {};
          const groupVulns = vulns.filter((v) => ids.includes(v.id));
          const fixed = fixedVersion(groupVulns, name);
          const band = cvssBand(group.max_severity);
          const aliases = [...new Set([...(group.aliases ?? []), ...ids])].sort();
          findings.push({
            fingerprint,
            category: 'dependency',
            title: `${name} ${version}: ${main.summary ?? ids[0]}`,
            severity: {
              tool: group.max_severity ? `CVSS ${group.max_severity}` : 'unrated',
              normalized: band ?? 'medium',
            },
            source: { kind: 'tool', tool: 'osv-scanner', rule_id: ids[0] },
            evidence: [{ location: file, detail: `${ecosystem} package ${name}@${version}. Advisories: ${aliases.join(', ')}` }],
            fix: fixed
              ? `Upgrade ${name} to ${fixed} or later, then reinstall so the lockfile updates.`
              : `No fixed version is published yet. Check whether the affected feature is used; consider a replacement.`,
            references: { advisories: aliases },
          });
        }
      }
    }
    return findings;
  },
};
