import { compareVersions, cvssBand } from '../scanners/osv.js';

// OS packages inside a container image, read by osv-scanner (scan image). Only vulnerabilities that already have a
// fixed version for the image's own OS release become findings; the rest are counted.

export function osvImageArgs(tar, out) {
  // Offline databases, as in `scan`: the package list never leaves the machine. Only the public databases
  // (one per OS, for example Debian about 90 MB) are downloaded.
  return ['scan', 'image', '--archive', tar, '--offline-vulnerabilities', '--download-offline-databases',
    '--format', 'json', '--output-file', out, '--verbosity', 'error'];
}

// A record lists every release it knows (Debian:12, Debian:13, ...). Only the entry for this package in this
// release counts: a fix that exists only in a newer release is not a fix the user can install here.
export function fixFor(vuln, ecosystem, name) {
  const fixed = [];
  for (const a of vuln.affected ?? []) {
    if (a.package?.ecosystem !== ecosystem || a.package?.name !== name) continue;
    for (const r of a.ranges ?? []) {
      if (r.type === 'GIT') continue;
      for (const e of r.events ?? []) if (e.fixed) fixed.push(e.fixed);
    }
  }
  return fixed.sort(compareVersions).at(-1) ?? null;
}

// osv-scanner lists each binary package (libc6, libc-bin) under its source package (glibc), so one advisory shows
// up once per binary. Those are one problem with one fix: one finding per source package, naming the binaries.
export function osPackageFindings(json) {
  const byKey = new Map();
  const unfixed = new Set();
  let unrated = 0;
  let osResults = 0;
  let libraryPackages = 0;
  const os = json?.image_metadata?.os ?? null;
  for (const result of json?.results ?? []) {
    if (result.source?.type !== 'os') {
      libraryPackages += result.packages?.length ?? 0;
      continue;
    }
    osResults++;
    for (const pkg of result.packages ?? []) {
      const { name, version, ecosystem } = pkg.package;
      const binary = pkg.package.os_package_name ?? name;
      const vulns = pkg.vulnerabilities ?? [];
      for (const group of pkg.groups ?? []) {
        const ids = [...group.ids].sort();
        const key = `${ecosystem}:${name}@${version}:${ids[0]}`;
        const groupVulns = vulns.filter((v) => ids.includes(v.id));
        const fixed = groupVulns.map((v) => fixFor(v, ecosystem, name)).filter(Boolean).sort(compareVersions).at(-1) ?? null;
        if (!fixed) {
          unfixed.add(key);
          continue;
        }
        const seen = byKey.get(key);
        if (seen) {
          seen.binaries.add(binary);
          continue;
        }
        byKey.set(key, { name, version, ecosystem, ids, group, main: groupVulns[0] ?? {}, fixed, path: result.source.path, binaries: new Set([binary]) });
      }
    }
  }
  const findings = [];
  for (const [key, x] of byKey) {
    const band = cvssBand(x.group.max_severity);
    if (!band) unrated++;
    const aliases = [...new Set([...(x.group.aliases ?? []), ...x.ids])].sort();
    const bins = [...x.binaries].sort();
    findings.push({
      fingerprint: `osv-image:${key}`,
      category: 'dependency',
      title: `${x.name} ${x.version} (${x.ecosystem}): ${x.main.summary ?? x.ids[0]}`,
      severity: { tool: x.group.max_severity ? `CVSS ${x.group.max_severity}` : 'unrated', normalized: band ?? 'medium' },
      source: { kind: 'tool', tool: 'osv-scanner', rule_id: x.ids[0] },
      evidence: [{ location: x.path, detail: `OS source package ${x.name} ${x.version} in the image (${x.ecosystem}), installed as ${bins.join(', ')}. Advisories: ${aliases.join(', ')}` }],
      fix: `Rebuild the image so ${x.name} is ${x.fixed} or later: pull the base image again (or move to a newer tag), or upgrade the OS packages in the Dockerfile.`,
      references: { advisories: aliases },
    });
  }
  return { findings, os, unfixed: unfixed.size, unrated, osResults, libraryPackages };
}
