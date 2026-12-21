import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { projectFiles } from '../coverage.js';

// osv-scanner takes a library with no "resolved" line (the address it was downloaded from) in an npm lockfile for a
// local package and does not look it up, without saying so. npm leaves that line out in ordinary projects: with
// omit-lockfile-registry-resolved, and when the lockfile is made from a node_modules folder that is already there.
// So those libraries are written to a copy with the address filled in, and osv-scanner reads the copy as well.

const NPM_LOCKFILES = new Set(['package-lock.json', 'npm-shrinkwrap.json']);
const PLAIN_VERSION = /^\d+\.\d+\.\d+(?:[-+][\w.+-]*)?$/;

const address = (name, version) => `https://registry.npmjs.org/${name}/-/${name.split('/').pop()}-${version}.tgz`;

// Only the libraries that need it, with their address filled in; null when there are none. Local folders and links
// (workspaces) stay out: they are the project's own code.
export function withAddresses(lock) {
  const packages = {};
  let count = 0;
  const add = (key, name, version, entry) => {
    if (entry.resolved || entry.link || !PLAIN_VERSION.test(version ?? '')) return;
    packages[key] = { ...(entry.name ? { name: entry.name } : {}), version, resolved: address(name, version) };
    count++;
  };
  const nameIn = (key) => key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);
  if (lock?.packages) {
    for (const [key, e] of Object.entries(lock.packages)) {
      if (key.includes('node_modules/') && e) add(key, e.name ?? nameIn(key), e.version, e);
    }
  } else {
    // lockfileVersion 1: libraries nested in "dependencies".
    const walk = (deps, at) => {
      for (const [name, e] of Object.entries(deps ?? {})) {
        if (!e || typeof e !== 'object') continue;
        const key = `${at}node_modules/${name}`;
        add(key, name, e.version, e);
        walk(e.dependencies, `${key}/`);
      }
    };
    walk(lock?.dependencies, '');
  }
  return count ? { lockfileVersion: 3, packages: { '': {}, ...packages } } : null;
}

// Writes the copies and returns a Map from each copy to the lockfile it stands for (path from the root).
export function writeCopies(root, rawDir) {
  const copies = new Map();
  for (const file of projectFiles(root).filter((f) => NPM_LOCKFILES.has(basename(f)))) {
    let filled = null;
    try { filled = withAddresses(JSON.parse(readFileSync(join(root, file), 'utf8'))); } catch { /* osv-scanner reports it */ }
    if (!filled) continue;
    mkdirSync(join(rawDir, 'npm-lock'), { recursive: true });
    // Not named package-lock.json, so the folder walk does not read it a second time.
    const copy = join(rawDir, 'npm-lock', `${copies.size + 1}.json`);
    writeFileSync(copy, JSON.stringify(filled));
    copies.set(copy, file);
  }
  return copies;
}
