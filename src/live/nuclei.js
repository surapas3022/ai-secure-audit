import { join } from 'node:path';

// nuclei: known exposures and misconfigurations on one live web site (a metrics page anyone can read, API docs left
// open, a .git folder served, a debug page). It sends many ordinary requests for known paths; it does not fuzz the
// app's own parameters, so it does not find XSS, injection, broken login or access control in the app's code.

export const NUCLEI_NOT_CHECKED =
  'nuclei ran only its exposures and misconfiguration templates (about 1,700 known checks): it finds known files, ' +
  'pages and settings left open. It does not find XSS, injection, broken login or access control in your own code.';

// Only these folders of nuclei-templates run: what a vibe-coded app most often leaves open, without CVE or
// default-login probing of products the app does not use.
export const TEMPLATE_FOLDERS = [['http', 'exposures'], ['http', 'misconfiguration']];

// -duc: no update check. -ni: no interactsh (by default nuclei sends callbacks to oast.pro and similar servers).
// -t: only the pinned template folders, so nuclei never downloads templates. No -dast, no code/headless/file/
// javascript templates, no intrusive, dos, fuzz or brute-force tags. -rl 25 keeps it gentle on a real server.
// -or: no raw requests and responses in the output (they can hold cookies or page content).
export function nucleiArgs({ url, templates, out }) {
  return ['-u', url, ...TEMPLATE_FOLDERS.flatMap((f) => ['-t', join(templates, ...f)]),
    '-duc', '-ni', '-ept', 'code,headless,file,javascript', '-etags', 'dos,fuzz,intrusive,brute-force',
    '-rl', '25', '-c', '10', '-timeout', '10', '-retries', '1', '-or', '-jle', out, '-silent', '-nc'];
}

// nuclei keeps config and caches in the user's home (~/.config/nuclei, ~/.pdcp, the cache folder): point those at a
// folder of this kit's own, so the run leaves nothing in the home folder and reads no settings from it.
export function nucleiEnv(home) {
  return { HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: join(home, '.config'), XDG_CACHE_HOME: join(home, '.cache'),
    APPDATA: join(home, 'AppData', 'Roaming'), LOCALAPPDATA: join(home, 'AppData', 'Local') };
}

export function nucleiUrl({ scheme, host, port }) {
  const dflt = scheme === 'http' ? 80 : 443;
  const h = host.includes(':') ? `[${host}]` : host;
  return `${scheme}://${h}${port === dflt ? '' : `:${port}`}`;
}

const SEVERITY = { critical: 'critical', high: 'high', medium: 'medium', low: 'low' };

// One finding per template and matcher (a check that matched on several URLs lists them as evidence). Info items
// (missing headers, technologies, robots.txt) are not findings: they are kept apart, counted in the report.
export function parseNuclei(jsonl, { url }) {
  const rows = String(jsonl ?? '').split('\n').filter((l) => l.trim()).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
  const groups = new Map();
  const info = new Map();
  for (const r of rows) {
    const sev = String(r.info?.severity ?? 'unknown').toLowerCase();
    const id = r['template-id'];
    const key = r['matcher-name'] ? `${id}:${r['matcher-name']}` : id;
    const at = r['matched-at'] ?? r.host ?? url;
    if (!SEVERITY[sev]) {
      if (!info.has(key)) info.set(key, { id: key, name: r.info?.name ?? id, at });
      continue;
    }
    if (!groups.has(key)) groups.set(key, { r, sev, key, at: [] });
    const g = groups.get(key);
    if (!g.at.includes(at)) g.at.push(at);
  }
  const findings = [...groups.values()].sort((a, b) => (a.key < b.key ? -1 : 1)).map(({ r, sev, key, at }) => {
    const cwe = [].concat(r.info?.classification?.['cwe-id'] ?? []).filter(Boolean).map((c) => String(c).toUpperCase());
    const refs = [].concat(r.info?.reference ?? []).filter((x) => typeof x === 'string' && /^https?:\/\//.test(x));
    return {
      fingerprint: `nuclei:${key}:${url}`,
      category: 'web',
      title: r.info?.name ?? r['template-id'],
      severity: { tool: sev, normalized: SEVERITY[sev] },
      source: { kind: 'tool', tool: 'nuclei', rule_id: key },
      evidence: at.slice(0, 3).map((a, n) => ({
        location: a,
        detail: [n === 0 && at.length > 3 ? `${at.length} places in total, first 3 shown.` : '',
          (r['extracted-results'] ?? []).length ? `Seen: ${String(r['extracted-results'][0]).slice(0, 80)}` : ''].filter(Boolean).join(' ') || (r.info?.name ?? key),
      })),
      // Many templates have a description but no remediation: say what to do in that case too.
      fix: (r.info?.remediation ? String(r.info.remediation).trim()
        : `${String(r.info?.description ?? r.info?.name ?? key).trim()} If this should not be public, block it in the app, the web server or the proxy, or put it behind a login.`).slice(0, 400),
      references: { ...(cwe.length ? { cwe } : {}), ...(refs.length ? { urls: refs.slice(0, 3) } : {}) },
    };
  });
  return { findings, notices: [], nucleiInfo: [...info.values()].sort((a, b) => (a.id < b.id ? -1 : 1)) };
}
