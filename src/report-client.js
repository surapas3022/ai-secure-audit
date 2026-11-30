import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { countBySeverity, SEVERITY_ORDER } from './findings.js';
import { SKIP_DIRS } from './coverage.js';

// `--report client`: a hand-over report for someone who is not a security person (a client, a manager).
// It lists every Level 1 requirement of OWASP ASVS and says, for each one, one of three things:
//   a tool found a problem · a tool checked PART of it and found nothing · no tool checked it.
// "Nothing found" is never "passed". A requirement is only "partly checked" when the tool that covers it ran
// successfully and applies to this project.

const load = (name) => JSON.parse(readFileSync(new URL(`../profiles/${name}`, import.meta.url), 'utf8'));
import { TEXT, EN } from './report-client-text.js';

export const LANGS = Object.keys(TEXT);

// Thai (and any later language) is a translation file next to the English data: the ids, tools, rules and conditions
// always come from the English file, so a translation can only change words, never what is checked.
export function loadProfile(lang = 'en') {
  const p = load('asvs-5.0.0.json');
  if (lang === 'en') return p;
  const t = load(`asvs-5.0.0.${lang}.json`);
  return { ...p, license: { ...p.license, notice: t.notice }, requirements: p.requirements.map((r) => ({ ...r, text: t.requirements[r.id] ?? r.text })) };
}
export const checkKey = (c) => `${c.tool}|${c.needs}|${c.asvs.join(',')}`;
export function loadCoverageMap(lang = 'en') {
  const m = load('asvs-5.0.0-l1-coverage.json');
  if (lang === 'en') return m;
  const t = load(`asvs-5.0.0-l1-coverage.${lang}.json`);
  return {
    ...m, hints: { ...m.hints, ...t.hints }, needs: { ...m.needs, ...t.needs },
    checks: m.checks.map((c) => ({ ...c, covers: t.checks[checkKey(c)]?.covers ?? c.covers, limits: t.checks[checkKey(c)]?.limits ?? c.limits })),
  };
}

// Whether the Express or NestJS rules have code to read: a JavaScript or TypeScript file that the code checker reads
// (not in node_modules and the like, not in a folder named test or tests, not *.min.js) imports express, or a
// TypeScript file imports @nestjs/* (the NestJS rule reads TypeScript only). A package.json alone is not enough: it
// can list express while the code uses node:http, and then a route rule has nothing to say about it.
const JS_TS = /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i;
const TS = /\.(?:[cm]?ts|tsx)$/i;
const fromPkg = (name) => new RegExp(`(?:\\brequire\\s*\\(|\\bimport\\s*\\(|\\bfrom|^\\s*import)\\s*['"\`]${name}['"\`]`, 'm');
const EXPRESS = fromPkg('express');
const NEST = fromPkg('@nestjs/[\\w.-]+');
export function detectStacks(root, { maxFiles = 20_000, maxBytes = 1_000_000 } = {}) {
  const found = { express: null, nestjs: null };
  let seen = 0;
  const walk = (dir, rel) => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      if ((found.express && found.nestjs) || seen >= maxFiles) return;
      const path = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name) && !/^tests?$/i.test(e.name)) walk(join(dir, e.name), path); continue; }
      if (!e.isFile() || !JS_TS.test(e.name) || /\.min\.js$/i.test(e.name)) continue;
      seen += 1;
      let text;
      try { if (statSync(join(dir, e.name)).size > maxBytes) continue; text = readFileSync(join(dir, e.name), 'utf8'); } catch { continue; }
      if (!found.express && EXPRESS.test(text)) found.express = path;
      if (!found.nestjs && TS.test(e.name) && NEST.test(text)) found.nestjs = path;
    }
  };
  walk(root, '');
  // The file that showed it, for whoever wants to check; the report only needs true or false.
  return { express: Boolean(found.express), nestjs: Boolean(found.nestjs), evidence: found };
}

// Results of `live` runs saved in <root>/.audit/out/live/<host>-<port>/findings.json.
export function readLiveResults(root) {
  const base = join(root, '.audit', 'out', 'live');
  if (!existsSync(base)) return [];
  const out = [];
  for (const d of readdirSync(base).sort()) {
    const f = join(base, d, 'findings.json');
    if (!existsSync(f)) continue;
    try { out.push({ ...JSON.parse(readFileSync(f, 'utf8')), date: statSync(f).mtime.toISOString().slice(0, 10) }); } catch { /* skip an unreadable result */ }
  }
  return out;
}

const matches = (f, c) => f.source?.tool === c.tool &&
  c.rules.some((r) => r === '*' || f.source.rule_id === r || String(f.source.rule_id).startsWith(`${r}-`) ||
    String(f.source.rule_id).startsWith(`${r}:`));

// Returns null when the check applies and its tool ran, otherwise the reason it did not: { code, arg, text } where
// `code` picks the sentence in every language and `text` is the English one.
const why = (code, arg) => ({ code, arg, text: EN.why[code](arg) });
function notApplicable(c, ctx) {
  const ran = (id) => ctx.tools.some((t) => t.id === id && t.status === 'ok');
  switch (c.needs) {
    case 'live-tls': return ctx.live.some((l) => l.tools.some((t) => t.id === 'testssl' && t.status === 'ok')) ? null : why('no-live-tls');
    case 'live-zap': return ctx.live.some((l) => l.tools.some((t) => t.id === 'zap-baseline' && t.status === 'ok')) ? null : why('no-live-zap');
    case 'live-zap-https':
      return ctx.live.some((l) => l.target?.scheme === 'https' && l.tools.some((t) => t.id === 'zap-baseline' && t.status === 'ok'))
        ? null : why('no-live-zap-https');
    case 'lockfile': return ran(c.tool) && ctx.coverage?.lockfiles?.length ? null : (ran(c.tool) ? why('no-lockfile') : why('tool-not-run', c.tool));
    case 'express-or-nestjs': return ran(c.tool) && (ctx.stacks.express || ctx.stacks.nestjs) ? null : (ran(c.tool) ? why('not-express-nest') : why('tool-not-run', c.tool));
    case 'express': return ran(c.tool) && ctx.stacks.express ? null : (ran(c.tool) ? why('not-express') : why('tool-not-run', c.tool));
    case 'js-ts-code': {
      const js = (ctx.coverage?.languages ?? []).some((l) => ['javascript', 'typescript'].includes(l.language) && l.files > 0 && l.code_rules);
      return ran(c.tool) && js ? null : (ran(c.tool) ? why('no-js-ts') : why('tool-not-run', c.tool));
    }
    case 'live-nuclei': return ctx.live.some((l) => l.tools.some((t) => t.id === 'nuclei' && t.status === 'ok')) ? null : why('no-live-nuclei');
    default: return why('unknown', c.needs);
  }
}

// Pure: everything it needs is passed in, so it can be tested without running any tool.
// `ai` is what readAiFindings() returns (or null): only the observations whose challenge survived count in a row.
export function assess({ profile, map, scan, live = [], stacks, ai = null }) {
  const ctx = { tools: scan.tools ?? [], live, stacks, coverage: scan.coverage };
  // Each saved result numbers its own findings from AUD-001. In one report an id must point to one finding, so the
  // ones from `live` carry the host and port they came from.
  const findings = [...(scan.findings ?? []),
    ...live.flatMap((l) => (l.findings ?? []).map((f) => ({ ...f, id: `${l.target?.host}:${l.target?.port} ${f.id}` })))];
  const relevantChecks = (id) => map.checks.filter((c) => c.asvs.includes(id));

  const rows = profile.requirements.map((r) => {
    const related = relevantChecks(r.id);
    const hits = findings.filter((f) => related.some((c) => matches(f, c)));
    const byAi = (ai?.confirmed ?? []).filter((f) => f.asvs.includes(r.id));
    const applied = related.filter((c) => !notApplicable(c, ctx));
    // A row an AI found but no tool did shows only the checks that really ran, so it never reads as if a tool looked.
    if (hits.length || byAi.length) {
      return { ...r, status: 'issues_found', findings: [...hits, ...byAi].map((f) => f.id), checks: hits.length ? related : applied, byAi: byAi.length };
    }
    if (applied.length) return { ...r, status: 'partly_checked', checks: applied };
    return {
      ...r, status: 'not_checked', checks: [],
      couldHelp: related.map((c) => { const w = notApplicable(c, ctx); return { tool: c.tool, why: w.text, whyCode: w.code, whyArg: w.arg, hint: map.hints?.[c.needs] ?? null }; }),
    };
  });

  const asvsOf = (f) => [...new Set(map.checks.filter((c) => matches(f, c)).flatMap((c) => c.asvs))];
  const outside = findings.filter((f) => !asvsOf(f).some((id) => profile.requirements.some((r) => r.id === id)));
  const tools = [...ctx.tools.map((t) => ({ ...t, scope: 'project', where: 'project folder' })),
    ...live.flatMap((l) => l.tools.map((t) => ({ ...t, where: `${l.target?.host}:${l.target?.port} (${l.date})` })))];
  const failed = tools.filter((t) => t.status === 'failed');
  const count = (s) => rows.filter((r) => r.status === s).length;
  return {
    rows, outside, tools, failed, findings, asvsOf, ai,
    summary: {
      total: rows.length, issues: count('issues_found'), partly: count('partly_checked'), notChecked: count('not_checked'),
      needDocument: rows.filter((r) => r.status === 'not_checked' && r.how === 'document').length,
    },
  };
}

// A requirement can match hundreds of findings (one per old library, say). The cell names the most severe few and
// says how many more; every one of them is still in the findings table with this requirement in its last column.
export const CELL_IDS = 5;
const shortIds = (ids, all) => {
  const sev = new Map(all.map((f) => [f.id, SEVERITY_ORDER.indexOf(f.severity?.normalized)]));
  const rank = (id) => { const i = sev.get(id) ?? -1; return i < 0 ? SEVERITY_ORDER.length : i; };
  const sorted = ids.map((id, i) => [id, i]).sort((x, y) => rank(x[0]) - rank(y[0]) || x[1] - y[1]).map(([id]) => id);
  return { shown: sorted.slice(0, CELL_IDS).join(', '), more: Math.max(0, ids.length - CELL_IDS) };
};

// The AI part of the report: what counted, what a second AI disproved (kept with the reason), what a person decides,
// and what is not counted. Nothing in it is a tool finding.
function aiSection(ai, profile, T) {
  const L = [`## ${T.aiHead}`, ''];
  if (ai.error) return [...L, T.aiUnreadable(ai.file, cell(ai.error))];
  L.push(T.aiIntro(ai.file), '');
  const ref = (f) => [...f.asvs.filter((id) => profile.levels[id] === 1), ...f.asvs.filter((id) => profile.levels[id] !== 1)
    .map((id) => T.otherLevel(id, profile.levels[id] ?? '?'))].join(', ') || T.noneOutside;
  const where = (f) => cell((f.evidence ?? []).map((e) => e.location).filter(Boolean).join(T.sep));
  const real = (f) => new Set(f.challenge.attempts.filter((x) => x.result !== 'not-applicable').map((x) => String(x.looked_for).trim().toLowerCase())).size;
  if (ai.confirmed.length) {
    L.push(`| ${T.aiTableHead.join(' | ')} |`, '|---|---|---|---|---|---|');
    for (const f of ai.confirmed) L.push(`| ${f.id} | ${T.sev(f.severity.normalized)} | ${cell(f.title)} | ${where(f)} | ${cell(ref(f))} | ${T.aiSurvived(real(f))} |`);
    L.push('');
  } else L.push(T.aiNoneCounted, '');
  const list = (head, items, line) => { if (items.length) L.push(`### ${head}`, '', ...items.map((f) => `- ${line(f)}`), ''); };
  list(T.aiRefutedHead, ai.refuted, (f) => T.aiRefuted(f.id, cell(f.title),
    cell(f.challenge.attempts.filter((x) => x.result === 'stops-it').map((x) => `${x.looked_for} (${x.where})`).join(T.sep))));
  list(T.aiHumanHead, ai.needsHuman, (f) => T.aiHuman(f.id, cell(f.title), cell(f.challenge.reason ?? '')));
  list(T.aiNotHead, ai.notCounted, (f) => `${f.id}: ${cell(f.title)}`);
  if (ai.errors.length) L.push(`### ${T.aiErrorsHead}`, '', ...ai.errors.map((e) => `- AI ${cell(e)}`), '');
  return L.slice(0, L[L.length - 1] === '' ? -1 : undefined);
}

const cell = (t) => String(t).replace(/\|/g, '\\|').replace(/\s*\n\s*/g, ' ');

export function clientMarkdown(a, { profile, scan, date, lang = 'en' }) {
  const T = TEXT[lang];
  if (!T) throw new Error(`unknown report language ${lang}: use ${LANGS.join(' or ')}`);
  const s = a.summary;
  const c = countBySeverity(a.findings);
  const ai = a.ai;
  const cAi = countBySeverity(ai?.confirmed ?? []);
  const aiBad = ai ? (ai.error ? 1 : ai.errors.length) : 0;
  const t = scan.target ?? {};
  const L = [`# ${T.title}`, ''];
  L.push(`${scan.generator} · ${date}` + (t.commit ? T.commit(t.commit) : T.notGit) + (t.uncommitted_changes ? T.uncommitted : ''), '');
  L.push(T.measured(profile, s.total), '');
  if (T.thaiNote) L.push(`> ${T.thaiNote}`, '');

  L.push(`## ${T.inShort}`, '');
  L.push(`- ${T.sumIssues(s.issues, ai?.confirmed?.length > 0)}`);
  L.push(`- ${T.sumPartly(s.partly)}`);
  L.push(`- ${T.sumNot(s.notChecked, s.needDocument)}`);
  L.push(`- ${T.sumAll(c)}`);
  L.push(`- ${T.sumAi(ai)}`, '');

  L.push(`## ${T.maySay}`, '');
  const urgent = c.critical + c.high + cAi.critical + cAi.high;
  const clean = !a.failed.length && urgent === 0 && !aiBad;
  if (clean) {
    // The sentence is about tools: a row only an AI found is not one a tool covered.
    const aiOnly = a.rows.filter((r) => r.status === 'issues_found' && r.byAi === r.findings.length).length;
    L.push(T.cleanText([...new Set(a.tools.map((x) => `${x.id} ${x.version}`))].join(', '), date, t.commit, s.partly + s.issues - aiOnly, s.total,
      profile.standard.replace('OWASP ', ''), profile.version, s.notChecked + aiOnly), '');
  } else {
    L.push(T.notClean + (a.failed.length ? T.someDidNotRun(a.failed.map((x) => `${x.id} (${x.error})`).join(T.sep)) : '') +
      (aiBad ? T.aiBroken(aiBad) : '') + (urgent ? T.toFix(urgent) : ''), '');
  }
  L.push(T.neverMeets, '');

  L.push(`## ${T.whatChecked}`, '', `| ${T.toolHead.join(' | ')} |`, '|---|---|---|---|');
  for (const x of a.tools) {
    const where = x.scope === 'project' ? T.project : x.where;
    const res = x.status === 'ok' ? T.nFindings(x.findings ?? 0) : x.status === 'skipped' ? T.skipped(cell(x.note ?? '')) : T.didNotRun(cell(x.error ?? ''));
    L.push(`| ${x.id} | ${x.version} | ${cell(where)} | ${res} |`);
  }
  L.push('');

  if (a.findings.length) {
    L.push(`## ${T.findings}`, '');
    L.push(`| ${T.findHead.join(' | ')} |`, '|---|---|---|---|---|');
    for (const f of a.findings) {
      const ids = a.asvsOf(f);
      const l1 = ids.filter((id) => profile.requirements.some((r) => r.id === id));
      const other = ids.filter((id) => !l1.includes(id));
      const ref = [...l1, ...other.map((id) => T.otherLevel(id, profile.levels[id] ?? '?'))].join(', ') || T.noneOutside;
      L.push(`| ${f.id} | ${T.sev(f.severity.normalized)} | ${cell(f.title)} | ${cell(f.evidence?.[0]?.location ?? '')} | ${cell(ref)} |`);
    }
    L.push('');
    if (a.outside.length) L.push(T.outside(a.outside.length, [...new Set(a.outside.map((f) => f.category))].join(', ')), '');
  }

  if (ai) L.push(...aiSection(ai, profile, T), '');

  L.push(`## ${T.everyReq}`, '');
  L.push(T.statusKey, '');
  L.push(`| ${T.reqHead.join(' | ')} |`, '|---|---|---|---|');
  for (const r of a.rows) {
    let status; let detail;
    if (r.status === 'issues_found') {
      const { shown, more } = shortIds(r.findings, [...a.findings, ...(ai?.confirmed ?? [])]);
      status = T.stIssue(shown, more, r.findings.length);
      detail = [...r.checks.map((x) => T.covLimit(x.covers, x.limits)), ...(r.byAi ? [T.aiRow(r.byAi)] : [])].join(' ');
    } else if (r.status === 'partly_checked') {
      status = T.stPartly;
      detail = r.checks.map((x) => T.covLimit(x.covers, x.limits)).join(' ');
    } else {
      status = r.how === 'document' ? T.stDoc : T.stPerson;
      detail = r.couldHelp.length
        ? T.couldHelp([...new Set(r.couldHelp.map((h) => `${T.why[h.whyCode](h.whyArg)}${h.hint ? T.toAdd(h.hint) : ''}`))].join(T.reasonSep))
        : T.noTool;
    }
    L.push(`| ${r.id} | ${cell(r.text)} | ${status} | ${cell(detail)} |`);
  }
  L.push('');
  L.push(`## ${T.couldNot}`, '');
  L.push(`- ${T.cannot1}`, `- ${T.cannot2}`);
  for (const g of scan.coverage?.gaps ?? []) L.push(`- ${g}`);
  L.push('', `## ${T.source}`, '');
  L.push(T.licenseLine(profile.license.notice, profile.license.url, profile.source.url, profile.source.sha256), '');
  return L.join('\n');
}
