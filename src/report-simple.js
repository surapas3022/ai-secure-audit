import { readFileSync } from 'node:fs';
import { countBySeverity } from './findings.js';
import { NO_LIBRARY_CHECK } from './coverage.js';
import { compareVersions } from './scanners/osv.js';
import { gapsTh, RULES_TH, TEXT } from './report-simple-text.js';

// Plain report for someone who does not know security words.
// Rules: no tool names, no commit hashes, no CWE ids, no severity jargon.
// Every item says what is wrong, where, and what to do, in that order.

// Titles come from report-simple-text.js, in the same order.
const GROUPS = [['critical', 'high'], ['medium'], ['low']];

const MAX_DETAILED = 10;
const MAX_PLACES = 5;

// One line per library, not one per advisory: a non-expert cannot act on 13 lines that all say "multer".
function mergeDependencies(findings) {
  const order = ['critical', 'high', 'medium', 'low'];
  const out = [];
  const byPkg = new Map();
  for (const f of findings) {
    const pkg = f.category === 'dependency' ? /^(\S+ \S+):/.exec(f.title)?.[1] : null;
    if (!pkg) { out.push(f); continue; }
    const key = `${pkg}|${f.evidence[0]?.location}`;
    const m = byPkg.get(key);
    if (!m) { const g = { ...f, pkg, count: 1, fixes: new Set(f.fix ? [f.fix] : []) }; byPkg.set(key, g); out.push(g); continue; }
    m.count++;
    if (f.fix) m.fixes.add(f.fix);
    if (order.indexOf(f.severity.normalized) < order.indexOf(m.severity.normalized)) m.severity = f.severity;
  }
  return out;
}

// The same unsafe setting or code pattern in 30 places is one thing to learn and fix, so it is one item with 30 places.
// Secrets stay apart: each key has to be replaced on its own.
function mergeSameCheck(findings) {
  const out = [];
  const seen = new Map();
  for (const f of findings) {
    const rule = ['config', 'code'].includes(f.category) ? f.source?.rule_id : null;
    if (!rule) { out.push(f); continue; }
    const key = JSON.stringify([f.source.tool, rule, f.title, f.fix, f.severity.normalized]);
    const m = seen.get(key);
    if (m) { m.evidence.push(...f.evidence); continue; }
    const g = { ...f, evidence: [...f.evidence], sameCheck: true };
    seen.set(key, g);
    out.push(g);
  }
  return out;
}

// Scanner titles can be a whole paragraph: the first sentence is enough for a heading.
function shortTitle(title) {
  const first = title.split(/\.\s/)[0].replace(/\.$/, '');
  return first.length > 120 ? `${first.slice(0, 117).trimEnd()}...` : first;
}

function heading(f, T, lang, coverage) {
  if (f.pkg) return T.libHead(f.pkg, f.count);
  const general = T.head[f.category];
  const at = f.evidence[0]?.location;
  if (f.category === 'secret' && at) return `${general}: \`${at}\``;
  if (!f.sameCheck) return general ?? f.title;
  const rule = f.source.rule_id;
  const own = lang === 'th' ? RULES_TH[rule] : coverage?.code_rules?.find((r) => r.id === rule)?.summary;
  return `${general}: ${(f.category === 'code' && own) || shortTitle(f.title)}`;
}

function place(f, T) {
  const e = f.evidence[0];
  if (!e) return '';
  if (f.sameCheck && f.evidence.length > 1) {
    const all = [...new Set(f.evidence.map((x) => x.location))];
    return T.places(all.slice(0, MAX_PLACES).map((x) => `\`${x}\``).join(', '), all.length - MAX_PLACES);
  }
  const more = f.evidence.length > 1 ? T.more(f.evidence.length - 1) : '';
  return T.place(e.location, more, e.history_only ? T.history : e.not_committed ? T.notCommitted : '');
}

// A fix is shown in Thai only when it is, word for word, a sentence that has a translation. Any other one stays in
// English and says so: it is never guessed.
const UPGRADE = /^Upgrade (\S+) to (\S+) or later, then reinstall so the lockfile updates\.$/;
let fixTable;
function thaiFix(fix, T) {
  fixTable ??= new Map(JSON.parse(readFileSync(new URL('../profiles/simple-fixes.th.json', import.meta.url), 'utf8')).entries.map((e) => [e.en, e.th]));
  if (fixTable.has(fix)) return fixTable.get(fix);
  const up = UPGRADE.exec(fix);
  if (up) return T.osvUpgrade(up[1], up[2]);
  if (fix.startsWith('No fixed version is published yet.')) return T.osvNoFix;
  return T.untranslated(fix);
}

// Several holes in one library name several versions; the newest of them closes all of them.
function thaiFixes(fixes, T) {
  const ups = fixes.filter((x) => UPGRADE.test(x)).sort((a, b) => compareVersions(UPGRADE.exec(b)[2], UPGRADE.exec(a)[2]));
  return [...ups.slice(0, 1), ...fixes.filter((x) => !UPGRADE.test(x))].map((x) => thaiFix(x, T)).join(T.also);
}

function projectGaps(coverage, lang) {
  const gaps = coverage?.gaps ?? [];
  if (lang !== 'th' || !coverage?.languages) return gaps;
  const thai = gapsTh(coverage);
  return thai.length === gaps.length ? thai : gaps;
}

export function reportSimple(result, date, lang = 'en') {
  const T = TEXT[lang];
  if (!T) throw new Error(`unknown report language ${lang}: use ${Object.keys(TEXT).join(' or ')}`);
  const fixText = (f) => {
    const fixes = [...(f.fixes ?? (f.fix ? [f.fix] : []))];
    return lang === 'th' ? thaiFixes(fixes, T) : fixes.join(T.also);
  };
  const findings = mergeSameCheck(mergeDependencies(result.findings));
  const c = countBySeverity(findings);
  const failed = result.tools.filter((t) => t.status !== 'ok');
  const lines = [`# ${T.title}`, '', T.checked(date), ''];

  if (failed.length) lines.push(T.incomplete, '');
  const noLibraries = result.coverage?.gaps?.some((g) => g.startsWith(NO_LIBRARY_CHECK));
  if (noLibraries) lines.push(T.someLibraries, '');

  const total = c.critical + c.high + c.medium + c.low;
  lines.push(total ? T.toFix(total) : failed.length || noLibraries ? T.nothingPartial : T.nothing, '');

  let n = 0;
  GROUPS.forEach((levels, i) => {
    const items = findings.filter((f) => levels.includes(f.severity.normalized));
    if (!items.length) return;
    lines.push(`## ${T.groups[i]}`, '');
    for (const f of items) {
      n++;
      lines.push(`### ${n}. ${heading(f, T, lang, result.coverage)}`, '');
      const detailed = n <= MAX_DETAILED;
      if (detailed) lines.push(`**${T.whatWrong}** ${T.what[f.category] ?? f.title}`, '');
      lines.push(`**${T.where}** ${place(f, T)}`, '');
      // The full report is in English only, so the Thai list keeps the fix for every item.
      if (detailed || lang === 'th') {
        const fix = fixText(f);
        if (fix) lines.push(`**${T.todo}** ${fix}`, '');
        if (f.category === 'code') lines.push(`**${T.lookFirst}** ${T.lookFirstText}`, '');
      } else {
        lines.push(T.fullReport);
      }
      lines.push('');
    }
  });

  lines.push(`## ${T.notChecked}`, '', T.notCheckedIntro, '');
  for (const g of [...T.gaps, ...projectGaps(result.coverage, lang)]) lines.push(`- ${g}`);
  lines.push('');
  return lines.join('\n');
}
