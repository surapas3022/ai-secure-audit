// AI observations for `--report client`: findings an AI made by reading code or testing (source.kind manual-review or
// test), saved by the audit skills in <root>/.audit/ai-findings.json in the finding-triage schema. An observation only
// counts in the report after a second AI, in a fresh context, tried to show it is false and could not (the
// finding-challenge skill). This file decides that from the saved record alone: same input, same output.
// checkChallenges() is the same check as the skill's scripts/check-challenge.mjs; change both together.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

export const AI_FILE = join('.audit', 'ai-findings.json');
const AI_KINDS = new Set(['manual-review', 'test']);
const CONFIRMED = new Set(['confirmed', 'confirmed-documented']);
const RESULTS = new Set(['survived', 'refuted', 'inconclusive']);
const ATTEMPT_RESULTS = new Set(['stops-it', 'does-not-stop-it', 'not-applicable']);
const MIN_DEFENCES = 3;

const blank = (s) => typeof s !== 'string' || s.trim() === '';

// Returns the problems with one finding's challenge record (an empty list means the record is consistent).
function checkRecord(f) {
  const c = f.challenge;
  const e = [];
  if (!c || typeof c !== 'object') return ['has no challenge record'];
  if (!RESULTS.has(c.result)) e.push(`challenge.result must be survived, refuted or inconclusive (got ${JSON.stringify(c.result)})`);
  if (typeof c.challenger?.independent !== 'boolean' || blank(c.challenger?.how)) e.push('challenge.challenger needs independent (true/false) and how');
  if (!Array.isArray(c.attempts) || c.attempts.length === 0) { e.push('challenge.attempts is empty: a result without a list of what was looked for is not a challenge'); return e; }
  for (const [i, a] of c.attempts.entries()) {
    if (blank(a?.looked_for)) e.push(`attempt ${i + 1} says nothing about what was looked for`);
    if (!ATTEMPT_RESULTS.has(a?.result)) e.push(`attempt ${i + 1} result must be stops-it, does-not-stop-it or not-applicable`);
  }
  const stops = c.attempts.filter((a) => a?.result === 'stops-it');
  const real = new Set(c.attempts.filter((a) => a?.result !== 'not-applicable').map((a) => String(a?.looked_for).trim().toLowerCase()));
  if (c.result === 'refuted') {
    if (!stops.length) e.push('refuted, but no attempt found a defence (stops-it)');
    else if (stops.every((a) => blank(a.where) || /^none found$/i.test(a.where.trim()))) e.push('refuted, but no attempt says where the defence is');
  }
  if (c.result === 'survived') {
    if (stops.length) e.push('survived, but an attempt says something stops it');
    if (real.size < MIN_DEFENCES) e.push(`survived needs at least ${MIN_DEFENCES} different defences looked for (has ${real.size})`);
  }
  return e;
}

export function checkChallenges(input) {
  const findings = Array.isArray(input) ? input : input.findings;
  if (!Array.isArray(findings)) throw new Error('expected an array of findings or { findings: [...] }');
  const out = { reportable: [], refuted: [], needsHuman: [], unchallenged: [], notAi: [], errors: [] };
  for (const f of findings) {
    const id = f.id ?? '(no id)';
    if (!AI_KINDS.has(f.source?.kind)) { out.notAi.push(id); continue; }
    const hasRecord = f.challenge && typeof f.challenge === 'object';
    const wantsConfirmed = CONFIRMED.has(f.verification);
    if (!hasRecord) {
      out.unchallenged.push(id);
      // A finding that is already false-positive or needs-human is not claiming anything, so no record is needed.
      if (wantsConfirmed) out.errors.push(`${id}: ${f.verification} by an AI (${f.source.kind}) without a challenge`);
      continue;
    }
    const problems = checkRecord(f);
    for (const p of problems) out.errors.push(`${id}: ${p}`);
    if (problems.length) continue;
    const c = f.challenge;
    if (c.result === 'refuted') {
      if (f.verification !== 'false-positive') out.errors.push(`${id}: refuted by the challenger but verification is ${f.verification}: it must be false-positive, and stay in the list`);
      out.refuted.push(id);
    } else if (c.result === 'inconclusive') {
      if (f.verification !== 'needs-human') out.errors.push(`${id}: inconclusive but verification is ${f.verification}: it must be needs-human`);
      out.needsHuman.push(id);
    } else if (c.challenger.independent !== true) {
      if (wantsConfirmed) out.errors.push(`${id}: ${f.verification} but the challenge was not independent`);
      out.unchallenged.push(id);
    } else if (!wantsConfirmed) {
      out.errors.push(`${id}: survived its challenge but verification is ${f.verification}`);
    } else out.reportable.push(id);
  }
  out.ok = out.errors.length === 0;
  return out;
}

// Contextual severity (Critical … Note) from triage first, then the tool scale; an observation with neither is medium.
const SEV = { Critical: 'critical', High: 'high', Medium: 'medium', Low: 'low', Note: 'info' };
// ASVS ids are written the OWASP way ("v5.0.0-7.4.2") or as in the profile ("V7.4.2"). Only 5.0.0 ones are used:
// a number from another ASVS version may name a different requirement.
const asvsOf = (f) => [...new Set((f.references?.asvs ?? []).map((x) => {
  const m = /^(?:v5\.0\.0-V?|V)(\d+\.\d+\.\d+)$/.exec(String(x));
  return m ? `V${m[1]}` : null;
}).filter(Boolean))];
const severityOf = (f) => SEV[f.severity?.contextual] ?? f.severity?.normalized ?? 'medium';

// Reads the file if it is there. Returns null when there is none, or { file, error } when it cannot be used, or the
// checked list: ids carry an "AI " prefix so they never clash with the scan's AUD-001.
export function readAiFindings(root) {
  const file = join(root, AI_FILE);
  if (!existsSync(file)) return null;
  let input;
  try { input = JSON.parse(readFileSync(file, 'utf8')); } catch (e) { return { file: AI_FILE, error: e.message }; }
  return aiFromRecords(input, AI_FILE);
}

export function aiFromRecords(input, file = AI_FILE) {
  let check;
  try { check = checkChallenges(input); } catch (e) { return { file, error: e.message }; }
  const all = (Array.isArray(input) ? input : input.findings).filter((f) => AI_KINDS.has(f.source?.kind));
  const pick = (ids) => all.filter((f) => ids.includes(f.id ?? '(no id)')).map((f) => ({
    ...f, id: `AI ${f.id}`, severity: { ...f.severity, normalized: severityOf(f) }, asvs: asvsOf(f),
  }));
  const bad = new Set(check.errors.map((e) => e.split(':')[0]));
  return {
    file,
    confirmed: pick(check.reportable),
    refuted: pick(check.refuted),
    needsHuman: pick(check.needsHuman),
    // Not counted: never challenged, challenged without a separate context, or a record that fails the check.
    notCounted: pick([...new Set([...check.unchallenged, ...bad])].filter((id) => ![...check.reportable, ...check.refuted, ...check.needsHuman].includes(id))),
    errors: check.errors,
  };
}
