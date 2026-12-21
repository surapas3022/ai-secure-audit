#!/usr/bin/env node
// Last step of quick-audit: says what is still missing, and writes the report only when nothing is.
//   node finish.mjs <project> [--lang th]
// Reads .audit/quick/{plan.json,read.md}, .audit/ai-findings.json and, if the scan ran, .audit/out/findings.json.
// Writes .audit/out/report-quick.md. Exit 0: DONE. 1: NOT DONE (no report). 2: cannot run.
// It checks that every line was answered and that every place named exists. It cannot check that an answer is right.
import { existsSync, mkdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFileSync, splitLines } from '../../audit-coverage/scripts/lib.mjs';
import { LINE } from './prepare.mjs';

const LEVELS = ['Critical', 'High', 'Medium', 'Low', 'Note'];
const TEXT = {
  en: {
    title: 'Security check of this app', scan: '1. Found by the scanners (same result every run)', ai: '2. Found by an AI reading the code (another run can differ)',
    aiNote: 'No second AI and no person has checked these. Look at the place named before changing code.', none: 'Nothing.', noScan: 'The scanners did not run, so libraries, passwords left in the code and settings files were **not checked**.',
    libs: (n, f) => `${n} known problems in libraries in total, listed in ${f}. Update the libraries, then scan again.`, reach: 'A stranger can use this one. Fix it first', why: 'The AI says', more: 'Every scanner finding is in `report.md`.',
    left: '3. Not checked', read: (n) => `An AI answered for all ${n} lines of the read list. That shows nothing was skipped, not that nothing is wrong.`,
    always: ['The running server, its firewall, HTTPS and backups', 'A real attack: everything here comes from reading code'], cannot: 'Could not be checked from the code', place: 'Where', impact: 'What can happen', fix: 'Fix',
  },
  th: {
    title: 'ผลตรวจความปลอดภัยของแอป', scan: '1. เจอโดยเครื่องมือสแกน (รันซ้ำได้ผลเดิม)', ai: '2. เจอโดย AI ที่อ่านโค้ด (รันใหม่อาจได้ผลต่างไป)',
    aiNote: 'ยังไม่มี AI ตัวที่สองหรือคนตรวจซ้ำ ดูตำแหน่งที่ระบุก่อนแก้โค้ด', none: 'ไม่พบ', noScan: 'เครื่องมือสแกนไม่ได้รัน จึง**ยังไม่ได้ตรวจ**ไลบรารี รหัสลับที่ค้างในโค้ด และไฟล์ตั้งค่า',
    libs: (n, f) => `ช่องโหว่ที่รู้จักแล้วในไลบรารีรวม ${n} รายการ จาก ${f} ให้อัปเดตไลบรารีแล้วสแกนใหม่`, reach: 'คนนอกใช้ช่องนี้ได้ แก้ก่อน', why: 'AI อธิบายว่า', more: 'รายการจากเครื่องมือทั้งหมดอยู่ใน `report.md` (ภาษาอังกฤษ)',
    left: '3. ยังไม่ได้ตรวจ', read: (n) => `AI ตอบครบทั้ง ${n} บรรทัดในรายการที่ต้องอ่าน แปลว่าไม่ได้ข้าม ไม่ได้แปลว่าไม่มีปัญหา`,
    always: ['เซิร์ฟเวอร์จริง ไฟร์วอลล์ HTTPS และการสำรองข้อมูล', 'การลองโจมตีจริง ทุกข้อมาจากการอ่านโค้ด'], cannot: 'ตรวจจากโค้ดไม่ได้', place: 'ตำแหน่ง', impact: 'เกิดอะไรขึ้นได้', fix: 'วิธีแก้',
  },
};
const json = (file) => JSON.parse(readFileSync(file, 'utf8'));
const OWN = /AUD-[5-9]\d\d/; // an item of ai-findings.json, not a scanner's
const one = (s) => String(s ?? '').replace(/\s+/g, ' ').trim();

// "file:12" (or just "file") must be a real place inside the project.
function placeProblem(root, location) {
  const m = /^(.*?)(?::(\d+)(?:-\d+)?)?$/.exec(String(location ?? '').trim());
  const file = resolve(root, m[1] || '.');
  if (!m[1] || !file.startsWith(root + sep)) return 'is not a file of this project';
  let lines;
  try { lines = splitLines(readFileSync(file, 'utf8')).length; } catch { return 'does not exist'; }
  return m[2] && (Number(m[2]) < 1 || Number(m[2]) > lines) ? `has only ${lines} lines` : '';
}

export function check(root) {
  const missing = [];
  const plan = json(join(root, '.audit', 'quick', 'plan.json'));
  let found = [];
  try { found = json(join(root, '.audit', 'ai-findings.json')); if (!Array.isArray(found)) throw new Error('it must be a list: [ ... ]'); } catch (err) {
    found = []; missing.push(`.audit/ai-findings.json cannot be read (${err.message}). Write [] if you found nothing.`);
  }
  const ids = new Set();
  for (const f of found) {
    const id = f?.id ?? '(no id)';
    if (!/^AUD-[5-9]\d\d$/.test(id)) missing.push(`${id}: ids of your own findings start at AUD-501`);
    if (ids.has(id)) missing.push(`${id} is used twice`);
    ids.add(id);
    for (const k of ['title', 'impact', 'fix']) if (!one(f?.[k])) missing.push(`${id}: "${k}" is empty`);
    if (!LEVELS.includes(f?.severity?.contextual)) missing.push(`${id}: severity.contextual must be one of ${LEVELS.join(', ')}`);
    if (!Array.isArray(f?.evidence) || !f.evidence.length) missing.push(`${id}: no evidence`);
    else for (const e of f.evidence) { const bad = placeProblem(root, e?.location); if (bad) missing.push(`${id}: ${e?.location} ${bad}`); }
  }
  const lines = new Map(splitLines(readFileSync(join(root, '.audit', 'quick', 'read.md'), 'utf8')).map((t) => LINE.exec(t)).filter(Boolean).map((m) => [m[2], { done: m[1] !== ' ', note: m[3] }]));
  const cannot = [];
  const libraries = [];
  for (const item of plan.items) {
    const l = lines.get(item);
    if (!l?.done) { missing.push(`not read: ${item}`); continue; }
    if (l.note.length < 8 && !OWN.test(l.note)) missing.push(`no note: ${item}`);
    for (const [id] of l.note.matchAll(/AUD-[5-9]\d\d/g)) if (!ids.has(id)) missing.push(`${item}: ${id} is not in ai-findings.json`);
    const lib = plan.libraries?.find((x) => x.item === item);
    if (lib) libraries.push({ ...lib, note: l.note, reached: OWN.test(l.note) });
    if (/CANNOT CHECK/i.test(l.note)) cannot.push(`${item.replace(/^topic: /, '')}: ${l.note.replace(/^CANNOT CHECK[:. ]*/i, '')}`);
  }
  return { missing, found, cannot, libraries, items: plan.items.length };
}

export function report(root, { found, cannot, libraries, items }, lang) {
  const t = TEXT[lang];
  const file = join(root, '.audit', 'out', 'findings.json');
  const scan = existsSync(file) ? json(file).findings : null;
  const out = [`# ${t.title}`, '', `## ${t.scan}`, ''];
  if (!scan) out.push(t.noScan);
  else {
    const libs = scan.filter((f) => f.category === 'dependency');
    // First, and by name: a library hole can matter more than anything the AI found.
    for (const l of [...libraries].sort((a, b) => b.reached - a.reached)) out.push(`- **${l.severity}** ${l.name} (${l.ids.join(', ')}): ${l.problems.map(one).join(' · ')}. ${l.reached ? `**${t.reach}.** ` : ''}${t.why}: ${one(l.note)}`);
    for (const sev of ['critical', 'high', 'medium', 'low', 'info']) {
      const byTitle = new Map();
      for (const f of scan.filter((x) => x.category !== 'dependency' && x.severity?.normalized === sev)) byTitle.set(f.title, [...(byTitle.get(f.title) ?? []), f]);
      for (const [title, fs] of byTitle) out.push(`- **${sev}** ${one(title)} (${fs.map((f) => f.id).join(', ')}): ${[...new Set(fs.flatMap((f) => f.evidence.map((e) => `\`${e.location}\``)))].join(', ')}`);
    }
    if (libs.length) out.push(`- ${t.libs(libs.length, [...new Set(libs.flatMap((f) => f.evidence.map((e) => `\`${e.location}\``)))].join(', '))}`);
    out.push(...(scan.length ? ['', t.more] : [t.none]));
  }
  out.push('', `## ${t.ai}`, '', found.length ? t.aiNote : t.none, '');
  for (const f of [...found].sort((a, b) => LEVELS.indexOf(a.severity.contextual) - LEVELS.indexOf(b.severity.contextual))) {
    out.push(`### ${f.severity.contextual}: ${one(f.title)} (${f.id})`, '', `- **${t.place}:** ${f.evidence.map((e) => `\`${one(e.location)}\``).join(', ')}`, `- **${t.impact}:** ${one(f.impact)}`, `- **${t.fix}:** ${one(f.fix)}`, '');
  }
  out.push(`## ${t.left}`, '', ...t.always.map((x) => `- ${x}`), ...cannot.map((x) => `- ${t.cannot}: ${one(x)}`), '', t.read(items), '');
  return out.join('\n');
}

// realpath: the skills folder is often a symlink, and without it the script would end silently, as if it had worked.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const at = args.indexOf('--lang');
  const lang = at < 0 ? 'en' : args.splice(at, 2)[1];
  if (args.length !== 1 || !TEXT[lang]) { console.error('usage: node finish.mjs <project> [--lang en|th]'); process.exit(2); }
  const root = resolve(args[0]);
  const target = join(root, '.audit', 'out', 'report-quick.md');
  let r;
  try { r = check(root); } catch (err) { console.error(`cannot check ${root}: ${err.message}. Run prepare.mjs first.`); process.exit(2); }
  if (r.missing.length) {
    rmSync(target, { force: true }); // an older report would look like the result of this run
    console.log(`NOT DONE: ${r.missing.length} left. No report was written. Do these, then run this again:`);
    for (const m of r.missing.slice(0, 40)) console.log(`- ${m}`);
    if (r.missing.length > 40) console.log(`- and ${r.missing.length - 40} more`);
    process.exit(1);
  }
  mkdirSync(join(root, '.audit', 'out'), { recursive: true });
  writeFileSync(target, report(root, r, lang));
  console.log(`DONE: ${r.items} lines answered, ${r.found.length} findings by the AI. Report: .audit/out/report-quick.md`);
}
