import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

// `init`: copies the quick-audit skill into a project. Nothing outside the project, no network, no change to other files.
// Folders checked in each assistant's own docs on 2026-12-21 (code.claude.com, developers.openai.com/codex/skills,
// antigravity.google/docs/skills, cursor.com/docs/skills).
export const FOLDERS = [['.claude/skills', 'Claude Code'], ['.agents/skills', 'Codex, Cursor, Antigravity']];

// The skill, and the files it uses from two skills that are not released. Those two get no SKILL.md, so no assistant offers them.
export const FILES = [
  'quick-audit/SKILL.md',
  'quick-audit/profiles/express.md',
  'quick-audit/profiles/nextjs.md',
  'quick-audit/profiles/supabase.md',
  'quick-audit/scripts/prepare.mjs',
  'quick-audit/scripts/finish.mjs',
  'quick-audit/scripts/stacks.mjs',
  'audit-coverage/scripts/lib.mjs',
  'audit-coverage/scripts/inventory.mjs',
  'audit-coverage/scripts/endpoints.mjs',
  'audit-coverage/scripts/cross-check.mjs',
  'audit-coverage/scripts/check-coverage.mjs',
  'authz-review/references/stacks/express.md',
];
// What was written, so a later version can tell its own old files from ones the user changed.
export const RECORD = 'quick-audit/installed.json';
const SOURCE = fileURLToPath(new URL('../skills/', import.meta.url));

// Line endings are ignored: git on Windows may rewrite them.
const hash = (text) => createHash('sha256').update(text.replace(/\r\n/g, '\n')).digest('hex');
const present = (path) => { try { lstatSync(path); return true; } catch { return false; } };

// A link inside the project may lead out of it (a shared skills folder). Never write through one.
function leadsOut(root, path) {
  for (let p = path; p !== root; p = dirname(p)) {
    if (!present(p)) continue;
    if (!existsSync(p)) return true; // a link to nothing
    return !(realpathSync(p) + sep).startsWith(realpathSync(root) + sep);
  }
  return false;
}

function readRecord(base) {
  try {
    const files = JSON.parse(readFileSync(join(base, RECORD), 'utf8')).files;
    // The record comes from the project, so it is not trusted: only names inside this skill's own folders count.
    const own = new Set(FILES.map((f) => f.split('/')[0]));
    return new Map(Object.entries(files ?? {}).filter(([f]) => own.has(f.split('/')[0]) && !/(^|[\\/])\.\.?([\\/]|$)|[\\:]/.test(f)));
  } catch { return new Map(); }
}

export function init(target, { version, source = SOURCE } = {}) {
  const root = resolve(target);
  if (!existsSync(root) || !statSync(root).isDirectory()) throw new Error(`folder not found: ${root}`);
  const wanted = FILES.map((file) => ({ file, text: readFileSync(join(source, file), 'utf8') }));

  // Look at everything first: either all of it can be written, or nothing is.
  const problems = [];
  const plans = FOLDERS.map(([folder, assistants]) => {
    const base = join(root, folder);
    const old = readRecord(base);
    const write = [];
    const remove = [];
    const at = (file) => `${folder}/${file}`;
    const mine = (file) => old.get(file) === hash(readFileSync(join(base, file), 'utf8'));
    for (const { file, text } of [...wanted, { file: RECORD }]) {
      const path = join(base, file);
      if (leadsOut(root, path)) problems.push({ file: at(file), why: 'link' });
      else if (!present(path)) { if (file !== RECORD) write.push({ file, text }); }
      else if (!statSync(path).isFile()) problems.push({ file: at(file), why: 'changed' });
      else if (file === RECORD || hash(readFileSync(path, 'utf8')) === hash(text)) continue;
      else if (mine(file)) write.push({ file, text });
      else problems.push({ file: at(file), why: 'changed' });
    }
    // A file an older version wrote and this one no longer has. Kept if the user changed it.
    for (const file of old.keys()) {
      const path = join(base, file);
      if (!FILES.includes(file) && present(path) && !leadsOut(root, path) && statSync(path).isFile() && mine(file)) remove.push(file);
    }
    return { folder, assistants, base, write, remove, state: !old.size ? 'installed' : write.length || remove.length ? 'updated' : 'unchanged' };
  });
  if (problems.length) return { root, problems, folders: [] };

  for (const { base, write, remove } of plans) {
    for (const { file, text } of write) { mkdirSync(dirname(join(base, file)), { recursive: true }); writeFileSync(join(base, file), text); }
    for (const file of remove) rmSync(join(base, file));
    // Last, so a run that was cut off can simply be repeated.
    writeFileSync(join(base, RECORD), `${JSON.stringify({ by: 'npx ai-secure-audit init', version, files: Object.fromEntries(wanted.map((w) => [w.file, hash(w.text)])) }, null, 2)}\n`);
  }
  return { root, problems, folders: plans.map(({ folder, assistants, state }) => ({ folder, assistants, state })) };
}

const TEXT = {
  en: {
    state: { installed: 'installed', updated: 'updated', unchanged: 'already up to date' },
    title: 'The security check for your AI assistant is in this project:',
    next: 'Next: open this project in your AI assistant, start a new chat and type',
    say: 'Is my app safe to share? Use the quick-audit skill.',
    notes: ['Use a large model. Small ones miss more.', 'It covers Express (Node.js), Next.js and Supabase apps so far. For other apps, run: npx ai-secure-audit', 'The assistant writes what it finds to .audit/. Do not publish that folder before the problems are fixed.'],
    stop: 'Nothing was installed, because these would be lost or are outside this project:',
    why: { changed: 'not written by this command, or changed since', link: 'a link that leads out of this project' },
    fix: 'Move or rename them, then run this again.',
  },
  th: {
    state: { installed: 'ติดตั้งแล้ว', updated: 'อัปเดตแล้ว', unchanged: 'เป็นรุ่นล่าสุดอยู่แล้ว' },
    title: 'ชุดตรวจความปลอดภัยสำหรับ AI อยู่ในโปรเจกต์นี้แล้ว:',
    next: 'ขั้นต่อไป: เปิดโปรเจกต์นี้ในผู้ช่วย AI เริ่มแชตใหม่ แล้วพิมพ์ว่า',
    say: 'ช่วยตรวจแอปนี้ว่าปลอดภัยไหม ก่อนให้คนอื่นใช้ ใช้ skill quick-audit',
    notes: ['ใช้โมเดลใหญ่ โมเดลเล็กพลาดมากกว่า', 'ตอนนี้ตรวจได้เฉพาะแอป Express (Node.js), Next.js และ Supabase แอปแบบอื่นให้รัน: npx ai-secure-audit', 'AI จะเขียนสิ่งที่เจอไว้ใน .audit/ อย่าเผยแพร่โฟลเดอร์นี้ก่อนแก้ปัญหาเสร็จ'],
    stop: 'ยังไม่ได้ติดตั้งอะไร เพราะไฟล์เหล่านี้จะถูกเขียนทับ หรืออยู่นอกโปรเจกต์:',
    why: { changed: 'คำสั่งนี้ไม่ได้เป็นคนเขียน หรือถูกแก้ไปแล้ว', link: 'เป็นลิงก์ที่ชี้ออกนอกโปรเจกต์' },
    fix: 'ย้ายหรือเปลี่ยนชื่อก่อน แล้วรันคำสั่งนี้อีกครั้ง',
  },
};

export function initSummary(r, lang = 'en') {
  const t = TEXT[lang];
  if (r.problems.length) return [t.stop, ...r.problems.map((p) => `  ${p.file} (${t.why[p.why]})`), '', t.fix].join('\n');
  return [t.title, ...r.folders.map((f) => `  ${`${f.folder}/quick-audit`.padEnd(28)} ${t.state[f.state]} (${f.assistants})`), '', `${t.next}`, `  ${t.say}`, '', ...t.notes.map((n) => `- ${n}`)].join('\n');
}
