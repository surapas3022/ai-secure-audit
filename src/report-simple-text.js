// Every sentence of the plain to-do list, in English and Thai. report-simple.js only picks the language.

const s = (k) => (k === 1 ? '' : 's');

export const EN = {
  title: 'Your security to-do list',
  checked: (d) => `Checked on ${d}. This is a self-check with free tools. It is not a certification and does not prove your app is safe.`,
  incomplete: '> **The check is incomplete:** some parts did not run. Do not treat "nothing found" as safe until they do.',
  someLibraries: '> **Some libraries were not checked.** See "What was not checked" below.',
  nothingPartial: 'Nothing found by the parts that ran.',
  nothing: '**Nothing found by these tools.** That is good, but read "What was not checked" below.',
  toFix: (t) => `**${t} thing${s(t)} to fix.** Start at number 1 and work down. After each fix, run \`npx ai-secure-audit retest\` to see it disappear from the list.`,
  groups: ['Do these today', 'Do these this week', 'When you have time'],
  what: {
    secret: 'A password or key is written in your code.',
    dependency: 'A library your app uses has a known security hole.',
    config: 'A setting in your Docker or server files is unsafe.',
    code: 'Your code has a pattern that apps built with AI often get wrong.',
  },
  head: {
    secret: 'A password or key is in your code',
    dependency: 'A library has a known security hole',
    config: 'An unsafe setting in your Docker or server files',
    code: 'A risky pattern in your code',
  },
  libHead: (pkg, n) => `The library ${pkg} has ${n} known security hole${s(n)}`,
  whatWrong: 'What is wrong:', where: 'Where:', todo: 'What to do:', lookFirst: 'Look first:',
  lookFirstText: 'this comes from a pattern rule and can be wrong. Read the code before you change it.',
  also: ' Also: ',
  fullReport: 'The full report (`report.md`) has the fix for this one.',
  place: (loc, more, note) => `In \`${loc}\`${more}.${note}`,
  more: (k) => ` (and ${k} more place${s(k)})`,
  places: (list, k) => `In ${list}${k > 0 ? ` and ${k} more place${s(k)} (all of them are in \`findings.json\`)` : ''}.`,
  history: ' It is no longer in your files, but it is still in your git history, so anyone with a copy of the project can read it.',
  notCommitted: ' It is not in git yet, so you can still keep it out.',
  notChecked: 'What was not checked',
  notCheckedIntro: 'These tools cannot see the following, so "nothing found" does not cover them:',
  gaps: [
    'Whether one user can open or change another user\'s data',
    'Rules of your business: prices, coupons, payments, approvals',
    'How signing in, signing up and resetting a password work, for example whether someone can make themselves an admin when signing up, or guess the answer to a reset question',
    'Anything about your live website or server',
  ],
  // A fix written by a tool we do not control cannot be translated.
  untranslated: (t) => t,
};

export const TH = {
  title: 'รายการสิ่งที่ต้องทำด้านความปลอดภัยของคุณ',
  checked: (d) => `ตรวจเมื่อ ${d} นี่คือการตรวจตัวเองด้วยเครื่องมือฟรี ไม่ใช่การรับรอง และไม่ได้พิสูจน์ว่าแอปของคุณปลอดภัย`,
  incomplete: '> **การตรวจยังไม่ครบ:** บางส่วนไม่ได้รัน อย่าเข้าใจว่า "ไม่พบอะไร" แปลว่าปลอดภัย จนกว่าจะรันครบ',
  someLibraries: '> **ไลบรารีบางส่วนยังไม่ได้ตรวจ** ดูหัวข้อ "สิ่งที่ไม่ได้ตรวจ" ข้างล่าง',
  nothingPartial: 'ส่วนที่รันได้ไม่พบอะไร',
  nothing: '**เครื่องมือเหล่านี้ไม่พบอะไร** ซึ่งเป็นเรื่องดี แต่ให้อ่านหัวข้อ "สิ่งที่ไม่ได้ตรวจ" ข้างล่างด้วย',
  toFix: (t) => `**มี ${t} เรื่องที่ต้องแก้** เริ่มจากข้อ 1 แล้วไล่ลงไป แก้เสร็จแต่ละข้อให้รัน \`npx ai-secure-audit retest\` เพื่อดูว่าข้อนั้นหายไปจากรายการ`,
  groups: ['ทำวันนี้', 'ทำสัปดาห์นี้', 'ทำเมื่อมีเวลา'],
  what: {
    secret: 'มีรหัสผ่านหรือคีย์เขียนอยู่ในโค้ดของคุณ',
    dependency: 'ไลบรารีที่แอปของคุณใช้มีช่องโหว่ความปลอดภัยที่รู้กันอยู่แล้ว',
    config: 'ค่าที่ตั้งไว้ในไฟล์ Docker หรือเซิร์ฟเวอร์ของคุณไม่ปลอดภัย',
    code: 'โค้ดของคุณมีรูปแบบที่แอปซึ่งสร้างด้วย AI มักทำผิด',
  },
  head: {
    secret: 'มีรหัสผ่านหรือคีย์อยู่ในโค้ดของคุณ',
    dependency: 'ไลบรารีมีช่องโหว่ความปลอดภัยที่รู้กันอยู่แล้ว',
    config: 'ค่าที่ตั้งไว้ในไฟล์ Docker หรือเซิร์ฟเวอร์ไม่ปลอดภัย',
    code: 'รูปแบบโค้ดที่เสี่ยง',
  },
  libHead: (pkg, n) => `ไลบรารี ${pkg} มีช่องโหว่ที่รู้กันอยู่แล้ว ${n} จุด`,
  whatWrong: 'ปัญหาคืออะไร:', where: 'อยู่ที่ไหน:', todo: 'ต้องทำอะไร:', lookFirst: 'ดูก่อน:',
  lookFirstText: 'ข้อนี้มาจากกฎที่จับรูปแบบโค้ด จึงอาจผิดได้ ให้อ่านโค้ดก่อนแก้',
  also: ' อีกอย่าง: ',
  place: (loc, more, note) => `ใน \`${loc}\`${more}${note}`,
  more: (k) => ` (และอีก ${k} ที่)`,
  places: (list, k) => `ใน ${list}${k > 0 ? ` และอีก ${k} ที่ (รายชื่อครบอยู่ใน \`findings.json\`)` : ''}`,
  history: ' ตอนนี้ไม่อยู่ในไฟล์ของคุณแล้ว แต่ยังอยู่ในประวัติ git ใครมีสำเนาของโปรเจกต์ก็อ่านได้',
  notCommitted: ' ยังไม่ได้ commit เข้า git จึงยังกันไม่ให้มันเข้าไปได้',
  notChecked: 'สิ่งที่ไม่ได้ตรวจ',
  notCheckedIntro: 'เครื่องมือเหล่านี้มองสิ่งต่อไปนี้ไม่เห็น ดังนั้น "ไม่พบอะไร" ไม่ครอบคลุมสิ่งเหล่านี้:',
  gaps: [
    'ผู้ใช้คนหนึ่งเปิดหรือแก้ข้อมูลของผู้ใช้อีกคนได้หรือไม่',
    'กติกาทางธุรกิจของคุณ เช่น ราคา คูปอง การชำระเงิน การอนุมัติ',
    'การล็อกอิน สมัครสมาชิก และรีเซ็ตรหัสผ่านทำงานถูกหรือไม่ เช่น มีใครสมัครแล้วตั้งตัวเองเป็นแอดมินได้ไหม หรือเดาคำตอบของคำถามรีเซ็ตรหัสได้ไหม',
    'อะไรก็ตามเกี่ยวกับเว็บไซต์หรือเซิร์ฟเวอร์ที่ใช้งานจริง',
  ],
  untranslated: (t) => `${t} (ข้อความนี้มาจากเครื่องมือ เป็นภาษาอังกฤษ)`,
  osvUpgrade: (name, ver) => `อัปเกรด ${name} เป็น ${ver} หรือใหม่กว่า แล้วติดตั้งใหม่เพื่อให้ lockfile อัปเดต`,
  osvNoFix: 'ยังไม่มีเวอร์ชันที่แก้แล้ว ให้ตรวจว่าฟีเจอร์ที่ได้รับผลกระทบถูกใช้อยู่หรือไม่ และพิจารณาเปลี่ยนไปใช้ตัวอื่น',
};

export const TEXT = { en: EN, th: TH };

// ---- What was not checked in this project, in Thai ----
// coverageGaps() writes these in English. Here each one is written again, shorter, from the same data and in the same
// order. A test compares the two, and the report shows the English list if they ever differ in number.

// What each code rule looks for, by rule id.
export const RULES_TH = {
  'express-route-no-rate-limit': 'หน้าล็อกอิน สมัคร หรือใส่รหัสที่ไม่จำกัดจำนวนครั้ง (Express)',
  'express-session-lookup-plain-object': 'การตรวจล็อกอินหรือแอดมินที่ค้นค่าจาก object ธรรมดา (Express)',
  'express-vote-route-no-identity': 'การโหวต ไลก์ หรือให้คะแนนที่ไม่ตรวจว่าใครส่ง (Express)',
  'nestjs-route-no-throttle': 'หน้าล็อกอิน สมัคร หรือใส่รหัสที่ไม่จำกัดจำนวนครั้ง (NestJS)',
  'js-code-from-text': 'การรันข้อความเป็นโค้ด (เช่น eval)',
  'js-html-from-user-text': 'ข้อความที่คนพิมพ์ถูกใส่ใน HTML โดยไม่แปลงก่อน (XSS)',
  'sql-built-from-parameter': 'คำสั่งฐานข้อมูลที่ต่อขึ้นจากค่าที่ส่งเข้าฟังก์ชัน (SQL injection)',
  'sql-built-from-request': 'คำสั่งฐานข้อมูลที่ต่อขึ้นจากค่าที่ผู้ใช้ส่งมา (SQL injection)',
};

// NOT_LOOKED_FOR in coverage.js, in the same order.
export const NOT_LOOKED_FOR_TH = [
  'คำสั่งฐานข้อมูลแบบ NoSQL หรือคำสั่งของเครื่อง ที่ต่อขึ้นจากค่าที่ผู้ใช้ส่งมา',
  'ข้อความที่ใส่ใน HTML ผ่านตัวแปรอื่น หรือชื่อตัวแปรไม่บอกว่าเป็นข้อความที่คนพิมพ์ (XSS)',
  'การพาผู้ใช้หรือเซิร์ฟเวอร์ไปเปิด URL ที่ผู้ใช้เป็นคนเลือก',
  'โฟลเดอร์ที่เปิดให้คนอื่นดูรายชื่อไฟล์ได้',
  'รหัสผ่านที่เก็บด้วยวิธีที่เดากลับได้เร็ว เช่น MD5 หรือ SHA-1',
  'ค่าที่เขียนลงบันทึกของระบบ (log) โดยไม่กรองก่อน',
  'การป้องกันที่ไม่มีหรือถูกปิดไว้ เช่น CSRF, security headers, การตั้งค่า cookie และ HTTPS',
  'ข้อมูลส่วนตัวที่เก็บโดยไม่เข้ารหัส',
  'รูปแบบค้นข้อความ (regular expression) ที่ทำให้เซิร์ฟเวอร์ค้างได้',
  'การอ่านไฟล์ XML แบบที่ดึงไฟล์ภายนอกเข้ามาได้',
  'หน้าหรือ API ที่ไม่ตรวจว่าล็อกอินแล้ว และการจำกัดจำนวนครั้งที่ผู้ใช้หลบได้',
  'คำตอบจากแชตบอตหรือจากผู้ใช้อื่นที่แสดงเป็น markdown หรือ HTML',
];

const PROMPT_URL = 'https://github.com/surapas3022/ai-secure-audit/blob/main/docs/ai-review-prompt.md';
const ASK_AI = `ให้ผู้ช่วย AI ช่วยอ่านต่อได้ด้วยข้อความใน ${PROMPT_URL} (สิ่งที่ AI บอกต้องตรวจซ้ำ ไม่ใช่ข้อสรุป)`;
const FULL_LIST = 'รายชื่อเต็มอยู่ใน findings.json หัวข้อ coverage.code_read';
const named = (files) => files.slice(0, 5).join(', ') + (files.length > 5 ? ` และอีก ${files.length - 5} ไฟล์` : '');

export function gapsTh(cov) {
  const out = [];
  const noRules = cov.languages.filter((l) => !l.code_rules);
  if (noRules.length) {
    out.push(`**โค้ดภาษา ${noRules.map((l) => `${l.language} (${l.files} ไฟล์)`).join(', ')}:** เรายังไม่มีกฎสำหรับภาษาเหล่านี้ จึงไม่ได้ตรวจหาจุดผิดในโค้ด ${ASK_AI}`);
  }
  const withRules = cov.languages.filter((l) => l.code_rules).map((l) => l.language);
  if (withRules.length && cov.code_rules) {
    out.push(`**โค้ดภาษา ${withRules.join(', ')}:** ตรวจด้วยกฎแค่ ${cov.code_rules.length} ข้อ` +
      (cov.code_rules.length ? ` คือ ${cov.code_rules.map((r) => RULES_TH[r.id] ?? r.summary ?? r.id).join('; ')}` : '') +
      ` ไม่ได้ตรวจเรื่องอื่น เช่น ${NOT_LOOKED_FOR_TH.join('; ')} ${ASK_AI}`);
  }
  const skipped = cov.code_skipped ?? { test_folders: [], minified: [] };
  const parts = [
    skipped.test_folders.length && `${skipped.test_folders.length} ไฟล์ในโฟลเดอร์ test หรือ tests (${named(skipped.test_folders)})`,
    skipped.minified.length && `${skipped.minified.length} ไฟล์ที่ถูกบีบอัด (${named(skipped.minified)})`,
  ].filter(Boolean);
  if (parts.length) {
    out.push(`**ไฟล์ที่ข้ามไป:** ${parts.join(' และ ')} ไม่ได้ตรวจหาจุดผิดในโค้ด ถ้าไฟล์ไหนเป็นโค้ดที่แอปใช้จริงและคุณเขียนเอง ให้อ่านตรวจเอง ` +
      '(รหัสผ่านและคีย์ในไฟล์เหล่านี้ตรวจแล้ว)');
  }
  const read = cov.code_read ?? { not_read: [], read_in_part: [], stopped: [] };
  if (read.not_read.length) {
    out.push(`**ไฟล์ที่อ่านไม่ได้:** ${named(read.not_read.map((x) => (x.line ? `${x.file} (เขียนผิดรูปแบบที่บรรทัด ${x.line})` : x.file)))} ` +
      `ไม่ได้ตรวจหาจุดผิดในโค้ดเลย ถ้าเป็นโค้ดของแอป ให้อ่านตรวจเอง (${FULL_LIST})`);
  }
  if (read.read_in_part.length) {
    out.push(`**ไฟล์ที่อ่านได้แค่บางส่วน:** ${named(read.read_in_part.map((x) => (x.lines.length ? `${x.file} (บรรทัด ${x.lines.join(', ')})` : x.file)))} ` +
      `โค้ดแถวบรรทัดเหล่านั้นถูกข้ามไป อาจมีปัญหาที่ไม่ขึ้นในรายการ ให้อ่านตรวจเอง (${FULL_LIST})`);
  }
  if (read.stopped.length) {
    out.push(`**ไฟล์ที่ตรวจไม่จบ:** ${named(read.stopped.map((x) => (x.rules.length ? `${x.file} (${x.rules.join(', ')})` : x.file)))} ` +
      `ใช้เวลานานเกินไปจึงหยุดก่อน มักเกิดกับไฟล์ใหญ่หรือไฟล์ที่เครื่องสร้างขึ้น (${FULL_LIST})`);
  }
  if (cov.unlocked?.length) {
    out.push(`**ไลบรารีที่ไม่ได้ตรวจ:** ${named(cov.unlocked)} ไม่มี lockfile (ไฟล์ที่จดเวอร์ชันไลบรารีที่ใช้จริง) จึงไม่รู้ว่ามีช่องโหว่หรือไม่ ` +
      'ให้สร้าง lockfile (ถ้าใช้ npm: `npm install --package-lock-only`) เก็บเข้า git แล้วตรวจใหม่');
  }
  const unread = new Set(cov.unread ?? []);
  if (unread.size) {
    out.push(`**ไลบรารีที่ไม่ได้ตรวจ:** อ่านรายชื่อไลบรารีจาก ${named([...unread])} ไม่ได้ มักเป็นเพราะไฟล์นี้ถูกระบุไว้ใน .gitignore หรือไม่มีไลบรารีอยู่ข้างใน ` +
      'ถ้าอยู่ใน .gitignore ให้ลบบรรทัดนั้นออกแล้วตรวจใหม่');
  }
  const untested = cov.lockfiles.filter((l) => !l.tested && !unread.has(l.file));
  if (untested.length) {
    out.push(`**ไลบรารีที่ตรวจแล้วแต่ยังไม่รับรองผล:** ${untested.map((l) => `${l.file} (${l.ecosystem})`).join(', ')} เรายังไม่เคยทดสอบไฟล์ชนิดนี้กับโจทย์ที่รู้คำตอบ`);
  }
  const compose = cov.compose_read ? (cov.compose ?? []).filter((f) => !cov.compose_read.includes(f)) : cov.compose ?? [];
  if (compose.length) {
    out.push(`**ไฟล์ Docker Compose:** ${compose.join(', ')} ไม่ได้ตรวจ${cov.compose_read ? ' เพราะเครื่องมืออ่านไฟล์นี้ไม่ได้' : ' เพราะเครื่องมือตรวจไม่ได้รัน'} ` +
      'จึงไม่รู้ว่ามีค่าที่อันตราย เช่น privileged: true หรือฐานข้อมูลที่เปิดให้เครื่องอื่นต่อเข้ามา หรือไม่');
  }
  if (cov.truncated) out.push('โปรเจกต์มีไฟล์มากกว่าที่ตัวตรวจนับได้ รายการข้างบนจึงอาจไม่ครบ');
  return out;
}
