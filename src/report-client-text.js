// Every sentence of the client report, in English and in Thai. The report code only picks the language; it never builds
// a sentence itself. Thai is a translation made for this project: the report says so and says the English original wins.

const n = (k, one, many) => (k === 1 ? one : many);

export const EN = {
  title: 'Security check: summary for the client',
  notGit: ' · not a git repository',
  uncommitted: ' (with uncommitted changes)',
  commit: (c) => ` · commit \`${c}\``,
  measured: (p, total) => `Measured against **${p.standard} ${p.version}, Level 1** (${total} requirements). This is a self-assessment with free open-source tools. ` +
    'It is **not** a certification, and it is **not** a verification of ASVS Level 1: most requirements cannot be checked by a tool.',
  inShort: 'In short',
  sumIssues: (k, ai) => `**${k}** requirement${n(k, '', 's')}: ${ai ? 'a tool, or an AI review that survived its challenge,' : 'a tool'} found a problem`,
  sumAi: (ai) => (!ai ? 'AI observations: none were given (no `.audit/ai-findings.json`), so nothing was reviewed beyond the tools'
    : ai.error ? `AI observations: \`${ai.file}\` could not be read, so none are counted`
      : `AI observations: **${ai.confirmed.length} counted** (a second AI tried to disprove each one and could not) · ${ai.refuted.length} disproved · ` +
        `${ai.needsHuman.length} for a person to decide · ${ai.notCounted.length} not counted`),
  aiBroken: (k) => `${k} AI observation record${n(k, ' does', 's do')} not pass the challenge check. `,
  aiRow: (k) => `${k === 1 ? 'One of these comes' : `${k} of these come`} from an AI review that a second AI could not disprove, not from a tool.`,
  aiHead: 'AI observations (not from a tool)',
  aiIntro: (file) => `From \`${file}\`. An AI found these by reading the code or running tests. Each one was then given to a second AI ` +
    'in a fresh context, which saw only the claim and where it is, and tried to show it is false. Only the ones it could not disprove ' +
    'are counted in this report. That is not proof: it means the defences listed were looked for and not found.',
  aiUnreadable: (file, err) => `\`${file}\` could not be read (${err}), so no AI observation is counted.`,
  aiTableHead: ['ID', 'Severity', 'Problem', 'Where', 'ASVS Level 1 requirement', 'Challenge'],
  aiSurvived: (k) => `not disproved: ${k} kinds of defence looked for, none stops it`,
  aiNoneCounted: 'No AI observation is counted.',
  aiRefutedHead: 'Disproved by the second AI (not a problem; kept here with the reason)',
  aiRefuted: (id, title, by) => `${id}: ${title}. Stopped by: ${by}`,
  aiHumanHead: 'A person has to decide (the second AI could not tell)',
  aiHuman: (id, title, reason) => `${id}: ${title}` + (reason ? `. ${reason}` : ''),
  aiNotHead: 'Not counted: never challenged, challenged in the same context, or the record does not pass the check',
  aiErrorsHead: 'What the challenge check found wrong in the records',
  sumPartly: (k) => `**${k}** requirement${n(k, '', 's')}: a tool checked part of it and found nothing (this is not a pass)`,
  sumNot: (k, docs) => `**${k}** requirements: not checked by any tool` + (docs ? ` (${docs} of them are about written documents)` : '') + ', so a person has to check them',
  sumAll: (c) => `All findings: **${c.critical} critical · ${c.high} high · ${c.medium} medium · ${c.low} low**`,
  maySay: 'What may be said about this check',
  cleanText: (tools, date, commit, covered, total, std, ver, notChecked) => `> Automated tools (${tools}) were run on ${date}` + (commit ? ` at commit ${commit}` : '') +
    ` and found no critical or high problem. They covered ${covered} of the ${total} ${std} ${ver} Level 1 requirements in part. ` +
    `The other ${notChecked} were not checked by a tool. This is not a certification.`,
  notClean: '> **Do not present this as a clean check.** ',
  someDidNotRun: (list) => `Some checks did not run: ${list}. `,
  toFix: (k) => `There ${k === 1 ? 'is' : 'are'} ${k} critical or high finding${n(k, '', 's')} to fix first.`,
  neverMeets: 'It must not be said that the application "meets" or "is compliant with" ASVS, because nobody has checked most of the requirements.',
  whatChecked: 'What was checked, and with what',
  toolHead: ['Tool', 'Version', 'Against', 'Result'],
  project: 'project folder',
  nFindings: (k) => `${k} findings`,
  skipped: (s) => `skipped: ${s}`,
  didNotRun: (s) => `did not run: ${s}`,
  findings: 'Findings',
  findHead: ['ID', 'Severity', 'Problem', 'Where', 'ASVS Level 1 requirement'],
  sev: (s) => s,
  otherLevel: (id, lvl) => `${id} (level ${lvl}, not in this list)`,
  noneOutside: 'none (outside this list)',
  outside: (k, cats) => `${k} finding${n(k, '', 's')} (${cats}) do not belong to any Level 1 requirement in this list. ` +
    'They still need fixing: ASVS Level 1 does not list every kind of problem (for example a secret in the code is a Level 2 topic).',
  everyReq: 'Every Level 1 requirement',
  statusKey: 'Status: **Problem found** · **Partly checked, nothing found** · **Not checked**. "Needs a person" means code review or testing by a human; "needs a document" means the project\'s written rules.',
  reqHead: ['Requirement', 'What it asks', 'Status', 'What a tool looked at, and its limit'],
  stIssue: (ids, more, total) => `**Problem found** (${more ? `${total} findings: ${ids} and ${more} more, all in the findings table` : ids})`,
  stPartly: 'Partly checked, nothing found',
  stDoc: 'Not checked: needs a document',
  stPerson: 'Not checked: needs a person',
  covLimit: (covers, limits) => `${covers} Limit: ${limits}`,
  // How lists inside one sentence are joined: places and tools (sep), and several reasons a tool could not count (reasonSep).
  sep: '; ',
  reasonSep: '; ',
  couldHelp: (parts) => 'A tool could cover part of it, but ' + parts + '.',
  toAdd: (cmd) => `. To add it: \`${cmd}\``,
  noTool: 'No tool covers this.',
  couldNot: 'What this check could not see',
  cannot1: 'Whether one user can reach another user\'s data, and the business rules of the application',
  cannot2: 'Anything not in a Level 1 requirement above (Levels 2 and 3 were not looked at)',
  source: 'Source and license',
  licenseLine: (notice, url, src, sha) => `${notice} Licensed under [CC BY-SA 4.0](${url}); source: ${src} (sha256 ${sha}).`,
  // Why a check could not be counted. The English texts are also what the tests read.
  why: {
    'no-live-tls': () => 'no live TLS check was run',
    'no-live-zap': () => 'no live web check was run',
    'no-live-zap-https': () => 'no live web check of an https site was run',
    'no-lockfile': () => 'no lockfile was found',
    'tool-not-run': (t) => `${t} did not run`,
    'not-express-nest': () => 'no code file the rules read imports Express or NestJS',
    'not-express': () => 'no code file the rules read imports Express',
    'no-js-ts': () => 'the project has no JavaScript or TypeScript code the rules read',
    'no-live-nuclei': () => 'no live exposure check was run',
    unknown: (x) => `unknown condition ${x}`,
  },
};

export const TH = {
  title: 'ตรวจความปลอดภัย: สรุปสำหรับลูกค้า',
  notGit: ' · ไม่ใช่ git repository',
  uncommitted: ' (มีการแก้ไขที่ยังไม่ commit)',
  commit: (c) => ` · commit \`${c}\``,
  measured: (p, total) => `เทียบกับ **${p.standard} ${p.version} ระดับ 1** (${total} ข้อ) นี่คือการประเมินตัวเองด้วยเครื่องมือโอเพนซอร์สฟรี ` +
    '**ไม่ใช่**การรับรอง และ**ไม่ใช่**การตรวจสอบว่าผ่าน ASVS ระดับ 1 เพราะข้อส่วนใหญ่เครื่องมือตรวจเองไม่ได้',
  inShort: 'สรุปสั้น ๆ',
  sumIssues: (k, ai) => `**${k}** ข้อ: ${ai ? 'เครื่องมือ หรือ AI ที่ผ่านการค้านแล้ว' : 'เครื่องมือ'}พบปัญหา`,
  sumAi: (ai) => (!ai ? 'ข้อสังเกตของ AI: ไม่มี (ไม่มีไฟล์ `.audit/ai-findings.json`) จึงไม่มีการตรวจอะไรนอกจากเครื่องมือ'
    : ai.error ? `ข้อสังเกตของ AI: อ่านไฟล์ \`${ai.file}\` ไม่ได้ จึงไม่นับข้อใดเลย`
      : `ข้อสังเกตของ AI: **นับ ${ai.confirmed.length} ข้อ** (AI ตัวที่สองพยายามพิสูจน์ว่าผิดแล้วทำไม่ได้) · ถูกหักล้าง ${ai.refuted.length} · ` +
        `ให้คนตัดสิน ${ai.needsHuman.length} · ไม่นับ ${ai.notCounted.length}`),
  aiBroken: (k) => `บันทึกข้อสังเกตของ AI ${k} ข้อไม่ผ่านการตรวจบันทึกการค้าน `,
  aiRow: (k) => `${k} ข้อในนี้มาจาก AI ที่อ่านโค้ด และ AI ตัวที่สองหักล้างไม่ได้ ไม่ได้มาจากเครื่องมือ`,
  aiHead: 'ข้อสังเกตของ AI (ไม่ได้มาจากเครื่องมือ)',
  aiIntro: (file) => `จาก \`${file}\` AI เป็นผู้พบข้อเหล่านี้จากการอ่านโค้ดหรือรันทดสอบ แต่ละข้อถูกส่งให้ AI ตัวที่สองในบริบทใหม่ ` +
    'ซึ่งเห็นแค่ข้อกล่าวหาและตำแหน่ง แล้วพยายามพิสูจน์ว่าผิด รายงานนี้นับเฉพาะข้อที่หักล้างไม่ได้ ' +
    'ซึ่งไม่ใช่การพิสูจน์ว่าจริง แปลว่าได้ลองหาการป้องกันตามที่ระบุแล้วไม่เจอ',
  aiUnreadable: (file, err) => `อ่านไฟล์ \`${file}\` ไม่ได้ (${err}) จึงไม่นับข้อสังเกตของ AI ข้อใดเลย`,
  aiTableHead: ['รหัส', 'ความรุนแรง', 'ปัญหา', 'ตำแหน่ง', 'ข้อของ ASVS ระดับ 1', 'ผลการค้าน'],
  aiSurvived: (k) => `หักล้างไม่ได้: ลองหาการป้องกัน ${k} แบบ ไม่มีแบบไหนกันได้`,
  aiNoneCounted: 'ไม่มีข้อสังเกตของ AI ที่นับได้',
  aiRefutedHead: 'AI ตัวที่สองหักล้างได้ (ไม่ใช่ปัญหา เก็บไว้พร้อมเหตุผล)',
  aiRefuted: (id, title, by) => `${id}: ${title} กันไว้แล้วโดย: ${by}`,
  aiHumanHead: 'ต้องให้คนตัดสิน (AI ตัวที่สองบอกไม่ได้)',
  aiHuman: (id, title, reason) => `${id}: ${title}` + (reason ? ` เหตุผล: ${reason}` : ''),
  aiNotHead: 'ไม่นับ: ไม่ได้ผ่านการค้าน ค้านในบริบทเดียวกับผู้พบ หรือบันทึกไม่ผ่านการตรวจ',
  aiErrorsHead: 'สิ่งที่การตรวจบันทึกการค้านพบว่าผิด (ข้อความจากตัวตรวจ เป็นภาษาอังกฤษ)',
  sumPartly: (k) => `**${k}** ข้อ: เครื่องมือตรวจบางส่วนและไม่พบปัญหา (ไม่ได้แปลว่าผ่าน)`,
  sumNot: (k, docs) => `**${k}** ข้อ: ไม่มีเครื่องมือตรวจ` + (docs ? ` (${docs} ข้อในนี้เป็นเรื่องเอกสารที่เขียนไว้)` : '') + ' ต้องให้คนตรวจ',
  sumAll: (c) => `ปัญหาที่พบทั้งหมด: **วิกฤต (critical) ${c.critical} · สูง (high) ${c.high} · กลาง (medium) ${c.medium} · ต่ำ (low) ${c.low}**`,
  maySay: 'สิ่งที่พูดได้เกี่ยวกับการตรวจนี้',
  cleanText: (tools, date, commit, covered, total, std, ver, notChecked) => `> รันเครื่องมืออัตโนมัติ (${tools}) เมื่อ ${date}` + (commit ? ` ที่ commit ${commit}` : '') +
    ` และไม่พบปัญหาระดับ critical หรือ high เครื่องมือตรวจครอบคลุมบางส่วนของ ${covered} จาก ${total} ข้อใน ${std} ${ver} ระดับ 1 ` +
    `อีก ${notChecked} ข้อไม่มีเครื่องมือตรวจ นี่ไม่ใช่การรับรอง`,
  notClean: '> **ห้ามนำเสนอว่านี่คือผลตรวจที่สะอาด** ',
  someDidNotRun: (list) => `บางการตรวจไม่ได้รัน: ${list} `,
  toFix: (k) => `มีปัญหาระดับ critical หรือ high ${k} รายการที่ต้องแก้ก่อน`,
  neverMeets: 'ห้ามพูดว่าแอปนี้ "ผ่าน" หรือ "เป็นไปตาม" ASVS เพราะข้อส่วนใหญ่ยังไม่มีใครตรวจ',
  whatChecked: 'ตรวจอะไรไปบ้าง และใช้อะไรตรวจ',
  toolHead: ['เครื่องมือ', 'เวอร์ชัน', 'ตรวจกับ', 'ผล'],
  project: 'โฟลเดอร์โปรเจกต์',
  nFindings: (k) => `พบ ${k} รายการ`,
  skipped: (s) => `ข้ามไป: ${s}`,
  didNotRun: (s) => `ไม่ได้รัน: ${s}`,
  findings: 'ปัญหาที่พบ',
  findHead: ['รหัส', 'ระดับ', 'ปัญหา', 'ที่ไหน', 'ข้อ ASVS ระดับ 1'],
  sev: (s) => ({ critical: 'วิกฤต (critical)', high: 'สูง (high)', medium: 'กลาง (medium)', low: 'ต่ำ (low)' })[s] ?? s,
  otherLevel: (id, lvl) => `${id} (ระดับ ${lvl} ไม่อยู่ในรายการนี้)`,
  noneOutside: 'ไม่มี (อยู่นอกรายการนี้)',
  outside: (k, cats) => `ปัญหา ${k} รายการ (${cats}) ไม่ตรงกับข้อระดับ 1 ข้อใดในรายการนี้ ` +
    'ยังต้องแก้อยู่ เพราะ ASVS ระดับ 1 ไม่ได้ครอบคลุมปัญหาทุกชนิด (เช่น การเก็บ secret ในโค้ดเป็นเรื่องของระดับ 2)',
  everyReq: 'ทุกข้อของ ASVS ระดับ 1',
  statusKey: 'สถานะ: **พบปัญหา** · **ตรวจบางส่วน ไม่พบปัญหา** · **ไม่ได้ตรวจ** "ต้องใช้คนตรวจ" คือต้องให้คนอ่านโค้ดหรือทดสอบ "ต้องใช้เอกสาร" คือต้องดูกติกาที่โปรเจกต์เขียนไว้',
  reqHead: ['ข้อ', 'ข้อนี้ถามว่า', 'สถานะ', 'เครื่องมือดูอะไร และมีข้อจำกัดอะไร'],
  stIssue: (ids, more, total) => `**พบปัญหา** (${more ? `${total} รายการ: ${ids} และอีก ${more} รายการ ดูครบในตารางปัญหาที่พบ` : ids})`,
  stPartly: 'ตรวจบางส่วน ไม่พบปัญหา',
  stDoc: 'ไม่ได้ตรวจ: ต้องใช้เอกสาร',
  stPerson: 'ไม่ได้ตรวจ: ต้องใช้คนตรวจ',
  covLimit: (covers, limits) => `${covers} ข้อจำกัด: ${limits}`,
  // Thai has no semicolon: a list of places or tools is split with a middle dot, several reasons with 'และ' (and).
  sep: ' · ',
  reasonSep: ' และ',
  // Thai ends a sentence with a space, not a full stop.
  couldHelp: (parts) => 'เครื่องมือตรวจส่วนนี้ได้บางส่วน แต่' + parts,
  toAdd: (cmd) => ` วิธีเพิ่ม: \`${cmd}\``,
  noTool: 'ไม่มีเครื่องมือใดตรวจข้อนี้',
  couldNot: 'สิ่งที่การตรวจนี้มองไม่เห็น',
  cannot1: 'ผู้ใช้คนหนึ่งเข้าถึงข้อมูลของผู้ใช้อีกคนได้หรือไม่ และกติกาทางธุรกิจของแอป',
  cannot2: 'สิ่งที่ไม่อยู่ในข้อระดับ 1 ข้างบน (ไม่ได้ดูระดับ 2 และ 3)',
  source: 'ที่มาและสัญญาอนุญาต',
  licenseLine: (notice, url, src, sha) => `${notice} สัญญาอนุญาต [CC BY-SA 4.0](${url}) · ต้นฉบับ: ${src} (sha256 ${sha})`,
  why: {
    'no-live-tls': () => 'ยังไม่ได้รันการตรวจ TLS แบบสด',
    'no-live-zap': () => 'ยังไม่ได้รันการตรวจเว็บแบบสด',
    'no-live-zap-https': () => 'ยังไม่ได้รันการตรวจเว็บแบบสดกับเว็บ https',
    'no-lockfile': () => 'ไม่พบ lockfile',
    'tool-not-run': (t) => `${t} ไม่ได้รัน`,
    'not-express-nest': () => 'ไม่มีไฟล์โค้ดที่กฎอ่านไฟล์ไหน import Express หรือ NestJS',
    'not-express': () => 'ไม่มีไฟล์โค้ดที่กฎอ่านไฟล์ไหน import Express',
    'no-js-ts': () => 'โปรเจกต์ไม่มีโค้ด JavaScript หรือ TypeScript ที่กฎอ่านได้',
    'no-live-nuclei': () => 'ยังไม่ได้รันการตรวจสิ่งที่เปิดทิ้งไว้บนเว็บแบบสด',
    unknown: (x) => `ไม่รู้จักเงื่อนไข ${x}`,
  },
  // Notes that only the Thai report carries.
  thaiNote: 'รายงานฉบับนี้แปลเป็นไทยโดยโปรเจกต์นี้ ไม่ใช่ฉบับทางการของ OWASP ถ้าความหมายต่างกัน ให้ถือฉบับภาษาอังกฤษของ OWASP เป็นหลัก ชื่อปัญหา ที่อยู่ในโค้ด และข้อความที่เครื่องมือรายงานยังเป็นภาษาอังกฤษตามที่เครื่องมือให้มา',
};

export const TEXT = { en: EN, th: TH };
