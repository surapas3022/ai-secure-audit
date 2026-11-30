// Maintainer script: rebuilds profiles/asvs-5.0.0.json from the OWASP ASVS release. Users never run this.
// Source: the machine-readable file in the official repository, pinned to the release tag.
// The requirement text is OWASP's, under CC BY-SA 4.0: the notice travels inside the generated file.
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { get } from '../src/http.js';

const TAG = 'v5.0.0_release';
const URL_ = `https://raw.githubusercontent.com/OWASP/ASVS/${TAG}/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json`;

const raw = await get(URL_);
const sha256 = createHash('sha256').update(raw).digest('hex');
const all = JSON.parse(raw.toString('utf8')).requirements;
if (!Array.isArray(all) || all.length < 300) throw new Error(`unexpected ASVS file: ${all?.length} requirements`);

const levels = {};
for (const r of all) {
  if (!/^V\d+\.\d+\.\d+$/.test(r.req_id) || !['1', '2', '3'].includes(String(r.L))) throw new Error(`unexpected row: ${JSON.stringify(r).slice(0, 120)}`);
  levels[r.req_id] = Number(r.L);
}

const requirements = all.filter((r) => String(r.L) === '1').map((r) => ({
  id: r.req_id,
  chapter_id: r.chapter_id,
  chapter: r.chapter_name,
  section: r.section_name,
  text: r.req_description.replace(/^Verify that\s+/i, '').replace(/^\w/, (c) => c.toUpperCase()),
  // A requirement that asks for written documentation can only be met by a document, never by a scanner.
  how: /documentation (defines|describes)/i.test(r.req_description) ? 'document' : 'person',
}));

const profile = {
  standard: 'OWASP Application Security Verification Standard',
  version: '5.0.0',
  level: 1,
  source: { url: URL_, tag: TAG, sha256 },
  license: {
    id: 'CC-BY-SA-4.0',
    url: 'https://creativecommons.org/licenses/by-sa/4.0/',
    notice: 'Requirement text from the OWASP Application Security Verification Standard 5.0.0, © OWASP Foundation, licensed CC BY-SA 4.0. Each requirement is written as "Verify that …" in the original; that lead-in is dropped here and the first letter capitalised. No other change to the wording.',
  },
  levels,
  requirements,
};
const out = fileURLToPath(new URL('../profiles/asvs-5.0.0.json', import.meta.url));
writeFileSync(out, JSON.stringify(profile, null, 1) + '\n');
console.log(`wrote ${out}: ${requirements.length} level-1 requirements of ${Object.keys(levels).length}; source sha256 ${sha256}`);
