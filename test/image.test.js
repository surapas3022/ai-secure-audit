import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fixFor, osPackageFindings, osvImageArgs } from '../src/image/os-packages.js';
import { secretFindings, trivySecretArgs } from '../src/image/secrets.js';
import { imageReport, imageSource, IMAGE_NOT_CHECKED } from '../src/image.js';

const affected = (eco, name, fixed) => ({ package: { ecosystem: eco, name }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, ...(fixed ? [{ fixed }] : [])] }] });

// Shaped like osv-scanner 2.7.0 `scan image` output (trimmed).
const osv = {
  image_metadata: { os: 'Debian GNU/Linux 12 (bookworm)' },
  results: [
    { source: { path: '/app/node_modules/.package-lock.json', type: 'artifact' }, packages: [{ package: { name: 'multer', version: '1.4.5', ecosystem: 'npm' }, groups: [{ ids: ['GHSA-x'] }], vulnerabilities: [{ id: 'GHSA-x', affected: [affected('npm', 'multer', '2.0.0')] }] }] },
    {
      source: { path: '/var/lib/dpkg/status', type: 'os' },
      packages: ['libc6', 'libc-bin'].map((bin) => ({
        package: { name: 'glibc', os_package_name: bin, version: '2.36-9+deb12u1', ecosystem: 'Debian:12' },
        groups: [
          { ids: ['DSA-1'], aliases: ['CVE-2026-1'], max_severity: '7.8' },
          { ids: ['DEBIAN-CVE-2026-2'], aliases: ['CVE-2026-2'], max_severity: '5.5' },
          { ids: ['DSA-3'], aliases: ['CVE-2026-3'], max_severity: '' },
        ],
        vulnerabilities: [
          { id: 'DSA-1', summary: 'glibc security update', affected: [affected('Debian:12', 'glibc', '2.36-9+deb12u9')] },
          // Fixed only in Debian 13 and 14: nothing to install on Debian 12.
          { id: 'DEBIAN-CVE-2026-2', affected: [affected('Debian:12', 'glibc', null), affected('Debian:13', 'glibc', '2.41-1'), affected('Debian:14', 'glibc', '2.42-1')] },
          { id: 'DSA-3', affected: [affected('Debian:12', 'glibc', '2.36-9+deb12u4')] },
        ],
      })),
    },
  ],
};

test('image: a fix that exists only in a newer OS release is not a fix', () => {
  const v = osv.results[1].packages[0].vulnerabilities[1];
  assert.equal(fixFor(v, 'Debian:12', 'glibc'), null);
  assert.equal(fixFor(v, 'Debian:13', 'glibc'), '2.41-1');
});

test('image: OS findings only for advisories with a fix in this release, one per source package', () => {
  const r = osPackageFindings(osv);
  assert.equal(r.os, 'Debian GNU/Linux 12 (bookworm)');
  assert.deepEqual(r.findings.map((f) => f.source.rule_id).sort(), ['DSA-1', 'DSA-3'], 'libc6 and libc-bin are one finding each');
  assert.equal(r.unfixed, 1, 'the Debian-13-only fix is counted once, not listed');
  assert.equal(r.libraryPackages, 1, 'npm inside the image is not checked here');
  const dsa1 = r.findings.find((f) => f.source.rule_id === 'DSA-1');
  assert.equal(dsa1.severity.normalized, 'high');
  assert.match(dsa1.evidence[0].detail, /installed as libc-bin, libc6/);
  assert.match(dsa1.fix, /2\.36-9\+deb12u9/);
  const dsa3 = r.findings.find((f) => f.source.rule_id === 'DSA-3');
  assert.equal(dsa3.severity.tool, 'unrated');
  assert.equal(dsa3.severity.normalized, 'medium');
  assert.equal(r.unrated, 1);
});

test('image: no report gives nothing and no OS list', () => {
  const r = osPackageFindings(null);
  assert.deepEqual(r.findings, []);
  assert.equal(r.osResults, 0);
});

test('image: osv-scanner reads the file offline; trivy looks for secrets only and sends nothing', () => {
  const o = osvImageArgs('/t/i.tar', '/o.json');
  for (const f of ['--archive', '--offline-vulnerabilities', '--download-offline-databases']) assert.ok(o.includes(f), f);
  const t = trivySecretArgs('/t/i.tar', '/o.json', '/c');
  assert.equal(t[t.indexOf('--scanners') + 1], 'secret', 'the vulnerability scanner would download a 1.8 GB database');
  assert.equal(t[t.indexOf('--input') + 1], '/t/i.tar', 'reads the file, never a registry');
  for (const f of ['--skip-db-update', '--offline-scan', '--skip-version-check', '--disable-telemetry']) assert.ok(t.includes(f), f);
});

test('image: secrets keep where and what, never the matched text', () => {
  const json = { Results: [{ Target: '/app/.env', Secrets: [{ RuleID: 'aws-access-key-id', Title: 'AWS Access Key ID', Severity: 'CRITICAL', StartLine: 1, Match: 'AWS_ACCESS_KEY_ID=' + 'AKIA' + 'Z7Q3VXK2M4P8R6TN', Layer: { CreatedBy: 'COPY .env ./ # buildkit' } }] }] };
  const [f] = secretFindings(json);
  assert.equal(f.evidence[0].location, '/app/.env:1');
  assert.equal(f.severity.normalized, 'critical');
  assert.match(f.evidence[0].detail, /build step: COPY \.env \.\/$/);
  assert.ok(!JSON.stringify(f).includes('AKIA'), 'the secret must not be copied into findings');
  assert.match(f.fix, /later step does not remove it/);
});

test('image: a file is read as docker save output, anything else is a local image name', () => {
  assert.deepEqual(imageSource('app:1', { exists: () => false }), { kind: 'docker', name: 'app:1' });
  assert.equal(imageSource('x.tar', { exists: () => true, isFile: () => true }).kind, 'tar');
  assert.throws(() => imageSource(''), /needs a local image name/);
  assert.throws(() => imageSource('--remote', { exists: () => false }), /not an image name/);
});

test('image: the report says what it did not see and when a tool did not run', () => {
  const md = imageReport({ generator: 'ai-secure-audit 0', target: { image: 'app:1', os: null, id: null }, notes: ['n1'],
    not_checked: IMAGE_NOT_CHECKED, findings: [], tools: [{ id: 'trivy', version: '1', license: 'x', checks: 'secrets', status: 'failed', error: 'boom' }] }, '2026-12-07');
  assert.match(md, /Some checks did not run:\*\* trivy \(boom\)/);
  assert.doesNotMatch(md, /No problems found/);
  assert.match(md, /- n1/);
  for (const n of IMAGE_NOT_CHECKED) assert.ok(md.includes(n));
});
