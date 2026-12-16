import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { ensureTool } from '../src/tools.js';
import gitleaks from '../src/scanners/gitleaks.js';

const put = (root, file, text) => { const p = join(root, file); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, text); };

// Real gitleaks with the config the scanner writes, over small files: what must be found and what must not.
test('gitleaks secret rules: a secret written in the code is found; names, types, imports and test files are not', async (t) => {
  let bin;
  try { bin = await ensureTool('gitleaks'); } catch (e) { t.skip(`gitleaks not available: ${e.message}`); return; }
  const root = mkdtempSync(join(tmpdir(), 'asa-gl-rules-'));
  const raw = mkdtempSync(join(tmpdir(), 'asa-gl-raw-'));
  try {
    // must be found
    put(root, 'server.js', "const SECRET = process.env.JWT_SECRET || 'supersecretkey';\n");
    put(root, 'settings.py', "SECRET_KEY = os.environ.get('SECRET_KEY', 'django-insecure-fallback')\n");
    put(root, 'docker-compose.yml', 'services:\n  api:\n    environment:\n      JWT_SECRET: supersecretjwtkey\n      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-password}\n');
    put(root, 'Dockerfile', 'FROM node:22\nENV JWT_SECRET=verysecretkey\n');
    put(root, 'main.go', 'package main\nvar jwtSecret = []byte("secret")\n');
    put(root, 'db.js', "const url = 'postgresql://app:hunter22@db:5432/shop';\n");
    put(root, 'client.js', "const password = ref('adminpassword');\n");
    // must NOT be found
    put(root, 'ok-names.js', [
      "const jsonwebtoken = require('jsonwebtoken');",
      "const token = req.header('Authorization')?.replace('Bearer ', '');",
      "const SECRET = process.env.JWT_SECRET;",
      "const url2 = 'postgresql://app:${DB_PASSWORD}@db:5432/shop';",
    ].join('\n') + '\n');
    put(root, 'ok-types.py', 'oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/token")\nreturn {"access_token": access_token, "token_type": "bearer"}\n');
    put(root, 'package.json', '{ "dependencies": { "jsonwebtoken": "^9.0.2" } }\n');
    put(root, 'ok-compose.yml', 'services:\n  api:\n    environment:\n      JWT_SECRET: ${JWT_SECRET}\n      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}\n');
    put(root, 'tests/auth.test.js', "const password = 'password123';\nconst SECRET = process.env.JWT_SECRET || 'testsecret';\n");
    put(root, 'src/auth.spec.ts', "const SECRET = 'a-test-secret-value';\n");

    const { config } = gitleaks.prepare({ rawDir: raw, isGit: true });
    const out = join(raw, 'report.json');
    const r = spawnSync(bin, ['dir', '--config', config, '--redact', '--no-banner', '--log-level', 'error', '--exit-code', '0',
      '--report-format', 'json', '--report-path', out, root], { encoding: 'utf8', timeout: 120_000 });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    const leaks = JSON.parse(readFileSync(out, 'utf8'));
    const byFile = (f) => leaks.filter((l) => l.File.endsWith('/' + f)).map((l) => l.RuleID);

    assert.ok(byFile('server.js').includes('secret-fallback-in-code'), 'process.env.X || text');
    assert.ok(byFile('settings.py').includes('secret-fallback-in-code'), 'os.environ.get(X, text)');
    assert.ok(byFile('docker-compose.yml').includes('secret-in-container-or-env-file'), 'compose value');
    assert.ok(byFile('docker-compose.yml').includes('secret-fallback-in-code'), '${X:-text} in compose');
    assert.ok(byFile('Dockerfile').includes('secret-in-container-or-env-file'), 'ENV in Dockerfile');
    assert.ok(byFile('main.go').includes('secret-assigned-in-code'), 'Go []byte("text")');
    assert.ok(byFile('db.js').includes('password-in-connection-url'), 'password in a database address');
    assert.ok(byFile('client.js').includes('secret-assigned-in-code'), 'password = ref(text)');

    for (const f of ['ok-names.js', 'ok-types.py', 'package.json', 'ok-compose.yml', 'tests/auth.test.js', 'src/auth.spec.ts']) {
      assert.deepEqual(byFile(f), [], `${f} must have no findings`);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(raw, { recursive: true, force: true });
  }
});

const ctx = { root: '/tmp/asa-fixture', isGit: true, fileExists: () => true, isIgnored: () => false };
const leak = (file, rule) => ({ RuleID: rule, Description: 'A secret setting falls back to a value written in the code', StartLine: 3,
  File: `${ctx.root}/${file}`, Secret: 'REDACTED', Match: 'REDACTED', pass: 'files' });

test('a secret written in the code gets its own fix and is high; the same rule in build output is dropped', () => {
  const [f] = gitleaks.parse([leak('server.js', 'secret-fallback-in-code')], ctx);
  assert.equal(f.severity.normalized, 'high');
  assert.equal(f.evidence[0].location, 'server.js:3');
  assert.match(f.fix, /The code ships with this value/);
  assert.doesNotMatch(f.fix, /Revoke or rotate this key/);
  assert.deepEqual(gitleaks.parse([leak('dist/app.js', 'secret-fallback-in-code'), leak('.next/static/chunks/a.js', 'secret-assigned-in-code')], ctx), []);
});

test('a named gitleaks rule in build output is still reported, only the written-in-code rules are dropped there', () => {
  const found = gitleaks.parse([{ ...leak('dist/app.js', 'stripe-access-token'), Description: 'Stripe key' }], ctx);
  assert.equal(found.length, 1);
});
