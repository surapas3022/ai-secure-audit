import { existsSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { rel } from '../paths.js';

const SKIP_PATHS = [
  '(^|/)node_modules/',
  '(^|/)\\.git/',
  '(^|/)(coverage|vendor)/',
  '(^|/)\\.audit/out/',
];
// Outside git there is no .gitignore to ask, and a local .env is where secrets belong.
const LOCAL_ENV = '(^|/)\\.env(\\.[^/]+)?$';

// The parts of framework output that are served to visitors.
const DEPLOYED_OUTPUT = /(^|\/)(\.next\/static|\.output\/public|\.svelte-kit\/output\/client)\//;
// The rest of framework output is server code, caches and manifests. On real builds this was all false alarms.
const INTERNAL_OUTPUT = /(^|\/)(\.next|\.nuxt|\.output|\.svelte-kit)\//;
const PLAIN_OUTPUT = /(^|\/)(dist|build)\//;
// Android (Gradle), Flutter and desktop builds also use a folder named build. Visitors of a website never get these files,
// but people who install the app do. Flutter's website is in build/web/, which stays plain output.
const APP_OUTPUT = /(^|\/)build\/(([^/]+\/)?(intermediates|outputs|generated\/(res|source|assets))|ios|macos|windows|linux|flutter_assets)\//;

// Code files only: a .env or a certificate in a test folder is as likely to be real as anywhere else.
const CODE = '\\.([cm]?[jt]sx?|vue|svelte|py|rb|php|go|rs|java|kt|cs|dart|swift)$';
const TEST_FILE = new RegExp(`((^|/)(tests?|__tests__|spec|cypress|e2e)/.*|[._-](test|spec)|(^|/)test_[^/]*)${CODE}`);
// Rules that go by the shape of a value. A key with a provider's own prefix (Stripe, AWS) stays high in a test file too.
const SHAPE_RULES = new Set(['generic-api-key', 'jwt']);

function fileKind(file) {
  if (DEPLOYED_OUTPUT.test(file)) return 'built';
  if (INTERNAL_OUTPUT.test(file)) return 'internal';
  if (APP_OUTPUT.test(file)) return 'app';
  return PLAIN_OUTPUT.test(file) ? 'built' : 'source';
}

export const FIX = {
  committed: 'Revoke or rotate this key at the provider first. Then remove it from the code and load it from an ' +
    'environment variable on the server. Deleting it from the code is not enough: it stays in git history.',
  notCommitted: 'Move this key out of the code before you commit: load it from an environment variable on the ' +
    'server, and keep the file that holds it in .gitignore. If the key was ever shared or pasted anywhere else, ' +
    'rotate it at the provider too.',
  built: 'This is build output, which is what gets deployed, and on a website it is sent to every visitor. Rotate ' +
    'this key at the provider, keep it on the server only (call the provider from your backend), then rebuild.',
  app: 'This is build output of a phone or desktop app. Whatever is inside it goes to everyone who installs the app. ' +
    'Find where the key comes from (your code, or a file the app packs in, such as .env), rotate it at the provider, ' +
    'keep it on the server only (call the provider from your backend), then rebuild.',
};
export const MAYBE_FALSE_ALARM = 'This may be a false alarm: minified code often looks like a key, so check the value first. If it is a real key: ';
export const MAYBE_TEST_VALUE = 'This is in a test file, where keys are often made up. If this one is made up, nothing needs fixing. If it is a real key: ';

export default {
  id: 'gitleaks',
  category: 'secret',

  prepare(ctx) {
    const paths = ctx.isGit ? SKIP_PATHS : [...SKIP_PATHS, LOCAL_ENV];
    const config = [
      'title = "ai-secure-audit"',
      '[extend]',
      'useDefault = true',
      '[allowlist]',
      'description = "dependency and output folders"',
      `paths = [${paths.map((p) => `'''${p}'''`).join(', ')}]`,
      '',
    ].join('\n');
    const file = join(ctx.rawDir, 'gitleaks.toml');
    writeFileSync(file, config);
    return { config: file };
  },

  // gitleaks' git mode reads commits only, so a key that is not committed yet needs a second pass over the files.
  passes(ctx, rawDir, prep) {
    const pass = (name, mode, extra = []) => {
      const rawFile = join(rawDir, `gitleaks-${name}.json`);
      return {
        name,
        rawFile,
        args: [mode, '--config', prep.config, '--redact', '--no-banner', '--log-level', 'error', '--exit-code', '0',
          '--report-format', 'json', '--report-path', rawFile, ...extra, ctx.root],
      };
    };
    const files = pass('files', 'dir', ['--max-target-megabytes', '20']);
    return ctx.isGit && ctx.commit ? [pass('history', 'git'), files] : [files];
  },

  okExit: [0],

  parse(json, ctx) {
    const prefix = ctx.prefix ?? '';
    const groups = new Map();
    // Rule and file pairs the files pass saw, counted before the ignore filter: a key still on disk is not "history only".
    const inFiles = new Set();
    for (const leak of json ?? []) {
      const fromFiles = leak.pass === 'files';
      let file = rel(ctx.root, leak.File);
      if (!fromFiles && prefix) {
        // History is reported from the top of the repository, which may be above the scanned folder.
        if (!file.startsWith(prefix)) continue;
        file = file.slice(prefix.length);
      }
      if (fromFiles) inFiles.add(`${leak.RuleID}:${file}`);
      const kind = fileKind(file);
      if (kind === 'internal') continue;
      // A file git ignores stays on this machine. Build output is the exception: it gets deployed.
      if (fromFiles && kind === 'source' && ctx.isIgnored?.(file)) continue;
      // One app build holds many copies of the same file (debug, release, merged, packed): one finding with every place.
      const key = kind === 'app' ? `app:${leak.RuleID}:${file.split('/').pop()}:${leak.StartLine}` : `${leak.RuleID}:${file}:${leak.StartLine}`;
      const g = groups.get(key) ?? { leak, file, kind, places: new Set(), commits: new Set(), inHistory: false };
      g.places.add(`${file}:${leak.StartLine}`);
      if (!fromFiles) g.inHistory = true;
      if (leak.Commit) g.commits.add(leak.Commit.slice(0, 7));
      groups.set(key, g);
    }
    const fileExists = ctx.fileExists ?? ((f) => existsSync(join(ctx.root, f)));
    const filesPassRan = (json ?? []).some((l) => l.pass);
    return [...groups.values()].map(({ leak, file, kind, places, commits, inHistory }) => {
      const [location, ...copies] = [...places].sort();
      const commitList = [...commits].sort();
      // A secret that is no longer in the current files is only in git history: the file was deleted, or the key was
      // taken out of a file that is still there. Say so: people look for it, cannot find it, then think the tool is
      // wrong. The files pass decides when it ran (it always does when there is history); otherwise fall back to
      // whether the file exists. The same rule anywhere in the same file counts as still there, so a key that only
      // moved to another line is never called history only.
      const historyOnly = ctx.isGit !== false && inHistory && !inFiles.has(`${leak.RuleID}:${file}`) &&
        (filesPassRan || !fileExists(file));
      const built = kind === 'built' || kind === 'app';
      const notCommitted = Boolean(ctx.isGit) && !inHistory && !built && !ctx.isCommitted?.(file);
      const guess = built && leak.RuleID === 'generic-api-key';
      const testValue = !built && SHAPE_RULES.has(leak.RuleID) && TEST_FILE.test(file);
      const maybe = guess ? MAYBE_FALSE_ALARM : testValue ? MAYBE_TEST_VALUE : '';
      const fix = built ? FIX[kind] : notCommitted ? FIX.notCommitted : FIX.committed;
      return {
      fingerprint: `gitleaks:${leak.RuleID}:${location}`,
      category: 'secret',
      title: `Secret in code: ${leak.RuleID}`,
      severity: { tool: 'none (gitleaks does not rate)', normalized: maybe ? 'medium' : 'high' },
      source: { kind: 'tool', tool: 'gitleaks', rule_id: leak.RuleID },
      evidence: [{
        location,
        // Never copy Match, Secret, Author or Email: they hold the secret or personal data.
        detail: leak.Description,
        ...(commitList.length ? { commits: commitList } : {}),
        ...(historyOnly ? { history_only: true } : {}),
        ...(notCommitted ? { not_committed: true } : {}),
        ...(built ? { built: true } : {}),
      }, ...copies.map((c) => ({ location: c, detail: leak.Description, built: true }))],
      fix: maybe + fix,
      references: { cwe: ['CWE-798'] },
      };
    });
  },
};
