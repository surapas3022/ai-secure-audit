// Findings from a MobSF static report (`/api/v1/report_json`) of an Android APK.
// Kept: high and warning items of MobSF's own summary (`appsec`) and the secrets list.
// Left out: anything that points only at library code (AndroidX, Flutter, Google and other SDKs) or at a component
// a library adds. The app's own code in a Flutter app is Dart, which MobSF does not read, so in a Flutter APK every
// Java finding is library code.

const SEV = { high: 'high', warning: 'medium' };
// Android's own default, nothing to change: MobSF lists it as a warning, which would only be noise.
const NOT_A_PROBLEM = /^Base config is configured to trust system certificates/;
const LIBRARY_COMPONENT = /^(androidx|android|com\.android|com\.google|io\.flutter|kotlin|kotlinx|dev\.fluttercommunity)\./;

// Files MobSF lists under "Files:" in a code finding.
function codeFiles(description) {
  const i = description.indexOf('\nFiles:\n');
  return i < 0 ? [] : description.slice(i + 8).split('\n').map((s) => s.trim()).filter(Boolean);
}

// "Activity (com.example.PayActivity) is not Protected ..." → com.example.PayActivity
function component(title) {
  return /\(([A-Za-z_][\w$]*(?:\.[\w$]+)+)\)/.exec(title)?.[1] ?? null;
}

function plain(description) {
  const i = description.indexOf('\nFiles:\n');
  return (i < 0 ? description : description.slice(0, i)).trim();
}

export function mobsfFindings(report) {
  const pkg = report?.package_name ?? '';
  const appPath = pkg.replace(/\./g, '/') + '/';
  const findings = [];
  let library = 0;
  for (const [level, normalized] of Object.entries(SEV)) {
    for (const item of report?.appsec?.[level] ?? []) {
      if (NOT_A_PROBLEM.test(item.title ?? '')) continue;
      const description = item.description ?? '';
      let where = `${item.section} in the APK`;
      if (item.section === 'code') {
        const own = codeFiles(description).filter((f) => f.startsWith(appPath));
        if (!own.length) { library += 1; continue; }
        where = own.slice(0, 5).join(', ') + (own.length > 5 ? ` and ${own.length - 5} more` : '');
      } else {
        const c = component(item.title);
        if (c && !c.startsWith(`${pkg}.`) && LIBRARY_COMPONENT.test(c)) { library += 1; continue; }
        if (item.section === 'manifest') where = 'AndroidManifest.xml';
        else if (item.section === 'network') where = 'network security config';
        else if (item.section === 'certificate') where = 'signing certificate';
      }
      findings.push({
        fingerprint: `mobsf:${item.section}:${item.title}`,
        category: item.section === 'code' ? 'code' : 'config',
        title: item.title,
        severity: { tool: level, normalized },
        source: { kind: 'tool', tool: 'mobsf', rule_id: `${item.section}:${item.title}` },
        evidence: [{ location: where, detail: item.title }],
        fix: plain(description),
        references: { urls: [] },
      });
    }
  }
  // Secrets come as '"name" : "value"'. Only the name is kept: the value must not be copied into results.
  const names = new Set();
  for (const s of report?.secrets ?? []) {
    const name = /^\s*"([^"]+)"\s*:/.exec(String(s))?.[1];
    if (name) names.add(name);
  }
  for (const name of [...names].sort()) {
    findings.push({
      fingerprint: `mobsf:secret:${name}`,
      category: 'secret',
      title: `A key in the app: ${name}`,
      severity: { tool: 'secret', normalized: 'high' },
      source: { kind: 'tool', tool: 'mobsf', rule_id: 'secret' },
      evidence: [{ location: 'inside the APK (resources or code; MobSF does not say which file)', detail: `a value named ${name}` }],
      fix: 'Anyone can unpack an APK and read it. If the key gives access to anything, move that call to your server and make a ' +
        'new key. If it has to stay in the app (for example a Google Maps key), restrict it at the provider to your app\'s ' +
        'package name and signing certificate.',
      references: { urls: [] },
    });
  }
  return {
    findings,
    library,
    package: pkg || null,
    version: report?.version_name ?? null,
    minSdk: report?.min_sdk ?? null,
    flutter: (report?.files ?? []).some((f) => /(^|\/)libapp\.so$/.test(String(f))) ||
      JSON.stringify(report?.binary_analysis ?? []).includes('libapp.so'),
  };
}
