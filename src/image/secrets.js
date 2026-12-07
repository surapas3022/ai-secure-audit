// Secrets inside a container image, found by trivy (secret scanner only). Without the vulnerability scanner trivy
// needs no database, so nothing is downloaded.

export function trivySecretArgs(tar, out, cache) {
  return ['image', '--input', tar, '--scanners', 'secret', '--format', 'json', '--output', out,
    // No database, no version check, no usage data sent to Aqua.
    '--skip-db-update', '--skip-java-db-update', '--offline-scan', '--skip-version-check', '--disable-telemetry',
    '--cache-dir', cache, '--quiet'];
}

const SEV = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low' };

// The matched text is never copied: trivy masks it, but the finding needs only where it is and what kind it is.
export function secretFindings(json) {
  const findings = [];
  for (const result of json?.Results ?? []) {
    for (const s of result.Secrets ?? []) {
      const where = s.StartLine ? `${result.Target}:${s.StartLine}` : result.Target;
      const step = s.Layer?.CreatedBy ? ` Added by the build step: ${s.Layer.CreatedBy.replace(/\s*# buildkit$/, '')}` : '';
      findings.push({
        fingerprint: `trivy-image:${s.RuleID}:${where}`,
        category: 'secret',
        title: `${s.Title ?? s.RuleID} inside the image`,
        severity: { tool: s.Severity, normalized: SEV[s.Severity] ?? 'medium' },
        source: { kind: 'tool', tool: 'trivy', rule_id: s.RuleID },
        evidence: [{ location: where, detail: `${s.RuleID} in ${result.Target}.${step}` }],
        fix: 'Treat it as leaked: anyone who can pull the image can read it, so revoke it and make a new one. Then stop copying it in ' +
          '(add it to .dockerignore, pass it at run time or as a build secret). Deleting the file in a later step does not remove it: ' +
          'it stays in the earlier layer.',
        references: { urls: [] },
      });
    }
  }
  return findings;
}
