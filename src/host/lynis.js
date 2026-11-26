// Read lynis's report (key=value lines). lynis gives warnings and suggestions but no severity, and most suggestions
// are general hardening advice (separate partitions, password ageing, umask). Only a short list becomes findings,
// with a severity this kit gives; everything else is counted, and kept in findings.json.

export function readReport(text) {
  const r = { values: {}, warnings: [], suggestions: [] };
  for (const line of String(text ?? '').split('\n')) {
    const m = /^([a-z_]+)(\[\])?=(.*)$/.exec(line.trim());
    if (!m) continue;
    const [, key, list, value] = m;
    if (key === 'warning' || key === 'suggestion') {
      const [id, message, details, solution] = value.split('|');
      (key === 'warning' ? r.warnings : r.suggestions).push({ id, message, details: details === '-' ? '' : details ?? '', solution: solution === '-' ? '' : solution ?? '' });
    } else if (!list) r.values[key] = value;
  }
  return r;
}

const finding = (key, title, severity, detail, fix, testId) => ({
  fingerprint: `lynis:${key}`,
  category: 'host',
  title,
  severity: { tool: 'lynis', normalized: severity },
  source: { kind: 'tool', tool: 'lynis', rule_id: testId },
  evidence: [{ location: 'this machine', detail }],
  fix,
  references: {},
});

// The short list. Anything not here is counted, not shown as a finding.
export function lynisFindings(report) {
  const out = [];
  const v = report.values;
  if (report.warnings.some((w) => w.id === 'PKGS-7392') || Number(v.vulnerable_packages_found) > 0) {
    out.push(finding('PKGS-7392', 'Installed packages have security updates waiting', 'high',
      'lynis found packages with known security fixes that are not installed (PKGS-7392).',
      'Install the updates (Debian/Ubuntu: sudo apt update && sudo apt upgrade), then turn on automatic security updates (unattended-upgrades).',
      'PKGS-7392'));
  }
  if (v.firewall_active === '0' || v.firewall_empty_ruleset === '1') {
    out.push(finding('FIRE', 'No firewall rules are active on this machine', 'medium',
      `lynis: firewall_active=${v.firewall_active ?? '?'}, firewall_empty_ruleset=${v.firewall_empty_ruleset ?? '?'}.`,
      'Allow only the ports the server needs (usually 22, 80, 443) and deny the rest, with ufw or nftables, or with the cloud provider\'s firewall in front of the machine.',
      'FIRE-4512'));
  }
  const ssh = report.suggestions.filter((s) => s.id === 'SSH-7408');
  if (ssh.some((s) => /^PermitRootLogin \(set YES\b/i.test(s.details))) {
    out.push(finding('SSH-7408:PermitRootLogin', 'SSH lets root log in', 'high',
      'sshd_config has PermitRootLogin yes (lynis SSH-7408).',
      'Log in as a normal user and use sudo. Set PermitRootLogin no in /etc/ssh/sshd_config (or a file in sshd_config.d), then reload sshd. Keep a second session open while you test.',
      'SSH-7408'));
  }
  if (ssh.some((s) => /^X11Forwarding \(set YES\b/i.test(s.details))) {
    out.push(finding('SSH-7408:X11Forwarding', 'SSH allows X11 forwarding', 'low',
      'sshd_config has X11Forwarding yes (lynis SSH-7408). A server rarely needs it.',
      'Set X11Forwarding no in the sshd configuration and reload sshd.', 'SSH-7408'));
  }
  return out;
}
