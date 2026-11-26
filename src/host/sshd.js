import { spawnSync } from 'node:child_process';

// The settings sshd really uses, after every config file and Include: `sshd -T`. lynis does not report
// PasswordAuthentication, so this kit reads it itself. sshd -T needs root on most systems (it reads the host keys).

export function readSshdT(text) {
  const out = {};
  for (const line of String(text ?? '').split('\n')) {
    const m = /^([a-z0-9]+)\s+(.*)$/.exec(line.trim());
    if (m && !(m[1] in out)) out[m[1]] = m[2].trim();
  }
  return out;
}

export function sshdFindings(cfg) {
  const out = [];
  const on = (k) => String(cfg[k] ?? '').toLowerCase() === 'yes';
  if (on('passwordauthentication') || on('kbdinteractiveauthentication')) {
    const which = ['passwordauthentication', 'kbdinteractiveauthentication'].filter(on).join(' and ');
    out.push({
      fingerprint: 'sshd:password-login',
      category: 'host',
      title: 'SSH accepts passwords',
      severity: { tool: 'sshd -T', normalized: 'high' },
      source: { kind: 'tool', tool: 'sshd -T', rule_id: 'password-login' },
      evidence: [{ location: 'this machine', detail: `sshd -T: ${which} yes. Anyone on the internet can keep guessing passwords.` }],
      fix: 'Put your public key in ~/.ssh/authorized_keys and check that key login works, then set PasswordAuthentication no and KbdInteractiveAuthentication no, and reload sshd. Keep a second session open while you test.',
      references: { cwe: ['CWE-307'] },
    });
  }
  return out;
}

// { status: 'ok', cfg } | { status: 'absent' } | { status: 'failed', error }
export function runSshdT() {
  for (const bin of ['sshd', '/usr/sbin/sshd', '/usr/local/sbin/sshd']) {
    const r = spawnSync(bin, ['-T'], { encoding: 'utf8', timeout: 30_000 });
    if (r.error?.code === 'ENOENT') continue;
    if (r.error || r.status !== 0) return { status: 'failed', error: (r.stderr || r.error?.message || `exit ${r.status}`).trim().split('\n').slice(-1)[0] };
    return { status: 'ok', cfg: readSshdT(r.stdout) };
  }
  return { status: 'absent' };
}
