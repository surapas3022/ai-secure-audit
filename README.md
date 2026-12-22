# ai-secure-audit

A free, open-source security check for apps built with AI. It is for people who make apps with Claude Code, Codex, Cursor or
Antigravity and do not work in security.

It runs five well-known open-source scanners on your project, tells you what to fix first, and tells you what it could **not** check.

**ภาษาไทย:** เปิดโปรเจกต์ใน AI ที่ใช้เขียนแอป แล้วพิมพ์ว่า
*"รัน `npx ai-secure-audit --report simple --lang th` ในโปรเจกต์นี้ อธิบายผลเป็นภาษาง่าย ๆ แล้วช่วยแก้ข้อที่ร้ายแรงที่สุดก่อน"*
· อยากรู้ว่าควรตรวจอะไรก่อนและแก้ยังไง อ่านต่อที่ [learn/](learn/README.md)

## Start here

You need [Node.js](https://nodejs.org) 18 or later, and git if your project uses it. It runs on Windows, macOS and Linux.

Open your project in your AI assistant and type:

> Run `npx ai-secure-audit` in this project, explain the results in simple words, and help me fix the most serious ones first.

Or run it yourself in the project folder:

```bash
npx ai-secure-audit --report simple
```

The first run takes longer, because it downloads the scanners and a public list of known holes in libraries (about 210 MB for a
JavaScript project).

The result is a to-do list in `.audit/out/report-simple.md`. This is part of one, from the demo app in this repository:

> **1. A password or key is in your code**
>
> **Where:** In `src/web/config.js:2`.
>
> **What to do:** Revoke or rotate this key at the provider first. Then remove it from the code and load it from an environment
> variable on the server. Deleting it from the code is not enough: it stays in git history.

After a fix, run `npx ai-secure-audit retest` to see what is gone and what is still open.

Do not publish the `.audit` folder: it lists the weak spots of your app. Git ignores the results by itself, but a `Dockerfile` with
`COPY . .` can still copy them into an image. The report warns you when it sees that.

New to this? [learn/](learn/README.en.md) explains what to check first, why, and how to fix it.

## Let your AI read the code too

Scanners look for known patterns. They cannot tell whether one user can open another user's data. An AI that reads your code can
find some of those problems, so the kit includes a skill (a set of instructions for your AI assistant) for apps made with
**Express, Next.js or Supabase**:

```bash
npx ai-secure-audit init
```

Then start a new chat and type: *"Is my app safe to share? Use the quick-audit skill."* Use a large model; small ones miss more.

The report keeps what the scanners found apart from what the AI found, and lists what nobody checked.

What to expect: we tried the skill on several small apps, with and without it. A large model found about the same number of problems
either way, or slightly more with the skill, and the skill took 1.5 to 4 times as long. What it adds is a record of what was read and
what was not. We scored these trials ourselves. The skill has not been tried in Codex, Cursor or Antigravity yet.

## What it checks

`npx ai-secure-audit` checks your project folder. No Docker and no AI needed.

| What | Examples | Scanner |
|---|---|---|
| Leaked secrets | passwords and API keys in the code, in old git commits, in files the build sends to visitors | gitleaks |
| Libraries with known holes | an old version of a package that already has a published attack | osv-scanner |
| Mistakes in the code (JavaScript and TypeScript only) | sign-in with no limit on tries, SQL built from what a user typed, user text put into a page without escaping, `eval` | opengrep, with 8 rules of our own |
| Dockerfile and cloud settings | a container that runs as root | trivy |
| Docker Compose settings | a database port open to every network | KICS |

These separate commands check other parts:

| Command | What it checks | Needs |
|---|---|---|
| `live <host>` | encryption (TLS) of a running site. Add `--ports` for risky open ports, `--nuclei` for pages left open by mistake, `--zap` for headers and cookies | your site listed in `targets.yml`; the TLS part does not run on Windows; `--zap` needs Docker |
| `host` | the Linux server you run it on: updates waiting, firewall, SSH | Linux |
| `image <name>` | a built container image: system packages with a fix available, secrets in any layer | Docker, or a file made with `docker save` |
| `mobile <app.apk>` | an Android app: settings, signing, keys | Docker |

`live` has only been tried on test servers, `host` only in containers, and `mobile` on one app. Treat the first results as a trial.

All commands and options: [docs/cli.md](docs/cli.md). The same page shows how to
[run the check on every push with GitHub Actions](docs/cli.md#github-action). The Action can be a few versions behind npm; its
`version` setting chooses which one it runs.

## What it cannot check

**"0 problems" does not mean your app is safe.** It means these scanners found nothing among the things they can see.

- **Who can see whose data.** Scanners cannot tell whether one user can open or change another user's data.
- **Your business rules:** prices, coupons, payments, approvals.
- **How sign-in, sign-up and password reset work.**
- **Code in other languages.** The code rules read JavaScript and TypeScript only. Secrets are found in any language, and libraries
  are also checked for PHP, Go, Rust, Ruby, C# and Python.
- **Rules that live only in your Supabase dashboard.** The skill reads the `.sql` files in your project and lists the rest as not
  checked.

How much do the scanners find alone? In three practice apps that are weak on purpose, our answer keys list 100 problems. The
scanners found 12. The report named the other 88 as kinds of problem it had not checked. We had used the same three apps to improve
the wording of the report, so another app may do worse.

Every report ends with its own list of what was not checked. Read it, and ask a person to look at the parts that matter to you.
This tool does not certify anything.

## Can you trust the result?

- **The scanners decide, not an AI.** Findings in `report.md` and `findings.json` come only from the scanners. What an AI finds is
  kept apart and labelled.
- **Same code, same result.** Scanner versions are fixed, and each download is checked against a stored checksum (a fingerprint of
  the file). Two runs on the same code give the same findings until the public list of known holes is updated.
- **It says when it is incomplete.** If a scanner could not run, the report says so.
- **Some findings are wrong.** Code rules match patterns. Look at the place in the code before you change it.

## Privacy

- The check runs on your computer. Your code and your list of libraries are not uploaded.
- Values of secrets are hidden in every report.
- `live` contacts only the sites you list in `targets.yml`, and a site marked `prod` also needs `--allow-prod`.
- **Your AI assistant is separate.** When it reads your code or the results, they go to the company that runs it. Ask first if the
  code is not yours.

Check only code and systems that are yours, or that you have written permission to test.

## For developers

```bash
git clone https://github.com/surapas3022/ai-secure-audit.git
cd ai-secure-audit
npm test
node examples/vulnerable-app/setup.mjs /tmp/demo-app   # a fake app with fake keys
node bin/ai-secure-audit.js /tmp/demo-app
```

The tool has no npm dependencies of its own.

- `--fail-on high` makes a CI job fail when a finding is high or critical.
- `--report client` writes a hand-over report against the 70 Level 1 requirements of OWASP ASVS 5.0, a public security standard.
  The scanners touch 14 of the 70, each only in part, and the report says which.
  [How to read it](learn/report-client.en.md).
- [docs/ai-review-prompt.md](docs/ai-review-prompt.md) is a prompt for reviewing code in languages the rules do not read.
- [AGENTS.md](AGENTS.md) tells AI assistants how to run the check and report it honestly.
- [CHANGELOG.md](CHANGELOG.md) lists what changed in each version.

Found a security hole in this tool? See [SECURITY.md](SECURITY.md). For anything else, open an
[issue](https://github.com/surapas3022/ai-secure-audit/issues).

### Scanners and licenses

| Used for | Tool | License |
|---|---|---|
| Basic check | gitleaks | MIT |
| Basic check, `image` | osv-scanner, trivy | Apache-2.0 |
| Basic check | KICS | Apache-2.0 |
| Basic check | opengrep (the rules are ours, Apache-2.0) | LGPL-2.1 |
| `live` | testssl.sh | GPL-2.0 |
| `live --zap` | OWASP ZAP | Apache-2.0 |
| `live --nuclei` | nuclei, nuclei-templates | MIT |
| `host` | lynis | GPL-3.0 |
| `mobile` | MobSF | GPL-3.0 |

Not used because of their licenses: Semgrep Registry rules (not open source), nmap (its license is not OSI-approved and limits
bundling) and CodeQL (free only for open-source code).

## License

Apache License 2.0, see [LICENSE](LICENSE).

One exception: `profiles/asvs-5.0.0.json` contains the requirement text of the OWASP Application Security Verification Standard
5.0.0 (© OWASP Foundation), which is licensed [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), not Apache-2.0. So is
its Thai translation `profiles/asvs-5.0.0.th.json`, made by this project and not an official OWASP one. The notice and the source
(with a checksum) are inside the file. Reports made with `--report client` quote that text and carry the same notice.
