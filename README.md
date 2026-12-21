# ai-secure-audit

> Status: 0.0.x on npm runs the basic check with `npx ai-secure-audit`: secrets, libraries with known holes and, from
> 0.0.5, code rules for routes anyone can repeat without limit and, from 0.0.9, for session checks that a built-in
> name such as `constructor` passes. From 0.0.10 it also checks Dockerfiles with trivy (and from 0.0.17 Docker
> Compose files with KICS), and from 0.0.11 it warns when a Docker build would copy these results into the image, and from 0.0.13 `--report simple` writes a short to-do list in plain words (`report-simple.md`) and `live` checks one host you list in `targets.yml`: its TLS with testssl.sh, and with `--zap` its web headers and cookies with OWASP ZAP in Docker. `live` has only been tried on servers on the same machine and a GitHub test runner, never on a real remote site, and it does not run on Windows (TLS part) or without Docker (ZAP part). From 0.0.15 `live --ports` also checks which of 34 well-known risky ports (databases, Docker API, RDP, SMB, dev ports) accept a connection from the computer that runs it, and says what the address shows (a loopback or private address is not the internet). From 0.0.14 a secret in a file that was moved with `git mv` is no longer called "not committed yet" (that wording told people they could skip rotating a key that is already in git). From 0.0.16 code rules also look for SQL built from request values or from a db helper's parameter, text people type put into HTML without escaping, and text run as code (`eval`, `new Function`, `vm`), and the report names what the code rules did not read: languages with no rules, folders named `test`, `*.min.js`, and files the code checker could not read or read only in part. From 0.0.18 `live --nuclei` also looks for known exposures on a host you list (metrics pages, API docs, `.git` and debug pages left open) with nuclei, without Docker. From 0.0.19 `host`, run on a Linux server, checks the server itself with lynis and `sshd -T` (security updates waiting, no firewall rules, SSH root login and password login); it has only been tried in containers, not on a real VPS. From 0.0.20 `--report client` writes a hand-over report that goes through the 70 Level 1 requirements of OWASP ASVS 5.0 and says, for each, whether a tool found a problem, checked part of it or did not check it (`--lang th` for Thai). From 0.0.21 that report also takes observations an AI made while reading the code, but counts one only after a second AI, given just the claim and where it is, tried to disprove it and could not; a requirement row with many findings names the 5 most severe and how many more; and the Express and NestJS rows count only when a code file the rules read imports them. From 0.0.22 `image` checks a built container image (OS packages that have a fix, and secrets in any layer, also ones deleted in a later step), `mobile` checks an Android APK with MobSF in Docker with no internet (Android settings, signing, keys; the Dart code of a Flutter app is not read), and trivy no longer checks Aqua for a new version or sends it anonymous usage data on every scan, which all earlier versions did. From 0.0.23 `init` puts the quick-audit skill into a project: your AI assistant then runs the scanners, reads the code itself and writes a report that keeps the two apart. It covered only Express apps at first, and in our trials there (3 apps, 2 runs with and 2 without) a large model with it found about as much as the same model without it: what it adds is the record of what was read and what was not. It has not yet been opened in Codex, Cursor or Antigravity. From 0.0.24 libraries in a `package-lock.json` that has no download addresses are checked: every earlier version said "0 findings" for them without a warning (on one real project the count went from 1 to 247), so run the check again. `--report simple --lang th` writes the to-do list in Thai. From 0.0.25 the skill also covers Next.js and Supabase, and lists every table, function and file storage whose rules are not in the project as not checked. In our trials (2 apps, 2 runs with and 2 without) a large model with it found slightly more than without it, and nearly all of the difference came from the library scanner; it took about twice as long. On a third app with no SQL files, both runs said the database rules were not checked. We wrote the skill and scored the trials ourselves, by reading code only. v0.1 is not released yet.
>
> **มือใหม่เริ่มตรงนี้:** [learn/](learn/) ควรตรวจอะไรก่อน เพราะอะไร และแก้ยังไง (ภาษาไทย)
>
> **New here?** Start with [learn/](learn/README.en.md): what to check first, why, and how to fix it.

A free, open-source security check for apps built with AI. If you make apps with Claude Code, Codex, Cursor or
Antigravity but security is not your field, ask your AI assistant to run it on your project:

> Run `npx ai-secure-audit` in this project, explain the results in simple words, and help me fix the most serious
> ones first.

Developers can also use it for web apps, APIs, Flutter apps and small self-hosted servers, and check them against
recognised standards before users or clients find the problems.

## How it works

The findings come from established open-source scanners, not from an AI's opinion, so the same code gives the same
result every run.

```
npx ai-secure-audit             runs pinned versions of the scanners with pinned rules (no AI needed)
        |
        v
.audit/out/findings.json        merged, stably sorted results from the tools
        |
        v
your AI assistant               explains each finding and how to fix it, and lists what the tools cannot check;
```

- The AI never adds or removes findings; its explanations are kept in a separate section of the report.
- Tools and rule sets are pinned, so a rerun on the same commit produces an identical `findings.json`.
- Scanners that send traffic (DAST, port and TLS scans) only run against hosts listed in the audited project's
  `.audit/targets.yml` (see [`config/targets.example.yml`](config/targets.example.yml)).

## Try it now (from a clone)

Needs Node.js 18 or later and git. Nothing else.

```bash
git clone https://github.com/surapas3022/ai-secure-audit.git
node ai-secure-audit/bin/ai-secure-audit.js /path/to/your/project
```

To see what it finds without scanning a real project, build the fake demo app first (every key in it is random
and fake):

```bash
node ai-secure-audit/examples/vulnerable-app/setup.mjs /tmp/demo-app
node ai-secure-audit/bin/ai-secure-audit.js /tmp/demo-app
```

Or ask your AI assistant: *"Run `node <path-to>/ai-secure-audit/bin/ai-secure-audit.js` on this project, explain the
results in simple words, and help me fix the most serious ones first."*

Results go to `.audit/out/` in your project (`report.md` for people, `report-simple.md` too if you add `--report simple`: a short to-do list for someone who does not know security words, `findings.json` for tools and AI). That folder
ignores itself in git, so results are not committed by accident. Git is not the only way out, though: a `Dockerfile`
with `COPY . .` puts every file in the folder into the image. From 0.0.11 the report warns (under "About these
results") when a `Dockerfile` at the top of the project copies the whole folder and `.dockerignore` does not leave out
`.audit`.

### Let your AI assistant read the code too (Express from 0.0.23, Next.js and Supabase from 0.0.25)

```bash
npx ai-secure-audit init
```

Then ask your assistant: *"Is my app safe to share? Use the quick-audit skill."* See [docs/cli.md](docs/cli.md#init-the-skill-for-your-ai-assistant).

## Repository layout

```
bin/, src/    the CLI: see docs/cli.md
tools.lock.json  pinned tool versions and SHA-256 checksums for every platform
test/         unit tests (npm test)
profiles/     pinned tool and rule sets per stack (planned)
rules/        this kit's own opengrep rules (planned)
config/       example files to copy into the audited project
skills/       the quick-audit skill that `init` installs, and the files it uses
docs/         design notes
learn/        beginner lessons in Thai and English, one topic per file pair
```

## Planned coverage

### Basic check: works right after `git clone`

Checks are released one at a time, each after passing its own tests. The version in brackets is when each one is
switched on.

For anyone who builds apps with AI and wants to check their own project. You do not need Docker, Homebrew, Python
or Java. The tools are single files for Windows, macOS and Linux (including Alpine), downloaded at pinned versions and checked against
SHA-256 checksums. The check reads only your project folder and never uploads your code.

| Checks | Tool | License |
|---|---|---|
| Passwords, API keys and tokens in the code, in files not committed yet, in git history and in build output (v0.1) | gitleaks | MIT |
| Libraries with known vulnerabilities (v0.2) | osv-scanner (offline database) | Apache-2.0 |
| Dockerfile and config mistakes (0.0.10): Dockerfile, Kubernetes, Helm, Terraform, CloudFormation, Azure ARM, Ansible | trivy config | Apache-2.0 |
| Docker Compose mistakes (0.0.17): `privileged`, host network, a mounted `docker.sock`, ports open to every network, passwords in `environment`. Files are found by content, so Compose files with other names are read too. Runs offline (`--disable-full-descriptions`) | KICS 2.1.20 (the last release with binaries for every platform; its query pack is pinned by a SHA-256 this kit took, since the release does not publish one) | Apache-2.0 |
| Known exposures on a running site, with `live --nuclei` (0.0.18): metrics pages, API docs, `.git` and debug pages left open. Only hosts in `targets.yml`; no Docker | nuclei 3.11.1 + nuclei-templates 10.5.2 | MIT |
| Code mistakes AI-generated apps often make (see below), one rule at a time: sign-in, sign-up and join routes with no limit on repeats (Express 0.0.5, NestJS 0.0.6), vote and like routes that never check who is voting (0.0.6), session, token or admin checks that a built-in name like `constructor` passes (0.0.9), SQL built from request values or a db helper's parameter, text people type put into HTML without escaping, and text run as code with `eval`, `new Function` or `vm` (0.0.16); the rest planned | opengrep + this kit's own rules | LGPL-2.1 (rules: Apache-2.0) |

Common mistakes the kit's own rules look for: sign-in, sign-up and join routes that anyone can call without limit
(Express and NestJS), vote routes that never check who is voting, session checks done on a plain object (a cookie
`admin=constructor` passes), secret keys in frontend code or `NEXT_PUBLIC_*` variables, Supabase
`service_role` key outside the server, tables without row-level security, Firebase rules that allow everything,
API routes without an auth check, permission checks done only in the browser, committed `.env` files, CORS `*`,
and stack traces returned to users.

### Advanced check: for developers, needs Docker

| Layer | Tools | License | Standard |
|---|---|---|---|
| Dockerfile, CI config | hadolint, checkov | GPL-3.0, Apache-2.0 | CIS Docker Benchmark |
| Container image, with `image <name or docker save file>` (0.0.22; no Docker needed for a file): OS packages that have a fix for the image's own OS release, and secrets in any layer, also ones deleted in a later step. Never pulls, never runs the image | osv-scanner (OS packages, offline database) + trivy (secret scanner only, no database) | Apache-2.0 | — |
| Linux host, with `host` run on the server (0.0.19): security updates waiting, no firewall rules, SSH root login and password login | lynis 3.1.7 + `sshd -T` | GPL-3.0 | CIS |
| TLS | testssl.sh | GPL-2.0 | Mozilla TLS guidelines |
| Running web app / API | OWASP ZAP, nuclei | Apache-2.0, MIT | OWASP ASVS, OWASP API Security Top 10 |
| Android app, with `mobile <app.apk>` (0.0.22): cleartext traffic, trusted user certificates, debug signing, old Android versions, app backup, screens other apps can open, keys in resources. Runs offline; the Dart code of a Flutter app is not read | MobSF in Docker (about 750 MB to download) | GPL-3.0 | OWASP MASVS |

Every tool sends traffic only to hosts listed in `.audit/targets.yml`, and production hosts get passive checks only.

### Not used, and why

| Tool | Reason |
|---|---|
| Semgrep Registry rules | Under the Semgrep Rules License, which is not open source. The kit writes its own rules for opengrep. |
| nmap | Under the Nmap Public Source License, which is not OSI-approved and limits bundling. naabu (MIT) covers port checks. |
| CodeQL | The CLI is not open source and is free only for open-source code. |

## What it does not do

- It does not certify anything. A report states which standard and level were self-assessed, on which date and commit.
- Automated tools cannot fully check business logic or whether one user can reach another user's data;
  the report lists these for manual review.
- Code rules exist for JavaScript and TypeScript only so far. Secrets are found in any language, and libraries in
  npm, PHP, Go, Rust, Ruby, C# and Python lockfiles; the report says which languages and lockfiles it could not
  check, so "0 findings" is never read as "checked". For those, [docs/ai-review-prompt.md](docs/ai-review-prompt.md) is a
  prompt for your AI assistant that works in any language (its results vary between runs; treat them as leads).

## Privacy

The scan runs locally. The basic check downloads the pinned tools (first run only) and the public vulnerability
databases, then compares against them on your machine. It never uploads your code or your list of dependencies. Versions before 0.0.22 let trivy check Aqua Security for a
new version and send it anonymous usage data (no code, no findings) on every scan; 0.0.22 turns both off. `mobile` runs
MobSF with no internet at all. The optional AI skill sends parts of the scanned code
and findings to the AI provider you use. Get permission before running it on code you do not own.

## Use only on systems you are allowed to test

Scan your own code and systems, or systems you have written permission to test.

## License

Apache License 2.0 — see [LICENSE](LICENSE).

One exception: `profiles/asvs-5.0.0.json` contains the requirement text of the OWASP Application Security Verification Standard 5.0.0 (© OWASP Foundation), which is licensed [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), not Apache-2.0, and so does its Thai translation `profiles/asvs-5.0.0.th.json` (made by this project, not an official OWASP one). The notice and the source (with a checksum) are inside the file. Reports made with `--report client` quote that text and carry the same notice.
