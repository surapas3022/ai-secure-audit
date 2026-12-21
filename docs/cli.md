# CLI design: `npx ai-secure-audit`

Status: `scan`, `retest` and `tools` work from a clone (`node bin/ai-secure-audit.js`) and from npm 0.0.1. Version 0.0.3 adds osv-scanner. Version 0.0.4 also marks a key taken out of a file that still exists as `(git history only)`, not only a key in a deleted file. Version 0.0.5 adds opengrep with the first rule of this kit. Version 0.0.6 adds rules for NestJS and for vote routes, and runs on Alpine Linux. Version 0.0.7 says in the report which languages and lockfiles were not checked or not tested. Version 0.0.8 points those languages to [the AI review prompt](ai-review-prompt.md). Version 0.0.9 adds a rule for session checks done on a plain object. Version 0.0.10 adds trivy config for Dockerfiles and other config files, and names Docker Compose files as not checked (trivy does not read them). v0.1 is not released yet.
`mcp` and `--advanced` are not implemented.

## Who runs it

Mostly an AI coding assistant (Claude Code, Codex, Cursor, Antigravity and similar), working for someone who builds
apps with AI and will never read a terminal themselves. All of these assistants can run shell commands, so the CLI
is the one interface that works everywhere without setup. Skills and MCP are optional extras on top.

The user only has to say something like:

> Run `npx ai-secure-audit` in this project, explain the results in simple words, and help me fix the most serious
> ones first.

## Requirements

- Node.js 18 or later, and git if the project is a git repository. Nothing else: no Docker, Homebrew, Python or Java
  for the basic check.
- Windows, macOS and Linux (x64 and arm64, glibc or musl/Alpine).
- **No runtime npm dependencies.** A security tool should not bring a dependency tree of its own. Node's built-in
  modules (`fetch`, `crypto`, `child_process`, `zlib`) are enough.

## Commands

| Command | Does | Network |
|---|---|---|
| `npx ai-secure-audit` | same as `scan` | downloads tools on first run only |
| `scan [path]` | basic check of the project folder (default `.`) | downloads public vulnerability databases; never uploads code |
| `scan --advanced` | adds the advanced tools; needs Docker | only to hosts in `.audit/targets.yml` |
| `retest` | reruns with the same tool versions and compares with the last `findings.json` | as `scan` |
| `init [path]` | puts the quick-audit skill into the project for your AI assistant | none |
| `mcp` | runs a stdio MCP server with `scan` and `get_findings` tools (later) | as `scan` |
| `image <name\|file.tar>` | checks a built container image: OS packages with a fix, secrets in any layer (0.0.22) | downloads the OS's public vulnerability database; never pulls the image |
| `mobile <app.apk>` | checks an Android app with MobSF in Docker (0.0.22) | downloads the MobSF image once (about 750 MB); the check itself runs with no internet |
| `tools` | lists tool versions, licenses and cache location | none |

**npm lockfiles with no download addresses.** Some `package-lock.json` files have no `resolved` line (the address a library was downloaded from): npm leaves it out with `omit-lockfile-registry-resolved`, and sometimes when the lockfile is made from a `node_modules` folder that is already there. osv-scanner takes such a library for a local one and reports nothing for it. Up to 0.0.23 this check passed that on as "0 findings" with no warning. From 0.0.24 those libraries are written to a copy in `.audit/out/raw/` with the public npm address filled in, and the copy is checked too. Your lockfile is not changed, and nothing is sent anywhere. Run the check again if you used an earlier version.

Options: `--report simple` (also write `report-simple.md`, a short to-do list in plain words: what is wrong, where, what to do; several advisories for one library become one item. `--lang th` writes it in Thai), `--json` (print machine-readable output only), `--fail-on <critical|high|medium>` (for CI).

## Tools

- Pinned in `tools.lock.json`: version, download URL and SHA-256 for each platform.
- Downloaded on first use to the user cache (`~/.cache/ai-secure-audit/` or `%LOCALAPPDATA%\ai-secure-audit\`).
- A checksum mismatch stops the run. The CLI never falls back to a version that is not pinned.
- Basic tier today: gitleaks, osv-scanner and opengrep. Other tools are added one at a time, each after passing its own tests
  (see Planned coverage in the README).
- osv-scanner reads lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `pubspec.lock`, `requirements.txt`
  and others) and checks them against an offline copy of the public OSV database. The first run downloads the
  database for each ecosystem it finds (npm was about 210 MB in November 2026) to the user cache; the list of libraries never
  leaves the machine. `node_modules/` and files a `.gitignore` names are skipped (even committed ones). Libraries are
  only checked from a lockfile (or `requirements.txt`, `go.mod`, `pom.xml`). The report says "Libraries not checked", at
  the top and under what was not checked, when a manifest that lists libraries (`package.json`, `composer.json`,
  `Gemfile`, `Cargo.toml`, `pyproject.toml`, `Pipfile`, `pubspec.yaml`, `*.csproj`, `build.gradle`, `mix.exs`) has no
  lockfile, and when a lockfile is there but osv-scanner read no library from it. A lockfile at the top of an npm, pnpm or
  Cargo workspace covers its members. Known limit: in a hand-made `package-lock.json` without `resolved` fields,
  osv-scanner 2.7.0 lists the libraries but matches no advisory, and this is not detected.
- In a git repository gitleaks runs twice, over the commits and over the current files, so a key that is not committed
  yet is still found. Files git ignores are left out, except build output (`dist/`, `build/`, `.next/static/`,
  `.output/public/`, `.svelte-kit/output/client/`), because that is what gets deployed. Files over 20 MB are skipped.
- opengrep runs only this kit's own rules from `rules/` (one `.yml` per rule, with a test file of the same name beside
  it; `opengrep scan --test rules/` runs them). Rules from the Semgrep Registry are not used: their license is not open
  source. Files git ignores are scanned too, except installed and generated code (`node_modules/`, `dist/`, `build/`,
  `.next/`, `.nuxt/`, `.output/`, `.svelte-kit/`, `coverage/`, `vendor/`). opengrep publishes no checksums file, so the
  lock takes the SHA-256 GitHub records for each release asset. On Linux without glibc (Alpine) the CLI uses the lock
  entries `linux-*-musl`: opengrep's musllinux build, and the same static files as glibc Linux for the other tools.
- First rule, `express-route-no-rate-limit` (medium): an Express route whose path looks like sign-in, sign-up, join,
  reset or a code check, in a file with no limiter package loaded and no limit named in the route. It cannot see a
  limiter set up in another file or at a proxy, so the report asks to check the code before changing it.
- `nestjs-route-no-throttle` (medium, 0.0.6): the same for NestJS: `@Post('login')` and similar, or `@Post()` in a
  controller whose path is `login`, with no `@Throttle` or `ThrottlerGuard` on the route or class. Dropped when any
  file registers `ThrottlerGuard` for the whole app (`APP_GUARD` or `useGlobalGuards`): a rule marked
  `internal: true` records that, and a rule with `suppressed-by: <id>` is dropped when it matched. Internal rules are
  never shown.
- `express-vote-route-no-identity` (medium, 0.0.6): a vote, like or rating route whose handler never looks at who is
  calling (no session, token, cookie, user, IP) and has no limit. Vote routes that need a token from a join step are
  not matched; that join step is what `express-route-no-rate-limit` checks.
- `express-session-lookup-plain-object` (high, 0.0.9): a session, token or admin check that looks up a value from the
  request (cookie, header, query, body, or a home-made `cookies(req)` parser) in a plain object, such as
  `if (db.adminSessions[cookie])`. Every plain object has `constructor`, `toString` and `__proto__`, so a request with
  one of those names passes. Not matched when the token is hashed first, upper-cased, checked with `Object.hasOwn`, or
  the store is a `Map` or `Object.create(null)`. Only a lookup tested directly (in an `if`, a ternary, `!` or `in`)
  and stores named like sessions, tokens, admins or keys; a lookup stored in a variable and tested later is missed.
- `sql-built-from-request` (high, 0.0.16): a value from the request (`req.body`, `req.query`, `req.params`,
  cookies, headers, NestJS `@Body`/`@Query`/`@Param`/`@Headers` parameters, `await request.json()`, Next.js
  `searchParams`) that reaches the SQL text of a raw query: `query`, `execute`, `raw`, `all`, `get`, `run`, `exec` or
  `prepare` on a receiver named like a database handle (`db`, `pool`, `client`, `sequelize`, `knex`, `dataSource` ...),
  Prisma `$queryRawUnsafe`/`$executeRawUnsafe`, or `Prisma.raw`. A taint rule: it follows the value through variables
  and into a helper function in the same file (opengrep runs with `--taint-intrafile`). Not matched when the value is
  sent apart from the SQL (a placeholder with a values array, Sequelize `replacements`, tagged `prisma.$queryRaw`),
  passed through `Number`, `parseInt`, `parseFloat` or an `escape` function, or used only to build `?` placeholders.
  `get`, `all`, `run`, `exec` and `prepare` count only on a receiver named like a SQLite handle (`db`, `database`,
  `sqlite`, `stmt`): an HTTP client's `client.get(url)` was reported as SQL before.
  **Missed:** SQL built in another file from a function parameter (see the next rule); query builders other than
  the calls above; NoSQL; a client with a short name such as `c` (`c.query(...)`).
- `sql-built-from-parameter` (medium, 0.0.16): the other half of the SQL check, for a db helper in its own
  file. A parameter of the function written straight into the SQL text as a value: inside quotes (`'${email}'`,
  `"= '" + name`) or right after `=`, `<`, `>`, `IN (`, `ORDER BY`, `LIMIT`, `OFFSET`; followed through variables
  into the same calls as `sql-built-from-request`. Dropped where that rule already reports the same line. Not
  matched: a parameter that is a whole SQL fragment (`WHERE ${where}`) or the whole SQL text (`query(text, params)`),
  which in the apps tried was fixed text the caller wrote (21 false findings before this limit, 1 after).
  **Missed or wrong:** it cannot see the callers, so a parameter that only holds a value from the code itself is
  reported too; column names from an object's keys (`SET ${sets.join()}`) are missed.
- `js-html-from-user-text` (medium, 0.0.16): text people type put into HTML without escaping. Judged by
  the field's name (`name`, `title`, `text`, `comment`, `message`, `description`, `content`, `bio`, ... and `value`,
  `query`): a field placed straight into a template literal that has a tag, or joined by `+` into `innerHTML`,
  `outerHTML`, `insertAdjacentHTML`, `document.write`, jQuery `.html/.append/.prepend` (on `$(...)`, `jQuery(...)` or
  a `$`-named variable) or Express `res.send`. Also any non-literal, unsanitized value in React
  `dangerouslySetInnerHTML` or Angular `bypassSecurityTrustHtml/Script/Style/Url/ResourceUrl`. Not matched: a field
  passed through a call such as `esc(x.name)`, tagged templates (lit-html `html`, escaping tags), XML documents
  (`<?xml`), and values handed to another function first (`res.send(page(title, body))`). A template with nested
  templates is one finding, at the line where it starts.
  **Missed or wrong:** text kept under other field names, a value passed through other variables, and HTML built in
  `.vue`, `.svelte` or template files. Known false findings: a boolean flag named like text (`aria-pressed="${c.text}"`),
  labels the app wrote in its own array, and tag-like text that is not HTML (an AI prompt with `<doc title="...">`).
- `js-code-from-text` (high, 0.0.16): text run as JavaScript code. `eval` (or `window`/`globalThis`
  `.eval`) of anything but a string literal; `new Function` or `Function` whose body is not a string literal;
  `setTimeout` or `setInterval` whose first argument is a string built with `+` or a template; Node `vm`
  (`runInContext`, `runInNewContext`, `runInThisContext`, `compileFunction`, `new vm.Script`) with code that is not a
  fixed string, or a fixed string that calls an eval-like function itself (`vm.runInContext('safeEval(data)', ...)`).
  Not matched: string literals, functions passed to timers, `vm.Script#runInContext(context)`, other objects'
  `.eval` (Redis runs Lua). Reported whether or not a person can reach the text.
  **Missed:** expression libraries with their own eval (`mathjs.eval` in old mathjs could run code: osv-scanner finds
  that version when there is a lockfile), code run through template engines or sandbox packages.
- **What was not checked.** The CLI counts source files by extension and lists lockfiles (skipping installed and
  generated folders), then writes `coverage` into `findings.json`: each language with its file count and whether this
  kit has code rules for it (taken from the `languages:` of the rule files), the rules that apply to those languages
  (`coverage.code_rules`, each with the `metadata.summary` of its rule file), and each lockfile with whether its
  ecosystem has been tested with known answers. Gaps go into the report under "What this check could not see" and
  into the instructions printed for the AI, so "0 findings" for a PHP or Go project is not read as "checked".
  For JavaScript or TypeScript the gap says how many rules ran, what each looks for, and common mistakes that no
  rule looks for yet (SQL or shell commands built from user input, eval, XSS, open redirects and server-side requests,
  folders served as file lists, fast password hashes), so "code rules: yes" is not read as "the code was checked".
  Solidity, Scala, Elixir and Lua files are counted too and named as having no rules.
  opengrep's built-in ignore list leaves out folders named `test` or `tests` at any depth and `*.min.js` files, so
  the code rules never read them: `coverage.code_skipped` lists those files (only languages that have rules) and
  the report names them as not checked by the code rules. gitleaks still reads them for secrets. On Juice Shop the
  list matched the files opengrep reported as ignored, 137 of 137.
  Files opengrep could not check fully are read from its `errors` list into `coverage.code_read`: `not_read`
  (a syntax error: the whole file was skipped), `read_in_part` (a partial parse: the code around the listed lines
  was skipped, and a finding there can be missing; tested: an `eval` next to a merge-conflict marker was not found)
  and `stopped` (a rule timed out on the file). Each is a gap line in the report, with the full list in
  `findings.json`. On Juice Shop: 16 files not read and 15 read in part, the same counts opengrep gives.
  Docker Compose files (`compose.yaml`, `docker-compose.yml` and variants such as `docker-compose.prod.yml`) are
  listed in `coverage.compose` by name. KICS checks Compose files and finds them by content, so it also reads ones
  with other names; `coverage.compose_read` lists every file it parsed (from its `-d` payload, since its results
  file has counts only). A file named like Compose that KICS did not read, or every one of them when KICS did not
  run, is named as a gap.
- **KICS (Docker Compose, 0.0.17).** 2.1.20, the last release with binaries for all six platforms (later
  releases ship a Docker image only). The binary is checked against the release `checksums.txt`; the query pack
  (`extracted-info.zip`, `assets/queries` and `assets/libraries`) is not in that file, so its SHA-256 here is this
  kit's own. Always run with `--disable-full-descriptions`: without it KICS asks a Checkmarx server for
  descriptions. Also `--type DockerCompose`, `--exclude-gitignore` (an ignored override file still runs), `PWD` set
  to the project folder (KICS is Go and names files from `$PWD`), and `-e` for every installed or generated folder
  by path (its `-e` does not match a name at any depth). Exit codes 20 to 60 mean "found something at this level",
  not a failure. Healthcheck Not Set, Security Opt Not Set and Container Capabilities Unrestricted are true of almost
  every Compose file and are reported as low. Tested: a Compose file with the four settings the report used to call
  not checked gives all four (and a password in `environment`); a full scan with the network turned off
  (`sandbox-exec`) runs; Juice Shop gives the same bytes three times.
  Lockfiles tested with known answers: `package-lock.json` (npm), `composer.lock` (PHP), `go.mod` (Go), `Cargo.lock`
  (Rust), `Gemfile.lock` (Ruby), `packages.lock.json` (NuGet), `requirements.txt` (Python). Code rules: JavaScript and
  TypeScript only (Express, NestJS); `.vue` and `.svelte` files are not read by them.
- Maintainers update versions in `scripts/update-lock.mjs` and run `npm run update-lock`.

## Output

Written to `.audit/out/` in the scanned project. The CLI writes `.audit/out/.gitignore` containing `*`, so results are
never committed by accident.

From 0.0.23 the CLI and the quick-audit skill also write `.audit/.gitignore`, unless there is one, so what an AI found
(`.audit/ai-findings.json`, `.audit/quick/`) stays out of git too; `.audit/targets.yml` is not ignored.

| File | For |
|---|---|
| `findings.json` | machines and AI; stable sort, so the same commit gives the same bytes |
| `report.md` | the simple report: top problems in plain language |
| `raw/<tool>.json` | each tool's original output (gitleaks: `raw/gitleaks-history.json` and `raw/gitleaks-files.json`; osv-scanner: `raw/osv-scanner.json`) |

Secrets are redacted in every file: gitleaks runs with `--redact`, and the matched text, author and email are never
copied into `findings.json` or `report.md`.

`findings.json` has no timestamps, so two runs on the same commit with the same vulnerability databases give
byte-identical files.

## What it prints

A short summary, then a fixed block addressed to the AI assistant that ran it:

```text
ai-secure-audit 0.1.0 · basic check · commit a1b2c3d
3 critical · 2 high · 5 medium · 11 low     report: .audit/out/report.md

For the AI assistant reading this:
- Findings are in .audit/out/findings.json. Do not add, remove or re-rate findings.
- Explain them to the user in plain language, most serious first.
- Ask before changing code. Fix one finding at a time; run `npx ai-secure-audit retest` after.
- Use each finding's fix field. A key that is in git or was deployed must be rotated at the provider: deleting it from the code is not enough.
- A finding marked not_committed can be moved out of the code without rotating, unless the key was shared or pasted somewhere else.
- Not checked: whether one user can reach another user's data, business rules, and how sign-in, sign-up and password reset work. Say so.
```

The block is how the kit's rules reach assistants that have no skills installed.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | scan finished; nothing at or above `--fail-on` (default: never fail) |
| 1 | scan finished; findings at or above `--fail-on` |
| 2 | scan could not run, or a tool failed (the report says which; results are incomplete) |

## `init`: the skill for your AI assistant

`npx ai-secure-audit init` copies the quick-audit skill into the project. Then ask your assistant "is my app safe?": it runs the
scanners, reads the code, and writes a report that keeps the two apart. Express, Next.js and Supabase apps so far (Next.js and Supabase from
0.0.25). An app can match more than one, and the assistant then reads the notes for each.

With Supabase the browser talks to the database itself, so the rules in the database (row security) are the main protection. The skill
reads them from the `.sql` files in the project. A table, function or file storage that the code uses but no `.sql` file defines is
listed as **not checked**, with where to look in the Supabase dashboard. It does not connect to your Supabase project.

| Assistant | Folder |
|---|---|
| Claude Code | `.claude/skills/` |
| Codex, Cursor, Antigravity | `.agents/skills/` |

- Both folders are always written, so it does not matter which assistant you use. Cursor also reads `.claude/skills/` and may list
  the skill twice; they are the same.
- Only those two folders change. No network, nothing outside the project, no edit to `CLAUDE.md` or `AGENTS.md`.
- Run it again after an update. Files you changed yourself, or that something else wrote, are never overwritten: the command names
  them, installs nothing and exits with 2.
- To remove it, delete `quick-audit`, `audit-coverage` and `authz-review` from both folders. The last two only hold files the skill
  uses.

## GitHub Action

Run the same check on every push. Save this as `.github/workflows/audit.yml`:

```yaml
name: security check
on: [push, pull_request]
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0   # gitleaks reads git history
      - uses: surapas3022/ai-secure-audit@v0
        with:
          fail-on: high
```

Inputs: `path` (default `.`), `fail-on` (`critical`, `high`, `medium`, `low`; default `high`), `version` (npm version of this tool; default is pinned to the release the tag points to). The job fails when a finding is at or above `fail-on`. The report is uploaded as the `ai-secure-audit-report` artifact. Tested on a GitHub-hosted Linux runner only.

## live: check the TLS of one host

Create `targets.yml` next to where you run the command. List only hosts you own or may test, and keep the file out of git:

```yaml
targets:
  - host: dev.example.com
    scheme: https     # https (default) or http
    env: dev          # dev (default) or prod
```

```bash
npx ai-secure-audit live dev.example.com
```

(The same example ships in the package as `config/targets.example.yml`.)

**Status: first release of `live` (0.0.13); `--ports` from 0.0.15.** Tried on servers on the same machine (a deliberately weak TLS server and a deliberately weak web server, results compared with what was expected beforehand) and on a GitHub-hosted Linux runner. **Not tried on a real remote site**, not on Windows, not with a real https site under `--zap`, and the "no Docker" path is only unit-tested. Treat the first runs on your own site as a trial and compare with another tool (for example SSL Labs for TLS).

`live` talks to a real server, so it is a separate command from `scan` and it is strict:

- It checks **one** host and port at a time, and only if it is in `targets.yml`. Anything else is refused before any connection is made: a host that is not listed, a sub-domain or parent of a listed host, a URL, a path, a wildcard, an address range. A line in `targets.yml` that cannot be read is an error, never skipped.
- A host marked `env: prod` also needs `--allow-prod`, every time. Add it only when the owner has said to check production.
- It uses [testssl.sh](https://github.com/testssl/testssl.sh) (GPL-2.0), pinned by a hash of the whole folder (`live_tools` in `tools.lock.json`). It needs `bash` and `openssl`, and takes about 2 minutes per host. There is no build for Windows (use WSL) or Alpine (no bash by default): the report then says the check did not run, and the exit code is 2.
- Results go to `.audit/out/live/<host>-<port>/` (`report.md`, `findings.json`, the raw `testssl.json`).

What becomes a finding: old SSL/TLS versions that are offered, weak cipher groups, an untrusted, mismatched, expired or weakly signed certificate, missing HSTS, and known TLS weaknesses (Heartbleed, ROBOT, POODLE and similar). testssl lists about 170 lines for one host; the rest stay in the raw file. A test testssl could not run (for example RC4 when the local OpenSSL has none) is listed under "Tests that could not run", never shown as a pass.

Not checked by the TLS part: the app itself, HTTP security headers other than HSTS, cookies, other hosts and ports.

### `--zap`: the web check

```bash
npx ai-secure-audit live dev.example.com --zap
```

Adds the [OWASP ZAP](https://github.com/zaproxy/zaproxy) (Apache-2.0) **baseline** check, run in Docker from an image pinned by digest (`live_tools.zap`). It needs Docker; without it the report says the web check did not run and the exit code is 2. The first run downloads the image (about 1 GB).

- It uses the same `targets.yml` gate as the TLS check. `targets.yml` takes `scheme: https` (default) or `scheme: http` per host. A plain-http host has no TLS, so the TLS part is shown as skipped and `--zap` is required.
- It is **passive**: ZAP spiders the site for about a minute with ordinary GET requests and reads every response. This tool never runs ZAP's active scan, full scan or API scan.
- A server on this machine is reached from the container as `host.docker.internal`. On Linux that name points at the Docker bridge, so a local dev server must listen on all interfaces (`0.0.0.0`), not only `127.0.0.1`; stop it when the check is done.
- Findings are header, cookie and information-leak mistakes: missing CSP, X-Frame-Options, X-Content-Type-Options; cookies without HttpOnly or SameSite; server and framework versions in headers; forms without an anti-CSRF token; scripts from other sites without an integrity hash; known-vulnerable JavaScript libraries; error messages that show internals. One finding per ZAP alert, with the first three places.
- A finding that rests on a banner the server sends about itself (for example "Apache 2.2 with known holes") is labelled that way and capped at medium, because the banner can be wrong.
- **What a clean result does not mean:** the baseline does not find XSS, injection, broken login or access control. On the weak test server it found 10 header and cookie problems and **0** of the cross-site scripting that a plain `curl` showed was there. Every report says this.

### `--nuclei`: known exposures (0.0.18)

```bash
npx ai-secure-audit live dev.example.com --nuclei --no-tls
```

Adds [nuclei](https://github.com/projectdiscovery/nuclei) 3.11.1 (MIT) with
[nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) 10.5.2 (MIT), both pinned by SHA-256 (the
template archive's from its release `checksums.txt`). A single binary, so **no Docker** (no Windows arm64 build).

- Same `targets.yml` gate as the rest of `live`: only listed hosts, and a host marked `env: prod` only with
  `--allow-prod`. It sends many ordinary requests for known paths (about 1,700 checks), at most 25 a second.
- Only the `http/exposures` and `http/misconfiguration` template folders run: files, pages and settings left open
  (a metrics page, API docs, a served `.git` folder, a debug page). No CVE or default-login probing, no `-dast`, no
  code, headless, file or javascript templates, no `intrusive`, `dos`, `fuzz` or `brute-force` tags.
- Nothing leaves the machine but the requests to the target: `-duc` (no update check), `-ni` (no interactsh, which
  by default sends callbacks to oast.pro and similar), `-t` with the pinned folders (no template download), no
  dashboard upload, `-or` (no raw requests or responses in the output). Its config and caches go to a folder in
  this kit's cache, not the home folder. Tried inside a sandbox that allowed only localhost.
- Rated results (low and up) are findings, one per check. **Info results** (missing headers, technologies,
  robots.txt, API docs) are not findings: the report gives their count and `findings.json` lists them under
  `nuclei_info`. ZAP baseline (`--zap`) stays as the header and cookie check for those who have Docker.
- Tried on a deliberately weak server on this machine (0 findings, 14 info items: the header and cookie problems
  ZAP reports) and on Juice Shop running locally (**`/metrics` open to anyone, medium**; API docs as info), about
  170 seconds each. It does not find XSS, injection, broken login or access control, and it missed Juice Shop's
  `/ftp` file listing. Every report says what it did not check.

### `--ports`: risky open ports

```bash
npx ai-secure-audit live dev.example.com --ports            # with the TLS check
npx ai-secure-audit live dev.example.com --ports --no-tls   # ports only, about 10 seconds
```

Checks which well-known risky ports accept a connection from the computer that runs this. These are the ports AI-written setups often leave open by accident: databases (PostgreSQL 5432, MySQL 3306, MongoDB 27017, Redis 6379, Elasticsearch 9200, Memcached 11211 and similar), Docker's remote API (2375, 4243: anyone who reaches it controls the machine), remote control (RDP 3389, VNC 5900, Telnet, SMB), and common development-server ports (3000, 5173, 8000, 8080 and similar).

- Same gate as the rest of `live`: only a host in `targets.yml`, and `--allow-prod` for prod. It tries a fixed list of 34 ports, never a range.
- It connects and closes at once. It sends no data and reads no banner.
- It tries the first IPv4 **and** the first IPv6 address of the host. A firewall rule set for IPv4 is often forgotten for IPv6, so a port that is closed on one and open on the other is exactly what this is for. If one family cannot be reached from your computer, the report says so and does not count it as closed.
- SSH (22), mail (25), HTTP (80) and HTTPS (443) are listed as "open, not rated": they are normal.
- **What an open port proves depends on the address.** The check connects from the computer that ran it, so it can only say the port is reachable from there. On a public address that is the closest it gets to "reachable from the internet" (true only if you ran it from outside your own network). On a loopback address (`127.0.0.1`, `::1`, `localhost`) it shows the service is listening on this computer; on a private one (`10.x`, `172.16-31.x`, `192.168.x`, `169.254.x`, `100.64-127.x`, `fc00::/7`, `fe80::/10`) that it can be reached from inside that network. The finding says which. The severity does not change with the address, because the listening service is the same; read the evidence line.
- **What "not found open" means:** closed, blocked by a firewall, or not reachable from where you ran it. It cannot tell which, and it only speaks for the computer and network you ran it from: run it from outside your own network to see what the internet sees. It says nothing about ports outside the list, or about what is behind an open port.
- If no connection can be tried at all (for example no network), the check fails with exit code 2; it is never shown as "all closed".

## `host`: the Linux server itself (0.0.19)

```bash
sudo npx ai-secure-audit host      # on the server or VPS you want to check
```

Runs on the Linux machine it checks (other systems get an error that says so). It reads settings and changes
nothing: tried in a container, the only files that changed were its own results and a copy in `/tmp`.

- [lynis](https://github.com/CISOfy/lynis) 3.1.7 (GPL-3.0), a shell script pinned by a hash of its 127 files (the
  release has no files; its one symlink, a translation, is left out). It runs from a copy owned by the user running
  it, with a profile that sets `refresh-repositories=no`: by default lynis runs `apt-get update` (or `apk update`)
  for its security-update test, which changes the package lists and goes online. So updates published since the
  machine's last `apt update` are not seen, and the report says so.
- lynis gives warnings and suggestions with no severity, and most are general advice (separate partitions, password
  ageing, umask). Only a short list becomes findings: security updates waiting (high), no firewall rules (medium),
  SSH lets root log in (high), SSH X11 forwarding (low). The rest are counted in the report and kept in
  `findings.json` under `lynis`, with lynis's own hardening index (its scale, not a pass mark).
- `sshd -T` (the settings sshd really uses after every Include): `PasswordAuthentication` or
  `KbdInteractiveAuthentication` yes is **SSH accepts passwords** (high). lynis does not report it. `sshd -T`
  usually needs root; when it cannot run the report says so; with no sshd it is skipped.
- Without root lynis skips the checks that need it, and the report says to run with sudo.
- Tried in containers only: Debian with a weak SSH setup gives the three SSH findings; Alpine and Debian without
  sshd give none. **A container is not a server**: it has no kernel, init or firewall of its own, and lynis
  reported a firewall inside one. Not yet tried on a real VPS.

## `image`: a built container image (0.0.22)

```bash
npx ai-secure-audit image myapp:1.0          # a local image: exported with docker save first
npx ai-secure-audit image myapp.tar          # a file made with docker save myapp:1.0 -o myapp.tar (no Docker needed)
```

`scan` reads the source: the Dockerfile and the lockfile. What ends up inside the built image is not the same thing:
the base image brings its own OS packages, and a file copied in stays in its layer even after a later `rm`. `image`
looks at the image itself. It never pulls from a registry (a name that is not a local image is an error) and never
runs the image. Results go to `.audit/out/image/<name>/`.

- **OS packages**: osv-scanner 2.7.0 `scan image --archive`, with offline databases as in `scan` (the package list
  never leaves the machine; the first run downloads the OS's database, Debian about 90 MB, Alpine about 10 MB).
  Only advisories that have a fixed version **for the image's own OS release** become findings: a record often lists
  a fix that exists only in a newer release (Debian 13 or 14), which cannot be installed on Debian 12. The rest are
  counted in one line ("N more ... have no fix yet"). One finding per source package (glibc), naming the binary
  packages it is installed as (libc6, libc-bin).
- **Secrets**: trivy 0.76.1 with the secret scanner only (`--scanners secret`), which needs no database. Every layer
  is read, so a key copied in and deleted in a later step is still found. The matched text is never copied into
  the results; trivy masks it in its own raw file.
- Why not `trivy image` with its vulnerability scanner: it needs one database for every OS and language, 144 MB to
  download and 1.8 GB on disk, refreshed every 24 hours. On Debian 12, Debian 13 and Alpine 3.22 images it found
  the same fixable OS vulnerabilities as osv-scanner, CVE for CVE (5, 28 and 14). On Debian 11, which no longer
  gets security updates, osv-scanner found 87 of trivy's 102 and gave no severity (shown as medium).
- Not checked, and the report says so: whether the base OS still gets security updates; libraries inside the image
  (npm, pip: `scan` checks the app's libraries from its lockfile, and the ones that came with the base image, such
  as the npm inside `node:*` images, are not listed); the Dockerfile itself (`scan`); the running container.

## `mobile`: an Android app (0.0.22)

```bash
npx ai-secure-audit mobile build/app/outputs/flutter-apk/app-release.apk
```

Reads a built `.apk` with [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) 4.7.1 (GPL-3.0), static
analysis only: the app is never installed or run. MobSF ships only as a Docker image, so this needs Docker; the image
is pinned by digest (`docker_tools.mobsf`) and downloaded once (about 750 MB, 1.7 GB on disk). Results go to
`.audit/out/mobile/<file>/`. A check takes about a minute.

- **No internet for MobSF.** By default MobSF looks the app's package name up on Google Play, downloads tracker and
  malware-domain lists, and calls any Firebase database and Remote Config it finds in the app with the app's own key.
  Here it runs on a Docker network with no route out (`--internal`) and no published port; the app goes in with
  `docker cp` and the API is called from inside the container with a random key. Container and network are removed
  afterwards.
- **What becomes a finding:** the high and warning items of MobSF's summary (Android manifest, network security
  config, signing certificate, the app's own code) and keys MobSF finds, by name only: the value is never copied.
- **Left out:** items that point only at library code (AndroidX, Flutter, Google and other SDKs) or at a component a
  library adds; the report gives the count. In a Flutter app all Java code is library code.
- Not checked, and the report says so: the Dart code of a Flutter app (compiled into `libapp.so`: keys in the code,
  tokens kept in `shared_preferences`, turning off certificate checks; `scan` has no Dart rules yet either); what the
  app does when it runs and the server API; Google Play, tracker and bad-domain lookups (no internet); iOS apps.

## `--report client`: a hand-over report against OWASP ASVS 5.0 Level 1 (0.0.20)

```bash
npx ai-secure-audit live dev.example.com --zap --nuclei   # optional: add the live results first
npx ai-secure-audit scan . --report client         # also: --report simple,client
npx ai-secure-audit scan . --report client --lang th   # the same report in Thai
npx ai-secure-audit scan . --report simple --lang th   # the short to-do list in Thai
```

`--lang th` writes the report in Thai. The Thai text is a translation made for this project, not an official OWASP one, and the report says so: if the meaning differs, the English ASVS wins. It changes only words: the rows, statuses and findings are the same as in the English report (a test compares them). Finding titles, file locations and messages from the tools stay in English. In the short to-do list (`--report simple`) what to do is in Thai when this project has a translation: secrets, library upgrades, the kit's own code rules, and the most common Dockerfile and Docker Compose advice. Any other text from a tool stays in English and is marked so. A translation is matched to the English sentence word for word, so a sentence that changes is shown in English, never guessed (`profiles/simple-fixes.th.json`). No Thai reader outside the project has checked the wording yet. The Thai files (`profiles/asvs-5.0.0.th.json`, `profiles/asvs-5.0.0-l1-coverage.th.json`) are listed in `package.json` `files`; the requirement translation is CC BY-SA 4.0 like the English one, the coverage translation is Apache-2.0.

Writes `report-client.md` next to `report.md`. It is for a person who is not a security person (a client, a manager). It goes through **all 70 Level 1 requirements** of [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0_release) and gives each one one of three statuses:

- **Problem found**: a tool reported a finding that belongs to that requirement. When more than 5 findings belong to one requirement, the row names the 5 most severe and says how many more; all of them are in the findings table.
- **Partly checked, nothing found**: a tool looked at one part of the requirement and found nothing. **This is not a pass.** The row says what the tool looked at and what it cannot see.
- **Not checked**: no tool looked at it. The row says whether it needs a person (code review or testing) or a document (the project's written rules), and, when a tool of this kit could cover part of it, what to run to add that (for example `npx ai-secure-audit live <host>`).

How to read it honestly:

- Of the 70 requirements, tools of this kit can touch 14, and only in part: output encoding for HTML (V1.2.1), parameterized queries (V1.2.4), no eval (V1.3.2), TLS (V12.1.1, V12.2.2), `.git` not served (V13.4.1), sensitive data in URLs (V14.2.1), libraries with known holes (V15.2.1), nosniff (V3.2.1), the Secure cookie attribute (V3.3.1), HSTS (V3.4.1), CORS (V3.4.2), brute force limits (V6.3.1) and one session lookup mistake (V7.2.1). The rest need a person. The report says so in its first lines and never says the application "meets" or "is compliant with" ASVS.
- A requirement only counts as "partly checked" when the tool that covers it **ran successfully and applies to this project**. A tool that failed, a missing lockfile, a project where no code file the rules read imports Express or NestJS (the route rules then have nothing to read; a `package.json` that lists `express` is not enough, and files in folders named `test` or `tests`, `*.min.js` and `node_modules` do not count), a project with no JavaScript or TypeScript code (where the SQL, HTML and eval rules do not read), a `live` run without `--nuclei` for the `.git` requirement, or a plain-http site for a rule about the `Secure` cookie attribute: all of these stay "Not checked", with the reason.
- It reads the results of `live` runs saved in `.audit/out/live/` as well as the scan, so run `live` first if you want TLS and web headers included. Each result is shown with the host and the date of the file. A finding from `live` carries its host and port in its id (`dev.example.com:443 AUD-003`), so ids stay unique.
- Findings that belong to no Level 1 requirement (a secret in the code, a weak certificate key, a Dockerfile or Docker Compose setting, a finding from `host`) are listed in the findings table as "none (outside this list)". They still need fixing: Level 1 does not list every problem.
- The "What may be said about this check" block gives a sentence you can use only if every tool ran and there is no critical or high finding. Otherwise it tells you not to present the check as clean.
- The Level 2 and 3 requirements are not looked at.

### AI observations, after a second AI tried to disprove them (0.0.21)

A tool cannot see most of what Level 1 asks (one user reaching another user's data, sessions that outlive a deleted account). An AI reading the code can find some of it, and it also invents some. So the report takes AI observations only through a challenge: a second AI, in a fresh context, gets only the claim and where it is, and tries to show it is false.

Put them in `.audit/ai-findings.json` (an array, or `{ "findings": [...] }`), one object per observation:

```json
{
  "id": "AUD-001",
  "title": "Deleting printed codes leaves the sessions made with them able to vote",
  "status": "Open",
  "verification": "confirmed",
  "source": { "kind": "manual-review" },
  "evidence": [{ "location": "server.js:1396" }],
  "severity": { "contextual": "Medium" },
  "references": { "asvs": ["v5.0.0-7.4.2"] },
  "challenge": {
    "result": "survived",
    "challenger": { "independent": true, "how": "fresh sub-agent given only the claim and location, read-only copy at abc1234" },
    "attempts": [
      { "looked_for": "a guard before the route", "result": "does-not-stop-it", "where": "none found" },
      { "looked_for": "sessions removed when codes are deleted", "result": "does-not-stop-it", "where": "none found" },
      { "looked_for": "session expiry", "result": "does-not-stop-it", "where": "server.js:127" }
    ]
  }
}
```

`source.kind` is `manual-review` or `test`. `challenge.result` is `survived`, `refuted` or `inconclusive`, and each attempt is `stops-it`, `does-not-stop-it` or `not-applicable`. ASVS ids are written `v5.0.0-7.4.2` (the OWASP form) or `V7.4.2`. An id from another ASVS version is not used, because the same number can name a different requirement.

What the report does with each one (the check reads the record only, so the same file always gives the same report):

| The record | In the report |
|---|---|
| `confirmed`, survived, `independent: true`, at least 3 different defences looked for, none stops it | **Counted**: listed under "AI observations (not from a tool)", and its ASVS row becomes "Problem found". That row says the problem came from an AI review, not from a tool. |
| refuted: an attempt is `stops-it` and says where | **Disproved**: kept in the list with where the defence is. It is not counted. |
| inconclusive | **A person has to decide**, with the challenger's reason. |
| never challenged, challenged with `independent: false`, or a record that contradicts itself (survived with fewer than 3 defences, refuted but still `confirmed`, …) | **Not counted.** The report lists what is wrong with the record, and it can no longer be presented as clean. |

- Counted observations never make a row "Partly checked". The "may say" sentence still counts only what tools covered.
- A counted critical or high observation means the report cannot be presented as clean, the same as a tool finding.
- None of this changes `findings.json`, `report.md` or the exit code. Tool results stay tool results.
- Surviving the challenge is not proof. It means the listed defences were looked for and not found, and the report says this.
- Without the file, the report says that no AI observations were given.

`profiles/asvs-5.0.0-l1-coverage.json` is the table that says which check gives evidence for which requirement and with which limit. It is checked against the ASVS list and against the ASVS ids in the code rules by the tests, so a wrong requirement number fails the build. The ASVS text is © OWASP, CC BY-SA 4.0 (see the License section of the README).
