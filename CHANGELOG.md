# Changelog

Newest first. The date is the day the version was made in this repository.

Versions that can be installed from npm: 0.0.1, 0.0.2, 0.0.3, 0.0.9, 0.0.11, 0.0.13, 0.0.14, 0.0.15, 0.0.16, 0.0.20 and 0.0.22. The
changes of a version that was not published are part of the next one that was.

## Used an older version? Check these

Older versions gave a wrong or incomplete answer in three cases. If one fits your project, run the check again with the newest version.

| Your last check used | What was wrong | What to do |
|---|---|---|
| 0.0.23 or earlier | Libraries in a `package-lock.json` without download addresses (`resolved` lines) were skipped, and the report said "0 findings" for them | Run it again. On one real project the count went from 1 to 247 |
| 0.0.13 or earlier | A project without a lockfile, or with one that git ignores, got "0 findings" for libraries with no warning | Run it again, and make a lockfile if the report asks for one |
| 0.0.13 or earlier | A key in a file moved with `git mv` was called "not committed yet", and the report said it did not need replacing | The key is already in git. Replace it at the provider |

## 0.0.26 (2026-12-23)

Includes everything in 0.0.23, 0.0.24 and 0.0.25, which were not published to npm.

- `--report simple` lists the same unsafe setting or code pattern once, with every place it was found, instead of once per place. The
  heading now says what the problem is. Leaked keys are still listed one by one, because each has to be replaced.
- A value that only looks like a key is "this week", not "today", when it is in a test file, and the report says it may be made up. Keys
  with a provider's own format, such as Stripe or AWS, stay "today" everywhere.
- A key in the build output of a phone or desktop app is no longer described as sent to website visitors, and its copies are one item.
- The full report says that keys between XML or HTML tags, such as in an Android `strings.xml`, can be missed.

## 0.0.25 (2026-12-21)

- The quick-audit skill covers Next.js and Supabase as well as Express.
- The skill puts the problem that does the most harm first.
- Supabase tables, functions and file storage whose rules are not in the project are listed as not checked.

## 0.0.24 (2026-12-21)

- **Fixed:** libraries in npm lockfiles without download addresses are now checked. See the table above.
- The same library problem at the same place is reported once, not twice.
- `--report simple --lang th` writes the to-do list in Thai.

## 0.0.23 (2026-12-21)

- New command `init` puts the quick-audit skill into a project, so your AI assistant can read the code as well (Express apps).
- What an AI finds in `.audit/` stays out of git.
- The report names more kinds of mistake that no rule looks for.

## 0.0.22 (2026-12-07)

- New command `image` checks a built container image: system packages that have a fix, and secrets in any layer, also ones deleted
  in a later step.
- New command `mobile` checks an Android app with MobSF in Docker, without internet. The Dart code of a Flutter app is not read.
- **Privacy:** trivy no longer asks Aqua Security for a new version or sends it anonymous usage data. Versions 0.0.10 to 0.0.21 did
  this on every check. No code and no findings were sent.

## 0.0.21 (2026-12-07)

- `--report client` can include problems an AI found, but counts one only after a second AI tried to disprove it and could not.
- A requirement with many findings names the five most severe and says how many more there are.
- The Express and NestJS rows count only when the code really uses them.

## 0.0.20 (2026-11-30)

- New report `--report client`: a hand-over report against the 70 Level 1 requirements of OWASP ASVS 5.0, in English or Thai. It says
  for each one whether a problem was found, part of it was checked, or it was not checked.

## 0.0.19 (2026-11-30)

- New command `host` checks the Linux server it runs on: updates waiting, firewall, SSH root login and password login. Tried in
  containers only.

## 0.0.18 (2026-11-30)

- `live --nuclei` looks for pages left open by mistake on a site you list: metrics, API docs, `.git`, debug pages. No Docker needed.

## 0.0.17 (2026-11-30)

- Docker Compose files are checked with KICS. Before this they were listed as not checked.

## 0.0.16 (2026-11-27)

- New code rules: SQL built from user input (two rules), user text put into a page without escaping, and text run as code.
- The report says which files and languages the code rules did not read.

## 0.0.15 (2026-11-24)

- `live --ports` checks 34 well-known risky ports, such as databases and remote desktop. It connects and closes; it sends nothing.

## 0.0.14 (2026-11-24)

- **Fixed:** a key in a file moved with `git mv` is no longer called "not committed yet". See the table above.
- **Fixed:** the report says "Libraries not checked" when no library could be read. See the table above.

## 0.0.13 (2026-11-23)

- New command `live` checks the encryption (TLS) of one site you list in `targets.yml`. `--zap` adds headers and cookies, in Docker.
- A GitHub Action runs the check on every push.

## 0.0.12 (2026-11-23)

- New report `--report simple`: a short to-do list in plain words.

## 0.0.11 (2026-11-18)

- Warns when a Docker build would copy the results of this check into the image.

## 0.0.10 (2026-11-18)

- Dockerfiles and cloud settings files are checked with trivy.

## 0.0.9 (2026-11-16)

- New code rule: a session or admin check that a built-in name such as `constructor` passes.

## 0.0.8 (2026-11-12)

- Adds a prompt for reviewing code in languages the rules do not read.

## 0.0.7 (2026-11-12)

- The report says which languages and lockfiles it could not check.

## 0.0.6 (2026-11-12)

- New code rules: NestJS sign-in with no limit on tries, and votes or likes that never check who is voting.
- Runs on Alpine Linux.

## 0.0.5 (2026-11-12)

- First code rule, run with opengrep: Express sign-in, sign-up and join routes with no limit on tries.

## 0.0.4 (2026-11-11)

- A key removed from a file that still exists is marked as "in git history only".

## 0.0.3 (2026-11-10)

- Libraries are checked for known holes with osv-scanner. Your list of libraries stays on your computer.

## 0.0.2 (2026-11-09)

- Finds keys that are not committed yet, and keys in the files a build makes.

## 0.0.1 (2026-11-08)

- First version on npm: finds passwords and keys in the code and in git history with gitleaks.
