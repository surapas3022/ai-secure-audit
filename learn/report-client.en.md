# Reading the hand-over report `--report client`

[ภาษาไทย](report-client.md) | **English**

[Back to the checking order](README.en.md)

## Words used here

- **Hand-over report**: a report written for someone who does not work in security, such as the client who paid for the app or a manager. The `--report client` option writes it to `report-client.md`.
- **OWASP**: a non-profit foundation that publishes free standards and tools for web application security.
- **ASVS**: the Application Security Verification Standard, OWASP's list of things a web application should do. The report uses [ASVS 5.0.0][asvs].
- **Level 1**: the first set of ASVS requirements, 70 of them. Levels 2 and 3 add more for apps that need stronger security. This report looks at Level 1 only.
- **Requirement**: one line of ASVS, with an id such as `V7.2.1`. The first number is the chapter; chapter 7 is about sessions.
- **Session**: how an app remembers that whoever sends a request has logged in. It is usually a value in a cookie or header that the app hands out at login.
- **Finding**: one problem a tool reported, with an id such as `AUD-001`.
- **Lockfile**: the file that records the exact version of every library, such as `package-lock.json` (more in [item 5](05-vulnerable-libraries.en.md)).
- **`live`**: the ai-secure-audit command that checks a running website over the network. It only checks hosts you listed in `targets.yml`.
- **Self-assessment**: the team that built the app checks it with tools. Nobody independent signs it off.
- **Certification**: an outside body checks the app and issues a document saying it passed. This report is **not** one.

## What the report is for

Clients often ask "is the app secure?" The honest answer is "tools can check some things; a person has to look at the rest". This report turns that answer into a list anyone can check. It goes through all 70 ASVS Level 1 requirements and gives each one of three statuses:

| Status | Meaning |
|---|---|
| **Problem found** | A tool reported a finding that belongs to this requirement. |
| **Partly checked, nothing found** | A tool looked at one part of the requirement and found nothing. **This is not a pass.** |
| **Not checked** | No tool looked at it. The row says whether it needs a person (code review or testing) or a document (the project's written rules). |

There is no "passed" status. A tool that finds nothing can only say it found nothing, not that nothing is there.

## Try it on the example first

You need Node.js. The example is the team-notes API from [item 4](04-missing-login-check.en.md), which has mistakes put in on purpose.

```bash
git clone https://github.com/surapas3022/ai-secure-audit.git
mkdir demo-client && cp ai-secure-audit/examples/missing-login-check/server.mjs demo-client/
cd demo-client
node ../ai-secure-audit/bin/ai-secure-audit.js scan . --report client
```

Add `--lang th` for a Thai report. Both languages have the same requirements and statuses on every line. Open `.audit/out/report-client.md`. On 7 December 2026 the summary read:

```text
## In short

- **1** requirement: a tool found a problem
- **3** requirements: a tool checked part of it and found nothing (this is not a pass)
- **66** requirements: not checked by any tool (4 of them are about written documents), so a person has to check them
- All findings: **0 critical · 1 high · 0 medium · 0 low**
- AI observations: none were given (no `.audit/ai-findings.json`), so nothing was reviewed beyond the tools
```

The number to remember is 66 of 70 with no tool check at all. That is not a weakness of the example. Any app looks about the same, because the tools in this kit can touch only 14 requirements, and only in part.

The last line is about AI observations: things an AI found while reading the code, such as one user opening another user's data, which tools cannot see. The report counts them only when there is a `.audit/ai-findings.json` and each one went through a challenge: a second AI, starting fresh without the first conversation, gets only the claim and where it is, and looks for something that already stops it (at least 3 different defences). It is counted only if none is found. An observation that was disproved, or never challenged, is not counted. The file format is in [docs/cli.md](../docs/cli.md). The example has no such file, so the report says so.

## The parts of the report, top to bottom

A client who reads only the first three parts gets the whole picture.

| Part | What it says |
|---|---|
| Header | Which ai-secure-audit version ran, on which date and commit, and that this is a self-assessment, not a certification |
| In short | How many requirements have each status, and the findings by severity |
| What may be said about this check | A sentence you may give the client, or a warning not to call the result clean (see "What to tell the client") |
| What was checked, and with what | Each tool, its version, what it checked and its result. A tool that did not run shows here. |
| Findings | Every finding with its severity, place in the code and ASVS requirement |
| Every Level 1 requirement | A 70-row table: id, what the requirement asks, status, and what a tool looked at with its limit |
| What this check could not see | What no tool here can see, such as whether one user can reach another user's data |
| Source and license | The ASVS text belongs to OWASP under CC BY-SA 4.0, and the report must carry that notice |

## Reading the rows of the 70-requirement table

Four rows from the example, each showing a different way to read a row.

**A row with a problem**

```text
| V7.2.1 | The application performs all session token verification using a trusted, backend service. | **Problem found** (AUD-001) | Whether an Express session lookup can be passed by a built-in name such as `constructor`. Limit: One specific mistake in Express-style code. It is not a check of the whole session design. |
```

`AUD-001` is the finding id; its details are in the "Findings" part. In the example it points at `server.mjs:65`. The last cell says the tool looks for one mistake only, so fixing it does not mean the whole session design is right. The fix is in [item 4](04-missing-login-check.en.md).

**A row that was partly checked**

```text
| V1.2.4 | Data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, (...) | Partly checked, nothing found | Whether a value from the request, or a database helper's parameter, is written into the text of a raw SQL query (...). Limit: JavaScript and TypeScript only, raw SQL only. NoSQL and other query languages are not checked, (...) |
```

Always read the last cell. It says which part the tool looked at and which part it did **not**. This one looks only at hand-written SQL in JavaScript and TypeScript. If the app uses NoSQL or another language, a person still has to check this requirement.

**A row not checked, which a tool could cover once a condition is met**

```text
| V15.2.1 | The application only contains components which have not breached the documented update and remediation time frames. | Not checked: needs a person | A tool could cover part of it, but no lockfile was found. |
```

The example has no lockfile, so the library check could not run, and the report refuses to count this requirement as partly checked. Rows like this are the ones you can improve yourself. See the next section.

**A row not checked, which needs a document**

```text
| V2.1.1 | The application's documentation defines input validation rules (...) | Not checked: needs a document | No tool covers this. |
```

Requirements like this ask whether the project has written its rules down, for example what each field of data must look like. A tool cannot know that; a person has to read the project's documents.

## Fewer "Not checked" rows, with tools

A row that says "A tool could cover part of it, but..." gives the reason and the command to run, right in the row. The common ones:

| The report says | Do this | Requirements that change |
|---|---|---|
| no lockfile was found | run `npm install` so there is a `package-lock.json`, and commit it | V15.2.1 |
| no live TLS check was run | `npx ai-secure-audit live <host>` | V12.1.1, V12.2.2, V3.4.1 |
| no live web check was run | `npx ai-secure-audit live <host> --zap` (needs Docker) | V3.2.1, V3.4.2, V14.2.1, and V3.3.1, V3.4.1 if the site is https |
| no live exposure check was run | `npx ai-secure-audit live <host> --nuclei` | V13.4.1 (a `.git` folder outsiders can download) |

Run `live` first, then `scan . --report client`. The report picks up the `live` results saved in `.audit/out/live/` by itself, and shows each with its host and the date of the file.

`live` sends requests to a real website. Use it only on sites you own or are allowed to test, and list the host in `targets.yml` first; otherwise the tool refuses to run.

**Do not edit the report or the coverage table to make a row look better.** A status that comes from editing a file says nothing about the app.

## What to tell the client

Always read "What may be said about this check" first. It comes in two forms.

**Form 1: a serious problem is still open, or a tool did not run** (as in the example)

```text
> **Do not present this as a clean check.** There is 1 critical or high finding to fix first.
```

Fix those first, then run it again.

**Form 2: every tool ran and there is no critical or high finding.** The report gives a sentence you may use, like this:

```text
> Automated tools (gitleaks 8.30.1, …) were run on 2026-12-01 at commit abc1234 and found no critical or high problem. They covered 4 of the 70 Application Security Verification Standard 5.0.0 Level 1 requirements in part. The other 66 were not checked by a tool. This is not a certification.
```

Both forms end with the same line: it must not be said that the application "meets" or "is compliant with" ASVS.

| You may say | Do not say |
|---|---|
| "Tools checked part of 4 of the 70 requirements and found nothing serious. Nobody has checked the other 66 yet." | "The app passes ASVS." |
| "This is a self-assessment with free tools." | "The app meets the OWASP standard." |
| "We will have a person check the requirements marked as needing one", or "not checked yet" | "No vulnerabilities found", without saying how much was checked |

Send the client the whole file, not just the parts that look good. The "Not checked" part is what tells the client where more work is needed.

## What a person has to check next

The most important "needs a person" requirements are about permissions: can one user see or change another user's data, and does every API check the login. You can learn to check those yourself in [item 2](02-other-users-data.en.md) and [item 4](04-missing-login-check.en.md).

Or tell the AI you use:

> Read `.audit/out/report-client.md` and pick the requirements marked "Not checked: needs a person" that are about login, sessions and user permissions. Check this project's code for each one. Give the file and line that is your evidence. Say when you are not sure. Do not change any status in the report.

What the AI answers is a lead to check, not a finding.

## Good to know

- **The Express and NestJS rows follow the code.** These rules count as "partly checked" only when a JavaScript or TypeScript file the rules read imports `express` or `@nestjs/...` (being listed in `package.json` alone does not count). The example uses Node's own `node:http`, so the report says V6.3.1 was not checked because no code file the rules read imports Express or NestJS, even though the rules still found `AUD-001` in its code.
- **Results change with the date.** The library vulnerability database grows every day, so a later run can find more problems in the same code. That is why the header shows the date and the commit.
- **The report exists from ai-secure-audit 0.0.20, and AI observations from 0.0.21.** If you see `--report must be: simple`, you have an older version: run `npx ai-secure-audit@latest scan . --report client`.

## What this report cannot see

- ASVS Levels 2 and 3 are not looked at.
- A "partly checked" requirement was checked only in the part its last cell describes. Nobody has checked the rest of it.
- Problems that no Level 1 requirement covers, such as a key leaked in the code, are still in "Findings" marked "none (outside this list)". They need fixing too.
- Whether the deployed app matches the code that was checked. The report names the commit it checked; it does not look at what the server runs.

## Sources

Accessed 30 November 2026.

- [OWASP Application Security Verification Standard 5.0.0][asvs]: the source of all 70 requirements the report quotes (tag `v5.0.0_release`)
- [OWASP ASVS project page][asvsproject]
- [Creative Commons Attribution-ShareAlike 4.0][ccbysa]: the license of the ASVS text
- [ai-secure-audit docs/cli.md: `--report client`][cli]: the option and the condition behind every requirement

[asvs]: https://github.com/OWASP/ASVS/tree/v5.0.0_release
[asvsproject]: https://owasp.org/www-project-application-security-verification-standard/
[ccbysa]: https://creativecommons.org/licenses/by-sa/4.0/
[cli]: ../docs/cli.md
