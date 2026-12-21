---
name: quick-audit
description: >-
  Checks the user's own small web app for security problems before other
  people use it: runs the open source scanners, has the AI read the whole app
  freely, uses a script to show which routes were not read yet, and writes a
  report that keeps scanner results apart from what the AI found and says what
  was not checked. Covers Express (Node.js), Next.js and
  Supabase apps so far. Use when the user
  asks "is my app safe", "check my app", "ตรวจแอปนี้", "แอปปลอดภัยไหม" or
  wants a security check of an app built with AI. Not for a client audit or a
  live system.
---

# Quick audit

For someone who built an app with AI and may not be a developer. Talk to them in their language and in plain words.
**Use a large model.** Measured on two apps on 2026-12-21: a small model (Claude Haiku) with this skill found, on average, no more than the same
model without it, and ticked lines it had misread. If you are a small model, still do the steps, and tell the user in part 5 of the
answer that a larger model should repeat step 2.

Read source files only: do not start the app, contact its hosts, or change the user's code. (`npx` itself downloads the scanners
the first time.)

`<skills>` below is the folder that holds this skill's folder. Run the commands from the project's folder. Everything is written
to `.audit/`, which keeps the results out of git by itself. If `git ls-files .audit` still names a result, tell the user. Always tell them
not to publish or send that folder to anyone before the problems are fixed.

**Four steps. You are finished when step 4 prints `DONE`, not before.**

## 1. Scan

```
npx ai-secure-audit scan .
node <skills>/quick-audit/scripts/prepare.mjs .
```

Run them one at a time: the first downloads the scanners, the second only reads the project and writes `.audit/quick/`. If a
command is refused, do not look for a way around it: ask the user to allow that command, and say what will be missing without it. If
the answer is no, or nobody can answer, go on with the rest, still read the profiles that fit, and do not call the check complete.

Read `.audit/out/report.md`. If the scan cannot run, go on and say so at the end. If `prepare.mjs` says `NO PROFILE`, stop: tell the
user this skill does not cover their kind of app yet and give them the scan result. If you scan again, run `prepare.mjs` again too.

## 2. Read the app

Read all of the server code, then the settings files and the pages that show what people typed. Read it as someone who wants to
steal, cheat or break things: what can a stranger do, what can a signed-in user do to someone else, and where does the money, the
vote or the stock go wrong? Follow your own ideas; do not work from a list yet. Then read
`<skills>/quick-audit/profiles/<profile>.md` for every `profile:` line that `prepare.mjs` printed. It names what is easy to miss: look
for each of those. With Supabase the `.sql` files are part of the server code: read them all, in order.

Write each problem to `.audit/ai-findings.json`, a list like this (`[]` if there are none). `title`, `impact` and `fix` are in the
user's language; one problem per item, with every place it occurs:

```json
[ { "id": "AUD-501", "title": "...", "status": "Open", "verification": "unverified",
    "source": { "kind": "manual-review" }, "severity": { "contextual": "High" },
    "evidence": [ { "location": "routes/x.js:9" } ],
    "impact": "what a stranger could do", "fix": "what to change",
    "references": { "cwe": ["CWE-639"], "asvs": ["v5.0.0-8.2.2"] } } ]
```

`contextual` is Critical, High, Medium, Low or Note: rate what the person could really do in this app and how easily, not how the kind
of bug is usually rated. If the problem lets someone get around the one thing the app promises its users (a verified badge, a private
space, a fair vote), it is at least High. Take the ASVS number from the profile's table, or leave `references` out. If a
scanner already found it, add an item only if you know something it does not, and name the scanner's id. Add one for a
library hole only when you can name the request or input that reaches it in this app (step 3 lists the libraries to look at). Judge the code as it is
meant to work: a bug that happens to stop an attack is not a defence.

## 3. Find what you have not read

`.audit/quick/read.md` lists every way in (routes, server actions, tables and so on) and every topic. Tick each line you have really looked at and write a few words after `::`: what
stops a stranger, or the id of the problem. Go back and read the ones you cannot answer; that is where the list helps. If the code
cannot answer it, write `CANNOT CHECK:` and what is missing. Never tick a line with a script.

```
- [x] PUT /notes/:id @ routes/notes.js:31 :: AUD-503
- [x] GET /notes @ routes/notes.js:9 :: signed-in only, WHERE user_id = the caller
```

A `library:` line is a library with a critical or high problem. The scanner has already compared the installed version with the version
range of the advisory: do not drop a finding because the advisory's text names other versions. Answer two things: does the running app load it (or only tests and
builds), and can someone reach the hole through this app, and who? If you can name the request a stranger sends, without signing in, add an
item: High at least when it can stop the app or leak data. If you cannot name it, do not add an item, however high the advisory is
rated: write what the hole needs and that you found no way to give it that here. It still belongs in part 1 of the answer as an update
to make. These notes are printed in the report, so write them in the user's language.

```
- [x] library: some-parser 1.2.0 (high, AUD-004) :: AUD-504, parses every request before sign-in
- [x] library: some-bundler 5.0.0 (critical, AUD-002) :: only used to build, not installed on the server
```

## 4. Report

```
node <skills>/quick-audit/scripts/finish.mjs . --lang th
```

(`--lang en` for English.) `NOT DONE` names what is missing: do it and run it again. `DONE` writes `.audit/out/report-quick.md`.
It proves that nothing was skipped, not that your answers are right.

Then answer the user. Start with one sentence: may other people use it yet, and the main reason. The main reason is the problem that
would hurt the owner or the users most **as this app is written**. Put the problems in this order, whoever found them:

1. Someone can use it now with what is already public or free to get (a leaked password, an open table, one request), and it gives
   them other people's data, control or money.
2. The same, but they need more first: an ordinary account, a link, a setting that is on by mistake.
3. It only stops the app or costs time.
4. You found no way to do it here. Never the main reason, and never in the first sentence.

A library hole takes its place in the same order. If a stranger can reach it, name it near the top with the version to update to. If you
found no way to reach it, say so in one line and call it an update to make soon, not a reason to stay closed.

Then the parts, most serious first, with the file and line, leaving out an empty part:

1. **Found by the scanners.** Same result every run. Say which ones do not matter here, and why.
2. **Found by the AI.** Every item of `ai-findings.json`, also the small ones. Nobody has checked them a second time; another run can differ.
3. **Questions only the user can answer.**
4. **Broken, but not a security problem.**
5. **Not checked.** The end of the report, every `CANNOT CHECK`, and any step that was not done.

Never say the app is safe. Offer to fix the most serious one first, and wait for a yes.
