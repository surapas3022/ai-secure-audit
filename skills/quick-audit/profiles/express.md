# Profile: Express

What to look at in an Express app. Read [the Express notes](../../authz-review/references/stacks/express.md) too: they show what a
guard that exists but does not work looks like.

Use this after your own reading: it names what is easy to miss, not all there is.

## Easy to miss in a route

- **Who may call it.** No guard; a route registered above `app.use('/x', guard)`; a role check that exists but is never used; an
  admin route that only checks sign-in. If the guard is right but its secret is in the code, that is one problem, not one per route.
- **Whose record it is.** `WHERE id = req.params.id` with no owner; the owner id taken from the body, query or a header; a filter
  the client sends that the query ignores.
- **What is accepted.** SQL, a NoSQL operator, a shell command, a path, a URL or a redirect built from a request value; `req.body`
  spread into a record (role, owner, price); a number check that a negative value or the text `"NaN"` passes (`NaN <= 0` is false).
- **What comes back.** `SELECT *` with password hashes or other people's emails; hidden state that only the page hides.
- **Many calls at once.** No limit on sign-in or codes; a balance, stock or vote that is read, checked and then written with an
  `await` between and no lock or transaction; the same thing billed, paid or counted twice.
- **Where typed text ends up.** A page, an email, a PDF or a spreadsheet that reads it as markup or as a formula.
- **The other way in.** A webhook, socket, upload or helper service that reaches the same data with weaker checks.

If Express runs inside another framework (Meteor, Next.js, a serverless wrapper), check that the guards and the body parser are
mounted before the routers, on the same app. `MOUNTED` lines from `prepare.mjs` can be a page or folder that anyone reaches.

## The topics on the list

| Topic | Look for |
|---|---|
| sign-in and tokens | `jwt.decode` used as a check; a token with no expiry, or that cannot be cancelled; reset codes from `Date.now()` or `Math.random()`; different answers, or answer times, for "no such user" and "wrong password"; accounts shared with another app; a token kept in `localStorage` |
| password storage | plain text, MD5, SHA-1 or SHA-256 instead of bcrypt, scrypt or argon2; no minimum length |
| secrets and default values | `process.env.JWT_SECRET \|\| 'text'`; `ENV SECRET=` in a Dockerfile; a password in a compose file, an example file or a database address |
| starter accounts | an admin or demo user created at start with a password in the code, or printed on the page or in the README |
| CORS | `origin: true` with credentials |
| security headers and cookies | no `helmet`; a cookie without `httpOnly`, `secure`, `sameSite`; cookies used for sign-in with no CSRF defence |
| errors and logs | `err.stack` or `err.message` in the answer; tokens, passwords or reset codes in logs; important changes that leave no record |
| what the page shows (XSS) | `innerHTML`, `v-html`, `dangerouslySetInnerHTML`, or a template with escaping off, fed by text a user typed; a script from another site with no `integrity` |
| container and deployment | a database port open to every network; the app run as root; `COPY . .` with no `.dockerignore` for `.env`; `express.static` on a folder that holds more than the page; lists with no paging, or work that blocks the whole server |
| versions past end of support | the Node.js, database, system and framework versions the app really runs on, against the dates below |

### Versions past end of support

After that date nobody fixes new security holes in it, and a scan of the npm packages does not show this. Compare today's date with
the table (from endoflife.date, read 2026-12-21).

| Runs on | Support ended | Still supported until |
|---|---|---|
| Node.js | 14 and older: 2023-04 or before · 16: 2023-09 · 18: 2025-04 · 20: 2026-04 · every odd number to 25: 2026-06 or before | 22: 2027-04 · 24: 2028-04 |
| MongoDB | 6.0: 2025-07 · 6.1 to 6.3 and older: before that | 7.0: 2027-08 · 8.0: 2029-10 |
| PostgreSQL | 13: 2025-11 · 14: 2026-11 · older: before that | 15: 2027-11 · 16: 2028-11 |
| Debian | 10 (buster): 2024-06 · 11 (bullseye): 2026-08 | 12: 2028-06 · 13: 2030-06 |
| Alpine | 3.20: 2026-04 · 3.21: 2026-11 · older: before that | 3.22: 2027-05 · 3.23: 2027-11 |
| Express | 3 and older: 2015-07 | 4 and 5: no end date |

- Look in `FROM` lines, `image:` lines, `.nvmrc`, `.node-version`, CI and host settings, and the lockfile.
- `engines` with `>=` is the lowest version allowed, not the one that runs. No version written, or `latest`: `CANNOT CHECK`, and ask.
- A framework can bring its own Node.js: Meteor 2 runs on Node.js 14, whatever the Dockerfile says.
- Something that is not in the table: say it is old only if the project itself shows it, else `CANNOT CHECK`.
- One item for all of them, usually Low or Medium: old is not the same as broken into. CWE-1104.

## ASVS numbers for `references.asvs`

ASVS 5.0.0 level 1 only, written like `v5.0.0-1.2.4`. If no row fits, leave the field out; do not guess a number.

| Problem | Number |
|---|---|
| who may call a route, a role anyone can give themselves | 8.2.1 |
| another person's record can be reached | 8.2.2 |
| a check done only in the page | 8.3.1 |
| database query built from, or steered by, client input (SQL, NoSQL) | 1.2.4 |
| shell command from client input | 1.2.5 |
| text run as code | 1.3.2 |
| file path from client input | 5.3.2 |
| a value outside what the business allows (a negative price) | 2.2.1 |
| more fields sent back than needed | 15.3.1 |
| typed text shown as HTML | 3.2.2 |
| no limit on password or code guessing | 6.3.1 |
| short passwords accepted | 6.2.1 |
| starter account with a known password | 6.3.2 |
| guessable reset or activation code | 6.4.1 |
| token read without checking its signature | 9.1.1 |
| CORS open to any site | 3.4.2 |
| cookie without `Secure` | 3.3.1 |
| a version past its end of support | 15.2.1 |
