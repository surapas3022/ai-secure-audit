# Express

Written from a real review of a small Express app (November 2026). Add to it from later reviews.

## Where authorization usually lives

- Middleware mounted on a prefix: `app.use('/api/admin', requireAdmin)`. Every route registered **after** that line
  under the prefix is covered; routes registered **before** it are not (login and logout usually are, on purpose).
  Check the order in the file, not only that the middleware exists.
- Per-route middleware: `app.post('/x', requireAuth, handler)`.
- Inside the handler: a helper such as `voterFromReq(req)` or `req.user` checked at the top.

## What a missing or broken check looks like

| Pattern | Problem | Test |
|---|---|---|
| `if (t && db.sessions[t])` where `sessions` is `{}` | `constructor`, `__proto__`, `toString`, `hasOwnProperty` are truthy on every plain object: forged cookie passes | send `Cookie: admin=constructor` to an admin route, expect 401 |
| sessions keyed by a hash of the token, `Map`, or `Object.create(null)`, plus an expiry check | safe from the row above | still test it |
| route added above `app.use('/api/admin', guard)` | not covered by the guard | call it without a cookie |
| `app.use(express.static('public'))` serving `admin.html` | fine if the API is guarded; the page is only UI | call the API, not the page |
| `req.body.userId`, `req.query.userId` used to pick whose data | identity from the client | send another id |
| `Object.assign(record, req.body)` or `{ ...record, ...req.body }` | mass assignment | send `role`, `id`, `votes` |
| `res.json(state)` with the UI hiding parts | response filtering | read the raw response |

## Running tests

- No test framework is common in small apps: use `node:test` and `fetch` (Node 18+), start the app with
  `child_process.spawn('node', ['server.js'], { env: { PORT, DATA_DIR, ADMIN_PASSWORD } })`, wait for the port, and
  kill it in `after()`.
- Point the data folder at a temp directory; JSON-file apps write `data/db.json` inside the project by default.
- Limits keyed by `req.ip` see every test as 127.0.0.1. After a test that sends wrong codes or passwords, a valid join
  can get 429 too (some apps check the pause before checking the code). A helper like
  `join(code)` should throw when there is no token, so a later "expect 401" cannot pass on an empty token.
