# Profile: Next.js

What to look at in a Next.js app. Use this after your own reading: it names what is easy to miss, not all there is.
If the project uses Supabase, read [the Supabase profile](supabase.md) too: there, most of the protection is in the database.

## What the lines on the list are

| Line | What it is | Who can call it |
|---|---|---|
| `GET /api/x`, `POST /api/x` | a function in a `route` file | anyone who knows the address |
| `ANY /api/x` | a file in `pages/api`: one function for every method | anyone; check that it looks at `req.method` too |
| `ACTION name` | a function marked `"use server"` | anyone, with a direct POST request, also when no button calls it. The check on the page around it does **not** cover it |
| `PAGE /x` | a page made on the server | whoever opens it, with any `params` and `searchParams` they like |
| `TRPC name (kind)` | a tRPC procedure; `kind` says which guard it starts from. Read that guard once, then the procedure | anyone the guard lets through |
| `look: ...` | something the script could not read | open the file and answer for what you find |

## Easy to miss

- **Who may call it.** The check is in `proxy.ts` (`middleware.ts` before Next.js 16), in a layout or only in the page. That is
  for sending people to the sign-in page; each route, action and page that touches data must check by itself. Look at the
  `matcher`: what it leaves out is open. A layout does not run again on every move between pages, so a check there can be passed.
- **Whose record it is.** Signed in is not enough: `params.id`, a hidden form field or an argument of an action can be anyone's
  id. So can a value set with `.bind(null, id)`: the browser sends it back and can change it.
- **What is accepted.** Action arguments and `FormData` can hold anything, whatever TypeScript says. Look for a price, role, user
  id or status taken from them, `Object.fromEntries(formData)` or `...body` written to the database, and a missing range check.
- **What is sent to the browser.** Everything passed as a prop to a `"use client"` component is in the page source, also fields that
  are never shown. Look for whole rows (`select('*')`, a full `user`) passed down. What an action returns is sent too.
- **What is in the browser bundle.** `NEXT_PUBLIC_` values and everything imported by a client component. A secret there is public.
- **Money.** A payment webhook with no signature check, or one that reads the body with `req.json()` first; a price or plan the
  browser sends; "paid" set by the success page instead of the webhook; the same event handled twice.
- **Calls that cost money or can be guessed.** AI, email and SMS calls, sign-in and codes with no limit per user.
- **Cached pages.** One user's data in something cached for everyone (`unstable_cache`, `use cache`, `revalidate`, `force-static`).

## Library holes that name a "Server Function endpoint"

Several Next.js advisories (denial of service, 2025-12 and later) say the request goes to a Server Function or Server Action. An app
with an `app/` folder and none of its own can still be reached, depending on the version in the lockfile:

- **Before 14.2.34, 15.0.6, 15.1.10, 15.2.7, 15.3.7, 15.4.9, 15.5.8 or 16.0.9** (each for its own line, and every 13): yes. A `POST` to any
  page with a `Next-Action` header and a `multipart/form-data` body is decoded before Next.js looks whether that action exists. No sign-in needed.
- **From those versions on, and 16.1 and later:** no, if the app has no `"use server"` at all: the request is refused first. Then it is an update to make.
  With even one action it can be reached.

Read in the source of each version, and tried on empty apps with 14.2.5, 14.2.35 and 15.5.28 on 2026-12-21: this shows that the body
reaches the decoder, not that a given advisory works. Several with the same request and the same update are one item.

## The topics on the list

| Topic | Look for |
|---|---|
| proxy, middleware and layouts | whether anything is protected only there; the `matcher`; paths it lets through |
| sign-in and tokens | sessions read without checking the signature; `NEXTAUTH_SECRET` or `AUTH_SECRET` with a default; a role in a token the user can edit; `allowDangerousEmailAccountLinking`; a development login left in |
| secrets and NEXT_PUBLIC values | a secret in a `NEXT_PUBLIC_` value, in `env` of `next.config`, in a client component, in the code or in a committed `.env`; `process.env.X \|\| 'text'` |
| props sent to client components | whole database rows or user objects passed to `"use client"` components or returned by actions |
| redirects and outside addresses | `redirect(searchParams.next)` to any site; `fetch` of an address the user gives; `images.remotePatterns` with `**` |
| CORS | `Access-Control-Allow-Origin: *`, or the caller's own origin with credentials; `serverActions.allowedOrigins` with a wildcard |
| security headers and cookies | no `headers()` in `next.config`; cookies set without `httpOnly`, `secure`, `sameSite` |
| what the page shows (XSS) | `dangerouslySetInnerHTML`, markdown that allows HTML, `href={userValue}` (`javascript:`), uploaded SVG or HTML shown from the same site |
| limits | sign-in, codes, forms that anyone can send, AI calls, uploads: how many, how big, by whom. A counter in memory does not hold on serverless hosting |
| errors and logs | `error.message` in the answer; tokens or personal data in `console.log`; `ignoreBuildErrors` |
| versions past end of support | see below |

### Versions past end of support

After that date nobody fixes new security holes in it, and a scan of the packages does not show this. Compare today's date with the
table (from endoflife.date, read 2026-12-21). The version that runs is the one in the lockfile.

| Runs on | Support ended | Still supported until |
|---|---|---|
| Next.js | 13: 2024-12 · 14: 2025-10 · older: before that | 15: 2027-01 · 16: 2027-10 |
| Node.js | 18: 2025-04 · 20: 2026-04 · every odd number to 25: 2026-06 or before | 22: 2027-04 · 24: 2028-04 |

- The host can choose the Node.js version (`engines`, `.nvmrc` or the host's settings). Not written anywhere: `CANNOT CHECK`, and ask.
- One item for all of them, usually Low or Medium. CWE-1104.

## ASVS numbers for `references.asvs`

ASVS 5.0.0 level 1 only, written like `v5.0.0-8.2.1`. If no row fits, leave the field out; do not guess a number.

| Problem | Number |
|---|---|
| who may call a route or an action, a role anyone can give themselves | 8.2.1 |
| another person's record can be reached | 8.2.2 |
| a check done only in the page or in the browser | 8.3.1 |
| database query built from, or steered by, client input | 1.2.4 |
| file path from client input | 5.3.2 |
| a value outside what the business allows (a negative price) | 2.2.1 |
| more fields sent back than needed | 15.3.1 |
| typed text shown as HTML | 3.2.2 |
| no limit on password or code guessing | 6.3.1 |
| token read without checking its signature | 9.1.1 |
| CORS open to any site | 3.4.2 |
| cookie without `Secure` | 3.3.1 |
| a version past its end of support | 15.2.1 |
