# Profile: Supabase

What to look at when an app uses Supabase. Use this after your own reading: it names what is easy to miss, not all there is.

**The browser talks to the database itself.** The address and the publishable key (`anon` in older projects) are in the page, and that
is normal: do not report them. Anyone can take them and send any `select`, `insert`, `update` or `delete`, whatever the buttons on the
page do. What stops them is row security (RLS) and its policies, so **a table with no row security is open to everyone**. A check in
the page, or in a route that the browser can go around, does not protect a table.

## What the lines on the list are

| Line | Answer this |
|---|---|
| `table: x (row security on, n policies)` | for each of read, add, change and delete: who may do it, to which rows? No policy means nobody may, except the secret key |
| `table: x (NO ROW SECURITY LINE FOUND)` | everyone can read and change it, unless a grant was taken away or it is in a schema that is not exposed. Say which |
| `table: x (NOT IN ANY .sql FILE)` | made in the dashboard: the rules cannot be seen. Write `CANNOT CHECK:` and that the user should open Authentication > Policies in Supabase |
| `view: x` | without `security_invoker` a view shows every row of the tables under it, whatever their policies say |
| `function: x (security definer)` | it skips the policies and anyone can call it with `rpc`. Does the body check `auth.uid()` or the role? Was `execute` taken away from `public` and `anon`? Is `search_path` set? |
| `file storage: x` | public bucket: anyone with a file's address can open it. Who may add, replace and list files, and in whose folder? |
| `EDGE FUNCTION x` | is it called with a valid user (`verify_jwt` in `config.toml`)? An old `anon` key is a valid token too and passes that check, so the code itself must look at the user |
| `SERVER FUNCTION x` | a TanStack Start function: anyone can call its address. Does it check the user itself, or with `.middleware([...])`? |

## Easy to miss

- **`using (true)`**, or a policy named "users can view own" that does not compare a user. Read the condition, not the name. Fine for data that is
  meant to be public.
- **`auth.role() = 'authenticated'`** or `to authenticated` with no owner: every signed-in user, and anyone can sign up.
- **An update policy lets the user change every column of their row**: `role`, `is_admin`, `credits`, `plan`, `user_id`. A row policy
  cannot name columns; it takes a trigger, a column grant or a separate table. With it a user makes themselves an admin.
- **No `with check`**: an insert policy with `with check (true)` lets anyone add rows in someone else's name. For `update`, a missing
  `with check` uses the `using` condition.
- **`auth.jwt() -> 'user_metadata'` in a policy or in code**: users can change it themselves. `app_metadata` they cannot.
- **`or auth.uid() is null`**: true for every visitor who is not signed in.
- **A trigger that makes the profile at sign-up** and copies `role` from `raw_user_meta_data`: the person signing up writes that.
- **The secret key** (`service_role`, `sb_secret_...`) skips every policy. In server code that uses it, the code itself must check
  who is asking and whose row it is, on every line. In the browser it is the worst thing on the list.
- **`supabase.auth.getSession()` on the server** reads the cookie without checking it: forged cookies pass. `getUser()` or
  `getClaims()` check it. When the query then runs with the user's own client, the policies still hold: say how far a forged cookie gets.
- **Later files change earlier ones.** Policies add up: one wide policy is enough, however strict the others are. Read the SQL in order, up to
  the last `drop policy`, `alter` and `grant`.
- **Balances and stock** read in the app and then written back: two calls at once pass both checks. It takes one statement or a
  function that locks the row.

## The topics on the list

| Topic | Look for |
|---|---|
| secret key | where `service_role` or `sb_secret_` is used; whether that file can reach the browser; what checks the caller there |
| columns a user can change about themselves | the update policy of the profile table against its columns; the sign-up trigger |
| sign-in settings | email confirmation, password length, code lifetime and allowed redirect addresses in `config.toml`. The live settings are in the dashboard: `CANNOT CHECK` if the file is not there, or is the default one |
| live updates (realtime) | tables in `supabase_realtime`; private channels with policies on `realtime.messages` |
| database match | whether the SQL files are all there is. If the project was made in the dashboard, or the last file does not match the code, say so |

ASVS numbers: a table or function open to everyone 8.2.1 · another person's row 8.2.2 · a check only in the page 8.3.1 · more columns than
needed 15.3.1 · a cookie read without checking its signature 9.1.1. If the project has no Next.js or Express, these are the only ones to use.
