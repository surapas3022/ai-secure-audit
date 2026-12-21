import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { prepare } from '../skills/quick-audit/scripts/prepare.mjs';
import { callableFunctions, nextEntries, supabaseEntries } from '../skills/quick-audit/scripts/stacks.mjs';

const file = (path, text) => ({ path, lines: text.split('\n') });
const next = (path, text) => nextEntries([file(path, text)]).map((e) => e.id);
const supa = (...files) => supabaseEntries(files.map(([p, t]) => file(p, t))).map((e) => e.id);
const profileText = (id) => readFileSync(new URL(`../skills/quick-audit/profiles/${id}.md`, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
function project(files, fn) {
  const root = mkdtempSync(join(tmpdir(), 'asa-stacks-'));
  try {
    for (const [f, text] of Object.entries(files)) { mkdirSync(dirname(join(root, f)), { recursive: true }); writeFileSync(join(root, f), text); }
    return fn(root);
  } finally { rmSync(root, { recursive: true, force: true }); }
}

test('Next.js: route files, every way of exporting a method', () => {
  assert.deepEqual(next('app/api/x/route.ts', "import a from 'b';\nexport async function GET(r: Request) {}\nexport const POST = withAuth(async () => {});\n// export async function DELETE() {}\nexport const dynamic = 'force-dynamic';"),
    ['GET /api/x @ app/api/x/route.ts:2', 'POST /api/x @ app/api/x/route.ts:3']);
  assert.deepEqual(next('src/app/api/auth/[...all]/route.js', 'export { handler as GET, handler as POST };'), ['GET /api/auth/[...all] @ src/app/api/auth/[...all]/route.js:1', 'POST /api/auth/[...all] @ src/app/api/auth/[...all]/route.js:1']);
  assert.deepEqual(next('app/a/route.ts', 'export const { GET, POST } = handlers;').length, 2);
  assert.deepEqual(next('app/a/route.ts', 'export {\n  a as PUT,\n  b as PATCH\n};').length, 2);
  assert.match(next('app/a/route.ts', "export * from './real';")[0], /^look: \/a /);
});

test('Next.js: groups and slots are not part of the address, dynamic parts are', () => {
  assert.match(next('src/app/(shop)/@side/orders/[id]/route.ts', 'export function GET() {}')[0], /^GET \/orders\/\[id\] @/);
  assert.match(next('app/route.ts', 'export function GET() {}')[0], /^GET \/ @/);
  assert.match(next('apps/web/app/api/x/route.ts', 'export function GET() {}')[0], /^GET \/api\/x @/);
});

test('Next.js: pages/api, server pages and getServerSideProps', () => {
  assert.deepEqual(next('pages/api/users/index.ts', '\nexport default function h() {}'), ['ANY /api/users @ pages/api/users/index.ts:2']);
  assert.deepEqual(next('app/o/[id]/page.tsx', 'export default async function P() {\n  const o = await get();\n}'), ['PAGE /o/[id] @ app/o/[id]/page.tsx:2']);
  assert.deepEqual(next('app/o/page.tsx', "// top\n'use client';\nconst f = async () => { await x(); };"), []);
  assert.deepEqual(next('app/about/page.tsx', 'export default function P() { return null; }'), []);
  assert.deepEqual(next('pages/o/[id].tsx', 'export async function getServerSideProps() {}'), ['PAGE /o/[id] @ pages/o/[id].tsx:1']);
});

test('Next.js: server actions, for a whole file and inside one function', () => {
  assert.deepEqual(next('app/actions.ts', "/* a\n b */\n\"use server\"\nimport x from 'y';\nexport async function del(id: string) {}\nfunction helper() {}\nexport const add = async () => {};\n"),
    ['ACTION del @ app/actions.ts:5', 'ACTION add @ app/actions.ts:7']);
  assert.deepEqual(next('app/x/page.tsx', "export default function P() {\n  async function save(d: FormData) {\n    'use server';\n  }\n  const rm = async () => { 'use server'; };\n}").map((x) => x.split(' @')[0]), ['ACTION save', 'ACTION rm']);
  assert.match(next('lib/a.ts', "'use server';\nexport { a, b } from './c';")[0], /^look: /);
  assert.deepEqual(next('lib/a.ts', "const s = 1;\n// 'use server'\nexport function f() {}"), []);
});

test('Supabase: row security is read from all SQL files together, and a commented line does not count', () => {
  assert.deepEqual(supa(
    ['m/1.sql', 'create table public.notes (id int);\nCREATE TABLE IF NOT EXISTS "public"."Orders" (id int);\n-- alter table notes enable row level security;\ncreate table auth.x (id int);'],
    ['m/2.sql', 'alter table "Orders" enable row level security;\ncreate policy "a b" on public.orders for select using (true);\ncreate policy c on orders for update using (true);'],
  ), ['table: notes @ m/1.sql:1 (NO ROW SECURITY LINE FOUND)', 'table: orders @ m/1.sql:2 (row security on, 2 policies)']);
  assert.match(supa(['1.sql', 'create table t (a int);\nalter table t enable row level security;'], ['2.sql', 'alter table t disable row level security;'])[0], /NO ROW SECURITY/);
  assert.match(supa(['1.sql', "create table t (a int);\ndo $$ begin execute format('alter table %I enable row level security', n); end $$;"])[0], /turned on by a script/);
});

test('Supabase: views, functions that skip the policies, and file storage', () => {
  assert.deepEqual(supa(['1.sql', [
    'create view v1 as select 1;',
    'create or replace view v2 with (security_invoker = true) as select 1;',
    'create function f1(a int) returns int language sql security definer as $$ select 1; $$;',
    'create function f2() returns int as $fn$ begin return 1; end; $fn$ language plpgsql security definer;',
    'create function f3() returns int as $$ select 1; -- security definer\n$$ language sql;',
    'create function hook() returns trigger as $$ begin return new; end; $$ language plpgsql security definer;',
    "insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true), ('docs', 'docs', false);",
  ].join('\n')]).map((x) => x.replace(/ @ 1\.sql:\d+/, '')), [
    'view: v1 (NO security_invoker: row policies do not apply)', 'view: v2 (follows the row policies)',
    'function: f1 (security definer: skips the row policies)', 'function: f2 (security definer: skips the row policies)',
    'file storage: avatars', 'file storage: docs']);
});

test('Supabase: what the code uses and no SQL file explains is named', () => {
  assert.deepEqual(supa(['1.sql', 'create table known (id int);\nalter table known enable row level security;'],
    ['a.ts', "sb.from('known').select();\nsb\n  .from('made_in_dashboard').select();\nArray.from('abc');\nsb.storage.from('files').upload();\nawait sb.storage\n  .from('files2').list();\nsb.rpc('add_credit');\n// sb.from('old')"],
    ['supabase/functions/pay/index.ts', 'Deno.serve(() => {});'], ['supabase/functions/_shared/index.ts', '']).map((x) => x.split(' @')[0] + (/NOT IN ANY/.test(x) ? ' !' : '')),
  ['table: known', 'EDGE FUNCTION pay', 'table: made_in_dashboard !', 'function: add_credit !', 'file storage: files !', 'file storage: files2 !']);
});

test('functions behind one address are each on the list: tRPC procedures and TanStack server functions', () => {
  assert.deepEqual(callableFunctions([file('server/r.ts', "export const r = router({\n  list: publicProcedure.query(() => 1),\n  // old: publicProcedure\n  del: t.procedure\n    .mutation(() => 1),\n});"), file('types.ts', 'type A = {\n  del: Procedure;\n};'),
    file('src/f.ts', "export const pay = createServerFn({ method: 'POST' }).handler(() => 1);")]).map((e) => e.id),
  ['TRPC list (publicProcedure) @ server/r.ts:2', 'TRPC del (procedure) @ server/r.ts:4', 'SERVER FUNCTION pay @ src/f.ts:1']);
});

test('a Next.js and Supabase project gets both profiles, and SQL kept in scripts/ is read', () => {
  project({ 'next.config.ts': "import type { NextConfig } from 'next';\n", 'lib/db.ts': "import { createServerClient } from '@supabase/ssr';\n",
    'app/api/x/route.ts': "import { NextResponse } from 'next/server';\nexport async function GET() {}\n", 'scripts/001.sql': 'create table t (id int);\n', 'tests/seed.sql': 'create table fake (id int);\n' }, (root) => {
    const r = prepare(root);
    assert.deepEqual(r.plan.profiles.map((p) => p.id), ['nextjs', 'supabase']);
    assert.deepEqual(r.items.filter((i) => !i.startsWith('topic: ')), ['GET /api/x @ app/api/x/route.ts:2', 'table: t @ scripts/001.sql:1 (NO ROW SECURITY LINE FOUND)']);
    assert.ok(r.plan.read.some((f) => f.path === 'scripts/001.sql'));
  });
  project({ 'f.ts': "import { createClient } from 'npm:@supabase/supabase-js@2';\n" }, (root) => assert.deepEqual(prepare(root).plan.profiles.map((p) => p.id), ['supabase']));
  project({ 'f.ts': "import x from 'nextra';\n" }, (root) => assert.deepEqual(prepare(root).plan.profiles, []));
});

test('both profiles explain every topic of theirs and give only level 1 ASVS numbers', () => {
  const level1 = ['1.2.4', '2.2.1', '3.2.2', '3.3.1', '3.4.2', '5.3.2', '6.3.1', '8.2.1', '8.2.2', '8.3.1', '9.1.1', '15.2.1', '15.3.1'];
  for (const [id, code] of [['nextjs', "import 'next/server';\n"], ['supabase', "import '@supabase/ssr';\n"]]) {
    project({ 'a.ts': code }, (root) => {
      const topics = prepare(root).items.filter((i) => i.startsWith('topic: ')).map((i) => i.slice(7));
      assert.ok(topics.length >= 5);
      for (const t of topics) assert.ok(profileText(id).includes(`| ${t} |`), `${id}: ${t}`);
    });
    const text = profileText(id);
    const used = [...text.slice(text.lastIndexOf('ASVS numbers')).matchAll(/(?<![\w.-])(\d+\.\d+\.\d+)(?!\.?\d)/g)].map((m) => m[1]).filter((n) => n !== '5.0.0');
    assert.ok(used.length >= 5);
    for (const n of used) assert.ok(level1.includes(n), n);
  }
});
