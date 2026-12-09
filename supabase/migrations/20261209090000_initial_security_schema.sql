-- Bug Hunter Pro: user-owned assets, scan runs and findings.
-- Every exposed table uses RLS; users can only access rows they own.

create table if not exists public.assets (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  kind text not null check (kind in ('domain','repository')),
  target text not null,
  label text,
  created_at timestamptz not null default now(),
  unique (user_id, kind, target)
);

create table if not exists public.scan_runs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  asset_id uuid references public.assets(id) on delete set null,
  scan_type text not null check (scan_type in ('website_headers','tcp_ports','repository','source_archive')),
  status text not null default 'queued' check (status in ('queued','running','completed','failed','cancelled')),
  summary jsonb not null default '{}'::jsonb,
  started_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.findings (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  scan_id uuid not null references public.scan_runs(id) on delete cascade,
  title text not null,
  description text not null default '',
  severity text not null check (severity in ('critical','high','medium','low','info')),
  status text not null default 'open' check (status in ('open','accepted','fixed','false_positive')),
  evidence jsonb not null default '{}'::jsonb,
  remediation text not null default '',
  created_at timestamptz not null default now()
);

create index if not exists assets_user_created_idx on public.assets(user_id, created_at desc);
create index if not exists scan_runs_user_created_idx on public.scan_runs(user_id, created_at desc);
create index if not exists findings_user_severity_idx on public.findings(user_id, severity, created_at desc);
create index if not exists findings_scan_idx on public.findings(scan_id);

alter table public.assets enable row level security;
alter table public.scan_runs enable row level security;
alter table public.findings enable row level security;

grant select, insert, update, delete on public.assets to authenticated;
grant select, insert, update, delete on public.scan_runs to authenticated;
grant select, insert, update, delete on public.findings to authenticated;

drop policy if exists "users manage own assets" on public.assets;
create policy "users manage own assets" on public.assets
  for all to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

drop policy if exists "users manage own scan runs" on public.scan_runs;
create policy "users manage own scan runs" on public.scan_runs
  for all to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

drop policy if exists "users manage own findings" on public.findings;
create policy "users manage own findings" on public.findings
  for all to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
