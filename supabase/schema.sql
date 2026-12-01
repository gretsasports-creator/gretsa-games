-- GRETSА GAMES Phases 6–13 starter schema
-- Review before running. Run once in Supabase SQL Editor.
create table if not exists public.admin_roles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role text not null check (role in ('super_admin','sports_admin','content_admin')),
  created_at timestamptz not null default now()
);

create table if not exists public.documents (
  id uuid primary key default gen_random_uuid(),
  uploaded_by uuid references auth.users(id),
  file_name text not null,
  storage_path text not null,
  status text not null default 'uploaded'
    check (status in ('uploaded','processing','needs_review','pending_approval','approved','rejected','published')),
  extracted_data jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create table if not exists public.approval_items (
  id uuid primary key default gen_random_uuid(),
  document_id uuid references public.documents(id) on delete set null,
  submitted_by uuid references auth.users(id),
  reviewed_by uuid references auth.users(id),
  status text not null default 'pending'
    check (status in ('pending','approved','rejected','held')),
  proposed_data jsonb not null default '{}'::jsonb,
  reviewer_note text,
  created_at timestamptz not null default now(),
  reviewed_at timestamptz
);

create table if not exists public.audit_logs (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id),
  action text not null,
  entity_table text,
  entity_id text,
  old_data jsonb,
  new_data jsonb,
  created_at timestamptz not null default now()
);

create table if not exists public.fixtures (
  id uuid primary key default gen_random_uuid(),
  sport text, competition text, home_team text, away_team text,
  fixture_date date, venue text, status text default 'scheduled',
  created_at timestamptz not null default now()
);
create table if not exists public.results (
  id uuid primary key default gen_random_uuid(),
  sport text, competition text, home_team text, away_team text,
  home_score numeric, away_score numeric, played_at date, venue text,
  created_at timestamptz not null default now()
);
create table if not exists public.teams (
  id uuid primary key default gen_random_uuid(),
  sport text not null, team_name text not null, institution text,
  created_at timestamptz not null default now()
);
create table if not exists public.news (
  id uuid primary key default gen_random_uuid(),
  title text not null, body text, published boolean not null default false,
  created_at timestamptz not null default now()
);
create table if not exists public.sports_media (
  id uuid primary key default gen_random_uuid(),
  title text, media_url text, sport text, created_at timestamptz not null default now()
);

create or replace function public.is_admin()
returns boolean language sql stable security definer
set search_path = public
as $$
  select exists(select 1 from public.admin_roles
    where user_id = auth.uid()
      and role in ('super_admin','sports_admin','content_admin'));
$$;

create or replace function public.is_super_admin()
returns boolean language sql stable security definer
set search_path = public
as $$
  select exists(select 1 from public.admin_roles
    where user_id = auth.uid() and role = 'super_admin');
$$;

alter table public.admin_roles enable row level security;
alter table public.documents enable row level security;
alter table public.approval_items enable row level security;
alter table public.audit_logs enable row level security;
alter table public.fixtures enable row level security;
alter table public.results enable row level security;
alter table public.teams enable row level security;
alter table public.news enable row level security;
alter table public.sports_media enable row level security;

-- Remove named starter policies first, so this script can be rerun safely.
drop policy if exists "admins read roles" on public.admin_roles;
drop policy if exists "super admins manage roles" on public.admin_roles;
drop policy if exists "admins manage documents" on public.documents;
drop policy if exists "admins manage approvals" on public.approval_items;
drop policy if exists "admins read audit logs" on public.audit_logs;
drop policy if exists "public read fixtures" on public.fixtures;
drop policy if exists "public read results" on public.results;
drop policy if exists "public read teams" on public.teams;
drop policy if exists "public read published news" on public.news;
drop policy if exists "public read sports media" on public.sports_media;
drop policy if exists "admins manage fixtures" on public.fixtures;
drop policy if exists "admins manage results" on public.results;
drop policy if exists "admins manage teams" on public.teams;
drop policy if exists "admins manage news" on public.news;
drop policy if exists "admins manage sports media" on public.sports_media;

create policy "admins read roles" on public.admin_roles for select to authenticated using (public.is_admin());
create policy "super admins manage roles" on public.admin_roles for all to authenticated using (public.is_super_admin()) with check (public.is_super_admin());

create policy "admins manage documents" on public.documents for all to authenticated using (public.is_admin()) with check (public.is_admin());
create policy "admins manage approvals" on public.approval_items for all to authenticated using (public.is_admin()) with check (public.is_admin());
create policy "admins read audit logs" on public.audit_logs for select to authenticated using (public.is_admin());

create policy "public read fixtures" on public.fixtures for select to anon, authenticated using (true);
create policy "public read results" on public.results for select to anon, authenticated using (true);
create policy "public read teams" on public.teams for select to anon, authenticated using (true);
create policy "public read published news" on public.news for select to anon, authenticated using (published = true);
create policy "public read sports media" on public.sports_media for select to anon, authenticated using (true);

create policy "admins manage fixtures" on public.fixtures for all to authenticated using (public.is_admin()) with check (public.is_admin());
create policy "admins manage results" on public.results for all to authenticated using (public.is_admin()) with check (public.is_admin());
create policy "admins manage teams" on public.teams for all to authenticated using (public.is_admin()) with check (public.is_admin());
create policy "admins manage news" on public.news for all to authenticated using (public.is_admin()) with check (public.is_admin());
create policy "admins manage sports media" on public.sports_media for all to authenticated using (public.is_admin()) with check (public.is_admin());

-- Private file bucket. Storage policies are set separately below.
insert into storage.buckets (id, name, public)
values ('sports-documents','sports-documents',false)
on conflict (id) do update set public = false;

drop policy if exists "admins read sports documents" on storage.objects;
drop policy if exists "admins upload sports documents" on storage.objects;
drop policy if exists "admins delete sports documents" on storage.objects;
create policy "admins read sports documents" on storage.objects for select to authenticated
using (bucket_id = 'sports-documents' and public.is_admin());
create policy "admins upload sports documents" on storage.objects for insert to authenticated
with check (bucket_id = 'sports-documents' and public.is_admin());
create policy "admins delete sports documents" on storage.objects for delete to authenticated
using (bucket_id = 'sports-documents' and public.is_admin());

-- After creating your Auth user, assign the first super admin by replacing the UUID:
-- insert into public.admin_roles(user_id, role)
-- values ('YOUR-AUTH-USER-UUID', 'super_admin')
-- on conflict (user_id) do update set role = excluded.role;
