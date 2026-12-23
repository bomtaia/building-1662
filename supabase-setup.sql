-- Building 1662 maintenance: run once in Supabase > SQL Editor.
-- 1) Put YOUR email in the line marked CHANGE ME before running.

create table if not exists public.state (
  id text primary key,
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

create table if not exists public.admins (
  email text primary key
);

-- CHANGE ME: the email you will sign in with (lower case)
insert into public.admins (email) values ('bomtaia@gmail.com')
on conflict do nothing;

alter table public.state enable row level security;
alter table public.admins enable row level security;

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.admins a where a.email = lower(coalesce(auth.jwt()->>'email','')));
$$;

-- Anyone with the link can view; only admins can change.
drop policy if exists "state read" on public.state;
create policy "state read" on public.state for select using (true);
drop policy if exists "state write" on public.state;
create policy "state write" on public.state for all using (public.is_admin()) with check (public.is_admin());

-- A signed-in user can see only their own admin row (used to show edit controls).
drop policy if exists "admins self" on public.admins;
create policy "admins self" on public.admins for select using (email = lower(coalesce(auth.jwt()->>'email','')));

insert into public.state (id, data) values ('maint', '{}'::jsonb) on conflict do nothing;

-- Live updates between devices
do $$ begin
  alter publication supabase_realtime add table public.state;
exception when others then null; end $$;

-- Receipt photos: public to view, only admins upload or delete.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('receipts', 'receipts', true, 20971520, array['image/jpeg','image/png','image/webp','image/gif','application/pdf'])
on conflict (id) do update set public = true;

drop policy if exists "receipts insert" on storage.objects;
create policy "receipts insert" on storage.objects for insert to authenticated
  with check (bucket_id = 'receipts' and public.is_admin());
drop policy if exists "receipts delete" on storage.objects;
create policy "receipts delete" on storage.objects for delete to authenticated
  using (bucket_id = 'receipts' and public.is_admin());

-- Table access for the site's roles. RLS above still decides who can do what:
-- everyone reads state, only admins change it.
grant select on public.state to anon, authenticated;
grant insert, update on public.state to authenticated;
grant select on public.admins to authenticated;
