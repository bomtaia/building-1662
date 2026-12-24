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

-- View counters: how many devices opened each card or section.
-- Only admins can read them. Visitors can only add 1, through view_hit().
-- A device (network address + device type) counts once per card, in any browser.
-- Only a salted hash is kept, never the address. An admin's opens are not counted.
create table if not exists public.views (
  p text not null,
  k text not null,
  n integer not null default 0,
  primary key (p, k)
);
alter table public.views enable row level security;
drop policy if exists "views read" on public.views;
create policy "views read" on public.views for select to authenticated using (public.is_admin());
revoke all on public.views from anon, authenticated;
grant select on public.views to authenticated;

create schema if not exists private;
revoke all on schema private from public, anon, authenticated;
create table if not exists private.view_salt (one boolean primary key default true check (one), s text not null);
insert into private.view_salt (s) values (gen_random_uuid()::text || gen_random_uuid()::text) on conflict do nothing;
create table if not exists private.view_seen (h bytea primary key);
alter table private.view_salt enable row level security;
alter table private.view_seen enable row level security;

drop function if exists public.view_hit(text, text);
create or replace function public.view_hit(p_project text, p_key text, p_dev text default '') returns void
language plpgsql security definer set search_path = '' as $$
declare hd json; ip text; a inet;
begin
  if p_project is null or p_key is null
     or p_project not in ('b1662','rz')
     or p_key !~ '^((e|p|s|d)-[A-Za-z0-9_-]{1,60}|due)$'
     or coalesce(p_dev,'') !~ '^[A-Za-z0-9 .-]{0,40}$' then
    return;
  end if;
  begin
    hd := nullif(current_setting('request.headers', true), '')::json;
    ip := trim(coalesce(hd->>'cf-connecting-ip', split_part(hd->>'x-forwarded-for', ',', 1)));
    a := nullif(ip, '')::inet;
    if family(a) = 6 then a := network(set_masklen(a, 64)); end if;
  exception when others then a := null;
  end;
  if a is not null then
    if (select count(*) from private.view_seen) >= 200000 then return; end if;
    insert into private.view_seen (h)
      select sha256(convert_to(s || '|' || a::text || '|' || coalesce(p_dev,'') || '|' || p_project || '|' || p_key, 'UTF8')) from private.view_salt
      on conflict do nothing;
    if not found then return; end if;
  end if;
  if public.is_admin() then return; end if;
  update public.views set n = n + 1 where p = p_project and k = p_key;
  if not found then
    if (select count(*) from public.views) >= 3000 then return; end if;
    insert into public.views as v (p, k, n) values (p_project, p_key, 1)
    on conflict (p, k) do update set n = v.n + 1;
  end if;
end $$;
revoke all on function public.view_hit(text, text, text) from public;
grant execute on function public.view_hit(text, text, text) to anon, authenticated;
