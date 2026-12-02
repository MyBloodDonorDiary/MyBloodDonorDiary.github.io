-- 나의 헌혈 일기 · Supabase schema
-- Run once in Supabase → SQL Editor → New query → paste → Run.
-- The server only ever stores ciphertext ({iv, ct}) under random ids. Every row belongs to one
-- Google account, and row-level security lets each account read and write only its own rows.

create table if not exists public.vaults (
  user_id    uuid primary key references auth.users (id) on delete cascade,
  body       jsonb not null check (octet_length(body::text) < 4000),
  updated_at timestamptz not null default now()
);

create table if not exists public.docs (
  user_id    uuid not null references auth.users (id) on delete cascade,
  col        text not null check (col in ('entries', 'photos', 'meta')),
  id         text not null check (id ~ '^[a-z0-9]{1,40}$'),
  body       jsonb not null check (octet_length(body::text) < case when col = 'photos' then 300000 else 65536 end),
  updated_at timestamptz not null default now(),
  primary key (user_id, col, id)
);
create index if not exists docs_user_col on public.docs (user_id, col, updated_at);

-- the server, not the browser, stamps change times (used for sync)
create or replace function public.touch_updated_at() returns trigger
language plpgsql set search_path = '' as $$
begin new.updated_at := now(); return new; end $$;
drop trigger if exists vaults_touch on public.vaults;
create trigger vaults_touch before insert or update on public.vaults for each row execute function public.touch_updated_at();
drop trigger if exists docs_touch on public.docs;
create trigger docs_touch before insert or update on public.docs for each row execute function public.touch_updated_at();

-- per-account limits so one account cannot fill the free database:
-- at most 100 photos, 3,000 other rows and 30 MB in total per account
create or replace function public.docs_quota() returns trigger
language plpgsql security invoker set search_path = '' as $$
declare n int; total bigint;
begin
  perform pg_advisory_xact_lock(hashtext(new.user_id::text));   -- one write per account at a time, so limits can't be raced
  select coalesce(sum(octet_length(body::text)), 0) into total
    from public.docs where user_id = new.user_id and not (col = new.col and id = new.id);
  if total + octet_length(new.body::text) > 30000000 then
    raise exception 'storage quota reached' using errcode = 'P0001';
  end if;
  if tg_op = 'INSERT' and not exists (select 1 from public.docs where user_id = new.user_id and col = new.col and id = new.id) then
    if new.col = 'photos' then
      select count(*) into n from public.docs where user_id = new.user_id and col = 'photos';
      if n >= 100 then raise exception 'photo quota reached' using errcode = 'P0001'; end if;
    else
      select count(*) into n from public.docs where user_id = new.user_id and col <> 'photos';
      if n >= 3000 then raise exception 'record quota reached' using errcode = 'P0001'; end if;
    end if;
  end if;
  return new;
end $$;
drop trigger if exists docs_quota on public.docs;
create trigger docs_quota before insert or update on public.docs for each row execute function public.docs_quota();

-- only real Google sign-ins (not anonymous or e-mail accounts) may store anything
create or replace function public.is_google_user() returns boolean
language sql stable set search_path = '' as $$
  select coalesce((select auth.jwt()) -> 'app_metadata' ->> 'provider', '') = 'google'
     and not coalesce(((select auth.jwt()) ->> 'is_anonymous')::boolean, false)
$$;

-- row-level security: only the signed-in owner, never anonymous visitors
alter table public.vaults enable row level security;
alter table public.docs   enable row level security;
alter table public.vaults force row level security;
alter table public.docs   force row level security;

drop policy if exists "own vault" on public.vaults;
create policy "own vault" on public.vaults for all to authenticated
  using ((select auth.uid()) = user_id and (select public.is_google_user()))
  with check ((select auth.uid()) = user_id and (select public.is_google_user()));
drop policy if exists "own docs" on public.docs;
create policy "own docs" on public.docs for all to authenticated
  using ((select auth.uid()) = user_id and (select public.is_google_user()))
  with check ((select auth.uid()) = user_id and (select public.is_google_user()));

revoke all on public.vaults, public.docs from anon, public;
grant select, insert, update, delete on public.vaults, public.docs to authenticated;

-- "계정 기록까지 모두 지우기": removes the caller's own sign-in record too (rows go with it by cascade)
create or replace function public.delete_my_account() returns void
language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'not signed in'; end if;
  delete from auth.users where id = auth.uid();
end $$;
revoke all on function public.delete_my_account() from public, anon;
grant execute on function public.delete_my_account() to authenticated;

-- data minimisation (added later): keep only email + provider ids from Google, drop name and photo
create or replace function public.strip_profile_meta(j jsonb) returns jsonb
language sql immutable set search_path = '' as $$
  select coalesce(j, '{}'::jsonb) - array['name','full_name','given_name','family_name','nickname','preferred_username','user_name','avatar_url','picture','locale','custom_claims']
$$;
create or replace function public.strip_user_profile() returns trigger
language plpgsql security definer set search_path = '' as $$
begin new.raw_user_meta_data := public.strip_profile_meta(new.raw_user_meta_data); return new; end $$;
create or replace function public.strip_identity_profile() returns trigger
language plpgsql security definer set search_path = '' as $$
begin new.identity_data := public.strip_profile_meta(new.identity_data); return new; end $$;
revoke all on function public.strip_user_profile() from public, anon, authenticated;
revoke all on function public.strip_identity_profile() from public, anon, authenticated;
drop trigger if exists strip_profile on auth.users;
create trigger strip_profile before insert or update of raw_user_meta_data on auth.users for each row execute function public.strip_user_profile();
drop trigger if exists strip_profile on auth.identities;
create trigger strip_profile before insert or update of identity_data on auth.identities for each row execute function public.strip_identity_profile();
