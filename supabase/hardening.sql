-- Applied after schema.sql / unlock.sql / operators.sql (review fixes, 2026-12-02)

-- Google profile minimisation: keep only email + provider ids (name and picture are dropped on arrival)
create or replace function public.minimize_user_meta(m jsonb) returns jsonb
language sql immutable set search_path = '' as $$
  select coalesce((select jsonb_object_agg(k, v) from jsonb_each(coalesce(m, '{}'::jsonb)) as e(k, v)
                   where k in ('email', 'email_verified', 'phone_verified', 'sub', 'iss', 'provider_id')), '{}'::jsonb)
$$;
create or replace function public.minimize_auth_user() returns trigger
language plpgsql security definer set search_path = '' as $$
begin new.raw_user_meta_data := public.minimize_user_meta(new.raw_user_meta_data); return new; end $$;
create or replace function public.minimize_auth_identity() returns trigger
language plpgsql security definer set search_path = '' as $$
begin new.identity_data := public.minimize_user_meta(new.identity_data); return new; end $$;
drop trigger if exists minimize_profile on auth.users;
create trigger minimize_profile before insert or update of raw_user_meta_data on auth.users
  for each row execute function public.minimize_auth_user();
drop trigger if exists minimize_profile on auth.identities;
create trigger minimize_profile before insert or update of identity_data on auth.identities
  for each row execute function public.minimize_auth_identity();

-- unlock_with only opens v2 (peppered) slots; the old v1 setter is no longer callable
-- (full body: see unlock.sql, with "and ver = 2" added to the slot lookup)
revoke all on function public.set_unlock(text,text,integer,text,jsonb,text) from public, anon, authenticated;

-- least privilege
revoke truncate, references, trigger on public.vaults, public.docs from authenticated, anon;
revoke execute on function public.strip_profile_meta(jsonb), public.minimize_user_meta(jsonb),
  public.touch_updated_at(), public.docs_quota() from anon, public;
revoke execute on function public.is_google_user() from anon, public;
grant execute on function public.is_google_user() to authenticated;   -- used by the RLS policies

-- 2026-12-02: cross-device PIN unlock removed. New devices join with the recovery code only,
-- so nothing a 6-digit PIN can open is kept on the server.
delete from public.unlock_slots;
delete from public.unlock_proof;
revoke execute on function public.set_unlock_v2(text,text,integer,text,jsonb,text,text) from authenticated, anon, public;
revoke execute on function public.unlock_with(text,text) from authenticated, anon, public;
revoke execute on function public.unlock_info() from authenticated, anon, public;
-- the edge function unlock-pepper is no longer called by the app

-- 2026-12-02: smaller storage. Photos <= 150 KB stored text (app re-encodes to <= 100 KB),
-- other records <= 32 KB, 15 MB per account, 100 photos, 3000 records.
-- (full function body: see docs_quota in the live DB / schema.sql with these limits)

-- 2026-12-02: device-only starts are counted anonymously (one empty signal per device, date count only)
create table if not exists public.local_starts (day date primary key, n int not null default 0);
alter table public.local_starts enable row level security;
alter table public.local_starts force row level security;
revoke all on public.local_starts from anon, authenticated, public;
create or replace function public.count_local_start() returns void
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.local_starts as t (day, n) values ((now() at time zone 'Asia/Seoul')::date, 1)
  on conflict (day) do update set n = t.n + 1 where t.n < 5000;
end $$;
revoke all on function public.count_local_start() from public;
grant execute on function public.count_local_start() to anon, authenticated;
-- operator_stats now also returns local_total, local_7, local_30 and daily[].l
