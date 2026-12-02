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
