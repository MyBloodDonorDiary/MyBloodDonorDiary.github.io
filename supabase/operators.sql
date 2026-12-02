-- 나의 헌혈 일기 · operator statistics (counts only; diary contents stay encrypted)
-- Add an operator: insert into public.operators (user_id) select id from auth.users where email = '...';
create table if not exists public.operators (
  user_id uuid primary key references auth.users (id) on delete cascade,
  added_at timestamptz not null default now()
);
alter table public.operators enable row level security;
alter table public.operators force row level security;
revoke all on public.operators from anon, authenticated, public;

create or replace function public.operator_stats()
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare uid uuid := auth.uid();
begin
  if uid is null or not exists (select 1 from public.operators where user_id = uid) then return null; end if;
  return jsonb_build_object(
    'users',      (select count(*) from auth.users),
    'with_diary', (select count(*) from public.vaults),
    'new_7',      (select count(*) from auth.users where created_at > now() - interval '7 days'),
    'new_30',     (select count(*) from auth.users where created_at > now() - interval '30 days'),
    'active_1',   (select count(*) from auth.users where last_sign_in_at > now() - interval '1 day'),
    'active_7',   (select count(*) from auth.users where last_sign_in_at > now() - interval '7 days'),
    'active_30',  (select count(*) from auth.users where last_sign_in_at > now() - interval '30 days'),
    'synced_7',   (select count(distinct user_id) from public.docs where updated_at > now() - interval '7 days'),
    'entries',    (select count(*) from public.docs where col = 'entries'),
    'photos',     (select count(*) from public.docs where col = 'photos'),
    'bytes',      (select coalesce(sum(octet_length(body::text)), 0) from public.docs),
    'db_bytes',   pg_database_size(current_database()),
    'daily', (select coalesce(jsonb_agg(jsonb_build_object('d', to_char(gs, 'YYYY-MM-DD'), 'n',
               (select count(*) from auth.users u where (u.created_at at time zone 'Asia/Seoul')::date = gs::date)) order by gs), '[]'::jsonb)
             from generate_series((now() at time zone 'Asia/Seoul')::date - 29, (now() at time zone 'Asia/Seoul')::date, interval '1 day') gs)
  );
end $$;
revoke all on function public.operator_stats() from public, anon;
grant execute on function public.operator_stats() to authenticated;

-- operator accounts cannot withdraw (remove the row from operators first)
create or replace function public.delete_my_account() returns void
language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'not signed in'; end if;
  if exists (select 1 from public.operators where user_id = auth.uid()) then
    raise exception 'operator account cannot be deleted' using errcode = '42501';
  end if;
  delete from auth.users where id = auth.uid();
end $$;
