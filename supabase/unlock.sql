-- 나의 헌혈 일기 · account-level PIN and question unlock (Google sign-in accounts)
-- A new device opens the diary with the same PIN (or the PIN-reset question) instead of a recovery code.
-- The browser derives a verifier and a wrapping key from the PIN with PBKDF2; the server keeps only
-- the verifier and the wrapped data key, hands the wrapped key out only for a matching verifier,
-- and counts wrong tries per account (5 wrong → 15-minute waits, 10 wrong → blocked until reset).
create table if not exists public.unlock_slots (
  user_id      uuid not null references auth.users (id) on delete cascade,
  kind         text not null check (kind in ('pin', 'answer')),
  salt         text not null check (length(salt) between 16 and 64),
  iter         int  not null check (iter between 100000 and 2000000),
  verifier     text not null check (verifier ~ '^[0-9a-f]{64}$'),
  wrap         jsonb not null check (octet_length(wrap::text) < 1000),
  question     text check (question is null or length(question) <= 120),
  fails        int  not null default 0,
  locked_until timestamptz,
  updated_at   timestamptz not null default now(),
  primary key (user_id, kind)
);
alter table public.unlock_slots enable row level security;
alter table public.unlock_slots force row level security;
revoke all on public.unlock_slots from anon, authenticated, public;   -- reachable only through the functions below

create or replace function public.set_unlock(p_kind text, p_salt text, p_iter int, p_verifier text, p_wrap jsonb, p_question text default null)
returns void language plpgsql security definer set search_path = '' as $$
declare uid uuid := auth.uid();
begin
  if uid is null or not public.is_google_user() then raise exception 'not allowed'; end if;
  insert into public.unlock_slots (user_id, kind, salt, iter, verifier, wrap, question)
  values (uid, p_kind, p_salt, p_iter, p_verifier, p_wrap, p_question)
  on conflict (user_id, kind) do update
    set salt = excluded.salt, iter = excluded.iter, verifier = excluded.verifier, wrap = excluded.wrap,
        question = excluded.question, fails = 0, locked_until = null, updated_at = now();
end $$;

create or replace function public.unlock_info()
returns jsonb language sql stable security definer set search_path = '' as $$
  select coalesce(jsonb_agg(jsonb_build_object('kind', kind, 'salt', salt, 'iter', iter, 'question', question,
           'blocked', fails >= 10, 'wait_until', locked_until)), '[]'::jsonb)
  from public.unlock_slots where user_id = auth.uid() and public.is_google_user()
$$;

create or replace function public.unlock_with(p_kind text, p_verifier text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare uid uuid := auth.uid(); r public.unlock_slots%rowtype; n int;
begin
  if uid is null or not public.is_google_user() then return jsonb_build_object('ok', false, 'code', 'none'); end if;
  select * into r from public.unlock_slots where user_id = uid and kind = p_kind for update;
  if not found then return jsonb_build_object('ok', false, 'code', 'none'); end if;
  if r.fails >= 10 then return jsonb_build_object('ok', false, 'code', 'blocked'); end if;
  if r.locked_until is not null and r.locked_until > now() then
    return jsonb_build_object('ok', false, 'code', 'wait', 'wait_s', ceil(extract(epoch from r.locked_until - now())));
  end if;
  if r.verifier = p_verifier then
    update public.unlock_slots set fails = 0, locked_until = null where user_id = uid and kind = p_kind;
    return jsonb_build_object('ok', true, 'wrap', r.wrap);
  end if;
  n := r.fails + 1;
  update public.unlock_slots
     set fails = n, locked_until = case when n >= 5 then now() + interval '15 minutes' else null end
   where user_id = uid and kind = p_kind;
  return jsonb_build_object('ok', false, 'code', case when n >= 10 then 'blocked' else 'wrong' end, 'left', greatest(0, 10 - n));
end $$;

revoke all on function public.set_unlock(text, text, int, text, jsonb, text) from public, anon;
revoke all on function public.unlock_info() from public, anon;
revoke all on function public.unlock_with(text, text) from public, anon;
grant execute on function public.set_unlock(text, text, int, text, jsonb, text) to authenticated;
grant execute on function public.unlock_info() to authenticated;
grant execute on function public.unlock_with(text, text) to authenticated;

-- ===== v2 (applied after the first version) =====
-- Slots are mixed with a server pepper from the Edge Function `unlock-pepper` (secret UNLOCK_PEPPER, not in the DB),
-- and replacing a slot needs proof that the caller holds the diary key (server keeps only SHA-256 of the proof).
alter table public.unlock_slots add column if not exists ver int not null default 1;
create table if not exists public.unlock_proof (
  user_id    uuid primary key references auth.users (id) on delete cascade,
  proof_hash text not null check (proof_hash ~ '^[0-9a-f]{64}$')
);
alter table public.unlock_proof enable row level security;
alter table public.unlock_proof force row level security;
revoke all on public.unlock_proof from anon, authenticated, public;
create or replace function public.set_unlock_v2(p_kind text, p_salt text, p_iter int, p_verifier text, p_wrap jsonb, p_question text, p_proof text)
returns void language plpgsql security definer set search_path = '' as $$
declare uid uuid := auth.uid(); h text; cur text;
begin
  if uid is null or not public.is_google_user() then raise exception 'not allowed'; end if;
  if p_proof is null or p_proof !~ '^[0-9a-f]{64}$' then raise exception 'proof required'; end if;
  h := encode(sha256(decode(p_proof, 'hex')), 'hex');
  select proof_hash into cur from public.unlock_proof where user_id = uid for update;
  if cur is null then insert into public.unlock_proof (user_id, proof_hash) values (uid, h);
  elsif cur <> h then raise exception 'proof mismatch'; end if;
  insert into public.unlock_slots (user_id, kind, salt, iter, verifier, wrap, question, ver)
  values (uid, p_kind, p_salt, p_iter, p_verifier, p_wrap, p_question, 2)
  on conflict (user_id, kind) do update
    set salt = excluded.salt, iter = excluded.iter, verifier = excluded.verifier, wrap = excluded.wrap,
        question = excluded.question, ver = 2, fails = 0, locked_until = null, updated_at = now();
end $$;
create or replace function public.unlock_info()
returns jsonb language sql stable security definer set search_path = '' as $$
  select coalesce(jsonb_agg(jsonb_build_object('kind', kind, 'salt', salt, 'iter', iter, 'question', question, 'ver', ver,
           'blocked', fails >= 10, 'wait_until', locked_until, 'at', updated_at)), '[]'::jsonb)
  from public.unlock_slots where user_id = auth.uid() and public.is_google_user()
$$;
revoke all on function public.set_unlock(text, text, int, text, jsonb, text) from authenticated;
revoke all on function public.set_unlock_v2(text, text, int, text, jsonb, text, text) from public, anon;
grant execute on function public.set_unlock_v2(text, text, int, text, jsonb, text, text) to authenticated;
