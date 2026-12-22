-- Security watch (2026-12-04). Applied to the live project; kept here as the record.
-- A private schema "watch" logs security-relevant changes and keeps a fingerprint of
-- access rules / functions / operators. Read by:
--   public.security_report(since)   anon, hourly GitHub workflow (.github/workflows/security-watch.yml)
--   public.operator_security()      operators only, shown in the app's settings + home banner
--   public.operator_security_ack()  operators only, hides events up to now
-- After an INTENDED change to policies, grants, functions or operators, run:
--   select watch.rebaseline();
-- Nothing here stores ids or e-mails; alerts are sentences only.

create schema if not exists watch;
revoke all on schema watch from public, anon, authenticated;

create table if not exists watch.events (
  id bigserial primary key,
  at timestamptz not null default now(),
  kind text not null,               -- operators | ddl | rebaseline | setup
  detail text not null default ''
);
create table if not exists watch.state (k text primary key, v text not null, at timestamptz not null default now());
revoke all on all tables in schema watch from public, anon, authenticated;

create or replace function watch.fingerprints() returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'policies', md5(coalesce((select string_agg(concat_ws('|', tablename, policyname, cmd, roles::text, qual, with_check), ';' order by tablename, policyname)
                              from pg_catalog.pg_policies where schemaname = 'public'), '')),
    'rls', md5(coalesce((select string_agg(concat_ws(':', c.relname, c.relrowsecurity::text, c.relforcerowsecurity::text), ';' order by c.relname)
                         from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid = c.relnamespace
                         where n.nspname = 'public' and c.relkind in ('r','p','v','m')), '')),
    'table_grants', md5(coalesce((select string_agg(concat_ws('|', grantee, table_name, privilege_type), ';' order by grantee, table_name, privilege_type)
                                  from information_schema.role_table_grants
                                  where table_schema = 'public' and grantee in ('anon','authenticated','PUBLIC')), '')),
    'functions', md5(coalesce((select string_agg(concat_ws(':', p.oid::regprocedure::text, md5(p.prosrc), p.prosecdef::text,
                                 has_function_privilege('anon', p.oid, 'execute')::text,
                                 has_function_privilege('authenticated', p.oid, 'execute')::text), ';' order by p.oid::regprocedure::text)
                               from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid = p.pronamespace
                               where n.nspname = 'public'), '')),
    'operators', md5(coalesce((select string_agg(user_id::text, ';' order by user_id) from public.operators), '')),
    'auth_triggers', md5(coalesce((select string_agg(concat_ws(':', n.nspname, c.relname, t.tgname, t.tgenabled::text), ';' order by n.nspname, c.relname, t.tgname)
                                   from pg_catalog.pg_trigger t join pg_catalog.pg_class c on c.oid = t.tgrelid
                                   join pg_catalog.pg_namespace n on n.oid = c.relnamespace
                                   where not t.tgisinternal and n.nspname in ('public','auth')), '')),
    'event_triggers', md5(coalesce((select string_agg(concat_ws(':', evtname, evtenabled::text), ';' order by evtname) from pg_catalog.pg_event_trigger), ''))
  )
$$;

create or replace function watch.rebaseline() returns void
language sql security definer set search_path = '' as $$
  insert into watch.state (k, v, at) values ('baseline', watch.fingerprints()::text, now())
  on conflict (k) do update set v = excluded.v, at = now();
  insert into watch.events (kind, detail) values ('rebaseline', '기준값을 다시 저장함');
$$;

create or replace function watch.on_operators() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  insert into watch.events (kind, detail) values ('operators', tg_op || ' (운영자 목록 변경)');
  return null;
end $$;
create or replace trigger watch_operators after insert or update or delete on public.operators
  for each statement execute function watch.on_operators();

create or replace function watch.on_ddl() returns event_trigger
language plpgsql security definer set search_path = '' as $$
declare r record;
begin
  for r in select * from pg_catalog.pg_event_trigger_ddl_commands() loop
    if r.schema_name in ('public', 'watch') then
      insert into watch.events (kind, detail)
      values ('ddl', r.command_tag || ' ' || coalesce(r.object_identity, '') || ' (실행: ' || session_user || ')');
    end if;
  end loop;
end $$;
create or replace function watch.on_drop() returns event_trigger
language plpgsql security definer set search_path = '' as $$
declare r record;
begin
  for r in select * from pg_catalog.pg_event_trigger_dropped_objects() loop
    if r.schema_name in ('public', 'watch') and r.original then
      insert into watch.events (kind, detail)
      values ('ddl', 'DROP ' || r.object_type || ' ' || coalesce(r.object_identity, '') || ' (실행: ' || session_user || ')');
    end if;
  end loop;
end $$;
create event trigger watch_ddl on ddl_command_end execute function watch.on_ddl();
create event trigger watch_drop on sql_drop execute function watch.on_drop();

create or replace function watch.report(p_since timestamptz) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare
  since timestamptz := greatest(coalesce(p_since, now() - interval '70 minutes'), now() - interval '7 days');
  base jsonb; cur jsonb; fk text; out_ev jsonb; drift jsonb := '[]'::jsonb; spikes jsonb := '[]'::jsonb;
  n bigint; names jsonb := jsonb_build_object(
    'policies', '데이터 접근 규칙(RLS 정책)이 바뀜',
    'rls', '데이터 잠금(RLS) 설정이 바뀜',
    'table_grants', '표 접근 권한이 바뀜',
    'functions', '서버 함수 내용이나 실행 권한이 바뀜',
    'operators', '운영자 목록이 바뀜',
    'auth_triggers', '로그인/보안 트리거가 바뀌거나 꺼짐',
    'event_triggers', '감시 장치(이벤트 트리거)가 바뀌거나 꺼짐');
begin
  select coalesce(jsonb_agg(jsonb_build_object('at', at, 'kind', kind, 'detail', detail) order by id), '[]'::jsonb)
    into out_ev from watch.events where at >= since and kind not in ('rebaseline', 'setup');

  select v::jsonb into base from watch.state s where s.k = 'baseline';
  cur := watch.fingerprints();
  if base is null then
    drift := jsonb_build_array('기준값이 없음 (감시 장치가 초기화됐을 수 있음)');
  else
    for fk in select jsonb_object_keys(cur) loop
      if base->>fk is distinct from cur->>fk then drift := drift || to_jsonb(names->>fk); end if;
    end loop;
  end if;

  select count(*) into n from auth.users where created_at >= now() - interval '1 hour';
  if n > 30 then spikes := spikes || to_jsonb('최근 1시간 신규 가입 ' || n || '명 (평소보다 매우 많음)'); end if;
  select count(*) into n from public.docs where updated_at >= now() - interval '1 hour';
  if n > 3000 then spikes := spikes || to_jsonb('최근 1시간 기록 저장 ' || n || '건 (대량 저장)'); end if;
  select coalesce(max(c), 0) into n from (select count(*) c from public.docs where updated_at >= now() - interval '1 hour' group by user_id) s;
  if n > 800 then spikes := spikes || to_jsonb('한 계정이 1시간에 ' || n || '건 저장'); end if;
  select coalesce(max(ls.n), 0) into n from public.local_starts ls where ls.day = (now() at time zone 'Asia/Seoul')::date;
  if n > 500 then spikes := spikes || to_jsonb('오늘 로그인 없이 시작 ' || n || '회 (비정상적으로 많음)'); end if;

  return jsonb_build_object('ok', true, 'checked_at', now(), 'since', since, 'events', out_ev, 'drift', drift, 'spikes', spikes);
end $$;
revoke all on all functions in schema watch from public, anon, authenticated;

create or replace function public.security_report(p_since timestamptz) returns jsonb
language sql stable security definer set search_path = '' as $$ select watch.report(p_since) $$;
revoke all on function public.security_report(timestamptz) from public, authenticated;
grant execute on function public.security_report(timestamptz) to anon;

create or replace function public.operator_security() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare uid uuid := auth.uid(); ack timestamptz;
begin
  if uid is null or not exists (select 1 from public.operators where user_id = uid) then return null; end if;
  select v::timestamptz into ack from watch.state where k = 'ack';
  return watch.report(greatest(coalesce(ack, now() - interval '7 days'), now() - interval '7 days')) || jsonb_build_object('ack', ack);
end $$;
create or replace function public.operator_security_ack() returns void
language plpgsql security definer set search_path = '' as $$
declare uid uuid := auth.uid();
begin
  if uid is null or not exists (select 1 from public.operators where user_id = uid) then raise exception 'not allowed'; end if;
  insert into watch.state (k, v, at) values ('ack', now()::text, now())
  on conflict (k) do update set v = excluded.v, at = now();
end $$;
revoke all on function public.operator_security(), public.operator_security_ack() from public, anon;
grant execute on function public.operator_security(), public.operator_security_ack() to authenticated;

select watch.rebaseline();

-- 2026-12-04: one data snapshot per day for the operator's "기록·사진 수 변화" chart.
-- Recorded by the hourly watcher call (the last call of the day wins). Counts only.
create table if not exists watch.data_daily (
  day date primary key,
  db_bytes bigint not null, bytes bigint not null, entries int not null, photos int not null,
  users int not null, local_total int not null, at timestamptz not null default now()
);
revoke all on watch.data_daily from public, anon, authenticated;
create or replace function watch.snap() returns void
language sql security definer set search_path = '' as $$
  insert into watch.data_daily (day, db_bytes, bytes, entries, photos, users, local_total, at)
  select (now() at time zone 'Asia/Seoul')::date, pg_database_size(current_database()),
         (select coalesce(sum(octet_length(body::text)), 0) from public.docs),
         (select count(*) from public.docs where col = 'entries'),
         (select count(*) from public.docs where col = 'photos'),
         (select count(*) from auth.users),
         (select coalesce(sum(n), 0) from public.local_starts), now()
  on conflict (day) do update set db_bytes = excluded.db_bytes, bytes = excluded.bytes, entries = excluded.entries,
    photos = excluded.photos, users = excluded.users, local_total = excluded.local_total, at = excluded.at;
$$;
revoke all on function watch.snap() from public, anon, authenticated;
create or replace function public.security_report(p_since timestamptz) returns jsonb
language plpgsql volatile security definer set search_path = '' as $$
begin
  perform watch.snap();
  return watch.report(p_since);
end $$;
-- operator_stats() gained:  'data', (select jsonb_agg({d, db, b, e, p} order by day) from watch.data_daily where day > today - 31)
-- [test] drills: set local watch.test = 'on' inside a transaction; watch.tag() prefixes logged events with "[test] ".
-- 2026-12-04: past 30 days back-filled as estimates (est = true) from docs.updated_at / auth.users.created_at;
-- operator_stats 'data' items carry 'x' = est.
alter table watch.data_daily add column if not exists est boolean not null default false;
-- 2026-12-04: watch.snap() also stores watch.state 'last_check' (heartbeat of the hourly check);
-- operator_stats gained 'last_check', 'near_quota' (accounts over 80% of a storage limit) and 'top_pct'.
-- 2026-12-04: operator_stats excludes operator accounts from user counts (users, new_*, active_*, synced_7, with_diary, daily n).
-- 2026-12-04 drill 2 follow-ups:
--  * count_local_start: at most 10 signals a minute site-wide (watch.rate) and 1000 a day.
--  * watch.on_ddl also logs policy changes and GRANT/REVOKE (commands without a schema of their own).
-- 2026-12-08: Edge Function unlock-pepper retired (returns 410, reads no secret); client code removed. Daily outside check: .github/workflows/security-drill.yml (05:41 KST).
-- 2026-12-08: finished drills are kept as kind 'drilllog' (not alerts); operator_security() returns them as 'drills' (14 days).
-- 2026-12-14: public.security_status() (anon+authenticated): live state ok/review; runs the check itself when the hourly one is >3h late.

-- ===== 2026-12-21 [보안 훈련 4] 내부 시험 후 정리 =====
-- anon/authenticated kept TRUNCATE/REFERENCES/TRIGGER/MAINTAIN on tables through postgres' default privileges
revoke truncate, references, trigger, maintain on all tables in schema public from anon, authenticated;
alter default privileges for role postgres in schema public revoke truncate, references, trigger, maintain on tables from anon, authenticated;
-- watch.fingerprints() now also hashes pg_default_acl ('default_acl'),
-- and watch.report() names it '새로 만드는 표·함수의 기본 권한이 바뀜'. Then: select watch.rebaseline();

-- ===== 2026-12-23 혈액 보유량 기능 제거 =====
-- The Red Cross site started refusing server (datacenter) access on 2026-12-21, from the US and from Seoul alike.
-- The blood stock card was removed from the app; edge function blood-stock now only answers 410.
-- public.ext_cache (its cache, RLS on, no anon/authenticated access) is to be dropped:
--   drop table if exists public.ext_cache;
