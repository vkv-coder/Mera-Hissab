-- Mera Hisaab admin panel was a non-functional shell:
--   1. admin.html never loaded @supabase/supabase-js at all (no <script> tag)
--   2. its user list used a raw anon-key REST call, but mh_users RLS only
--      allows a row's owner (auth.uid()=id) to read it -- admin would see
--      zero rows even if the script loaded
--   3. its Upgrade/Extend Trial modal called sbWrite(), which is hard-wired
--      to bail out with "Write actions require Edge Function setup" because
--      EDGE_FN_URL was left blank -- no backend ever existed for it
--   4. trial length was hardcoded to 7 days here vs the real 30 in index.html
--   5. there was no trial_extended_days column, so "Extend Trial" had
--      nothing to write to even if wired up
-- This migration adds a real SECURITY DEFINER RPC backend, matching the
-- bcrypt-password-in-table pattern already used by reminder/consultrack.

alter table mh_users add column if not exists trial_extended_days integer not null default 0;

-- ---------- Admin auth ----------
-- Password stored as a bcrypt hash, never in code. Set the actual value with
-- a separate, never-committed statement:
--   update mh_admin_secret set password_hash = crypt('yournewpassword', gen_salt('bf')) where id = true;
create table if not exists mh_admin_secret (
  id boolean primary key default true,
  password_hash text,
  constraint mh_admin_secret_single_row check (id)
);
insert into mh_admin_secret (id, password_hash) values (true, null) on conflict (id) do nothing;

create or replace function public.mh_admin_check_password(p_password text)
returns boolean
language plpgsql
security definer
set search_path to 'public', 'extensions'
as $function$
declare v_hash text;
begin
  select password_hash into v_hash from mh_admin_secret where id = true;
  return v_hash is not null and v_hash = crypt(p_password, v_hash);
end;
$function$;

-- ---------- Admin: list all users (bypasses the owner-only RLS policy) ----------
create or replace function public.mh_admin_list_users(p_admin_password text)
returns setof mh_users
language plpgsql
security definer
set search_path to 'public', 'extensions'
as $function$
begin
  if not mh_admin_check_password(p_admin_password) then raise exception 'Unauthorized'; end if;
  return query select * from mh_users order by created_at desc;
end;
$function$;

-- ---------- Admin: set a user's plan directly (manual/offline payment) ----------
create or replace function public.mh_admin_set_plan(p_admin_password text, p_user_id uuid, p_plan text)
returns void
language plpgsql
security definer
set search_path to 'public', 'extensions'
as $function$
begin
  if not mh_admin_check_password(p_admin_password) then raise exception 'Unauthorized'; end if;
  if p_plan not in ('free','free_paid','premium','family') then raise exception 'Invalid plan'; end if;
  update mh_users set
    plan = p_plan,
    free_paid_at = case when p_plan in ('free_paid','premium','family') and free_paid_at is null then now() else free_paid_at end,
    premium_since = case when p_plan in ('premium','family') and premium_since is null then now() else premium_since end
  where id = p_user_id;
end;
$function$;

-- ---------- Admin: extend a user's free trial ----------
create or replace function public.mh_admin_extend_trial(p_admin_password text, p_user_id uuid, p_days int)
returns void
language plpgsql
security definer
set search_path to 'public', 'extensions'
as $function$
begin
  if not mh_admin_check_password(p_admin_password) then raise exception 'Unauthorized'; end if;
  update mh_users set trial_extended_days = coalesce(trial_extended_days,0) + p_days where id = p_user_id;
end;
$function$;
