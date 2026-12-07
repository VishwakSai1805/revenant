-- Revenant relay: capability-addressed mailboxes holding opaque ciphertext.
-- Applied to the Supabase project as migration "revenant_relay_mailboxes".
-- No table is readable or writable directly. Access is only through the
-- rv_* functions, and each one requires the 256-bit mailbox token.

create table public.rv_mailboxes (
  id bigint generated always as identity primary key,
  token_hash bytea not null unique,
  created_at timestamptz not null default now(),
  agent_seen timestamptz,
  phone_seen timestamptz
);

create table public.rv_envelopes (
  id bigint generated always as identity primary key,
  mailbox_id bigint not null references public.rv_mailboxes(id) on delete cascade,
  dir smallint not null check (dir in (0, 1)),      -- 0 = phone->agent, 1 = agent->phone
  body text not null check (char_length(body) between 1 and 120000),
  created_at timestamptz not null default now()
);

create index rv_envelopes_fetch on public.rv_envelopes (mailbox_id, dir, id);

alter table public.rv_mailboxes enable row level security;
alter table public.rv_envelopes enable row level security;
revoke all on public.rv_mailboxes from anon, authenticated;
revoke all on public.rv_envelopes from anon, authenticated;

create function public.rv_mailbox_id(p_token text) returns bigint
language sql stable security definer set search_path = '' as $$
  select m.id from public.rv_mailboxes m
  where m.token_hash = sha256(convert_to(p_token, 'UTF8'))
$$;

create function public.rv_open(p_token text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if p_token is null or char_length(p_token) < 40 or char_length(p_token) > 128 then
    raise exception 'bad token' using errcode = '22023';
  end if;
  if (select count(*) from public.rv_mailboxes) >= 5000 then
    raise exception 'relay full' using errcode = '53400';
  end if;
  insert into public.rv_mailboxes (token_hash)
  values (sha256(convert_to(p_token, 'UTF8')))
  on conflict (token_hash) do nothing;
end $$;

create function public.rv_post(p_token text, p_dir integer, p_body text) returns bigint
language plpgsql security definer set search_path = '' as $$
declare
  mid bigint;
  new_id bigint;
begin
  mid := public.rv_mailbox_id(p_token);
  if mid is null then
    raise exception 'no mailbox' using errcode = '42501';
  end if;
  if p_dir not in (0, 1) then
    raise exception 'bad dir' using errcode = '22023';
  end if;
  delete from public.rv_envelopes e
   where e.mailbox_id = mid and e.created_at < now() - interval '24 hours';
  if (select count(*) from public.rv_envelopes e where e.mailbox_id = mid) >= 400 then
    raise exception 'mailbox full' using errcode = '53400';
  end if;
  insert into public.rv_envelopes (mailbox_id, dir, body)
  values (mid, p_dir::smallint, p_body)
  returning id into new_id;
  return new_id;
end $$;

-- p_dir = 0 is the agent reading, p_dir = 1 is the phone reading. Everything
-- up to p_after is treated as acknowledged and deleted.
create function public.rv_fetch(p_token text, p_dir integer, p_after bigint) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  mid bigint;
  peer_seen timestamptz;
  envs jsonb;
  pending integer;
begin
  mid := public.rv_mailbox_id(p_token);
  if mid is null then
    raise exception 'no mailbox' using errcode = '42501';
  end if;
  if p_dir not in (0, 1) then
    raise exception 'bad dir' using errcode = '22023';
  end if;

  if p_dir = 0 then
    update public.rv_mailboxes m set agent_seen = now() where m.id = mid
      returning m.phone_seen into peer_seen;
  else
    update public.rv_mailboxes m set phone_seen = now() where m.id = mid
      returning m.agent_seen into peer_seen;
  end if;

  delete from public.rv_envelopes e
   where e.mailbox_id = mid and e.dir = p_dir and e.id <= coalesce(p_after, 0);

  select coalesce(jsonb_agg(jsonb_build_object(
           'id', q.id,
           'body', q.body,
           'age_ms', (extract(epoch from (now() - q.created_at)) * 1000)::bigint
         ) order by q.id), '[]'::jsonb)
    into envs
    from (
      select e.id, e.body, e.created_at
        from public.rv_envelopes e
       where e.mailbox_id = mid and e.dir = p_dir and e.id > coalesce(p_after, 0)
       order by e.id
       limit 50
    ) q;

  select count(*) into pending
    from public.rv_envelopes e
   where e.mailbox_id = mid and e.dir = 1 - p_dir;

  return jsonb_build_object(
    'env', envs,
    'peer_age_ms', case when peer_seen is null then null
                        else (extract(epoch from (now() - peer_seen)) * 1000)::bigint end,
    'pending', pending
  );
end $$;

create function public.rv_close(p_token text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  delete from public.rv_mailboxes m
   where m.token_hash = sha256(convert_to(p_token, 'UTF8'));
end $$;

revoke execute on function public.rv_mailbox_id(text) from public, anon, authenticated;
revoke execute on function public.rv_open(text) from public;
revoke execute on function public.rv_post(text, integer, text) from public;
revoke execute on function public.rv_fetch(text, integer, bigint) from public;
revoke execute on function public.rv_close(text) from public;
grant execute on function public.rv_open(text) to anon, authenticated;
grant execute on function public.rv_post(text, integer, text) to anon, authenticated;
grant execute on function public.rv_fetch(text, integer, bigint) to anon, authenticated;
grant execute on function public.rv_close(text) to anon, authenticated;
