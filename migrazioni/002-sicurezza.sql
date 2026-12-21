-- =========================================================
-- SRT Gestionale – Sicurezza (da eseguire una volta in SQL Editor)
-- - Economia (sponsor, spese) visibile solo a reparto Sponsor, prof e admin
-- - Solo admin e prof approvano le persone e cambiano reparto/ruolo di prof
-- - Nessuno può farsi admin da solo o cambiarsi reparto per vedere l'economia
-- =========================================================

-- Data di iscrizione decisa dal server (non modificabile dal sito)
alter table public.members add column if not exists creato timestamptz not null default now();

-- Admin = il primo iscritto approvato
create or replace function public.admin_id() returns uuid
language sql stable security definer set search_path = public as $$
  select id from public.members where approvato order by creato, id limit 1;
$$;

-- Gestori: admin e prof approvati
create or replace function public.sono_gestore() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.members m where m.id = auth.uid() and m.approvato
    and (m.data->>'tipo' = 'prof' or m.id = public.admin_id()));
$$;

create or replace function public.puo_economia() returns boolean
language sql stable security definer set search_path = public as $$
  select public.sono_gestore() or exists (select 1 from public.members m
    where m.id = auth.uid() and m.approvato and m.data->>'reparto' = 'sponsor');
$$;

-- Il primo iscritto diventa admin (solo se non c'è ancora nessuno approvato)
create or replace function public.diventa_primo_admin() returns boolean
language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from public.members where approvato) then return false; end if;
  perform set_config('srt.bypass', 'on', true);
  update public.members set approvato = true where id = auth.uid();
  return found;
end $$;

-- Protezione dei profili
create or replace function public.proteggi_members() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if current_setting('srt.bypass', true) = 'on' then return new; end if;
  if tg_op = 'INSERT' then
    new.approvato := false;
    new.creato := now();
    return new;
  end if;
  new.creato := old.creato;
  if public.sono_gestore() then return new; end if;
  if new.id <> auth.uid() then raise exception 'Solo un amministratore può modificare gli altri profili'; end if;
  if new.approvato is distinct from old.approvato
     or (new.data->>'reparto') is distinct from (old.data->>'reparto')
     or (new.data->>'tipo') is distinct from (old.data->>'tipo') then
    raise exception 'Reparto, tipo e approvazione li cambia solo un amministratore';
  end if;
  return new;
end $$;
drop trigger if exists proteggi_members on public.members;
create trigger proteggi_members before insert or update on public.members
  for each row execute function public.proteggi_members();

grant execute on function public.admin_id() to authenticated;
grant execute on function public.sono_gestore() to authenticated;
grant execute on function public.puo_economia() to authenticated;

-- Regole sulle tabelle
drop policy if exists docs_team on public.docs;
create policy docs_team on public.docs for all to authenticated
  using (public.sono_approvato() and (col not in ('sponsor','spese') or public.puo_economia()))
  with check (public.sono_approvato() and (col not in ('sponsor','spese') or public.puo_economia()));

drop policy if exists mem_modifica on public.members;
create policy mem_modifica on public.members for update to authenticated
  using (id = auth.uid() or public.sono_gestore())
  with check (id = auth.uid() or public.sono_gestore());
drop policy if exists mem_elimina on public.members;
create policy mem_elimina on public.members for delete to authenticated
  using (public.sono_gestore() and id <> public.admin_id());

-- Nessuno usa queste tabelle senza login
revoke all on public.docs from anon;
revoke all on public.members from anon;
