-- =========================================================
-- SRT Gestionale: database Supabase
-- Da incollare UNA volta in Supabase > SQL Editor > New query > Run
-- =========================================================

-- Tutti i dati del team (task, calendario, gare, sponsor, spese, file, novità)
create table if not exists public.docs (
  col text not null,
  id text not null,
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  primary key (col, id)
);

-- Profili del team: uno per account. "approvato" lo decide un membro già approvato.
create table if not exists public.members (
  id uuid primary key references auth.users(id) on delete cascade,
  data jsonb not null default '{}'::jsonb,
  approvato boolean not null default false,
  updated_at timestamptz not null default now()
);

-- Funzioni di controllo (girano con permessi propri per evitare cicli nelle regole)
create or replace function public.sono_approvato() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.members where id = auth.uid() and approvato);
$$;

-- Il primo che si registra diventa approvato in automatico; dopo, no.
create or replace function public.diventa_primo_admin() returns boolean
language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from public.members where approvato) then return false; end if;
  update public.members set approvato = true where id = auth.uid();
  return found;
end $$;
grant execute on function public.sono_approvato() to authenticated;
grant execute on function public.diventa_primo_admin() to authenticated;

-- Permessi di base per chi ha fatto l'accesso (le regole sotto decidono cosa vede)
grant usage on schema public to authenticated;
grant select, insert, update, delete on public.docs to authenticated;
grant select, insert, update, delete on public.members to authenticated;

alter table public.docs enable row level security;
alter table public.members enable row level security;

-- Economia (sponsor e spese): solo reparto Sponsor, prof e admin (il primo iscritto)
create or replace function public.puo_economia() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.members m
    where m.id = auth.uid() and m.approvato and (
      m.data->>'reparto' = 'sponsor' or m.data->>'tipo' = 'prof'
      or m.id = (select id from public.members where approvato order by coalesce((data->>'dal')::bigint, 0) limit 1)
    ));
$$;
grant execute on function public.puo_economia() to authenticated;
drop policy if exists docs_team on public.docs;
create policy docs_team on public.docs for all to authenticated
  using (public.sono_approvato() and (col not in ('sponsor','spese') or public.puo_economia()))
  with check (public.sono_approvato() and (col not in ('sponsor','spese') or public.puo_economia()));

-- members
drop policy if exists mem_leggi on public.members;
create policy mem_leggi on public.members for select to authenticated
  using (id = auth.uid() or public.sono_approvato());
drop policy if exists mem_crea on public.members;
create policy mem_crea on public.members for insert to authenticated
  with check (id = auth.uid() and approvato = false);
drop policy if exists mem_modifica on public.members;
create policy mem_modifica on public.members for update to authenticated
  using (id = auth.uid() or public.sono_approvato())
  with check (public.sono_approvato() or (id = auth.uid() and approvato = false));
drop policy if exists mem_elimina on public.members;
create policy mem_elimina on public.members for delete to authenticated
  using (public.sono_approvato());

-- Aggiornamenti in tempo reale
alter table public.docs replica identity full;
alter table public.members replica identity full;
do $$ begin
  begin alter publication supabase_realtime add table public.docs; exception when duplicate_object then null; end;
  begin alter publication supabase_realtime add table public.members; exception when duplicate_object then null; end;
end $$;

-- Archivio file (privato, max 50 MB a file)
insert into storage.buckets (id, name, public, file_size_limit)
values ('file', 'file', false, 52428800)
on conflict (id) do update set file_size_limit = excluded.file_size_limit;

drop policy if exists file_leggi on storage.objects;
create policy file_leggi on storage.objects for select to authenticated
  using (bucket_id = 'file' and public.sono_approvato());
drop policy if exists file_carica on storage.objects;
create policy file_carica on storage.objects for insert to authenticated
  with check (bucket_id = 'file' and public.sono_approvato());
drop policy if exists file_modifica on storage.objects;
create policy file_modifica on storage.objects for update to authenticated
  using (bucket_id = 'file' and public.sono_approvato());
drop policy if exists file_elimina on storage.objects;
create policy file_elimina on storage.objects for delete to authenticated
  using (bucket_id = 'file' and public.sono_approvato());
