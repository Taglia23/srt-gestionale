-- =========================================================
-- SRT Gestionale – Ex membri in sola lettura
-- Gli ex membri vedono tutto (anche l'economia) ma non possono modificare niente.
-- Da eseguire una volta in Supabase > SQL Editor > New query > Run
-- =========================================================

create or replace function public.sono_ex_membro() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.members m
    where m.id = auth.uid() and m.approvato and m.data->>'tipo' = 'alumni');
$$;
grant execute on function public.sono_ex_membro() to authenticated;

-- Dati del team: lettura per tutti gli approvati (economia: sponsor, prof, admin, ex membri)
drop policy if exists docs_team on public.docs;
drop policy if exists docs_leggi on public.docs;
drop policy if exists docs_scrivi on public.docs;
drop policy if exists docs_modifica on public.docs;
drop policy if exists docs_elimina on public.docs;
create policy docs_leggi on public.docs for select to authenticated
  using (public.sono_approvato() and (col not in ('sponsor','spese') or public.puo_economia() or public.sono_ex_membro()));
create policy docs_scrivi on public.docs for insert to authenticated
  with check (public.sono_approvato() and not public.sono_ex_membro() and (col not in ('sponsor','spese') or public.puo_economia()));
create policy docs_modifica on public.docs for update to authenticated
  using (public.sono_approvato() and not public.sono_ex_membro() and (col not in ('sponsor','spese') or public.puo_economia()))
  with check (public.sono_approvato() and not public.sono_ex_membro() and (col not in ('sponsor','spese') or public.puo_economia()));
create policy docs_elimina on public.docs for delete to authenticated
  using (public.sono_approvato() and not public.sono_ex_membro() and (col not in ('sponsor','spese') or public.puo_economia()));

-- File: gli ex membri li scaricano ma non caricano, modificano o cancellano
drop policy if exists file_carica on storage.objects;
create policy file_carica on storage.objects for insert to authenticated
  with check (bucket_id = 'file' and public.sono_approvato() and not public.sono_ex_membro());
drop policy if exists file_modifica on storage.objects;
create policy file_modifica on storage.objects for update to authenticated
  using (bucket_id = 'file' and public.sono_approvato() and not public.sono_ex_membro());
drop policy if exists file_elimina on storage.objects;
create policy file_elimina on storage.objects for delete to authenticated
  using (bucket_id = 'file' and public.sono_approvato() and not public.sono_ex_membro());
