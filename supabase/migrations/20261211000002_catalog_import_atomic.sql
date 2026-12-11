-- Импорт на каталога и историята на цените в ЕДНА транзакция.
-- Ако нещо се провали по средата, нищо не се записва (каталогът остава както преди).
-- Извиква се само от proxy функцията (service role) след проверка на правата.
create or replace function public.machinery_catalog_import(
  p_mode       text,    -- 'replace' (изтрива и записва наново) или 'upsert' (добавя/обновява)
  p_rows       jsonb,   -- [{ kod, ime, kat, cena }, ...]
  p_valid_from date,    -- по желание: от кой месец важат цените (запис в историята)
  p_user       text     -- кой прави импорта
) returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  n int := 0;
  h int := 0;
begin
  if p_mode not in ('replace', 'upsert') then
    raise exception 'Невалиден режим: %', p_mode;
  end if;
  if jsonb_typeof(p_rows) is distinct from 'array' or jsonb_array_length(p_rows) = 0 then
    raise exception 'Липсват машини за импорт';
  end if;

  -- Само един импорт наведнъж (два едновременни пълни импорта не могат да се смесят)
  perform pg_advisory_xact_lock(hashtext('machinery_catalog_import'));

  if p_mode = 'replace' then
    delete from public.machinery_catalog where kod is not null;
    insert into public.machinery_catalog (kod, ime, kat, cena, updated_at)
    select r->>'kod', r->>'ime', r->>'kat', coalesce(nullif(r->>'cena', '')::numeric, 0), now()
    from jsonb_array_elements(p_rows) r;
  else
    insert into public.machinery_catalog (kod, ime, kat, cena, updated_at)
    select r->>'kod', r->>'ime', r->>'kat', coalesce(nullif(r->>'cena', '')::numeric, 0), now()
    from jsonb_array_elements(p_rows) r
    on conflict (kod) do update
      set ime = excluded.ime, kat = excluded.kat, cena = excluded.cena, updated_at = now();
  end if;
  get diagnostics n = row_count;

  if p_valid_from is not null then
    insert into public.machinery_price_history (kod, cena, valid_from, created_by)
    select r->>'kod', (r->>'cena')::numeric, p_valid_from, p_user
    from jsonb_array_elements(p_rows) r
    where coalesce(r->>'kod', '') <> '' and coalesce(nullif(r->>'cena', '')::numeric, 0) > 0
    on conflict (kod, valid_from) do update
      set cena = excluded.cena, created_by = excluded.created_by;
    get diagnostics h = row_count;
  end if;

  return jsonb_build_object('count', n, 'history', h);
end $$;

revoke all on function public.machinery_catalog_import(text, jsonb, date, text) from public, anon, authenticated;
grant execute on function public.machinery_catalog_import(text, jsonb, date, text) to service_role;
