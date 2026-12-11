-- 1) Роля „Преглед“: акаунти само за четене, ограничени до едно направление.
--    Достъп само през proxy функцията (service role) — както machinery_admins.
create table if not exists public.machinery_viewers (
  email        text primary key check (email = lower(email)),
  napravlenie  text not null,
  created_at   timestamptz not null default now()
);
alter table public.machinery_viewers enable row level security;
drop policy if exists "Service role only" on public.machinery_viewers;
create policy "Service role only" on public.machinery_viewers
  for all using (auth.role() = 'service_role');

-- Акаунтът за преглед на ВиК (имейлът се попълва при пускане, с малки букви):
-- insert into public.machinery_viewers (email, napravlenie)
-- values ('<имейл>@raicommerce.bg', 'ВиК Строителство и поддръжка')
-- on conflict (email) do update set napravlenie = excluded.napravlenie;

-- 2) Каталогът с цени вече се чете само през proxy функцията.
--    Пуска се САМО след като новата proxy функция и новият index.html са качени,
--    иначе старата версия на приложението не може да зареди каталога.
drop policy if exists "Authenticated can read catalog" on public.machinery_catalog;
