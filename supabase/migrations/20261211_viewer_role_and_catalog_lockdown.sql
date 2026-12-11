-- ═══ ЧАСТ 1: Роля „Преглед“ ═══
-- Акаунти само за четене, ограничени до едно направление.
-- Достъп само през proxy функцията (service role) — както machinery_admins.
-- Добавяне на акаунт: Supabase → Table Editor → machinery_viewers → Insert row → попълва се само email.
create table if not exists public.machinery_viewers (
  email        text primary key,
  napravlenie  text not null default 'ВиК Строителство и поддръжка'
    check (napravlenie in (
      'Инфраструктурно строителство', 'ВиК Строителство и поддръжка',
      'Безизкопни технологии', 'Механизация и транспорт',
      'РаТек ООД', 'Строителство на сгради и съоръжения', 'ТЕСТ'
    )),
  created_at   timestamptz not null default now(),
  constraint machinery_viewers_email_format check (email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$')
);

-- Имейлът винаги се записва с малки букви и без интервали (proxy сравнява с малки букви)
create or replace function public.machinery_viewers_normalize()
returns trigger language plpgsql set search_path = '' as $$
begin
  new.email := lower(btrim(new.email));
  new.napravlenie := btrim(new.napravlenie);
  return new;
end $$;

drop trigger if exists machinery_viewers_normalize on public.machinery_viewers;
create trigger machinery_viewers_normalize
  before insert or update on public.machinery_viewers
  for each row execute function public.machinery_viewers_normalize();

alter table public.machinery_viewers enable row level security;
drop policy if exists "Service role only" on public.machinery_viewers;
create policy "Service role only" on public.machinery_viewers
  for all using (auth.role() = 'service_role');

-- ═══ ЧАСТ 2: Каталогът с цени се чете само през proxy функцията ═══
-- Пуска се САМО след като новият index.html е качен (merge на PR),
-- иначе старата версия на приложението не може да зареди каталога.
-- drop policy if exists "Authenticated can read catalog" on public.machinery_catalog;
