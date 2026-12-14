-- Cardápio do dia: tabelas, regras de acesso e função de gravação protegida por PIN.
-- Leitura: aberta (chave publishable). Gravação: só pela função salvar_cardapio, que confere o PIN.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.cardapio (
  data              date        not null,
  refeicao          text        not null check (refeicao in ('cafe','almoco')),
  prato             text        not null default '' check (char_length(prato) <= 300),
  acompanhamentos   text        not null default '' check (char_length(acompanhamentos) <= 300),
  atualizado_em     timestamptz not null default now(),
  primary key (data, refeicao)
);

-- Configuração privada (hash do PIN e controle de tentativas). Sem nenhuma policy: o acesso anônimo é negado.
create table if not exists public.cardapio_config (
  id             int primary key default 1 check (id = 1),
  pin_hash       text,
  tentativas     int         not null default 0,
  bloqueado_ate  timestamptz
);

alter table public.cardapio        enable row level security;
alter table public.cardapio_config enable row level security;

drop policy if exists "cardapio_leitura" on public.cardapio;
create policy "cardapio_leitura" on public.cardapio
  for select to anon, authenticated using (true);

revoke all on public.cardapio        from anon, authenticated;
revoke all on public.cardapio_config from anon, authenticated;
grant select on public.cardapio to anon, authenticated;

insert into public.cardapio_config (id) values (1) on conflict do nothing;

create or replace function public.salvar_cardapio(
  p_pin text, p_data date, p_refeicao text, p_prato text, p_acomp text
) returns text
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  cfg public.cardapio_config%rowtype;
begin
  select * into cfg from public.cardapio_config where id = 1 for update;

  if cfg.pin_hash is null then
    return 'sem_pin';
  end if;
  if cfg.bloqueado_ate is not null and cfg.bloqueado_ate > now() then
    return 'bloqueado';
  end if;

  if p_pin is null or crypt(p_pin, cfg.pin_hash) <> cfg.pin_hash then
    update public.cardapio_config
       set tentativas    = case when tentativas + 1 >= 5 then 0 else tentativas + 1 end,
           bloqueado_ate = case when tentativas + 1 >= 5 then now() + interval '10 minutes' else bloqueado_ate end
     where id = 1;
    -- retorna status (em vez de raise) para que a contagem de tentativas seja gravada
    return 'pin_incorreto';
  end if;

  if p_refeicao not in ('cafe','almoco') then
    return 'refeicao_invalida';
  end if;

  update public.cardapio_config set tentativas = 0, bloqueado_ate = null where id = 1;

  insert into public.cardapio (data, refeicao, prato, acompanhamentos, atualizado_em)
  values (p_data, p_refeicao, coalesce(p_prato,''), coalesce(p_acomp,''), now())
  on conflict (data, refeicao) do update
    set prato = excluded.prato,
        acompanhamentos = excluded.acompanhamentos,
        atualizado_em = now();

  return 'ok';
end;
$$;

revoke all on function public.salvar_cardapio(text, date, text, text, text) from public;
grant execute on function public.salvar_cardapio(text, date, text, text, text) to anon, authenticated;

-- Definir/trocar o PIN (rodar no SQL Editor, trocando 0000 pelo PIN escolhido):
-- update public.cardapio_config set pin_hash = crypt('0000', gen_salt('bf')), tentativas = 0, bloqueado_ate = null where id = 1;
