-- 福慧瑞茶账本。私有表不能直接通过 Data API 访问；只允许成员执行受控函数。
create schema if not exists teahouse_private;
revoke all on schema teahouse_private from public, anon, authenticated;
create table if not exists teahouse_private.members (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role text not null check (role in ('admin','staff')),
  created_at timestamptz not null default now()
);
create table if not exists teahouse_private.version (
  id boolean primary key default true check (id),
  revision bigint not null default 0
);
insert into teahouse_private.version(id) values(true) on conflict do nothing;
create table if not exists teahouse_private.products (id text primary key, data jsonb not null);
create table if not exists teahouse_private.sales (id text primary key, data jsonb not null);
create table if not exists teahouse_private.stock_moves (
  position bigint generated always as identity primary key,
  id text not null unique, product_id text not null, quantity numeric not null,
  type text not null, data jsonb not null
);
alter table teahouse_private.members enable row level security;
alter table teahouse_private.version enable row level security;
alter table teahouse_private.products enable row level security;
alter table teahouse_private.sales enable row level security;
alter table teahouse_private.stock_moves enable row level security;
revoke all on all tables in schema teahouse_private from public, anon, authenticated;
revoke all on all sequences in schema teahouse_private from public, anon, authenticated;

create or replace function public.tea_my_role() returns text
language sql security definer stable set search_path='' as $$
 select role from teahouse_private.members where user_id=auth.uid();
$$;
create or replace function public.tea_get_ledger() returns jsonb
language plpgsql security definer set search_path='' as $$
declare result jsonb;
begin
 if auth.uid() is null or not exists(select 1 from teahouse_private.members where user_id=auth.uid()) then
  raise exception 'Not authorized' using errcode='42501'; end if;
 select jsonb_build_object('revision',v.revision,'state',jsonb_build_object(
  'products',coalesce((select jsonb_agg(data order by id) from teahouse_private.products),'[]'::jsonb),
  'records',coalesce((select jsonb_agg(data order by id) from teahouse_private.sales),'[]'::jsonb),
  'stockMoves',coalesce((select jsonb_agg(data order by position) from teahouse_private.stock_moves),'[]'::jsonb)))
  into result from teahouse_private.version v where v.id=true;
 return result;
end $$;
create or replace function public.tea_put_ledger(expected_revision bigint, new_state jsonb) returns jsonb
language plpgsql security definer set search_path='' as $$
declare old_revision bigint; old_count integer; new_count integer; i integer; entry jsonb; previous jsonb; result jsonb;
begin
 if auth.uid() is null or not exists(select 1 from teahouse_private.members where user_id=auth.uid()) then
  raise exception 'Not authorized' using errcode='42501'; end if;
 if jsonb_typeof(new_state) is distinct from 'object'
   or jsonb_typeof(new_state->'products') is distinct from 'array'
   or jsonb_typeof(new_state->'records') is distinct from 'array'
   or jsonb_typeof(new_state->'stockMoves') is distinct from 'array' then raise exception 'Invalid ledger'; end if;
 select revision into old_revision from teahouse_private.version where id=true for update;
 if old_revision<>expected_revision then raise exception 'Ledger changed elsewhere' using errcode='40001'; end if;
 select count(*) into old_count from teahouse_private.stock_moves;
 new_count=jsonb_array_length(new_state->'stockMoves');
 if new_count<old_count then raise exception 'Inventory history cannot be removed'; end if;
 if old_count>0 then
   for i in 0..old_count-1 loop
     select data into previous from teahouse_private.stock_moves order by position offset i limit 1;
     if previous is distinct from new_state->'stockMoves'->i then raise exception 'Inventory history cannot be edited'; end if;
   end loop;
 end if;
 if new_count>old_count then
   for i in old_count..new_count-1 loop
     entry=new_state->'stockMoves'->i;
     if nullif(entry->>'id','') is null or nullif(entry->>'productId','') is null
       or nullif(entry->>'date','') is null or nullif(entry->>'quantity','') is null
       or entry->>'type' not in ('入库','销售出库','退货入库','盘盈','盘亏','损耗')
       or (entry->>'type' in ('入库','退货入库','盘盈') and (entry->>'quantity')::numeric<=0)
       or (entry->>'type' in ('销售出库','盘亏','损耗') and (entry->>'quantity')::numeric>=0)
       then raise exception 'Invalid movement'; end if;
     insert into teahouse_private.stock_moves(id,product_id,quantity,type,data)
       values(entry->>'id',entry->>'productId',(entry->>'quantity')::numeric,entry->>'type',entry);
   end loop;
 end if;
 if exists(select 1 from teahouse_private.stock_moves group by product_id having sum(quantity)<0)
   then raise exception 'Insufficient inventory'; end if;
 if exists(
   select 1 from (
     select m.data->>'saleId' as sale_id, m.product_id, sum(m.quantity) as quantity
     from teahouse_private.stock_moves m where nullif(m.data->>'saleId','') is not null
     group by m.data->>'saleId',m.product_id
   ) totals
   where totals.quantity <> -coalesce((select (s->>'quantity')::numeric
     from jsonb_array_elements(new_state->'records') s
     where s->>'id'=totals.sale_id and s->>'productId'=totals.product_id limit 1),0)
 ) then raise exception 'Sale and inventory movements do not match'; end if;
 if exists(
   select 1 from jsonb_array_elements(new_state->'records') s
   where not exists(select 1 from teahouse_private.stock_moves m where m.data->>'saleId'=s->>'id')
   and not exists(select 1 from teahouse_private.sales old where old.id=s->>'id' and old.data=s)
   and not (old_revision=0 and public.tea_my_role()='admin')
 ) then raise exception 'New sales require inventory movements'; end if;
 if exists(select 1 from teahouse_private.stock_moves m where not exists
   (select 1 from jsonb_array_elements(new_state->'products') p where p->>'id'=m.product_id))
   then raise exception 'Product with history cannot be removed'; end if;
 delete from teahouse_private.products;
 insert into teahouse_private.products(id,data) select p->>'id',p from jsonb_array_elements(new_state->'products') p;
 delete from teahouse_private.sales;
 insert into teahouse_private.sales(id,data) select s->>'id',s from jsonb_array_elements(new_state->'records') s;
 update teahouse_private.version set revision=revision+1 where id=true;
 select public.tea_get_ledger() into result; return result;
end $$;
create or replace function public.tea_add_member(target_user uuid, new_role text) returns void
language plpgsql security definer set search_path='' as $$
begin
 if auth.role() is distinct from 'service_role' then
   raise exception 'Not authorized' using errcode='42501'; end if;
 if new_role not in ('admin','staff') then raise exception 'Invalid role'; end if;
 insert into teahouse_private.members(user_id,role) values(target_user,new_role);
end $$;
revoke all on function public.tea_my_role() from public,anon;
revoke all on function public.tea_get_ledger() from public,anon;
revoke all on function public.tea_put_ledger(bigint,jsonb) from public,anon;
revoke all on function public.tea_add_member(uuid,text) from public,anon,authenticated;
grant execute on function public.tea_my_role() to authenticated;
grant execute on function public.tea_get_ledger() to authenticated;
grant execute on function public.tea_put_ledger(bigint,jsonb) to authenticated;
grant execute on function public.tea_add_member(uuid,text) to service_role;
