create table if not exists releases (
  id bigint generated always as identity primary key,
  version_code integer not null unique,
  version_name text not null,
  notes text not null default '',
  apk_url text not null,
  sha256 text not null,
  size_bytes bigint not null,
  forced boolean not null default true,
  created_at timestamptz not null default now()
);
alter table releases enable row level security; -- no public policies: only the server (service key) reads/writes
insert into storage.buckets (id, name, public) values ('chunks','chunks',false) on conflict do nothing;
