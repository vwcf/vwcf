-- Generated from Vaultwarden migrations/sqlite/2023-06-28-133700_add_collection_external_id/up.sql, do not edit.

ALTER TABLE collections ADD COLUMN external_id TEXT;
