-- Generated from Vaultwarden migrations/sqlite/2023-02-18-125735_push_uuid_table/up.sql, do not edit.

ALTER TABLE devices ADD COLUMN push_uuid TEXT;
