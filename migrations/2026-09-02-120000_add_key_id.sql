-- Generated from Vaultwarden migrations/sqlite/2026-09-02-120000_add_key_id/up.sql, do not edit.

ALTER TABLE users ADD COLUMN key_id TEXT;
