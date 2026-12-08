-- Generated from Vaultwarden migrations/sqlite/2022-01-17-234911_add_api_key/up.sql, do not edit.

ALTER TABLE users
ADD COLUMN api_key TEXT;
