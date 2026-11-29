-- Generated from Vaultwarden migrations/sqlite/2026-04-25-120000_sso_auth_binding/up.sql, do not edit.

ALTER TABLE sso_auth ADD COLUMN binding_hash TEXT;
