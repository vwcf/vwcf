-- Generated from Vaultwarden migrations/sqlite/2026-11-04-120000_add_v2_upgrade_token/up.sql, do not edit.

ALTER TABLE users ADD COLUMN v2_upgrade_token TEXT;
ALTER TABLE users_organizations ADD COLUMN v2_upgrade_token TEXT;
