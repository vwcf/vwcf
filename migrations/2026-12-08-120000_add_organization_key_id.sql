-- Generated from Vaultwarden migrations/sqlite/2026-12-08-120000_add_organization_key_id/up.sql, do not edit.

ALTER TABLE organizations ADD COLUMN key_id TEXT;
