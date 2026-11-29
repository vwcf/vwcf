-- Generated from Vaultwarden migrations/sqlite/2021-07-01-203140_add_password_reset_keys/up.sql, do not edit.

ALTER TABLE organizations
  ADD COLUMN private_key TEXT;

ALTER TABLE organizations
  ADD COLUMN public_key TEXT;
