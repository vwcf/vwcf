-- Generated from Vaultwarden migrations/sqlite/2026-03-29-120000_add_device_trusted_encryption/up.sql, do not edit.

ALTER TABLE devices ADD COLUMN encrypted_private_key TEXT;
ALTER TABLE devices ADD COLUMN encrypted_public_key TEXT;
ALTER TABLE devices ADD COLUMN encrypted_user_key TEXT;
