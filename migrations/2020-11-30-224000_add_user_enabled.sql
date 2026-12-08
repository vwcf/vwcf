-- Generated from Vaultwarden migrations/sqlite/2020-11-30-224000_add_user_enabled/up.sql, do not edit.

ALTER TABLE users ADD COLUMN enabled BOOLEAN NOT NULL DEFAULT 1;
