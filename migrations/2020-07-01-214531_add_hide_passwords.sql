-- Generated from Vaultwarden migrations/sqlite/2020-07-01-214531_add_hide_passwords/up.sql, do not edit.

ALTER TABLE users_collections
ADD COLUMN hide_passwords BOOLEAN NOT NULL DEFAULT 0; -- FALSE
