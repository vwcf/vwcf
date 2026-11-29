-- Generated from Vaultwarden migrations/sqlite/2023-01-11-205851_add_avatar_color/up.sql, do not edit.

ALTER TABLE users
ADD COLUMN avatar_color TEXT;
