-- Generated from Vaultwarden migrations/sqlite/2025-01-09-172300_add_manage/up.sql, do not edit.

ALTER TABLE users_collections
ADD COLUMN manage BOOLEAN NOT NULL DEFAULT 0; -- FALSE

ALTER TABLE collections_groups
ADD COLUMN manage BOOLEAN NOT NULL DEFAULT 0; -- FALSE
