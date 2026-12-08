-- Generated from Vaultwarden migrations/sqlite/2020-12-09-173101_add_stamp_exception/up.sql, do not edit.

ALTER TABLE users ADD COLUMN stamp_exception TEXT DEFAULT NULL;
