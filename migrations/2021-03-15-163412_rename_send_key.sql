-- Generated from Vaultwarden migrations/sqlite/2021-03-15-163412_rename_send_key/up.sql, do not edit.

ALTER TABLE sends RENAME COLUMN key TO akey;
