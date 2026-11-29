-- Generated from Vaultwarden migrations/sqlite/2020-04-09-235005_add_cipher_delete_date/up.sql, do not edit.

ALTER TABLE ciphers
    ADD COLUMN
    deleted_at DATETIME;
