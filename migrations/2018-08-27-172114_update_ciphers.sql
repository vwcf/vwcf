-- Generated from Vaultwarden migrations/sqlite/2018-08-27-172114_update_ciphers/up.sql, do not edit.

ALTER TABLE ciphers
    ADD COLUMN
    password_history TEXT;
