-- Generated from Vaultwarden migrations/sqlite/2023-10-21-221242_add_cipher_key/up.sql, do not edit.

ALTER TABLE ciphers
ADD COLUMN "key" TEXT;
