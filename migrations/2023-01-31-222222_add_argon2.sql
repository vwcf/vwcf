-- Generated from Vaultwarden migrations/sqlite/2023-01-31-222222_add_argon2/up.sql, do not edit.

ALTER TABLE users
    ADD COLUMN
    client_kdf_memory INTEGER DEFAULT NULL;

ALTER TABLE users
    ADD COLUMN
    client_kdf_parallelism INTEGER DEFAULT NULL;
