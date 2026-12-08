-- Generated from Vaultwarden migrations/sqlite/2021-04-30-233251_add_reprompt/up.sql, do not edit.

ALTER TABLE ciphers
ADD COLUMN reprompt INTEGER;
