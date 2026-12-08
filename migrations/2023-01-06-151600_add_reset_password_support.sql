-- Generated from Vaultwarden migrations/sqlite/2023-01-06-151600_add_reset_password_support/up.sql, do not edit.

ALTER TABLE users_organizations
ADD COLUMN reset_password_key TEXT;
