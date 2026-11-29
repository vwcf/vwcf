-- Generated from Vaultwarden migrations/sqlite/2023-09-14-133000_add_users_organizations_invited_by_email/up.sql, do not edit.

ALTER TABLE users_organizations ADD COLUMN invited_by_email TEXT DEFAULT NULL;
