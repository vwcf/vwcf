-- Generated from Vaultwarden migrations/sqlite/2021-05-11-205202_add_hide_email/up.sql, do not edit.

ALTER TABLE sends
ADD COLUMN hide_email BOOLEAN;
