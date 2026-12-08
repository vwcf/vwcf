-- Generated from Vaultwarden migrations/sqlite/2019-10-10-083032_add_column_to_twofactor/up.sql, do not edit.

ALTER TABLE twofactor ADD COLUMN last_used INTEGER NOT NULL DEFAULT 0;
