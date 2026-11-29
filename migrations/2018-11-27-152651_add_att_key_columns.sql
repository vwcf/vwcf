-- Generated from Vaultwarden migrations/sqlite/2018-11-27-152651_add_att_key_columns/up.sql, do not edit.

ALTER TABLE attachments
    ADD COLUMN
    key TEXT;
