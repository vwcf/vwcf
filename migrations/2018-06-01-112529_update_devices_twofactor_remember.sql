-- Generated from Vaultwarden migrations/sqlite/2018-06-01-112529_update_devices_twofactor_remember/up.sql, do not edit.

ALTER TABLE devices
    ADD COLUMN
    twofactor_remember TEXT;
