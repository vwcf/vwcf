-- Generated from Vaultwarden migrations/sqlite/2026-11-24-120000_add_event_send_uuid/up.sql, do not edit.

ALTER TABLE event ADD COLUMN send_uuid TEXT;
