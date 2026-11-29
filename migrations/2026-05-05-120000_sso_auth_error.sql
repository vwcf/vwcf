-- Generated from Vaultwarden migrations/sqlite/2026-05-05-120000_sso_auth_error/up.sql, do not edit.

ALTER TABLE sso_auth ADD COLUMN code_response_error TEXT;
