-- Generated from Vaultwarden migrations/sqlite/2023-09-10-133000_add_sso/up.sql, do not edit.

CREATE TABLE sso_nonce (
  nonce               CHAR(36) NOT NULL PRIMARY KEY,
  created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
