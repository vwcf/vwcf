-- Generated from Vaultwarden migrations/sqlite/2024-02-14-170000_add_state_to_sso_nonce/up.sql, do not edit.

PRAGMA defer_foreign_keys = true;

DROP TABLE sso_nonce;

CREATE TABLE sso_nonce (
  state               TEXT NOT NULL PRIMARY KEY,
  nonce               TEXT NOT NULL,
  redirect_uri        TEXT NOT NULL,
  created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
