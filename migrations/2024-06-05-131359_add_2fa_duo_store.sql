-- Generated from Vaultwarden migrations/sqlite/2024-06-05-131359_add_2fa_duo_store/up.sql, do not edit.

CREATE TABLE twofactor_duo_ctx (
    state      TEXT    NOT NULL,
    user_email TEXT    NOT NULL,
    nonce      TEXT    NOT NULL,
    exp        INTEGER NOT NULL,

    PRIMARY KEY (state)
);
