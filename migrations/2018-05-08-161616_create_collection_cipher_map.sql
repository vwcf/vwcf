-- Generated from Vaultwarden migrations/sqlite/2018-05-08-161616_create_collection_cipher_map/up.sql, do not edit.

CREATE TABLE ciphers_collections (
  cipher_uuid       TEXT NOT NULL REFERENCES ciphers (uuid),
  collection_uuid TEXT NOT NULL REFERENCES collections (uuid),
  PRIMARY KEY (cipher_uuid, collection_uuid)
);
