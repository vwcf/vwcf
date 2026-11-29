-- Generated from Vaultwarden migrations/sqlite/2023-09-02-212336_move_user_external_id/up.sql, do not edit.

-- Add the external_id to the users_organizations table
ALTER TABLE "users_organizations" ADD COLUMN "external_id" TEXT;
