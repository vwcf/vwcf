-- Generated from Vaultwarden migrations/sqlite/2026-10-07-120000_add_org_policy_revision_date/up.sql, do not edit.

-- SQLite forbids non-constant defaults in ALTER TABLE ... ADD COLUMN, so add
-- the column with a constant placeholder and backfill separately.
ALTER TABLE org_policies
ADD COLUMN revision_date DATETIME NOT NULL DEFAULT '1970-01-01 00:00:00';

UPDATE org_policies SET revision_date = CURRENT_TIMESTAMP;
