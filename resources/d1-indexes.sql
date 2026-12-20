-- vwcf-managed D1 secondary indexes.
--
-- `migrations/` is generated verbatim from upstream Vaultwarden SQLite migrations
-- (`pnpm upstream:sync`) and must not be edited directly. This file is applied
-- idempotently after D1 migrations during deploy, local dev, and `pnpm db:check`
-- so hot queries and hourly cron sweeps avoid full table scans (D1 rows-read quota)
-- and survive future upstream table-rebuild migrations.
--
-- Naming convention: every index MUST start with `idx_vwcf_` and use
-- `CREATE INDEX IF NOT EXISTS`.

-- Ciphers, folders, favorites, archives, attachments (sync, CRUD, delete)
CREATE INDEX IF NOT EXISTS idx_vwcf_ciphers_user_uuid
    ON ciphers (user_uuid, organization_uuid);
CREATE INDEX IF NOT EXISTS idx_vwcf_ciphers_deleted_at
    ON ciphers (deleted_at)
    WHERE deleted_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_vwcf_attachments_cipher_uuid
    ON attachments (cipher_uuid);
CREATE INDEX IF NOT EXISTS idx_vwcf_folders_user_uuid
    ON folders (user_uuid);
CREATE INDEX IF NOT EXISTS idx_vwcf_folders_ciphers_folder_uuid
    ON folders_ciphers (folder_uuid);
CREATE INDEX IF NOT EXISTS idx_vwcf_favorites_cipher_uuid
    ON favorites (cipher_uuid);
CREATE INDEX IF NOT EXISTS idx_vwcf_archives_cipher_uuid
    ON archives (cipher_uuid);

-- Devices (refresh token lookup, user device listing, admin last_active)
CREATE INDEX IF NOT EXISTS idx_vwcf_devices_user_uuid_updated_at
    ON devices (user_uuid, updated_at);
CREATE INDEX IF NOT EXISTS idx_vwcf_devices_refresh_token
    ON devices (refresh_token);

-- Sends (sync, user delete, hourly expiration purge)
CREATE INDEX IF NOT EXISTS idx_vwcf_sends_user_uuid
    ON sends (user_uuid);
CREATE INDEX IF NOT EXISTS idx_vwcf_sends_deletion_date
    ON sends (deletion_date);

-- Auth requests (login-with-device checks and hourly expiration purge)
CREATE INDEX IF NOT EXISTS idx_vwcf_auth_requests_user_uuid_creation_date
    ON auth_requests (user_uuid, creation_date);
CREATE INDEX IF NOT EXISTS idx_vwcf_auth_requests_creation_date
    ON auth_requests (creation_date);
CREATE INDEX IF NOT EXISTS idx_vwcf_auth_requests_response_date
    ON auth_requests (response_date);

-- Two-factor auth (hourly challenge/token/Duo cleanup and incomplete 2FA sweeps)
CREATE INDEX IF NOT EXISTS idx_vwcf_twofactor_atype_last_used
    ON twofactor (atype, last_used);
CREATE INDEX IF NOT EXISTS idx_vwcf_twofactor_duo_ctx_exp
    ON twofactor_duo_ctx (exp);
CREATE INDEX IF NOT EXISTS idx_vwcf_twofactor_duo_ctx_user_email
    ON twofactor_duo_ctx (user_email);
CREATE INDEX IF NOT EXISTS idx_vwcf_twofactor_incomplete_login_time
    ON twofactor_incomplete (login_time);
CREATE INDEX IF NOT EXISTS idx_vwcf_twofactor_incomplete_device_login_time
    ON twofactor_incomplete (device_uuid, login_time);

-- User deletion cleanup
CREATE INDEX IF NOT EXISTS idx_vwcf_emergency_access_grantor_uuid
    ON emergency_access (grantor_uuid);
CREATE INDEX IF NOT EXISTS idx_vwcf_emergency_access_grantee_uuid
    ON emergency_access (grantee_uuid);
