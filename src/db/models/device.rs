use std::collections::HashMap;

use chrono::{NaiveDateTime, Utc};
use data_encoding::BASE64URL;
use derive_more::{AsRef, Display, From};
use serde_json::Value;

use crate::{
    api::{ApiResult, EmptyResult},
    auth::{encode_jwt, generate_2fa_remember_claims},
    crypto,
    db::{DbConn, Query, first_row, id_to_sql, rows, sqlite},
    error::MapResult,
    util::{format_date, get_uuid},
};

use super::{AuthRequest, AuthRequestId, TwoFactor, TwoFactorId, UserId};

#[derive(Deserialize)]
pub struct Device {
    pub uuid: DeviceId,
    #[serde(deserialize_with = "sqlite::datetime")]
    pub created_at: NaiveDateTime,
    #[serde(deserialize_with = "sqlite::datetime")]
    pub updated_at: NaiveDateTime,

    pub user_uuid: UserId,

    pub name: String,
    pub atype: i32, // https://github.com/bitwarden/server/blob/8d547dcc280babab70dd4a3c94ced6a34b12dfbf/src/Core/Enums/DeviceType.cs
    pub push_uuid: Option<PushId>,
    pub push_token: Option<String>,

    pub refresh_token: String,
    pub twofactor_remember: Option<String>,
}

/// Local methods
impl Device {
    pub fn new(uuid: DeviceId, user_uuid: UserId, name: String, atype: i32) -> Self {
        let now = Utc::now().naive_utc();

        Self {
            uuid,
            created_at: now,
            updated_at: now,

            user_uuid,
            name,
            atype,

            push_uuid: Some(PushId(get_uuid())),
            push_token: None,
            refresh_token: Device::generate_refresh_token(),
            twofactor_remember: None,
        }
    }

    #[inline(always)]
    pub fn generate_refresh_token() -> String {
        crypto::encode_random_bytes::<64>(&BASE64URL)
    }

    pub async fn refresh_twofactor_remember(&mut self) -> String {
        let two_factor_remember_claim = generate_2fa_remember_claims(self.uuid.clone(), self.user_uuid.clone());
        let two_factor_remember_string = encode_jwt(&two_factor_remember_claim).await;
        self.twofactor_remember = Some(two_factor_remember_string.clone());

        two_factor_remember_string
    }

    pub fn delete_twofactor_remember(&mut self) {
        self.twofactor_remember = None;
    }

    // This relies on the fact we only update the device after a successful login
    pub fn is_new(&self) -> bool {
        self.created_at == self.updated_at
    }

    fn next_updated_at(&self) -> NaiveDateTime {
        let now = Utc::now().naive_utc();
        // Workers' Date.now() has 1ms resolution and only advances across I/O boundaries;
        // clamp past `created_at` and `updated_at` so `is_new()` clears and consecutive updates
        // get distinct timestamps.
        let min_next = self.created_at.max(self.updated_at) + chrono::TimeDelta::milliseconds(1);
        if now < min_next {
            min_next
        } else {
            now
        }
    }

    pub fn is_push_device(&self) -> bool {
        matches!(DeviceType::from_i32(self.atype), DeviceType::Android | DeviceType::Ios)
    }

    pub fn has_registered_push_for(&self, user_uuid: &UserId) -> bool {
        self.user_uuid == *user_uuid && self.is_push_device() && self.push_token.is_some()
    }

    pub fn is_mobile(&self) -> bool {
        matches!(DeviceType::from_i32(self.atype), DeviceType::Android | DeviceType::Ios)
    }

    pub fn is_cli(&self) -> bool {
        matches!(DeviceType::from_i32(self.atype), DeviceType::WindowsCLI | DeviceType::MacOsCLI | DeviceType::LinuxCLI)
    }

    pub fn to_json(&self) -> Value {
        json!({
            "id": self.uuid,
            "name": self.name,
            "type": self.atype,
            "identifier": self.uuid,
            "creationDate": format_date(&self.created_at),
            "isTrusted": false,
            "object": "device",
        })
    }
}

pub struct DeviceWithAuthRequest {
    pub device: Device,
    pub pending_auth_request: Option<AuthRequest>,
}

impl DeviceWithAuthRequest {
    pub fn to_json(&self) -> Value {
        let auth_request = match &self.pending_auth_request {
            Some(auth_request) => auth_request.to_json_for_pending_device(),
            None => Value::Null,
        };
        json!({
            "id": self.device.uuid,
            "name": self.device.name,
            "type": self.device.atype,
            "identifier": self.device.uuid,
            "creationDate": format_date(&self.device.created_at),
            "devicePendingAuthRequest": auth_request,
            "isTrusted": false,
            "encryptedPublicKey": Value::Null,
            "encryptedUserKey": Value::Null,
            "object": "device",
        })
    }

    pub fn from(device: Device, pending_auth_request: Option<AuthRequest>) -> Self {
        Self {
            device,
            pending_auth_request,
        }
    }
}

#[derive(Deserialize)]
struct PushUuidRow {
    push_uuid: PushId,
}

#[derive(Debug)]
pub enum DeviceTouchResult {
    Updated {
        remember: Option<String>,
    },
    Missing,
}

#[derive(Deserialize)]
struct RememberRow {
    twofactor_remember: Option<String>,
}

/// Snapshot of a user's `twofactor` provider row taken before 2FA login validation.
pub struct TwoFactorSnapshot {
    pub uuid: TwoFactorId,
    pub atype: i32,
    pub enabled: bool,
    pub data: String,
}

/// Guard passed to [`Device::touch_with_remember_query`] so a newly generated remember token is
/// only persisted when the device's previous remember token and the user's 2FA factor state have
/// not changed concurrently.
pub struct RememberTokenGuard {
    pub new_token: String,
    pub expected_remember: Option<String>,
    pub expected_factors: Vec<TwoFactorSnapshot>,
}

/// Guard ensuring a login-with-device `UPDATE devices` only executes while the auth request is
/// still approved, unexpired, and unconsumed.
pub struct AuthRequestGuard<'a> {
    pub auth_request_id: &'a AuthRequestId,
    pub min_response_date: NaiveDateTime,
}

/// Database methods
impl Device {
    /// Inserts this device row only if `(uuid, user_uuid)` does not already exist AND the user is
    /// still enabled with the expected `security_stamp`, never writing `twofactor_remember`
    /// directly (so [`Device::touch_with_remember_query`] remains the sole guarded writer) and
    /// never clobbering a concurrent login's `push_token`, `refresh_token`, or `twofactor_remember`.
    pub fn insert_if_missing_query<'a>(
        &self,
        expected_security_stamp: &str,
        expected_api_key: Option<&str>,
        conn: &'a DbConn,
    ) -> Query<'a> {
        let sql = if expected_api_key.is_some() {
            "INSERT OR IGNORE INTO devices (uuid, created_at, updated_at, user_uuid, name, atype, push_uuid,
                push_token, refresh_token, twofactor_remember)
            SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL
            WHERE EXISTS (SELECT 1 FROM users WHERE uuid = ?4 AND enabled = 1 AND security_stamp = ?10 AND api_key = ?11)"
        } else {
            "INSERT OR IGNORE INTO devices (uuid, created_at, updated_at, user_uuid, name, atype, push_uuid,
                push_token, refresh_token, twofactor_remember)
            SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL
            WHERE EXISTS (SELECT 1 FROM users WHERE uuid = ?4 AND enabled = 1 AND security_stamp = ?10)"
        };
        let mut q = conn
            .query(sql)
            .bind(&self.uuid)
            .bind(self.created_at)
            .bind(self.updated_at)
            .bind(&self.user_uuid)
            .bind(&self.name)
            .bind(self.atype)
            .bind(&self.push_uuid)
            .bind(&self.push_token)
            .bind(&self.refresh_token)
            .bind(expected_security_stamp);
        if let Some(api_key) = expected_api_key {
            q = q.bind(api_key);
        }
        q
    }

    pub fn find_by_uuid_and_user_query<'a>(uuid: &DeviceId, user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("SELECT * FROM devices WHERE uuid = ? AND user_uuid = ?").bind(uuid).bind(user_uuid)
    }

    pub async fn find_by_uuid_and_user(uuid: &DeviceId, user_uuid: &UserId, conn: &DbConn) -> Option<Self> {
        Self::find_by_uuid_and_user_query(uuid, user_uuid, conn).first().await.ok().flatten()
    }

    /// Builds a query finding a device matching `(uuid, atype)` owned by an enabled user with `lower_email`.
    pub fn find_by_uuid_type_and_enabled_mail_query<'a>(
        uuid: &DeviceId,
        atype: i32,
        lower_email: &str,
        conn: &'a DbConn,
    ) -> Query<'a> {
        conn.query(
            "SELECT d.* FROM devices d
            INNER JOIN users u ON u.uuid = d.user_uuid
            WHERE u.email = ?1 AND u.enabled = 1 AND d.uuid = ?2 AND d.atype = ?3",
        )
        .bind(lower_email)
        .bind(uuid)
        .bind(atype)
    }

    pub fn find_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("SELECT * FROM devices WHERE user_uuid = ?").bind(user_uuid)
    }

    /// Loads all user devices together with each device's most recent unexpired pending auth
    /// request in a single D1 batch (avoiding N+1 queries).
    pub async fn find_with_auth_request_by_user(
        user_uuid: &UserId,
        conn: &DbConn,
    ) -> ApiResult<Vec<DeviceWithAuthRequest>> {
        let results = conn
            .batch_results(vec![
                Self::find_by_user_query(user_uuid, conn),
                AuthRequest::find_pending_by_user_query(user_uuid, conn),
            ])
            .await
            .map_res("Error loading devices")?;
        let devices = rows::<Self>(&results[0])?;
        // Ordered newest-first by `creation_date DESC`, so the first entry per device wins.
        let mut pending_by_device: HashMap<DeviceId, AuthRequest> = HashMap::new();
        for req in rows::<AuthRequest>(&results[1])? {
            pending_by_device.entry(req.request_device_identifier.clone()).or_insert(req);
        }
        Ok(devices
            .into_iter()
            .map(|device| {
                let pending = pending_by_device.remove(&device.uuid);
                DeviceWithAuthRequest::from(device, pending)
            })
            .collect())
    }

    pub async fn find_by_refresh_token(refresh_token: &str, conn: &DbConn) -> Option<Self> {
        conn.query("SELECT * FROM devices WHERE refresh_token = ?").bind(refresh_token).first().await.ok().flatten()
    }

    /// Builds a query updating `updated_at` (and conditionally `twofactor_remember` when `remember`
    /// is `Some` and neither the device's prior remember token nor the user's 2FA factors changed
    /// concurrently), never clobbering concurrent `push_token`, `push_uuid`, or `refresh_token`
    /// changes (or resurrecting a deleted device).
    pub fn touch_with_remember_query<'a>(
        &mut self,
        expected_security_stamp: &str,
        remember: Option<&RememberTokenGuard>,
        auth_req: Option<AuthRequestGuard<'_>>,
        conn: &'a DbConn,
    ) -> Query<'a> {
        self.updated_at = self.next_updated_at();
        if let Some(guard) = remember {
            let mut sql = String::from(
                "UPDATE devices SET updated_at = ?, twofactor_remember = CASE \
                 WHEN twofactor_remember IS ? \
                 AND (SELECT COUNT(*) FROM twofactor WHERE user_uuid = ? AND atype < 1000) = ?",
            );
            for _ in &guard.expected_factors {
                sql.push_str(
                    " AND EXISTS (SELECT 1 FROM twofactor \
                      WHERE uuid = ? AND user_uuid = ? AND atype = ? AND enabled = ? AND data = ?)",
                );
            }
            sql.push_str(
                " THEN ? ELSE twofactor_remember END WHERE uuid = ? AND user_uuid = ? \
                 AND EXISTS (SELECT 1 FROM users WHERE uuid = ? AND enabled = 1 AND security_stamp = ?)",
            );
            if auth_req.is_some() {
                sql.push_str(
                    " AND EXISTS (SELECT 1 FROM auth_requests \
                      WHERE uuid = ? AND user_uuid = ? AND request_device_identifier = ? \
                      AND approved = 1 AND authentication_date IS NULL \
                      AND response_date IS NOT NULL AND response_date > ?)",
                );
            }
            sql.push_str(" RETURNING twofactor_remember");

            let mut q = conn
                .query(sql)
                .bind(self.updated_at)
                .bind(&guard.expected_remember)
                .bind(&self.user_uuid)
                .bind(i64::try_from(guard.expected_factors.len()).unwrap_or(i64::MAX));
            for factor in &guard.expected_factors {
                q = q
                    .bind(&factor.uuid)
                    .bind(&self.user_uuid)
                    .bind(factor.atype)
                    .bind(factor.enabled)
                    .bind(&factor.data);
            }
            q = q
                .bind(&guard.new_token)
                .bind(&self.uuid)
                .bind(&self.user_uuid)
                .bind(&self.user_uuid)
                .bind(expected_security_stamp);
            if let Some(auth_req) = auth_req {
                q = q
                    .bind(auth_req.auth_request_id)
                    .bind(&self.user_uuid)
                    .bind(&self.uuid)
                    .bind(auth_req.min_response_date);
            }
            q
        } else {
            let mut sql = String::from(
                "UPDATE devices SET updated_at = ? WHERE uuid = ? AND user_uuid = ? \
                 AND EXISTS (SELECT 1 FROM users WHERE uuid = ? AND enabled = 1 AND security_stamp = ?)",
            );
            if auth_req.is_some() {
                sql.push_str(
                    " AND EXISTS (SELECT 1 FROM auth_requests \
                      WHERE uuid = ? AND user_uuid = ? AND request_device_identifier = ? \
                      AND approved = 1 AND authentication_date IS NULL \
                      AND response_date IS NOT NULL AND response_date > ?)",
                );
            }
            sql.push_str(" RETURNING twofactor_remember");

            let mut q = conn
                .query(sql)
                .bind(self.updated_at)
                .bind(&self.uuid)
                .bind(&self.user_uuid)
                .bind(&self.user_uuid)
                .bind(expected_security_stamp);
            if let Some(auth_req) = auth_req {
                q = q
                    .bind(auth_req.auth_request_id)
                    .bind(&self.user_uuid)
                    .bind(&self.uuid)
                    .bind(auth_req.min_response_date);
            }
            q
        }
    }

    pub fn touch_if_refresh_token_matches_query<'a>(
        &mut self,
        expected_refresh_token: &str,
        conn: &'a DbConn,
    ) -> Query<'a> {
        self.updated_at = self.next_updated_at();
        conn.query(
            "UPDATE devices SET updated_at = ?1
             WHERE uuid = ?2 AND user_uuid = ?3 AND refresh_token = ?4
               AND EXISTS (SELECT 1 FROM users WHERE uuid = ?3 AND enabled = 1)
             RETURNING uuid",
        )
        .bind(self.updated_at)
        .bind(&self.uuid)
        .bind(&self.user_uuid)
        .bind(expected_refresh_token)
    }

    pub fn was_updated(result: &worker::D1Result) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: DeviceId,
        }
        Ok(first_row::<IdRow>(result).map_res("Error checking device update")?.is_some())
    }

    /// Returns `DeviceTouchResult::Updated` if `UPDATE devices ... RETURNING twofactor_remember`
    /// matched an existing device row, or `DeviceTouchResult::Missing` if 0 rows were updated.
    pub fn persisted_remember_row(result: &worker::D1Result) -> ApiResult<DeviceTouchResult> {
        Ok(match first_row::<RememberRow>(result).map_res("Error reading updated device remember token")? {
            Some(row) => DeviceTouchResult::Updated {
                remember: row.twofactor_remember,
            },
            None => DeviceTouchResult::Missing,
        })
    }

    /// Updates `updated_at` and conditionally persists `remember`, only while the user remains
    /// enabled with `expected_security_stamp`.
    pub async fn touch_with_remember(
        &mut self,
        expected_security_stamp: &str,
        remember: Option<&RememberTokenGuard>,
        conn: &DbConn,
    ) -> ApiResult<DeviceTouchResult> {
        let row: Option<RememberRow> = self
            .touch_with_remember_query(expected_security_stamp, remember, None, conn)
            .first()
            .await
            .map_res("Error updating device timestamp")?;
        let Some(row) = row else {
            return Ok(DeviceTouchResult::Missing);
        };
        let persisted = row.twofactor_remember;
        self.twofactor_remember.clone_from(&persisted);
        Ok(DeviceTouchResult::Updated {
            remember: remember
                .filter(|guard| persisted.as_deref() == Some(guard.new_token.as_str()))
                .map(|guard| guard.new_token.clone()),
        })
    }

    pub fn touch_for_api_key_query<'a>(
        &mut self,
        expected_security_stamp: &str,
        expected_api_key: &str,
        conn: &'a DbConn,
    ) -> Query<'a> {
        self.updated_at = self.next_updated_at();
        conn.query(
            "UPDATE devices SET updated_at = ?1 WHERE uuid = ?2 AND user_uuid = ?3
             AND EXISTS (SELECT 1 FROM users WHERE uuid = ?3 AND enabled = 1 AND security_stamp = ?4 AND api_key = ?5)
             RETURNING twofactor_remember",
        )
        .bind(self.updated_at)
        .bind(&self.uuid)
        .bind(&self.user_uuid)
        .bind(expected_security_stamp)
        .bind(expected_api_key)
    }

    pub async fn touch_for_api_key(
        &mut self,
        expected_security_stamp: &str,
        expected_api_key: &str,
        conn: &DbConn,
    ) -> ApiResult<DeviceTouchResult> {
        let row: Option<RememberRow> = self
            .touch_for_api_key_query(expected_security_stamp, expected_api_key, conn)
            .first()
            .await
            .map_res("Error updating device timestamp")?;
        let Some(row) = row else {
            return Ok(DeviceTouchResult::Missing);
        };
        let persisted = row.twofactor_remember;
        self.twofactor_remember.clone_from(&persisted);
        Ok(DeviceTouchResult::Updated {
            remember: persisted,
        })
    }

    /// Clears `twofactor_remember` on this device only if it still matches `expected_token`, so an
    /// invalid/expired remember check cannot wipe a token issued concurrently by another login.
    pub async fn clear_twofactor_remember(&mut self, expected_token: &str, conn: &DbConn) -> EmptyResult {
        self.updated_at = self.next_updated_at();
        self.delete_twofactor_remember();
        conn.query(
            "UPDATE devices SET updated_at = ?1, twofactor_remember = NULL \
             WHERE uuid = ?2 AND user_uuid = ?3 AND twofactor_remember = ?4",
        )
        .bind(self.updated_at)
        .bind(&self.uuid)
        .bind(&self.user_uuid)
        .bind(expected_token)
        .execute()
        .await
        .map_res("Error clearing device twofactor remember token")
    }

    /// Clears all remembered-device tokens for `user_uuid` only while the targeted `twofactor` row
    /// still matches `(uuid, atype, data)`, for atomic batching with factor deletion/key removal.
    pub fn clear_twofactor_remember_if_factor_matches_query<'a>(
        user_uuid: &UserId,
        tf: &TwoFactor,
        expected_data: &str,
        conn: &'a DbConn,
    ) -> Query<'a> {
        conn.query(
            "UPDATE devices SET twofactor_remember = NULL \
             WHERE user_uuid = ?1 \
               AND EXISTS (SELECT 1 FROM twofactor WHERE uuid = ?2 AND user_uuid = ?1 AND atype = ?3 AND data = ?4)",
        )
        .bind(user_uuid)
        .bind(&tf.uuid)
        .bind(tf.atype)
        .bind(expected_data)
    }

    /// Clears all remembered-device tokens for `user_uuid` only while `users.totp_recover` still
    /// matches `expected_recover`, for atomic batching with `User::consume_totp_recover_query`.
    pub fn clear_twofactor_remember_if_recover_matches_query<'a>(
        user_uuid: &UserId,
        expected_recover: &str,
        conn: &'a DbConn,
    ) -> Query<'a> {
        conn.query(
            "UPDATE devices SET twofactor_remember = NULL \
             WHERE user_uuid = ?1 \
               AND EXISTS (SELECT 1 FROM users WHERE uuid = ?1 AND totp_recover = ?2)",
        )
        .bind(user_uuid)
        .bind(expected_recover)
    }

    /// Updates only `push_token` and `updated_at` so concurrent refresh-token rotations are never overwritten.
    pub async fn update_push_token(&mut self, token: String, conn: &DbConn) -> EmptyResult {
        self.updated_at = self.next_updated_at();
        self.push_token = Some(token);
        conn.query("UPDATE devices SET push_token = ?, updated_at = ? WHERE uuid = ? AND user_uuid = ?")
            .bind(&self.push_token)
            .bind(self.updated_at)
            .bind(&self.uuid)
            .bind(&self.user_uuid)
            .execute()
            .await
            .map_res("Error saving device push token")
    }

    /// Atomically commits `push_token` and establishes a persistent `push_uuid` in D1 before
    /// calling the push relay, returning `(push_uuid, updated_at)` so callers can roll back on
    /// relay errors or compensate for concurrent clears/updates.
    pub async fn set_push_registration(&mut self, token: String, conn: &DbConn) -> ApiResult<(PushId, NaiveDateTime)> {
        let candidate = PushId(get_uuid());
        let next_ts = self.next_updated_at();
        let row: Option<PushUuidRow> = conn
            .query(
                "UPDATE devices SET push_token = ?, push_uuid = COALESCE(push_uuid, ?), updated_at = ? \
                 WHERE uuid = ? AND user_uuid = ? RETURNING push_uuid",
            )
            .bind(&token)
            .bind(&candidate)
            .bind(next_ts)
            .bind(&self.uuid)
            .bind(&self.user_uuid)
            .first()
            .await
            .map_res("Error saving device push token")?;
        let Some(row) = row else {
            err!("Device not found while saving push token")
        };
        self.push_token = Some(token);
        self.push_uuid = Some(row.push_uuid.clone());
        self.updated_at = next_ts;
        Ok((row.push_uuid, next_ts))
    }

    /// Best-effort rollback of `push_token` after a failed `/push/register`, guarded by the
    /// committed `(push_uuid, updated_at, push_token)` so a newer concurrent write is never clobbered.
    pub async fn rollback_push_token(
        &self,
        expected_push_uuid: &PushId,
        expected_updated_at: NaiveDateTime,
        token: &str,
        previous_token: Option<&str>,
        conn: &DbConn,
    ) {
        if let Err(e) = conn
            .query(
                "UPDATE devices SET push_token = ? \
                 WHERE uuid = ? AND user_uuid = ? AND push_uuid = ? AND updated_at = ? AND push_token = ?",
            )
            .bind(previous_token)
            .bind(&self.uuid)
            .bind(&self.user_uuid)
            .bind(expected_push_uuid)
            .bind(expected_updated_at)
            .bind(token)
            .execute()
            .await
        {
            error!("Error rolling back unregistered push token for device {}: {e:?}", self.uuid);
        }
    }

    /// Atomically establishes a persistent `push_uuid` in D1 if none is set yet, without
    /// overwriting an existing `push_uuid` or concurrent changes to other columns.
    pub async fn ensure_push_uuid(&mut self, conn: &DbConn) -> ApiResult<PushId> {
        if let Some(push_uuid) = &self.push_uuid {
            return Ok(push_uuid.clone());
        }
        let candidate = PushId(get_uuid());
        self.updated_at = self.next_updated_at();
        let row: Option<PushUuidRow> = conn
            .query(
                "UPDATE devices SET push_uuid = COALESCE(push_uuid, ?), updated_at = ? \
                 WHERE uuid = ? AND user_uuid = ? RETURNING push_uuid",
            )
            .bind(&candidate)
            .bind(self.updated_at)
            .bind(&self.uuid)
            .bind(&self.user_uuid)
            .first()
            .await
            .map_res("Error saving device push uuid")?;
        let Some(row) = row else {
            err!("Device not found while saving push uuid")
        };
        self.push_uuid = Some(row.push_uuid.clone());
        Ok(row.push_uuid)
    }

    pub fn find_push_uuids_by_uuid_query<'a>(uuid: &DeviceId, conn: &'a DbConn) -> Query<'a> {
        conn.query(
            "SELECT push_uuid FROM devices \
             WHERE uuid = ? AND push_token IS NOT NULL AND push_uuid IS NOT NULL AND atype IN (?, ?)",
        )
        .bind(uuid)
        .bind(DeviceType::Android as i32)
        .bind(DeviceType::Ios as i32)
    }

    pub fn find_push_uuids_by_uuid_and_user_query<'a>(
        uuid: &DeviceId,
        user_uuid: &UserId,
        conn: &'a DbConn,
    ) -> Query<'a> {
        conn.query(
            "SELECT push_uuid FROM devices \
             WHERE uuid = ?1 AND user_uuid = ?2 AND push_token IS NOT NULL AND push_uuid IS NOT NULL AND atype IN (?3, ?4)",
        )
        .bind(uuid)
        .bind(user_uuid)
        .bind(DeviceType::Android as i32)
        .bind(DeviceType::Ios as i32)
    }

    pub fn find_push_uuids_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query(
            "SELECT push_uuid FROM devices \
             WHERE user_uuid = ? AND push_token IS NOT NULL AND push_uuid IS NOT NULL AND atype IN (?, ?)",
        )
        .bind(user_uuid)
        .bind(DeviceType::Android as i32)
        .bind(DeviceType::Ios as i32)
    }

    pub fn push_uuids_from_result(result: &worker::D1Result) -> ApiResult<Vec<PushId>> {
        Ok(rows::<PushUuidRow>(result)?.into_iter().map(|r| r.push_uuid).collect())
    }

    pub async fn check_user_has_push_device(user_uuid: &UserId, conn: &DbConn) -> bool {
        match conn
            .query(
                "SELECT 1 AS found FROM devices WHERE user_uuid = ? AND push_token IS NOT NULL AND atype IN (?, ?) LIMIT 1",
            )
            .bind(user_uuid)
            .bind(DeviceType::Android as i32)
            .bind(DeviceType::Ios as i32)
            .first::<Value>()
            .await
        {
            Ok(row) => row.is_some(),
            Err(e) => {
                error!("Error checking push devices for user {user_uuid}: {e:?}");
                false
            }
        }
    }

    pub fn delete_all_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("DELETE FROM devices WHERE user_uuid = ?").bind(user_uuid)
    }

    pub fn clear_twofactor_remember_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("UPDATE devices SET twofactor_remember = NULL WHERE user_uuid = ?").bind(user_uuid)
    }

    pub fn last_active_by_user_query(conn: &DbConn) -> Query<'_> {
        conn.query("SELECT user_uuid, MAX(updated_at) AS last_active FROM devices GROUP BY user_uuid")
    }

    pub fn last_active_map_from_result(result: &worker::D1Result) -> ApiResult<HashMap<UserId, NaiveDateTime>> {
        #[derive(Deserialize)]
        struct LastActiveRow {
            user_uuid: UserId,
            #[serde(deserialize_with = "sqlite::opt_datetime")]
            last_active: Option<NaiveDateTime>,
        }
        Ok(rows::<LastActiveRow>(result)?
            .into_iter()
            .filter_map(|r| r.last_active.map(|dt| (r.user_uuid, dt)))
            .collect())
    }

    pub fn clear_push_token_by_uuid_query<'a>(uuid: &DeviceId, conn: &'a DbConn) -> Query<'a> {
        // Clear both `push_token` and `push_uuid` only when a token is stored (without touching
        // `updated_at`, matching upstream so `is_new()` cannot regress), so repeated or non-push
        // clear-token calls write 0 rows and subsequent registrations get a fresh, disjoint
        // `push_uuid` that an in-flight `/push/delete` for the old ID cannot remove.
        conn.query("UPDATE devices SET push_token = NULL, push_uuid = NULL WHERE uuid = ? AND push_token IS NOT NULL")
            .bind(uuid)
    }

    pub fn clear_push_token_by_uuid_and_user_query<'a>(
        uuid: &DeviceId,
        user_uuid: &UserId,
        conn: &'a DbConn,
    ) -> Query<'a> {
        conn.query(
            "UPDATE devices SET push_token = NULL, push_uuid = NULL WHERE uuid = ?1 AND user_uuid = ?2 AND push_token IS NOT NULL",
        )
        .bind(uuid)
        .bind(user_uuid)
    }

    pub async fn clear_push_token_by_uuid(uuid: &DeviceId, conn: &DbConn) -> EmptyResult {
        Self::clear_push_token_by_uuid_query(uuid, conn).execute().await.map_res("Error removing push token")
    }

    pub async fn clear_push_token_by_uuid_and_user(uuid: &DeviceId, user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        Self::clear_push_token_by_uuid_and_user_query(uuid, user_uuid, conn)
            .execute()
            .await
            .map_res("Error removing push token")
    }

    /// Atomically rotates `refresh_token` (using SQLite's CSPRNG `randomblob`) and clears
    /// `twofactor_remember` for every device owned by `user_uuid` in a single statement, avoiding
    /// any TOCTOU window where concurrently added devices survive revocation.
    pub fn rotate_refresh_tokens_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query(
            "UPDATE devices
             SET refresh_token = lower(hex(randomblob(48))), twofactor_remember = NULL
             WHERE user_uuid = ?1",
        )
        .bind(user_uuid)
    }

    /// Atomically rotates `refresh_token` and clears `twofactor_remember` for all devices of
    /// `user_uuid` only while the user's pending email-change token still matches, for atomic
    /// batching with [`User::apply_email_change_query`].
    pub fn rotate_refresh_tokens_if_email_change_matches_query<'a>(
        user_uuid: &UserId,
        expected_email_new: &str,
        expected_email_new_token: Option<&str>,
        conn: &'a DbConn,
    ) -> Query<'a> {
        conn.query(
            "UPDATE devices
             SET refresh_token = lower(hex(randomblob(48))), twofactor_remember = NULL
             WHERE user_uuid = ?1
               AND EXISTS (SELECT 1 FROM users WHERE uuid = ?1 AND email_new = ?2 AND email_new_token IS ?3)",
        )
        .bind(user_uuid)
        .bind(expected_email_new)
        .bind(expected_email_new_token)
    }
}

#[derive(Display)]
pub enum DeviceType {
    #[display("Android")]
    Android = 0,
    #[display("iOS")]
    Ios = 1,
    #[display("Chrome Extension")]
    ChromeExtension = 2,
    #[display("Firefox Extension")]
    FirefoxExtension = 3,
    #[display("Opera Extension")]
    OperaExtension = 4,
    #[display("Edge Extension")]
    EdgeExtension = 5,
    #[display("Windows")]
    WindowsDesktop = 6,
    #[display("macOS")]
    MacOsDesktop = 7,
    #[display("Linux")]
    LinuxDesktop = 8,
    #[display("Chrome")]
    ChromeBrowser = 9,
    #[display("Firefox")]
    FirefoxBrowser = 10,
    #[display("Opera")]
    OperaBrowser = 11,
    #[display("Edge")]
    EdgeBrowser = 12,
    #[display("Internet Explorer")]
    IEBrowser = 13,
    #[display("Unknown Browser")]
    UnknownBrowser = 14,
    #[display("Android")]
    AndroidAmazon = 15,
    #[display("UWP")]
    Uwp = 16,
    #[display("Safari")]
    SafariBrowser = 17,
    #[display("Vivaldi")]
    VivaldiBrowser = 18,
    #[display("Vivaldi Extension")]
    VivaldiExtension = 19,
    #[display("Safari Extension")]
    SafariExtension = 20,
    #[display("SDK")]
    Sdk = 21,
    #[display("Server")]
    Server = 22,
    #[display("Windows CLI")]
    WindowsCLI = 23,
    #[display("macOS CLI")]
    MacOsCLI = 24,
    #[display("Linux CLI")]
    LinuxCLI = 25,
    #[display("DuckDuckGo")]
    DuckDuckGoBrowser = 26,
}

impl DeviceType {
    #[expect(clippy::match_same_arms, reason = "Specifically define 14 and have a fallback for new types")]
    pub fn from_i32(value: i32) -> DeviceType {
        match value {
            0 => DeviceType::Android,
            1 => DeviceType::Ios,
            2 => DeviceType::ChromeExtension,
            3 => DeviceType::FirefoxExtension,
            4 => DeviceType::OperaExtension,
            5 => DeviceType::EdgeExtension,
            6 => DeviceType::WindowsDesktop,
            7 => DeviceType::MacOsDesktop,
            8 => DeviceType::LinuxDesktop,
            9 => DeviceType::ChromeBrowser,
            10 => DeviceType::FirefoxBrowser,
            11 => DeviceType::OperaBrowser,
            12 => DeviceType::EdgeBrowser,
            13 => DeviceType::IEBrowser,
            14 => DeviceType::UnknownBrowser,
            15 => DeviceType::AndroidAmazon,
            16 => DeviceType::Uwp,
            17 => DeviceType::SafariBrowser,
            18 => DeviceType::VivaldiBrowser,
            19 => DeviceType::VivaldiExtension,
            20 => DeviceType::SafariExtension,
            21 => DeviceType::Sdk,
            22 => DeviceType::Server,
            23 => DeviceType::WindowsCLI,
            24 => DeviceType::MacOsCLI,
            25 => DeviceType::LinuxCLI,
            26 => DeviceType::DuckDuckGoBrowser,
            _ => DeviceType::UnknownBrowser,
        }
    }
}

#[derive(Clone, Debug, Display, From, Hash, PartialEq, Eq, Serialize, Deserialize, AsRef)]
pub struct DeviceId(String);

#[derive(Clone, Debug, Display, From, Serialize, Deserialize)]
pub struct PushId(pub String);

id_to_sql!(DeviceId, PushId);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_to_json_shapes() {
        let dt = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc();
        let device = Device {
            uuid: DeviceId("dev-1".to_owned()),
            created_at: dt,
            updated_at: dt,
            user_uuid: UserId::from("user-1"),
            name: "Firefox".to_owned(),
            atype: 10,
            push_uuid: None,
            push_token: None,
            refresh_token: "tok".to_owned(),
            twofactor_remember: None,
        };
        let single = device.to_json();
        assert_eq!(single["object"], "device");
        assert_eq!(single["id"], "dev-1");
        assert_eq!(single["identifier"], "dev-1");
        assert_eq!(single["type"], 10);
        assert_eq!(single["isTrusted"], false);

        let list_item = DeviceWithAuthRequest::from(device, None).to_json();
        assert_eq!(list_item["devicePendingAuthRequest"], Value::Null);
        assert_eq!(list_item["encryptedPublicKey"], Value::Null);
        assert_eq!(list_item["encryptedUserKey"], Value::Null);
    }

    #[test]
    fn device_push_and_new_helpers() {
        let android = Device::new(DeviceId("dev-a".to_owned()), UserId::from("u1"), "Phone".to_owned(), 0);
        assert!(android.is_push_device());
        assert!(android.is_new());

        let mut ios = Device::new(DeviceId("dev-i".to_owned()), UserId::from("u1"), "iPhone".to_owned(), 1);
        assert!(ios.is_push_device());
        // Even if the clock has not advanced since `created_at` (1ms Date.now() resolution),
        // `next_updated_at` advances past `created_at` so `is_new()` clears.
        ios.created_at = Utc::now().naive_utc() + chrono::TimeDelta::seconds(10);
        ios.updated_at = ios.created_at;
        assert!(ios.is_new());
        ios.updated_at = ios.next_updated_at();
        assert!(!ios.is_new());
        assert!(ios.updated_at > ios.created_at);

        let mut web = Device::new(DeviceId("dev-w".to_owned()), UserId::from("u1"), "Firefox".to_owned(), 10);
        assert!(!web.is_push_device());
        web.push_token = Some("tok".to_owned());
        assert!(!web.has_registered_push_for(&UserId::from("u1")));

        assert!(!ios.has_registered_push_for(&UserId::from("u1")));
        ios.push_token = Some("apns-tok".to_owned());
        assert!(ios.has_registered_push_for(&UserId::from("u1")));
        assert!(!ios.has_registered_push_for(&UserId::from("u2")));
    }
}
