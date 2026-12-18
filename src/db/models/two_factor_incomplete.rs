use chrono::{NaiveDateTime, TimeDelta, Utc};

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult},
    auth::ClientIp,
    db::{
        DbConn,
        models::{DeviceId, UserId},
        sqlite,
    },
    error::MapResult,
};

/// Maximum pending incomplete-2FA rows tracked per user at a time. Caps D1 write
/// amplification and hourly alert email fan-out if an attacker knows a user's password
/// and repeatedly sends random device identifiers.
const MAX_PENDING_PER_USER: i32 = 5;

#[derive(Deserialize)]
#[allow(dead_code, reason = "Table model; hourly notifications read columns via IncompleteTwoFactorWithEmail")]
pub struct TwoFactorIncomplete {
    pub user_uuid: UserId,
    // This device UUID is simply what's claimed by the device. It doesn't
    // necessarily correspond to any UUID in the devices table, since a device
    // must complete 2FA login before being added into the devices table.
    pub device_uuid: DeviceId,
    pub device_name: String,
    pub device_type: i32,
    #[serde(deserialize_with = "sqlite::datetime")]
    pub login_time: NaiveDateTime,
    pub ip_address: String,
}

#[derive(Deserialize)]
pub struct IncompleteTwoFactorWithEmail {
    pub user_uuid: UserId,
    pub device_uuid: DeviceId,
    pub device_name: String,
    pub device_type: i32,
    #[serde(deserialize_with = "sqlite::datetime")]
    pub login_time: NaiveDateTime,
    pub ip_address: String,
    pub user_email: Option<String>,
}

impl TwoFactorIncomplete {
    pub async fn mark_incomplete(
        user_uuid: &UserId,
        device_uuid: &DeviceId,
        device_name: &str,
        device_type: i32,
        ip: &ClientIp,
        conn: &DbConn,
    ) -> EmptyResult {
        if CONFIG.incomplete_2fa_time_limit() == 0 || !CONFIG.mail_enabled() {
            return Ok(());
        }

        // Don't update the data for an existing user/device pair, since that
        // would allow an attacker to arbitrarily delay notifications by
        // sending repeated 2FA attempts to reset the timer. Also cap total
        // pending rows per user so random device_uuid floods cannot amplify D1
        // rows or hourly alert emails.
        conn.query(
            "INSERT OR IGNORE INTO twofactor_incomplete
                (user_uuid, device_uuid, device_name, device_type, login_time, ip_address)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6
             WHERE (SELECT COUNT(*) FROM twofactor_incomplete WHERE user_uuid = ?1) < ?7",
        )
        .bind(user_uuid)
        .bind(device_uuid)
        .bind(device_name)
        .bind(device_type)
        .bind(Utc::now().naive_utc())
        .bind(ip.ip.to_string())
        .bind(MAX_PENDING_PER_USER)
        .execute()
        .await
        .map_res("Error adding twofactor_incomplete record")
    }

    /// Cutoff timestamp for considering a `twofactor_incomplete` row active during login.
    pub fn active_cutoff() -> NaiveDateTime {
        let ttl_secs = i64::from(CONFIG.incomplete_2fa_time_limit())
            .saturating_mul(60)
            .max(i64::from(CONFIG.email_expiration_time()))
            .max(180);
        Utc::now().naive_utc() - TimeDelta::seconds(ttl_secs)
    }

    pub async fn mark_complete(user_uuid: &UserId, device_uuid: &DeviceId, conn: &DbConn) -> EmptyResult {
        Self::delete_by_user_and_device(user_uuid, device_uuid, conn).await
    }

    pub async fn find_by_user_and_device(user_uuid: &UserId, device_uuid: &DeviceId, conn: &DbConn) -> Option<Self> {
        conn.query("SELECT * FROM twofactor_incomplete WHERE user_uuid = ?1 AND device_uuid = ?2 AND login_time >= ?3")
            .bind(user_uuid)
            .bind(device_uuid)
            .bind(Self::active_cutoff())
            .first()
            .await
            .ok()
            .flatten()
    }

    pub async fn purge_older_than(dt: &NaiveDateTime, conn: &DbConn) {
        if let Err(e) = conn.query("DELETE FROM twofactor_incomplete WHERE login_time < ?1").bind(*dt).execute().await {
            error!("Error purging stale twofactor_incomplete records: {e:?}");
        }
    }

    pub async fn find_logins_before_with_email(
        dt: &NaiveDateTime,
        limit: i32,
        conn: &DbConn,
    ) -> ApiResult<Vec<IncompleteTwoFactorWithEmail>> {
        conn.query(
            "SELECT t.user_uuid, t.device_uuid, t.device_name, t.device_type, t.login_time, t.ip_address,
                    u.email AS user_email
             FROM twofactor_incomplete t
             LEFT JOIN users u ON u.uuid = t.user_uuid
             WHERE t.login_time < ?1
             ORDER BY t.login_time ASC
             LIMIT ?2",
        )
        .bind(*dt)
        .bind(limit)
        .all()
        .await
        .map_res("Error loading twofactor_incomplete")
    }

    /// Atomically claims and deletes an exact `(user_uuid, device_uuid, login_time)` record so a
    /// concurrently replaced attempt for the same device is never deleted and a claimed row cannot
    /// be emailed twice on subsequent cron runs.
    pub fn claim_by_user_device_and_time_query<'a>(
        user_uuid: &UserId,
        device_uuid: &DeviceId,
        login_time: NaiveDateTime,
        conn: &'a DbConn,
    ) -> crate::db::Query<'a> {
        conn.query(
            "DELETE FROM twofactor_incomplete
             WHERE user_uuid = ?1 AND device_uuid = ?2 AND login_time = ?3
             RETURNING user_uuid",
        )
        .bind(user_uuid)
        .bind(device_uuid)
        .bind(login_time)
    }

    pub fn was_claimed(result: &worker::D1Result) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            user_uuid: UserId,
        }
        Ok(crate::db::first_row::<IdRow>(result).map_res("Error parsing twofactor_incomplete claim")?.is_some())
    }

    pub async fn delete_by_user_and_device(user_uuid: &UserId, device_uuid: &DeviceId, conn: &DbConn) -> EmptyResult {
        conn.query("DELETE FROM twofactor_incomplete WHERE user_uuid = ?1 AND device_uuid = ?2")
            .bind(user_uuid)
            .bind(device_uuid)
            .execute()
            .await
            .map_res("Error in twofactor_incomplete::delete_by_user_and_device()")
    }
}
