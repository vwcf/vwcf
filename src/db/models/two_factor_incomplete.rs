use chrono::{NaiveDateTime, Utc};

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

#[derive(Deserialize)]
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
        // sending repeated 2FA attempts to reset the timer.
        conn.query(
            "INSERT OR IGNORE INTO twofactor_incomplete
                (user_uuid, device_uuid, device_name, device_type, login_time, ip_address)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(user_uuid)
        .bind(device_uuid)
        .bind(device_name)
        .bind(device_type)
        .bind(Utc::now().naive_utc())
        .bind(ip.ip.to_string())
        .execute()
        .await
        .map_res("Error adding twofactor_incomplete record")
    }

    pub async fn mark_complete(user_uuid: &UserId, device_uuid: &DeviceId, conn: &DbConn) -> EmptyResult {
        if CONFIG.incomplete_2fa_time_limit() == 0 || !CONFIG.mail_enabled() {
            return Ok(());
        }

        Self::delete_by_user_and_device(user_uuid, device_uuid, conn).await
    }

    pub async fn find_by_user_and_device(user_uuid: &UserId, device_uuid: &DeviceId, conn: &DbConn) -> Option<Self> {
        conn.query("SELECT * FROM twofactor_incomplete WHERE user_uuid = ?1 AND device_uuid = ?2")
            .bind(user_uuid)
            .bind(device_uuid)
            .first()
            .await
            .ok()
            .flatten()
    }

    pub async fn find_logins_before(dt: &NaiveDateTime, conn: &DbConn) -> ApiResult<Vec<Self>> {
        conn.query("SELECT * FROM twofactor_incomplete WHERE login_time < ?1")
            .bind(*dt)
            .all()
            .await
            .map_res("Error loading twofactor_incomplete")
    }

    pub async fn delete(self, conn: &DbConn) -> EmptyResult {
        Self::delete_by_user_and_device(&self.user_uuid, &self.device_uuid, conn).await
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
