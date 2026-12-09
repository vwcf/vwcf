use chrono::{NaiveDateTime, TimeDelta, Utc};
use derive_more::{AsRef, Deref, Display, From};
use serde_json::Value;

use crate::{
    CONFIG,
    api::ApiResult,
    crypto::ct_eq,
    db::{DbConn, Query, id_to_sql, sqlite},
    error::MapResult,
    util::format_date,
};

use super::{DeviceId, DeviceType, UserId};

/// Lifetime of a pending auth request before expiry/cleanup (matches upstream's 15-minute purge window).
pub const AUTH_REQUEST_EXPIRY_MINUTES: i64 = 15;
/// Lifetime after approval during which an approved auth request may be fetched or redeemed for a login token.
pub const AUTH_REQUEST_LOGIN_MINUTES: i64 = 5;
/// Maximum byte length accepted for an auth request `accessCode`.
pub const MAX_AUTH_REQUEST_ACCESS_CODE_LEN: usize = 256;
/// Maximum byte length accepted for an auth request `publicKey` or wrapped `key`.
pub const MAX_AUTH_REQUEST_KEY_LEN: usize = 4096;
/// Maximum byte length accepted for an auth request `masterPasswordHash` (raw or RSA-encrypted).
pub const MAX_AUTH_REQUEST_MASTER_PASSWORD_HASH_LEN: usize = 2048;
/// Maximum active (unexpired) auth requests allowed per user within the expiry window.
pub const MAX_ACTIVE_AUTH_REQUESTS_PER_USER: i64 = 20;

#[derive(Deserialize)]
pub struct AuthRequest {
    pub uuid: AuthRequestId,
    pub user_uuid: UserId,
    pub organization_uuid: Option<String>,

    pub request_device_identifier: DeviceId,
    pub device_type: i32, // https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Core/Enums/DeviceType.cs

    pub request_ip: String,
    pub response_device_id: Option<DeviceId>,

    pub access_code: String,
    pub public_key: String,

    pub enc_key: Option<String>,

    pub master_password_hash: Option<String>,
    #[serde(deserialize_with = "sqlite::opt_bool")]
    pub approved: Option<bool>,
    #[serde(deserialize_with = "sqlite::datetime")]
    pub creation_date: NaiveDateTime,
    #[serde(deserialize_with = "sqlite::opt_datetime")]
    pub response_date: Option<NaiveDateTime>,

    #[serde(deserialize_with = "sqlite::opt_datetime")]
    pub authentication_date: Option<NaiveDateTime>,
}

impl AuthRequest {
    pub fn new(
        user_uuid: UserId,
        request_device_identifier: DeviceId,
        device_type: i32,
        request_ip: String,
        access_code: String,
        public_key: String,
    ) -> Self {
        let now = Utc::now().naive_utc();

        Self {
            uuid: AuthRequestId(crate::util::get_uuid()),
            user_uuid,
            organization_uuid: None,

            request_device_identifier,
            device_type,
            request_ip,
            response_device_id: None,
            access_code,
            public_key,
            enc_key: None,
            master_password_hash: None,
            approved: None,
            creation_date: now,
            response_date: None,
            authentication_date: None,
        }
    }

    pub fn is_expired(&self) -> bool {
        self.is_expired_at(Utc::now().naive_utc())
    }

    fn is_expired_at(&self, now: NaiveDateTime) -> bool {
        match (self.approved, self.response_date) {
            (Some(true), Some(response_date)) => now >= response_date + TimeDelta::minutes(AUTH_REQUEST_LOGIN_MINUTES),
            _ => now >= self.creation_date + TimeDelta::minutes(AUTH_REQUEST_EXPIRY_MINUTES),
        }
    }

    pub fn is_login_expired(&self) -> bool {
        self.is_login_expired_at(Utc::now().naive_utc())
    }

    fn is_login_expired_at(&self, now: NaiveDateTime) -> bool {
        let Some(response_date) = self.response_date else {
            return true;
        };
        now >= response_date + TimeDelta::minutes(AUTH_REQUEST_LOGIN_MINUTES)
    }

    pub fn expiry_timestamp(&self) -> i64 {
        let expiry = match (self.approved, self.response_date) {
            (Some(true), Some(response_date)) => response_date + TimeDelta::minutes(AUTH_REQUEST_LOGIN_MINUTES),
            _ => self.creation_date + TimeDelta::minutes(AUTH_REQUEST_EXPIRY_MINUTES),
        };
        expiry.and_utc().timestamp()
    }

    pub fn check_access_code(&self, access_code: &str) -> bool {
        ct_eq(&self.access_code, access_code)
    }

    pub fn to_json(&self) -> Value {
        self.to_json_with_origin(&CONFIG.domain_origin())
    }

    fn to_json_with_origin(&self, origin: &str) -> Value {
        let response_date_utc = self.response_date.as_ref().map(format_date);

        json!({
            "id": self.uuid,
            "publicKey": self.public_key,
            "requestDeviceType": DeviceType::from_i32(self.device_type).to_string(),
            "requestDeviceTypeValue": self.device_type,
            "requestDeviceIdentifier": self.request_device_identifier,
            "requestIpAddress": self.request_ip,
            "key": self.enc_key,
            "masterPasswordHash": self.master_password_hash,
            "creationDate": format_date(&self.creation_date),
            "responseDate": response_date_utc,
            "requestApproved": self.approved,
            "origin": origin,
            "object": "auth-request",
        })
    }

    pub fn to_json_for_pending_device(&self) -> Value {
        json!({
            "id": self.uuid,
            "creationDate": format_date(&self.creation_date),
        })
    }
}

/// Database methods
impl AuthRequest {
    /// Atomically inserts a new auth request if the user has fewer than
    /// `MAX_ACTIVE_AUTH_REQUESTS_PER_USER` unexpired requests. Returns `Ok(false)` when at the cap.
    pub async fn insert(&self, conn: &DbConn) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: AuthRequestId,
        }

        let min_creation_date = self.creation_date - TimeDelta::minutes(AUTH_REQUEST_EXPIRY_MINUTES);
        let inserted: Option<IdRow> = conn
            .query(
                "INSERT INTO auth_requests (uuid, user_uuid, organization_uuid, request_device_identifier, device_type,
                    request_ip, response_device_id, access_code, public_key, enc_key, master_password_hash, approved,
                    creation_date, response_date, authentication_date)
                SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15
                WHERE (
                    SELECT COUNT(*) FROM auth_requests
                    WHERE user_uuid = ?2 AND creation_date > ?16
                ) < ?17
                RETURNING uuid",
            )
            .bind(&self.uuid)
            .bind(&self.user_uuid)
            .bind(&self.organization_uuid)
            .bind(&self.request_device_identifier)
            .bind(self.device_type)
            .bind(&self.request_ip)
            .bind(&self.response_device_id)
            .bind(&self.access_code)
            .bind(&self.public_key)
            .bind(&self.enc_key)
            .bind(&self.master_password_hash)
            .bind(self.approved)
            .bind(self.creation_date)
            .bind(self.response_date)
            .bind(self.authentication_date)
            .bind(min_creation_date)
            .bind(MAX_ACTIVE_AUTH_REQUESTS_PER_USER)
            .first()
            .await
            .map_res("Error saving auth_request")?;
        Ok(inserted.is_some())
    }

    /// Atomically approves a pending, non-expired auth request. Returns `Ok(false)` if it was
    /// already answered, deleted, or expired.
    pub async fn approve(
        &mut self,
        enc_key: String,
        master_password_hash: Option<String>,
        response_device_id: DeviceId,
        response_date: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: AuthRequestId,
        }

        let min_creation_date = Utc::now().naive_utc() - TimeDelta::minutes(AUTH_REQUEST_EXPIRY_MINUTES);
        let updated: Option<IdRow> = conn
            .query(
                "UPDATE auth_requests
                SET approved = 1, enc_key = ?1, master_password_hash = ?2, response_device_id = ?3, response_date = ?4
                WHERE uuid = ?5 AND user_uuid = ?6 AND approved IS NULL AND creation_date > ?7
                RETURNING uuid",
            )
            .bind(&enc_key)
            .bind(&master_password_hash)
            .bind(&response_device_id)
            .bind(response_date)
            .bind(&self.uuid)
            .bind(&self.user_uuid)
            .bind(min_creation_date)
            .first()
            .await
            .map_res("Error saving auth_request")?;

        if updated.is_none() {
            return Ok(false);
        }

        self.approved = Some(true);
        self.enc_key = Some(enc_key);
        self.master_password_hash = master_password_hash;
        self.response_device_id = Some(response_device_id);
        self.response_date = Some(response_date);
        Ok(true)
    }

    /// Atomically deletes a pending auth request when denied. Returns `Ok(false)` if it was
    /// already answered or deleted.
    pub async fn deny(&self, conn: &DbConn) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: AuthRequestId,
        }

        let deleted: Option<IdRow> = conn
            .query("DELETE FROM auth_requests WHERE uuid = ?1 AND user_uuid = ?2 AND approved IS NULL RETURNING uuid")
            .bind(&self.uuid)
            .bind(&self.user_uuid)
            .first()
            .await
            .map_res("Error deleting auth request")?;
        Ok(deleted.is_some())
    }

    pub async fn find_by_uuid(uuid: &AuthRequestId, conn: &DbConn) -> Option<Self> {
        conn.query("SELECT * FROM auth_requests WHERE uuid = ?").bind(uuid).first().await.ok().flatten()
    }

    pub async fn find_by_uuid_and_user(uuid: &AuthRequestId, user_uuid: &UserId, conn: &DbConn) -> Option<Self> {
        conn.query("SELECT * FROM auth_requests WHERE uuid = ? AND user_uuid = ?")
            .bind(uuid)
            .bind(user_uuid)
            .first()
            .await
            .ok()
            .flatten()
    }

    pub fn find_pending_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        let min_creation_date = Utc::now().naive_utc() - TimeDelta::minutes(AUTH_REQUEST_EXPIRY_MINUTES);
        conn.query(
            "SELECT * FROM auth_requests
            WHERE user_uuid = ? AND approved IS NULL AND creation_date > ?
            ORDER BY creation_date DESC",
        )
        .bind(user_uuid)
        .bind(min_creation_date)
    }

    pub async fn find_pending_by_user(user_uuid: &UserId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        Self::find_pending_by_user_query(user_uuid, conn).all().await.map_res("Error loading auth_requests")
    }

    pub fn delete_all_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("DELETE FROM auth_requests WHERE user_uuid = ?").bind(user_uuid)
    }

    /// Atomically marks an approved, unexpired auth request as used to log in and scrubs its wrapped
    /// key material. Returns `false` if it was already used, unapproved, expired, or deleted, so it works only once.
    pub async fn set_authentication_date(uuid: &AuthRequestId, user_uuid: &UserId, conn: &DbConn) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: AuthRequestId,
        }

        let now = Utc::now().naive_utc();
        let min_response_date = now - TimeDelta::minutes(AUTH_REQUEST_LOGIN_MINUTES);
        let updated: Option<IdRow> = conn
            .query(
                "UPDATE auth_requests
                SET authentication_date = ?1, enc_key = NULL, master_password_hash = NULL
                WHERE uuid = ?2
                    AND user_uuid = ?3
                    AND approved = 1
                    AND authentication_date IS NULL
                    AND response_date IS NOT NULL
                    AND response_date > ?4
                RETURNING uuid",
            )
            .bind(now)
            .bind(uuid)
            .bind(user_uuid)
            .bind(min_response_date)
            .first()
            .await
            .map_res("Error updating auth request")?;
        Ok(updated.is_some())
    }

    pub async fn purge_expired_auth_requests(conn: &DbConn) {
        let now = Utc::now().naive_utc();
        let pending_expiry = now - TimeDelta::minutes(AUTH_REQUEST_EXPIRY_MINUTES);
        let login_expiry = now - TimeDelta::minutes(AUTH_REQUEST_LOGIN_MINUTES);
        let max_age = now - TimeDelta::minutes(AUTH_REQUEST_EXPIRY_MINUTES + AUTH_REQUEST_LOGIN_MINUTES);
        if let Err(e) = conn
            .query(
                "DELETE FROM auth_requests
                WHERE (approved IS NULL AND creation_date < ?1)
                    OR (approved = 1 AND (response_date IS NULL OR response_date < ?2 OR authentication_date IS NOT NULL))
                    OR creation_date < ?3",
            )
            .bind(pending_expiry)
            .bind(login_expiry)
            .bind(max_age)
            .execute()
            .await
        {
            error!("Error purging expired auth requests: {e:?}");
        }
    }
}

#[derive(Clone, Debug, AsRef, Deref, Display, From, Hash, PartialEq, Eq, Serialize, Deserialize)]
#[deref(forward)]
#[from(forward)]
pub struct AuthRequestId(String);

id_to_sql!(AuthRequestId);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_request_json_and_access_code_match_upstream() {
        let mut req = AuthRequest::new(
            UserId::from("user-1"),
            DeviceId::from("dev-1".to_owned()),
            9, // Chrome
            "203.0.113.10".to_owned(),
            "secret-access-code".to_owned(),
            "pub-key-b64".to_owned(),
        );
        let ts = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc();
        req.uuid = AuthRequestId::from("123e4567-e89b-12d3-a456-426614174000");
        req.creation_date = ts;

        assert!(req.check_access_code("secret-access-code"));
        assert!(!req.check_access_code("wrong"));

        let pending = req.to_json_for_pending_device();
        assert_eq!(pending["id"], "123e4567-e89b-12d3-a456-426614174000");
        assert!(pending["creationDate"].is_string());

        let json = req.to_json_with_origin("https://vault.example.com");
        assert_eq!(json["object"], "auth-request");
        assert_eq!(json["id"], "123e4567-e89b-12d3-a456-426614174000");
        assert_eq!(json["publicKey"], "pub-key-b64");
        assert_eq!(json["requestDeviceType"], "Chrome");
        assert_eq!(json["requestDeviceTypeValue"], 9);
        assert_eq!(json["requestDeviceIdentifier"], "dev-1");
        assert_eq!(json["requestIpAddress"], "203.0.113.10");
        assert_eq!(json["key"], Value::Null);
        assert_eq!(json["masterPasswordHash"], Value::Null);
        assert_eq!(json["responseDate"], Value::Null);
        assert_eq!(json["requestApproved"], Value::Null);
        assert_eq!(json["origin"], "https://vault.example.com");
    }

    #[test]
    fn auth_request_expiry_windows_handle_pending_and_approved() {
        let mut req = AuthRequest::new(
            UserId::from("user-1"),
            DeviceId::from("dev-1".to_owned()),
            9,
            "203.0.113.10".to_owned(),
            "code".to_owned(),
            "pub".to_owned(),
        );
        let t0 = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc();
        req.creation_date = t0;

        // Pending request is valid for 15 minutes from creation, never login-redeemable without approval.
        assert!(!req.is_expired_at(t0 + TimeDelta::minutes(14)));
        assert!(req.is_expired_at(t0 + TimeDelta::minutes(15)));
        assert!(req.is_login_expired_at(t0 + TimeDelta::minutes(1)));
        assert_eq!(req.expiry_timestamp(), (t0 + TimeDelta::minutes(15)).and_utc().timestamp());

        // Approved at t+10m: redeemable for 5 minutes from response_date (t+10m..t+15m) with no dead zone.
        req.approved = Some(true);
        req.response_date = Some(t0 + TimeDelta::minutes(10));
        assert!(!req.is_expired_at(t0 + TimeDelta::minutes(12)));
        assert!(!req.is_login_expired_at(t0 + TimeDelta::minutes(12)));
        assert!(req.is_expired_at(t0 + TimeDelta::minutes(15)));
        assert!(req.is_login_expired_at(t0 + TimeDelta::minutes(15)));

        // Approved at t+14m: still gets a full 5-minute redemption window until t+19m.
        req.response_date = Some(t0 + TimeDelta::minutes(14));
        assert!(!req.is_expired_at(t0 + TimeDelta::minutes(16)));
        assert!(!req.is_login_expired_at(t0 + TimeDelta::minutes(16)));
        assert!(req.is_expired_at(t0 + TimeDelta::minutes(19)));
        assert_eq!(req.expiry_timestamp(), (t0 + TimeDelta::minutes(19)).and_utc().timestamp());
    }
}
