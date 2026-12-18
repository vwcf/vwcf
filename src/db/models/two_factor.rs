use std::collections::HashSet;

use derive_more::{AsRef, Display, From};
use serde_json::Value;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{DbConn, Query, first_row, id_to_sql, rows, sqlite},
    error::MapResult,
};

use super::UserId;

#[derive(Deserialize)]
pub struct TwoFactor {
    pub uuid: TwoFactorId,
    pub user_uuid: UserId,
    pub atype: i32,
    #[serde(deserialize_with = "sqlite::bool")]
    pub enabled: bool,
    pub data: String,
    pub last_used: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwoFactorType {
    Authenticator = 0,
    Email = 1,
    Duo = 2,
    YubiKey = 3,
    U2f = 4,
    Remember = 5,
    OrganizationDuo = 6,
    Webauthn = 7,
    RecoveryCode = 8,

    // These are implementation details
    U2fRegisterChallenge = 1000,
    U2fLoginChallenge = 1001,
    EmailVerificationChallenge = 1002,
    WebauthnRegisterChallenge = 1003,
    WebauthnLoginChallenge = 1004,

    // Special type for Protected Actions verification via email
    ProtectedActions = 2000,
}

impl TwoFactorType {
    pub const fn from_i32(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Authenticator),
            1 => Some(Self::Email),
            2 => Some(Self::Duo),
            3 => Some(Self::YubiKey),
            4 => Some(Self::U2f),
            5 => Some(Self::Remember),
            6 => Some(Self::OrganizationDuo),
            7 => Some(Self::Webauthn),
            8 => Some(Self::RecoveryCode),
            1000 => Some(Self::U2fRegisterChallenge),
            1001 => Some(Self::U2fLoginChallenge),
            1002 => Some(Self::EmailVerificationChallenge),
            1003 => Some(Self::WebauthnRegisterChallenge),
            1004 => Some(Self::WebauthnLoginChallenge),
            2000 => Some(Self::ProtectedActions),
            _ => None,
        }
    }
}

/// Local methods
impl TwoFactor {
    pub fn new(user_uuid: UserId, atype: TwoFactorType, data: String) -> Self {
        Self {
            uuid: TwoFactorId(crate::util::get_uuid()),
            user_uuid,
            atype: atype as i32,
            enabled: true,
            data,
            last_used: 0,
        }
    }

    pub fn to_json_provider(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "type": self.atype,
            "object": "twoFactorProvider"
        })
    }
}

#[derive(Deserialize)]
struct TwoFactorIdRow {
    #[allow(dead_code, reason = "Only row presence is checked")]
    uuid: TwoFactorId,
}

/// Database methods
impl TwoFactor {
    pub fn save_query<'a>(&self, conn: &'a DbConn) -> Query<'a> {
        conn.query(
            "INSERT INTO twofactor (uuid, user_uuid, atype, enabled, data, last_used)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT (user_uuid, atype) DO UPDATE SET enabled = ?4, data = ?5, last_used = ?6",
        )
        .bind(&self.uuid)
        .bind(&self.user_uuid)
        .bind(self.atype)
        .bind(self.enabled)
        .bind(&self.data)
        .bind(self.last_used)
    }

    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        self.save_query(conn).execute().await.map_res("Error saving twofactor")
    }

    /// Inserts a new 2FA provider row only if `(user_uuid, atype)` does not already exist,
    /// returning the inserted row's UUID when inserted.
    pub fn insert_new_query<'a>(&self, conn: &'a DbConn) -> Query<'a> {
        conn.query(
            "INSERT OR IGNORE INTO twofactor (uuid, user_uuid, atype, enabled, data, last_used)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            RETURNING uuid",
        )
        .bind(&self.uuid)
        .bind(&self.user_uuid)
        .bind(self.atype)
        .bind(self.enabled)
        .bind(&self.data)
        .bind(self.last_used)
    }

    pub fn row_affected(result: &worker::D1Result) -> ApiResult<bool> {
        Ok(first_row::<TwoFactorIdRow>(result).map_res("Error updating twofactor")?.is_some())
    }

    /// Atomically advances `last_used` for an existing enabled TOTP provider matching `self.data`,
    /// so concurrent replays or logins racing with disable/replacement cannot both succeed.
    pub async fn update_last_used(&self, new_last_used: i64, conn: &DbConn) -> ApiResult<bool> {
        let changed: usize = conn
            .query(
                "UPDATE twofactor
                SET last_used = ?1
                WHERE uuid = ?2 AND user_uuid = ?3 AND atype = ?4 AND enabled = 1 AND data = ?5 AND last_used < ?1",
            )
            .bind(new_last_used)
            .bind(&self.uuid)
            .bind(&self.user_uuid)
            .bind(self.atype)
            .bind(&self.data)
            .execute()
            .await
            .map_res("Error updating twofactor")?;
        Ok(changed == 1)
    }

    /// Atomically inserts a new active 2FA provider row only when the specified challenge row
    /// still matches `expected_challenge_data` and no active `(user_uuid, atype)` row already exists.
    pub fn insert_new_if_challenge_matches_query<'a>(
        &self,
        challenge: &Self,
        expected_challenge_data: &str,
        conn: &'a DbConn,
    ) -> Query<'a> {
        conn.query(
            "INSERT INTO twofactor (uuid, user_uuid, atype, enabled, data, last_used)
            SELECT ?1, ?2, ?3, ?4, ?5, ?6
            WHERE EXISTS (
                SELECT 1 FROM twofactor
                WHERE uuid = ?7 AND user_uuid = ?2 AND atype = ?8 AND data = ?9
            )
            ON CONFLICT (user_uuid, atype) DO NOTHING
            RETURNING uuid",
        )
        .bind(&self.uuid)
        .bind(&self.user_uuid)
        .bind(self.atype)
        .bind(self.enabled)
        .bind(&self.data)
        .bind(self.last_used)
        .bind(&challenge.uuid)
        .bind(challenge.atype)
        .bind(expected_challenge_data)
    }

    /// Atomically deletes this challenge row only if `data` still matches `expected_data` and the
    /// newly activated provider row `active` exists in the same transaction.
    pub fn delete_if_data_and_active_match_query<'a>(
        &self,
        expected_data: &str,
        active: &Self,
        conn: &'a DbConn,
    ) -> Query<'a> {
        conn.query(
            "DELETE FROM twofactor
            WHERE uuid = ?1 AND user_uuid = ?2 AND atype = ?3 AND data = ?4
              AND EXISTS (SELECT 1 FROM twofactor WHERE uuid = ?5 AND user_uuid = ?2 AND atype = ?6)
            RETURNING uuid",
        )
        .bind(&self.uuid)
        .bind(&self.user_uuid)
        .bind(self.atype)
        .bind(expected_data)
        .bind(&active.uuid)
        .bind(active.atype)
    }

    /// Atomically updates `data` and ensures `enabled = 1` only if `data` still matches `expected_data`.
    pub fn compare_and_swap_data_and_enable_query<'a>(
        &self,
        expected_data: &str,
        new_data: &str,
        conn: &'a DbConn,
    ) -> Query<'a> {
        conn.query(
            "UPDATE twofactor
            SET data = ?1, enabled = 1
            WHERE uuid = ?2 AND user_uuid = ?3 AND atype = ?4 AND data = ?5
            RETURNING uuid",
        )
        .bind(new_data)
        .bind(&self.uuid)
        .bind(&self.user_uuid)
        .bind(self.atype)
        .bind(expected_data)
    }

    /// Atomically inserts a new `(user_uuid, atype)` row only if none exists yet.
    pub async fn insert_if_missing(&self, conn: &DbConn) -> ApiResult<bool> {
        let inserted: Option<TwoFactorIdRow> = conn
            .query(
                "INSERT INTO twofactor (uuid, user_uuid, atype, enabled, data, last_used)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                ON CONFLICT (user_uuid, atype) DO NOTHING
                RETURNING uuid",
            )
            .bind(&self.uuid)
            .bind(&self.user_uuid)
            .bind(self.atype)
            .bind(self.enabled)
            .bind(&self.data)
            .bind(self.last_used)
            .first()
            .await
            .map_res("Error saving twofactor")?;
        Ok(inserted.is_some())
    }

    /// Atomically updates `data` only if it still matches `expected_data`.
    pub fn compare_and_swap_data_query<'a>(&self, expected_data: &str, new_data: &str, conn: &'a DbConn) -> Query<'a> {
        conn.query(
            "UPDATE twofactor
            SET data = ?1
            WHERE uuid = ?2 AND user_uuid = ?3 AND atype = ?4 AND data = ?5
            RETURNING uuid",
        )
        .bind(new_data)
        .bind(&self.uuid)
        .bind(&self.user_uuid)
        .bind(self.atype)
        .bind(expected_data)
    }

    pub async fn compare_and_swap_data(&self, expected_data: &str, new_data: &str, conn: &DbConn) -> ApiResult<bool> {
        let updated: Option<TwoFactorIdRow> = self
            .compare_and_swap_data_query(expected_data, new_data, conn)
            .first()
            .await
            .map_res("Error updating twofactor")?;
        Ok(updated.is_some())
    }

    /// Atomically updates `data` and `last_used` only if `data` still matches `expected_data`.
    pub async fn compare_and_swap_data_and_last_used(
        &self,
        expected_data: &str,
        new_data: &str,
        new_last_used: i64,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        let updated: Option<TwoFactorIdRow> = conn
            .query(
                "UPDATE twofactor
                SET data = ?1, last_used = ?2
                WHERE uuid = ?3 AND user_uuid = ?4 AND atype = ?5 AND data = ?6
                RETURNING uuid",
            )
            .bind(new_data)
            .bind(new_last_used)
            .bind(&self.uuid)
            .bind(&self.user_uuid)
            .bind(self.atype)
            .bind(expected_data)
            .first()
            .await
            .map_res("Error updating twofactor")?;
        Ok(updated.is_some())
    }

    /// Atomically deletes this row only if `data` still matches `expected_data`.
    pub fn delete_if_data_matches_query<'a>(&self, expected_data: &str, conn: &'a DbConn) -> Query<'a> {
        conn.query(
            "DELETE FROM twofactor
            WHERE uuid = ?1 AND user_uuid = ?2 AND atype = ?3 AND data = ?4
            RETURNING uuid",
        )
        .bind(&self.uuid)
        .bind(&self.user_uuid)
        .bind(self.atype)
        .bind(expected_data)
    }

    /// Atomically loads and removes a single-use challenge row for `(user_uuid, atype)`.
    pub async fn take_by_user_and_type(
        user_uuid: &UserId,
        atype: TwoFactorType,
        conn: &DbConn,
    ) -> ApiResult<Option<Self>> {
        conn.query("DELETE FROM twofactor WHERE user_uuid = ? AND atype = ? RETURNING *")
            .bind(user_uuid)
            .bind(atype as i32)
            .first()
            .await
            .map_res("Error consuming twofactor challenge")
    }

    pub fn find_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        // Deterministic ordering by `atype ASC` so default provider selection is stable.
        conn.query("SELECT * FROM twofactor WHERE user_uuid = ? AND atype < 1000 ORDER BY atype ASC").bind(user_uuid)
    }

    pub async fn find_by_user(user_uuid: &UserId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        Self::find_by_user_query(user_uuid, conn).all().await.map_res("Error loading twofactor")
    }

    pub async fn find_by_user_and_type(
        user_uuid: &UserId,
        atype: TwoFactorType,
        conn: &DbConn,
    ) -> ApiResult<Option<Self>> {
        conn.query("SELECT * FROM twofactor WHERE user_uuid = ? AND atype = ?")
            .bind(user_uuid)
            .bind(atype as i32)
            .first()
            .await
            .map_res("Error loading twofactor")
    }

    pub fn delete_all_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("DELETE FROM twofactor WHERE user_uuid = ?").bind(user_uuid)
    }

    pub fn user_uuids_with_twofactor_query(conn: &DbConn) -> Query<'_> {
        conn.query("SELECT DISTINCT user_uuid FROM twofactor WHERE atype < 1000")
    }

    pub fn user_uuids_from_result(result: &worker::D1Result) -> ApiResult<HashSet<UserId>> {
        #[derive(Deserialize)]
        struct UserRow {
            user_uuid: UserId,
        }
        Ok(rows::<UserRow>(result)?.into_iter().map(|r| r.user_uuid).collect())
    }

    /// Deletes all 2FA rows for `user_uuid` only while `users.totp_recover` still matches
    /// `expected_recover`, for atomic batching with `User::consume_totp_recover_query`.
    pub fn delete_all_by_user_if_recover_matches_query<'a>(
        user_uuid: &UserId,
        expected_recover: &str,
        conn: &'a DbConn,
    ) -> Query<'a> {
        conn.query(
            "DELETE FROM twofactor
            WHERE user_uuid = ?1
              AND EXISTS (SELECT 1 FROM users WHERE uuid = ?1 AND totp_recover = ?2)",
        )
        .bind(user_uuid)
        .bind(expected_recover)
    }

    /// Removes abandoned WebAuthn register/login challenge rows whose creation timestamp (`last_used`)
    /// is older than `cutoff_timestamp` (including imported rows with `last_used = 0`).
    pub async fn purge_expired_webauthn_challenges(cutoff_timestamp: i64, conn: &DbConn) {
        if let Err(e) = conn
            .query("DELETE FROM twofactor WHERE atype IN (?1, ?2) AND last_used < ?3")
            .bind(TwoFactorType::WebauthnRegisterChallenge as i32)
            .bind(TwoFactorType::WebauthnLoginChallenge as i32)
            .bind(cutoff_timestamp)
            .execute()
            .await
        {
            error!("Error purging expired WebAuthn challenges: {e:?}");
        }
    }

    /// Removes abandoned email-verification and protected-action OTP challenge rows older than `cutoff_timestamp`.
    pub async fn purge_expired_email_challenges(cutoff_timestamp: i64, conn: &DbConn) {
        if let Err(e) = conn
            .query("DELETE FROM twofactor WHERE atype IN (?1, ?2) AND last_used < ?3")
            .bind(TwoFactorType::EmailVerificationChallenge as i32)
            .bind(TwoFactorType::ProtectedActions as i32)
            .bind(cutoff_timestamp)
            .execute()
            .await
        {
            error!("Error purging expired email challenges: {e:?}");
        }
    }
}

#[derive(Clone, Debug, Display, From, PartialEq, Eq, Hash, Serialize, Deserialize, AsRef)]
pub struct TwoFactorId(String);

id_to_sql!(TwoFactorId);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn twofactor_type_from_i32_round_trips() {
        for (raw, expected) in [
            (0, Some(TwoFactorType::Authenticator)),
            (1, Some(TwoFactorType::Email)),
            (2, Some(TwoFactorType::Duo)),
            (3, Some(TwoFactorType::YubiKey)),
            (4, Some(TwoFactorType::U2f)),
            (5, Some(TwoFactorType::Remember)),
            (6, Some(TwoFactorType::OrganizationDuo)),
            (7, Some(TwoFactorType::Webauthn)),
            (8, Some(TwoFactorType::RecoveryCode)),
            (1003, Some(TwoFactorType::WebauthnRegisterChallenge)),
            (1004, Some(TwoFactorType::WebauthnLoginChallenge)),
            (2000, Some(TwoFactorType::ProtectedActions)),
            (999, None),
            (-1, None),
        ] {
            assert_eq!(TwoFactorType::from_i32(raw), expected);
        }
    }

    #[test]
    fn twofactor_to_json_provider_shape() {
        let tf = TwoFactor::new(UserId::from("user-1"), TwoFactorType::Authenticator, "SECRET".to_owned());
        assert_eq!(
            tf.to_json_provider(),
            json!({
                "enabled": true,
                "type": 0,
                "object": "twoFactorProvider",
            })
        );
    }
}
