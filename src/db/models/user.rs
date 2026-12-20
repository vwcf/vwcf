use chrono::{NaiveDateTime, TimeDelta, Utc};
use derive_more::{AsRef, Deref, Display, From};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult},
    crypto,
    db::{DbConn, Query, first_row, id_to_sql, sqlite},
    error::MapResult,
    util::{format_date, get_uuid},
};

use super::TwoFactor;

#[derive(Deserialize)]
pub struct User {
    pub uuid: UserId,
    #[serde(deserialize_with = "sqlite::bool")]
    pub enabled: bool,
    #[serde(deserialize_with = "sqlite::datetime")]
    pub created_at: NaiveDateTime,
    #[serde(deserialize_with = "sqlite::datetime")]
    pub updated_at: NaiveDateTime,
    #[serde(deserialize_with = "sqlite::opt_datetime")]
    pub verified_at: Option<NaiveDateTime>,
    #[serde(deserialize_with = "sqlite::opt_datetime")]
    pub last_verifying_at: Option<NaiveDateTime>,
    pub login_verify_count: i32,

    pub email: String,
    pub email_new: Option<String>,
    pub email_new_token: Option<String>,
    pub name: String,

    pub password_hash: Vec<u8>,
    pub salt: Vec<u8>,
    pub password_iterations: i32,
    pub password_hint: Option<String>,

    pub akey: String,
    pub private_key: Option<String>,
    pub public_key: Option<String>,

    #[serde(rename = "totp_secret")]
    _totp_secret: Option<String>,
    pub totp_recover: Option<String>,

    pub security_stamp: String,
    pub stamp_exception: Option<String>,

    pub equivalent_domains: String,
    pub excluded_globals: String,

    pub client_kdf_type: i32,
    pub client_kdf_iter: i32,
    pub client_kdf_memory: Option<i32>,
    pub client_kdf_parallelism: Option<i32>,

    pub api_key: Option<String>,

    pub avatar_color: Option<String>,

    pub external_id: Option<String>, // Todo: Needs to be removed in the future, this is not used anymore.

    pub key_id: Option<KeyId>,
}

#[derive(Deserialize)]
pub struct Invitation {
    pub email: String,
}

pub enum UserKdfType {
    Pbkdf2 = 0,
    Argon2id = 1,
}

enum UserStatus {
    Enabled = 0,
    Invited = 1,
    _Disabled = 2,
}

#[derive(Serialize, Deserialize)]
pub struct UserStampException {
    pub routes: Vec<String>,
    pub security_stamp: String,
    pub expire: i64,
}

/// Local methods
impl User {
    pub const CLIENT_KDF_TYPE_DEFAULT: i32 = UserKdfType::Pbkdf2 as i32;
    pub const CLIENT_KDF_ITER_DEFAULT: i32 = 600_000;

    #[cfg(test)]
    pub fn new_for_test(email: &str) -> Self {
        let dt = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc();
        Self {
            uuid: UserId::from("user-1"),
            enabled: true,
            created_at: dt,
            updated_at: dt,
            verified_at: None,
            last_verifying_at: None,
            login_verify_count: 0,
            email: email.to_lowercase(),
            email_new: None,
            email_new_token: None,
            name: email.to_owned(),
            password_hash: Vec::new(),
            salt: Vec::new(),
            password_iterations: 100_000,
            password_hint: None,
            akey: String::new(),
            private_key: None,
            public_key: None,
            _totp_secret: None,
            totp_recover: None,
            security_stamp: "stamp-1".to_owned(),
            stamp_exception: None,
            equivalent_domains: "[]".to_owned(),
            excluded_globals: "[]".to_owned(),
            client_kdf_type: Self::CLIENT_KDF_TYPE_DEFAULT,
            client_kdf_iter: Self::CLIENT_KDF_ITER_DEFAULT,
            client_kdf_memory: None,
            client_kdf_parallelism: None,
            api_key: None,
            avatar_color: None,
            external_id: None,
            key_id: None,
        }
    }

    pub fn new(email: &str, name: Option<String>) -> Self {
        let now = Utc::now().naive_utc();
        let email = email.to_lowercase();

        Self {
            uuid: UserId(get_uuid()),
            enabled: true,
            created_at: now,
            updated_at: now,
            verified_at: None,
            last_verifying_at: None,
            login_verify_count: 0,
            name: name.unwrap_or(email.clone()),
            email,
            akey: String::new(),
            email_new: None,
            email_new_token: None,

            password_hash: Vec::new(),
            salt: crypto::get_random_bytes::<64>().to_vec(),
            password_iterations: CONFIG.password_iterations(),

            security_stamp: get_uuid(),
            stamp_exception: None,

            password_hint: None,
            private_key: None,
            public_key: None,

            _totp_secret: None,
            totp_recover: None,

            equivalent_domains: "[]".to_owned(),
            excluded_globals: "[]".to_owned(),

            client_kdf_type: Self::CLIENT_KDF_TYPE_DEFAULT,
            client_kdf_iter: Self::CLIENT_KDF_ITER_DEFAULT,
            client_kdf_memory: None,
            client_kdf_parallelism: None,

            api_key: None,

            avatar_color: None,

            external_id: None, // Todo: Needs to be removed in the future, this is not used anymore.

            key_id: None,
        }
    }

    pub fn master_password_salt(&self) -> String {
        self.email.trim().to_lowercase()
    }

    pub fn check_valid_recovery_code(&self, recovery_code: &str) -> bool {
        if let Some(ref totp_recover) = self.totp_recover
            && !totp_recover.is_empty()
        {
            crypto::ct_eq(recovery_code.to_lowercase(), totp_recover.to_lowercase())
        } else {
            false
        }
    }

    pub fn display_name(&self) -> &str {
        // default to email if name is empty
        if self.name.is_empty() {
            &self.email
        } else {
            &self.name
        }
    }

    pub fn check_valid_api_key(&self, key: &str) -> bool {
        matches!(self.api_key, Some(ref api_key) if !api_key.is_empty() && crypto::ct_eq(api_key, key))
    }

    pub async fn check_valid_password(&self, password: &str) -> bool {
        if self.password_iterations <= 0 || self.password_hash.is_empty() || self.salt.is_empty() {
            return false;
        }
        crypto::verify_password_hash(
            password.as_bytes(),
            &self.salt,
            &self.password_hash,
            self.password_iterations.cast_unsigned(),
        )
        .await
    }

    /// Set the password hash generated
    /// And resets the security_stamp. Based upon the allow_next_route the security_stamp will be different.
    ///
    /// # Arguments
    ///
    /// * `password` - A str which contains a hashed version of the users master password.
    /// * `new_key` - A String  which contains the new aKey value of the users master password.
    /// * `allow_next_route` - A Option<Vec<String>> with the function names of the next allowed (rocket) routes.
    ///   These routes are able to use the previous stamp id for the next 2 minutes.
    ///   After these 2 minutes this stamp will expire.
    ///
    /// Updates password hash, key, security stamp, and stamp exception in memory without writing to D1.
    pub async fn apply_password_change(
        &mut self,
        password: &str,
        new_key: Option<String>,
        reset_security_stamp: bool,
        allow_next_route: Option<Vec<String>>,
    ) -> EmptyResult {
        self.password_hash =
            crypto::hash_password(password.as_bytes(), &self.salt, self.password_iterations.cast_unsigned()).await?;

        if let Some(route) = allow_next_route {
            self.set_stamp_exception(route);
        } else if reset_security_stamp {
            self.reset_stamp_exception();
        }

        if let Some(new_key) = new_key {
            self.akey = new_key;
        }

        if reset_security_stamp {
            self.security_stamp = get_uuid();
        }
        Ok(())
    }

    /// Set the stamp_exception to only allow a subsequent request matching a specific route using the current security-stamp.
    ///
    /// # Arguments
    /// * `route_exception` - A Vec<String> with the function names of the next allowed (rocket) routes.
    ///   These routes are able to use the previous stamp id for the next 2 minutes.
    ///   After these 2 minutes this stamp will expire.
    ///
    pub fn set_stamp_exception(&mut self, route_exception: Vec<String>) {
        let stamp_exception = UserStampException {
            routes: route_exception,
            security_stamp: self.security_stamp.clone(),
            expire: (Utc::now() + TimeDelta::try_minutes(2).unwrap()).timestamp(),
        };
        self.stamp_exception = Some(serde_json::to_string(&stamp_exception).unwrap_or_default());
    }

    /// Resets the stamp_exception to prevent re-use of the previous security-stamp
    pub fn reset_stamp_exception(&mut self) {
        self.stamp_exception = None;
    }

    /// Resets the security stamp and clears any stamp exception in memory.
    pub fn reset_security_stamp(&mut self) {
        self.security_stamp = get_uuid();
        self.reset_stamp_exception();
    }
}

/// Database methods
impl User {
    pub fn verified(&self) -> bool {
        !CONFIG.mail_enabled() || self.verified_at.is_some()
    }

    /// The `accountKeys` object (upstream's `PrivateKeysResponseModel`), null without a key pair
    pub fn account_keys_json(&self) -> Value {
        if self.private_key.is_some() {
            json!({
                "publicKeyEncryptionKeyPair": {
                    "wrappedPrivateKey": self.private_key,
                    "publicKey": self.public_key,
                    "signedPublicKey": null,
                    "object": "publicKeyEncryptionKeyPair",
                },
                "securityState": null,
                "signatureKeyPair": null,
                "object": "privateKeys"
            })
        } else {
            Value::Null
        }
    }

    pub async fn to_json(&self, conn: &DbConn) -> ApiResult<Value> {
        let twofactor_enabled = !TwoFactor::find_by_user(&self.uuid, conn).await?.is_empty();
        Ok(self.to_json_with_twofactor(twofactor_enabled))
    }

    pub fn to_json_with_twofactor(&self, twofactor_enabled: bool) -> Value {
        // Organizations are not ported yet
        let orgs_json: Vec<Value> = Vec::new();
        let orgs_new_json: Vec<Value> = Vec::new();

        // TODO: Might want to save the status field in the DB
        let status = if self.password_hash.is_empty() {
            UserStatus::Invited
        } else {
            UserStatus::Enabled
        };

        let account_keys = self.account_keys_json();

        json!({
            "_status": status as i32,
            "accountKeys": account_keys,
            "id": self.uuid,
            "name": self.name,
            "email": self.email,
            "emailVerified": self.verified(),
            "premium": true,
            "premiumFromOrganization": false,
            "culture": "en-US",
            "twoFactorEnabled": twofactor_enabled,
            "key": self.akey,
            "privateKey": self.private_key,
            "securityStamp": self.security_stamp,
            "organizations": orgs_json,
            "organizationsNew": orgs_new_json,
            "providers": [],
            "providerOrganizations": [],
            "forcePasswordReset": false,
            "avatarColor": self.avatar_color,
            "usesKeyConnector": false,
            "creationDate": format_date(&self.created_at),
            "object": "profile",
        })
    }

    /// Clears an expired `stamp_exception` only if it still matches `expected_raw`, without
    /// touching any other columns or resurrecting a deleted user.
    pub async fn clear_expired_stamp_exception(uuid: &UserId, expected_raw: &str, conn: &DbConn) -> EmptyResult {
        conn.query(
            "UPDATE users SET stamp_exception = NULL, updated_at = ?1
             WHERE uuid = ?2 AND stamp_exception = ?3",
        )
        .bind(Utc::now().naive_utc())
        .bind(uuid)
        .bind(expected_raw)
        .execute()
        .await
        .map_res("Error clearing expired stamp exception")
    }

    pub async fn update_last_verifying_at(
        uuid: &UserId,
        last_verifying_at: NaiveDateTime,
        conn: &DbConn,
    ) -> EmptyResult {
        conn.query("UPDATE users SET last_verifying_at = ?1, updated_at = ?2 WHERE uuid = ?3")
            .bind(last_verifying_at)
            .bind(Utc::now().naive_utc())
            .bind(uuid)
            .execute()
            .await
            .map_res("Error updating last_verifying_at")
    }

    pub async fn update_name(&mut self, conn: &DbConn) -> EmptyResult {
        self.updated_at = Utc::now().naive_utc();
        conn.query("UPDATE users SET name = ?1, updated_at = ?2 WHERE uuid = ?3")
            .bind(&self.name)
            .bind(self.updated_at)
            .bind(&self.uuid)
            .execute()
            .await
            .map_res("Error updating user profile")
    }

    pub async fn update_avatar_color(&mut self, conn: &DbConn) -> EmptyResult {
        self.updated_at = Utc::now().naive_utc();
        conn.query("UPDATE users SET avatar_color = ?1, updated_at = ?2 WHERE uuid = ?3")
            .bind(&self.avatar_color)
            .bind(self.updated_at)
            .bind(&self.uuid)
            .execute()
            .await
            .map_res("Error updating user avatar")
    }

    pub async fn set_keypair_if_missing(&mut self, conn: &DbConn) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: UserId,
        }
        self.updated_at = Utc::now().naive_utc();
        let row: Option<IdRow> = conn
            .query(
                "UPDATE users SET private_key = ?1, public_key = ?2, updated_at = ?3
                 WHERE uuid = ?4 AND private_key IS NULL AND public_key IS NULL
                 RETURNING uuid",
            )
            .bind(&self.private_key)
            .bind(&self.public_key)
            .bind(self.updated_at)
            .bind(&self.uuid)
            .first()
            .await
            .map_res("Error saving user keypair")?;
        Ok(row.is_some())
    }

    pub async fn set_key_id_if_missing(&mut self, conn: &DbConn) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: UserId,
        }
        self.updated_at = Utc::now().naive_utc();
        let row: Option<IdRow> = conn
            .query(
                "UPDATE users SET key_id = ?1, updated_at = ?2
                 WHERE uuid = ?3 AND key_id IS NULL
                 RETURNING uuid",
            )
            .bind(&self.key_id)
            .bind(self.updated_at)
            .bind(&self.uuid)
            .first()
            .await
            .map_res("Error saving user key id")?;
        Ok(row.is_some())
    }

    pub async fn ensure_api_key(&mut self, candidate: &str, conn: &DbConn) -> EmptyResult {
        #[derive(Deserialize)]
        struct ApiKeyRow {
            api_key: Option<String>,
            #[serde(deserialize_with = "sqlite::datetime")]
            updated_at: NaiveDateTime,
        }
        let now = Utc::now().naive_utc();
        let row: ApiKeyRow = conn
            .query(
                "UPDATE users
                 SET api_key = COALESCE(NULLIF(api_key, ''), ?1),
                     updated_at = CASE WHEN api_key IS NULL OR api_key = '' THEN ?2 ELSE updated_at END
                 WHERE uuid = ?3
                 RETURNING api_key, updated_at",
            )
            .bind(candidate)
            .bind(now)
            .bind(&self.uuid)
            .first()
            .await
            .map_res("Error saving API key")?
            .ok_or_else(|| crate::Error::new_msg("User not found"))?;
        self.api_key = row.api_key;
        self.updated_at = row.updated_at;
        Ok(())
    }

    pub async fn update_api_key(&mut self, conn: &DbConn) -> EmptyResult {
        self.updated_at = Utc::now().naive_utc();
        conn.query("UPDATE users SET api_key = ?1, updated_at = ?2 WHERE uuid = ?3")
            .bind(&self.api_key)
            .bind(self.updated_at)
            .bind(&self.uuid)
            .execute()
            .await
            .map_res("Error saving API key")
    }

    pub async fn update_equivalent_domains(&mut self, conn: &DbConn) -> EmptyResult {
        self.updated_at = Utc::now().naive_utc();
        conn.query("UPDATE users SET equivalent_domains = ?1, excluded_globals = ?2, updated_at = ?3 WHERE uuid = ?4")
            .bind(&self.equivalent_domains)
            .bind(&self.excluded_globals)
            .bind(self.updated_at)
            .bind(&self.uuid)
            .execute()
            .await
            .map_res("Error updating equivalent domains")
    }

    /// Updates only server-side PBKDF2 hash parameters when upgrading iterations on login,
    /// guarded by `enabled = 1`, `password_iterations < ?`, and the previously read hash/salt so
    /// concurrent password changes are never overwritten.
    pub async fn update_server_password_hash(
        &mut self,
        expected_password_hash: &[u8],
        expected_salt: &[u8],
        conn: &DbConn,
    ) -> EmptyResult {
        self.updated_at = Utc::now().naive_utc();
        conn.query(
            "UPDATE users
             SET password_hash = ?1, salt = ?2, password_iterations = ?3, updated_at = ?4
             WHERE uuid = ?5 AND enabled = 1 AND password_iterations < ?3
               AND password_hash = ?6 AND salt = ?7",
        )
        .bind(&self.password_hash)
        .bind(&self.salt)
        .bind(self.password_iterations)
        .bind(self.updated_at)
        .bind(&self.uuid)
        .bind(expected_password_hash)
        .bind(expected_salt)
        .execute()
        .await
        .map_res("Error upgrading password hash iterations")
    }

    /// Targeted update for password and KDF changes (`post_password` / `post_kdf`), preserving
    /// unrelated columns and refusing to modify disabled or deleted accounts.
    pub fn update_password_and_kdf_query<'a>(&mut self, conn: &'a DbConn) -> Query<'a> {
        self.updated_at = Utc::now().naive_utc();
        conn.query(
            "UPDATE users
             SET password_hash = ?1, salt = ?2, password_iterations = ?3, password_hint = ?4,
                 akey = ?5, security_stamp = ?6, stamp_exception = ?7,
                 client_kdf_type = ?8, client_kdf_iter = ?9, client_kdf_memory = ?10,
                 client_kdf_parallelism = ?11, updated_at = ?12
             WHERE uuid = ?13 AND enabled = 1
             RETURNING uuid",
        )
        .bind(&self.password_hash)
        .bind(&self.salt)
        .bind(self.password_iterations)
        .bind(&self.password_hint)
        .bind(&self.akey)
        .bind(&self.security_stamp)
        .bind(&self.stamp_exception)
        .bind(self.client_kdf_type)
        .bind(self.client_kdf_iter)
        .bind(self.client_kdf_memory)
        .bind(self.client_kdf_parallelism)
        .bind(self.updated_at)
        .bind(&self.uuid)
    }

    /// Targeted update for account key rotation (`post_rotatekey`), preserving unrelated columns.
    /// Enforces `enabled = 1`, `security_stamp = expected_security_stamp`, and
    /// `password_hash = expected_password_hash` via a `NOT NULL` constraint check on
    /// `security_stamp` so a concurrent disable or password change aborts and rolls back the
    /// entire D1 batch (including all cipher, folder, send, and attachment key rewrites).
    pub fn update_rotated_keys_query<'a>(
        &mut self,
        expected_security_stamp: &str,
        expected_password_hash: &[u8],
        conn: &'a DbConn,
    ) -> Query<'a> {
        self.updated_at = Utc::now().naive_utc();
        conn.query(
            "UPDATE users
             SET private_key = ?1, key_id = ?2, password_hint = ?3,
                 password_hash = ?4, salt = ?5, password_iterations = ?6,
                 akey = ?7,
                 security_stamp = CASE
                     WHEN enabled = 1 AND security_stamp = ?11 AND password_hash = ?12 THEN ?8
                     ELSE NULL
                 END,
                 stamp_exception = NULL,
                 updated_at = ?9
             WHERE uuid = ?10
             RETURNING uuid",
        )
        .bind(&self.private_key)
        .bind(&self.key_id)
        .bind(&self.password_hint)
        .bind(&self.password_hash)
        .bind(&self.salt)
        .bind(self.password_iterations)
        .bind(&self.akey)
        .bind(&self.security_stamp)
        .bind(self.updated_at)
        .bind(&self.uuid)
        .bind(expected_security_stamp)
        .bind(expected_password_hash)
    }

    /// Inserts a brand-new user row without overwriting an existing account on `email` conflict,
    /// returning `uuid` only if inserted. When `require_invitation` is true, also requires a
    /// matching row in `invitations` in the same SQL statement so registration and invite
    /// consumption are atomic when batched.
    pub fn insert_new_query<'a>(&mut self, conn: &'a DbConn, require_invitation: bool) -> ApiResult<Query<'a>> {
        if !crate::util::is_valid_email(&self.email) {
            err!(format!("User email {} is not a valid email address", self.email.escape_debug()))
        }

        self.updated_at = Utc::now().naive_utc();
        let sql = if require_invitation {
            "INSERT INTO users (uuid, enabled, created_at, updated_at, verified_at, last_verifying_at,
                login_verify_count, email, email_new, email_new_token, name, password_hash, salt,
                password_iterations, password_hint, akey, private_key, public_key, totp_secret, totp_recover,
                security_stamp, stamp_exception, equivalent_domains, excluded_globals, client_kdf_type,
                client_kdf_iter, client_kdf_memory, client_kdf_parallelism, api_key, avatar_color, external_id,
                key_id)
            SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20,
                ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32
            WHERE EXISTS (SELECT 1 FROM invitations WHERE email = ?8)
            ON CONFLICT (email) DO NOTHING
            RETURNING uuid"
        } else {
            "INSERT INTO users (uuid, enabled, created_at, updated_at, verified_at, last_verifying_at,
                login_verify_count, email, email_new, email_new_token, name, password_hash, salt,
                password_iterations, password_hint, akey, private_key, public_key, totp_secret, totp_recover,
                security_stamp, stamp_exception, equivalent_domains, excluded_globals, client_kdf_type,
                client_kdf_iter, client_kdf_memory, client_kdf_parallelism, api_key, avatar_color, external_id,
                key_id)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20,
                ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32)
            ON CONFLICT (email) DO NOTHING
            RETURNING uuid"
        };

        Ok(conn
            .query(sql)
            .bind(&self.uuid)
            .bind(self.enabled)
            .bind(self.created_at)
            .bind(self.updated_at)
            .bind(self.verified_at)
            .bind(self.last_verifying_at)
            .bind(self.login_verify_count)
            .bind(&self.email)
            .bind(&self.email_new)
            .bind(&self.email_new_token)
            .bind(&self.name)
            .bind(&self.password_hash)
            .bind(&self.salt)
            .bind(self.password_iterations)
            .bind(&self.password_hint)
            .bind(&self.akey)
            .bind(&self.private_key)
            .bind(&self.public_key)
            .bind(&self._totp_secret)
            .bind(&self.totp_recover)
            .bind(&self.security_stamp)
            .bind(&self.stamp_exception)
            .bind(&self.equivalent_domains)
            .bind(&self.excluded_globals)
            .bind(self.client_kdf_type)
            .bind(self.client_kdf_iter)
            .bind(self.client_kdf_memory)
            .bind(self.client_kdf_parallelism)
            .bind(&self.api_key)
            .bind(&self.avatar_color)
            .bind(&self.external_id)
            .bind(&self.key_id))
    }

    /// Finalizes an existing pending (invited) user row only while it still exists and has an empty
    /// `password_hash`, preventing both concurrent double-registration and resurrecting a revoked
    /// invitation.
    pub fn finalize_pending_query<'a>(&mut self, conn: &'a DbConn, require_invitation: bool) -> ApiResult<Query<'a>> {
        if !crate::util::is_valid_email(&self.email) {
            err!(format!("User email {} is not a valid email address", self.email.escape_debug()))
        }

        self.updated_at = Utc::now().naive_utc();
        let sql = if require_invitation {
            "UPDATE users
            SET updated_at = ?2, verified_at = ?3, last_verifying_at = ?4, name = ?5, password_hash = ?6,
                salt = ?7, password_iterations = ?8, password_hint = ?9, akey = ?10, private_key = ?11,
                public_key = ?12, security_stamp = ?13, stamp_exception = ?14, client_kdf_type = ?15,
                client_kdf_iter = ?16, client_kdf_memory = ?17, client_kdf_parallelism = ?18
            WHERE uuid = ?1
              AND length(password_hash) = 0
              AND EXISTS (SELECT 1 FROM invitations WHERE email = ?19)
            RETURNING uuid"
        } else {
            "UPDATE users
            SET updated_at = ?2, verified_at = ?3, last_verifying_at = ?4, name = ?5, password_hash = ?6,
                salt = ?7, password_iterations = ?8, password_hint = ?9, akey = ?10, private_key = ?11,
                public_key = ?12, security_stamp = ?13, stamp_exception = ?14, client_kdf_type = ?15,
                client_kdf_iter = ?16, client_kdf_memory = ?17, client_kdf_parallelism = ?18
            WHERE uuid = ?1
              AND length(password_hash) = 0
            RETURNING uuid"
        };

        let q = conn
            .query(sql)
            .bind(&self.uuid)
            .bind(self.updated_at)
            .bind(self.verified_at)
            .bind(self.last_verifying_at)
            .bind(&self.name)
            .bind(&self.password_hash)
            .bind(&self.salt)
            .bind(self.password_iterations)
            .bind(&self.password_hint)
            .bind(&self.akey)
            .bind(&self.private_key)
            .bind(&self.public_key)
            .bind(&self.security_stamp)
            .bind(&self.stamp_exception)
            .bind(self.client_kdf_type)
            .bind(self.client_kdf_iter)
            .bind(self.client_kdf_memory)
            .bind(self.client_kdf_parallelism);
        Ok(if require_invitation {
            q.bind(&self.email)
        } else {
            q
        })
    }

    /// Builds the queries that delete the user and all owned rows in foreign-key-safe order.
    pub fn delete_queries<'a>(&self, conn: &'a DbConn) -> Vec<Query<'a>> {
        // Organization last-owner check will be added when organizations are ported.
        let lower_email = self.email.to_lowercase();
        vec![
            conn.query("DELETE FROM sends WHERE user_uuid = ?").bind(&self.uuid),
            conn.query("DELETE FROM emergency_access WHERE grantor_uuid = ? OR grantee_uuid = ? OR email = ?")
                .bind(&self.uuid)
                .bind(&self.uuid)
                .bind(&lower_email),
            conn.query("DELETE FROM users_collections WHERE user_uuid = ?").bind(&self.uuid),
            conn.query(
                "DELETE FROM groups_users WHERE users_organizations_uuid IN (SELECT uuid FROM users_organizations WHERE user_uuid = ?)",
            )
            .bind(&self.uuid),
            conn.query("DELETE FROM users_organizations WHERE user_uuid = ?").bind(&self.uuid),
            conn.query(
                "DELETE FROM folders_ciphers WHERE folder_uuid IN (SELECT uuid FROM folders WHERE user_uuid = ?) OR cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ? AND organization_uuid IS NULL)",
            )
            .bind(&self.uuid)
            .bind(&self.uuid),
            conn.query(
                "DELETE FROM ciphers_collections WHERE cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ? AND organization_uuid IS NULL)",
            )
            .bind(&self.uuid),
            conn.query(
                "DELETE FROM attachments WHERE cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ? AND organization_uuid IS NULL)",
            )
            .bind(&self.uuid),
            conn.query(
                "DELETE FROM favorites WHERE user_uuid = ? OR cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ? AND organization_uuid IS NULL)",
            )
            .bind(&self.uuid)
            .bind(&self.uuid),
            conn.query(
                "DELETE FROM archives WHERE user_uuid = ? OR cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ? AND organization_uuid IS NULL)",
            )
            .bind(&self.uuid)
            .bind(&self.uuid),
            conn.query("DELETE FROM ciphers WHERE user_uuid = ? AND organization_uuid IS NULL").bind(&self.uuid),
            conn.query("UPDATE ciphers SET user_uuid = NULL WHERE user_uuid = ? AND organization_uuid IS NOT NULL")
                .bind(&self.uuid),
            conn.query("DELETE FROM folders WHERE user_uuid = ?").bind(&self.uuid),
            conn.query("DELETE FROM auth_requests WHERE user_uuid = ?").bind(&self.uuid),
            conn.query("DELETE FROM devices WHERE user_uuid = ?").bind(&self.uuid),
            conn.query("DELETE FROM twofactor WHERE user_uuid = ?").bind(&self.uuid),
            conn.query("DELETE FROM twofactor_duo_ctx WHERE user_email = ?").bind(&lower_email),
            conn.query("DELETE FROM twofactor_incomplete WHERE user_uuid = ?").bind(&self.uuid),
            conn.query("DELETE FROM sso_users WHERE user_uuid = ?").bind(&self.uuid),
            conn.query("DELETE FROM invitations WHERE email = ?").bind(&lower_email),
            conn.query("DELETE FROM users WHERE uuid = ?").bind(&self.uuid),
        ]
    }

    pub fn update_revision_query<'a>(uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("UPDATE users SET updated_at = ? WHERE uuid = ?").bind(Utc::now().naive_utc()).bind(uuid)
    }

    /// Targeted admin deauth update (`security_stamp` + `updated_at` only) so concurrent user edits
    /// are preserved and deleted users cannot be recreated.
    pub fn update_security_stamp_query<'a>(uuid: &UserId, security_stamp: &str, conn: &'a DbConn) -> Query<'a> {
        conn.query(
            "UPDATE users
            SET security_stamp = ?1, stamp_exception = NULL, updated_at = ?2
            WHERE uuid = ?3
            RETURNING uuid",
        )
        .bind(security_stamp)
        .bind(Utc::now().naive_utc())
        .bind(uuid)
    }

    /// Targeted admin enable/disable update. When disabling, also rotates `security_stamp`.
    pub fn update_enabled_query<'a>(
        uuid: &UserId,
        enabled: bool,
        new_security_stamp: Option<&str>,
        conn: &'a DbConn,
    ) -> Query<'a> {
        if let Some(stamp) = new_security_stamp {
            conn.query(
                "UPDATE users
                SET enabled = ?1, security_stamp = ?2, stamp_exception = NULL, updated_at = ?3
                WHERE uuid = ?4
                RETURNING uuid",
            )
            .bind(enabled)
            .bind(stamp)
            .bind(Utc::now().naive_utc())
            .bind(uuid)
        } else {
            conn.query(
                "UPDATE users
                SET enabled = ?1, updated_at = ?2
                WHERE uuid = ?3
                RETURNING uuid",
            )
            .bind(enabled)
            .bind(Utc::now().naive_utc())
            .bind(uuid)
        }
    }

    /// Targeted admin 2FA recovery clear so concurrent user edits are preserved.
    pub fn clear_totp_recover_query<'a>(uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("UPDATE users SET totp_recover = NULL, updated_at = ?1 WHERE uuid = ?2 RETURNING uuid")
            .bind(Utc::now().naive_utc())
            .bind(uuid)
    }

    pub fn was_updated(result: &worker::D1Result) -> ApiResult<bool> {
        Self::was_row_updated(result, "Error updating user")
    }

    /// Sets `totp_recover` only when it is currently `NULL` and the user has an active 2FA
    /// provider row, without overwriting concurrent changes to other `users` columns.
    pub fn ensure_totp_recover_query<'a>(user_uuid: &UserId, totp_recover: &str, conn: &'a DbConn) -> Query<'a> {
        conn.query(
            "UPDATE users
            SET totp_recover = ?1, updated_at = ?2
            WHERE uuid = ?3
              AND totp_recover IS NULL
              AND EXISTS (SELECT 1 FROM twofactor WHERE user_uuid = ?3 AND atype < 1000)",
        )
        .bind(totp_recover)
        .bind(Utc::now().naive_utc())
        .bind(user_uuid)
    }

    /// Atomically clears `totp_recover` only when it still matches `expected_recover`, returning
    /// the user's UUID when consumed so concurrent recovery logins cannot both succeed.
    pub fn consume_totp_recover_query<'a>(user_uuid: &UserId, expected_recover: &str, conn: &'a DbConn) -> Query<'a> {
        conn.query(
            "UPDATE users
            SET totp_recover = NULL, updated_at = ?1
            WHERE uuid = ?2 AND totp_recover = ?3
            RETURNING uuid",
        )
        .bind(Utc::now().naive_utc())
        .bind(user_uuid)
        .bind(expected_recover)
    }

    pub fn was_totp_recover_consumed(result: &worker::D1Result) -> ApiResult<bool> {
        Self::was_row_updated(result, "Error consuming recovery code")
    }

    pub fn was_row_updated(result: &worker::D1Result, err_msg: &str) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: UserId,
        }

        Ok(first_row::<IdRow>(result).map_res(err_msg)?.is_some())
    }

    /// Marks the user's email address verified only if the user is enabled and their current email
    /// still matches `expected_email` (case-insensitively), returning whether a row was updated.
    pub async fn mark_email_verified(
        uuid: &UserId,
        expected_email: &str,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: UserId,
        }
        let updated: Option<IdRow> = conn
            .query(
                "UPDATE users
                 SET verified_at = ?1, last_verifying_at = NULL, login_verify_count = 0, updated_at = ?1
                 WHERE uuid = ?2 AND LOWER(email) = LOWER(?3) AND enabled = 1
                 RETURNING uuid",
            )
            .bind(now)
            .bind(uuid)
            .bind(expected_email)
            .first()
            .await
            .map_res("Error saving email verification")?;
        Ok(updated.is_some())
    }

    /// Atomically claims a login-verification resend slot only if the user is still unverified,
    /// the resend cooldown has elapsed, and the resend limit has not been reached.
    pub async fn record_login_verify_email_sent(
        uuid: &UserId,
        now: NaiveDateTime,
        resend_cutoff: NaiveDateTime,
        resend_limit: i32,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: UserId,
        }

        let updated: Option<IdRow> = conn
            .query(
                "UPDATE users
                 SET last_verifying_at = ?1, login_verify_count = login_verify_count + 1, updated_at = ?1
                 WHERE uuid = ?2
                   AND verified_at IS NULL
                   AND (last_verifying_at IS NULL OR last_verifying_at < ?3)
                   AND (?4 = 0 OR login_verify_count < ?4)
                 RETURNING uuid",
            )
            .bind(now)
            .bind(uuid)
            .bind(resend_cutoff)
            .bind(resend_limit)
            .first()
            .await
            .map_res("Error updating verification resend state")?;
        Ok(updated.is_some())
    }

    /// Atomically claims the `POST /api/accounts/verify-email` cooldown slot so a user cannot
    /// hammer verification emails faster than the cooldown interval (including concurrently).
    /// Intentionally leaves `updated_at` untouched so legacy email-change tokens that fall back
    /// to `updated_at` do not have their expiry window extended.
    pub async fn claim_verify_email_cooldown(
        uuid: &UserId,
        now: NaiveDateTime,
        cutoff: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: UserId,
        }

        let updated: Option<IdRow> = conn
            .query(
                "UPDATE users
                 SET last_verifying_at = ?1
                 WHERE uuid = ?2
                   AND (last_verifying_at IS NULL OR last_verifying_at <= ?3)
                 RETURNING uuid",
            )
            .bind(now)
            .bind(uuid)
            .bind(cutoff)
            .first()
            .await
            .map_res("Error updating verification email cooldown")?;
        Ok(updated.is_some())
    }

    /// Restores the previous `last_verifying_at` timestamp if sending the verification email
    /// fails, only while the row still holds our claimed `claimed_at` value.
    pub async fn release_verify_email_cooldown(
        uuid: &UserId,
        claimed_at: NaiveDateTime,
        previous: Option<NaiveDateTime>,
        conn: &DbConn,
    ) -> EmptyResult {
        conn.query(
            "UPDATE users
             SET last_verifying_at = ?1
             WHERE uuid = ?2 AND last_verifying_at = ?3",
        )
        .bind(previous)
        .bind(uuid)
        .bind(claimed_at)
        .execute()
        .await
        .map_res("Error releasing verification email cooldown")
    }

    /// Stores a pending email-change request without overwriting unrelated columns.
    /// Atomically claims a pending email-change token slot only while `email_new_token` still
    /// matches `expected_token` (so concurrent resend requests cannot both pass cooldown and
    /// overwrite each other's emailed token).
    pub async fn claim_email_change_pending(
        uuid: &UserId,
        expected_token: Option<&str>,
        new_email: &str,
        token: &str,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: UserId,
        }
        let updated: Option<IdRow> = conn
            .query(
                "UPDATE users
                 SET email_new = ?1, email_new_token = ?2, updated_at = ?3
                 WHERE uuid = ?4 AND enabled = 1 AND email_new_token IS ?5
                 RETURNING uuid",
            )
            .bind(new_email)
            .bind(token)
            .bind(Utc::now().naive_utc())
            .bind(uuid)
            .bind(expected_token)
            .first()
            .await
            .map_res("Error saving email change request")?;
        Ok(updated.is_some())
    }

    /// Atomically updates `email_new_token` only while `email_new` and `email_new_token` match.
    pub async fn compare_and_swap_email_new_token(
        uuid: &UserId,
        expected_email_new: &str,
        expected_token: &str,
        new_token: &str,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: UserId,
        }
        let updated: Option<IdRow> = conn
            .query(
                "UPDATE users
                 SET email_new_token = ?1, updated_at = ?2
                 WHERE uuid = ?3 AND email_new = ?4 AND email_new_token = ?5
                 RETURNING uuid",
            )
            .bind(new_token)
            .bind(Utc::now().naive_utc())
            .bind(uuid)
            .bind(expected_email_new)
            .bind(expected_token)
            .first()
            .await
            .map_res("Error updating email change token state")?;
        Ok(updated.is_some())
    }

    /// Atomically clears a pending email change only while `email_new` and `email_new_token` match.
    pub async fn clear_email_change_if_matches(
        uuid: &UserId,
        expected_email_new: &str,
        expected_token: &str,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: UserId,
        }
        let updated: Option<IdRow> = conn
            .query(
                "UPDATE users
                 SET email_new = NULL, email_new_token = NULL, updated_at = ?1
                 WHERE uuid = ?2 AND email_new = ?3 AND email_new_token = ?4
                 RETURNING uuid",
            )
            .bind(Utc::now().naive_utc())
            .bind(uuid)
            .bind(expected_email_new)
            .bind(expected_token)
            .first()
            .await
            .map_res("Error clearing expired email change request")?;
        Ok(updated.is_some())
    }

    /// Atomically applies a pending email change + password re-encryption only while the expected
    /// pending `email_new` and `email_new_token` are still present, consuming them in one statement.
    pub fn apply_email_change_query<'a>(
        &mut self,
        expected_email_new: &str,
        expected_email_new_token: Option<&str>,
        conn: &'a DbConn,
    ) -> ApiResult<Query<'a>> {
        if !crate::util::is_valid_email(&self.email) {
            err!(format!("User email {} is not a valid email address", self.email.escape_debug()))
        }
        self.updated_at = Utc::now().naive_utc();
        Ok(conn
            .query(
                "UPDATE users
                 SET email = ?1, email_new = NULL, email_new_token = NULL, verified_at = ?2,
                     password_hash = ?3, akey = ?4, security_stamp = ?5, stamp_exception = NULL,
                     updated_at = ?6
                 WHERE uuid = ?7
                   AND email_new = ?8
                   AND email_new_token IS ?9
                 RETURNING uuid",
            )
            .bind(&self.email)
            .bind(self.verified_at)
            .bind(&self.password_hash)
            .bind(&self.akey)
            .bind(&self.security_stamp)
            .bind(self.updated_at)
            .bind(&self.uuid)
            .bind(expected_email_new)
            .bind(expected_email_new_token))
    }

    pub async fn find_by_mail(mail: &str, conn: &DbConn) -> Option<Self> {
        let lower_mail = mail.to_lowercase();
        conn.query("SELECT * FROM users WHERE email = ?").bind(lower_mail).first().await.ok().flatten()
    }

    pub fn find_by_uuid_query<'a>(uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("SELECT * FROM users WHERE uuid = ?").bind(uuid)
    }

    pub async fn find_by_uuid(uuid: &UserId, conn: &DbConn) -> Option<Self> {
        Self::find_by_uuid_query(uuid, conn).first().await.ok().flatten()
    }

    pub fn get_all_query(conn: &DbConn) -> Query<'_> {
        conn.query("SELECT * FROM users ORDER BY created_at ASC")
    }

    pub async fn update_all_revisions(conn: &DbConn) -> EmptyResult {
        conn.query("UPDATE users SET updated_at = ?")
            .bind(Utc::now().naive_utc())
            .execute()
            .await
            .map_res("Error updating user revisions")
    }

    pub async fn last_active(&self, conn: &DbConn) -> Option<NaiveDateTime> {
        #[derive(Deserialize)]
        struct LastActiveRow {
            #[serde(deserialize_with = "sqlite::opt_datetime")]
            last_active: Option<NaiveDateTime>,
        }
        conn.query("SELECT MAX(updated_at) AS last_active FROM devices WHERE user_uuid = ?")
            .bind(&self.uuid)
            .first::<LastActiveRow>()
            .await
            .ok()
            .flatten()
            .and_then(|r| r.last_active)
    }

    /// Resolves a user from a device identifier only when a single user has a recent pending 2FA
    /// login on that device; returns `None` if zero or multiple users match so codes are never sent
    /// to the wrong account.
    pub async fn find_by_device_for_email2fa(device_uuid: &super::DeviceId, conn: &DbConn) -> Option<Self> {
        let mut users: Vec<Self> = conn
            .query(
                "SELECT users.* FROM twofactor_incomplete
                 INNER JOIN users ON users.uuid = twofactor_incomplete.user_uuid
                 WHERE twofactor_incomplete.device_uuid = ?1
                   AND twofactor_incomplete.login_time >= ?2
                 ORDER BY twofactor_incomplete.login_time DESC
                 LIMIT 2",
            )
            .bind(device_uuid)
            .bind(super::TwoFactorIncomplete::active_cutoff())
            .all()
            .await
            .ok()?;
        (users.len() == 1).then(|| users.pop().unwrap())
    }
}

impl Invitation {
    pub fn new(email: &str) -> Self {
        Self {
            email: email.to_lowercase(),
        }
    }

    pub fn save_query<'a>(&self, conn: &'a DbConn) -> ApiResult<Query<'a>> {
        if !crate::util::is_valid_email(&self.email) {
            err!(format!("Invitation email {} is not a valid email address", self.email.escape_debug()))
        }
        Ok(conn
            .query(
                "INSERT OR IGNORE INTO invitations (email)
                SELECT ?1 WHERE EXISTS (SELECT 1 FROM users WHERE email = ?1 AND length(password_hash) = 0)",
            )
            .bind(&self.email))
    }

    pub async fn find_by_mail(mail: &str, conn: &DbConn) -> Option<Self> {
        let lower_mail = mail.to_lowercase();
        conn.query("SELECT * FROM invitations WHERE email = ?").bind(lower_mail).first().await.ok().flatten()
    }

    pub fn delete_query<'a>(mail: &str, conn: &'a DbConn) -> Query<'a> {
        conn.query("DELETE FROM invitations WHERE email = ?").bind(mail.to_lowercase())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, AsRef, Deref, Display, From)]
#[deref(forward)]
#[from(forward)]
pub struct UserId(String);

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, AsRef, Deref, Display, From)]
#[deref(forward)]
#[from(forward)]
pub struct KeyId(String);

id_to_sql!(UserId, KeyId);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_to_json_shape() {
        let dt = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc();
        let user = User {
            uuid: UserId::from("user-1"),
            enabled: true,
            created_at: dt,
            updated_at: dt,
            verified_at: None,
            last_verifying_at: None,
            login_verify_count: 0,
            email: "alice@example.com".to_owned(),
            email_new: None,
            email_new_token: None,
            name: "Alice".to_owned(),
            password_hash: vec![1, 2, 3],
            salt: vec![4, 5, 6],
            password_iterations: 100_000,
            password_hint: None,
            akey: "2.user-key".to_owned(),
            private_key: Some("2.priv-key".to_owned()),
            public_key: Some("pub-key".to_owned()),
            _totp_secret: None,
            totp_recover: None,
            security_stamp: "stamp-1".to_owned(),
            stamp_exception: None,
            equivalent_domains: "[]".to_owned(),
            excluded_globals: "[]".to_owned(),
            client_kdf_type: User::CLIENT_KDF_TYPE_DEFAULT,
            client_kdf_iter: User::CLIENT_KDF_ITER_DEFAULT,
            client_kdf_memory: None,
            client_kdf_parallelism: None,
            api_key: None,
            avatar_color: None,
            external_id: None,
            key_id: None,
        };

        let json = user.to_json_with_twofactor(false);
        assert_eq!(json["object"], "profile");
        assert_eq!(json["id"], "user-1");
        assert_eq!(json["email"], "alice@example.com");
        assert_eq!(json["emailVerified"], true);
        assert_eq!(json["twoFactorEnabled"], false);
        assert_eq!(json["key"], "2.user-key");
        assert_eq!(json["accountKeys"]["object"], "privateKeys");
        assert_eq!(json["accountKeys"]["publicKeyEncryptionKeyPair"]["publicKey"], "pub-key");
        assert_eq!(json["creationDate"], "2023-11-14T22:13:20.000000Z");
    }

    #[test]
    fn password_and_recovery_guards_reject_malformed_rows() {
        let mut user = User::new_for_test("alice@example.com");
        let probe = crypto::get_random_string_alphanum(16);
        user.password_hash = Vec::new();
        user.password_iterations = 100_000;
        assert!(!pollster::block_on(user.check_valid_password(&probe)));

        user.password_hash = vec![1, 2, 3];
        user.password_iterations = 0;
        assert!(!pollster::block_on(user.check_valid_password(&probe)));

        user.password_iterations = -5;
        assert!(!pollster::block_on(user.check_valid_password(&probe)));

        user.totp_recover = Some(String::new());
        assert!(!user.check_valid_recovery_code(""));
        user.totp_recover = Some("ABCD1234".to_owned());
        assert!(user.check_valid_recovery_code("abcd1234"));
        assert!(user.check_valid_recovery_code("ABCD1234"));
    }

    #[test]
    fn check_valid_api_key_matches_exact_non_empty_secret() {
        let mut user = User::new_for_test("alice@example.com");
        assert!(!user.check_valid_api_key(""));
        assert!(!user.check_valid_api_key("secret"));

        user.api_key = Some(String::new());
        assert!(!user.check_valid_api_key(""));
        assert!(!user.check_valid_api_key("secret"));

        user.api_key = Some("AbCdEf123456".to_owned());
        assert!(!user.check_valid_api_key("abcdef123456"));
        assert!(!user.check_valid_api_key("AbCdEf12345"));
        assert!(!user.check_valid_api_key(""));
        assert!(user.check_valid_api_key("AbCdEf123456"));
    }
}
