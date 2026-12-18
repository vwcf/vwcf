use chrono::{NaiveDateTime, Utc};
use data_encoding::BASE64URL_NOPAD;
use derive_more::{AsRef, Deref, Display, From};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{DbConn, MAX_IN_PARAMS, Query, id_to_sql, placeholders, rows, sqlite},
    error::MapResult,
    storage,
    util::{LowerCase, NumberOrString, format_date},
};

use super::{User, UserId};

#[derive(Deserialize)]
pub struct Send {
    pub uuid: SendId,

    pub user_uuid: Option<UserId>,
    pub organization_uuid: Option<String>,

    pub name: String,
    pub notes: Option<String>,

    pub atype: i32,
    pub data: String,
    pub akey: String,
    pub password_hash: Option<Vec<u8>>,
    password_salt: Option<Vec<u8>>,
    password_iter: Option<i32>,

    pub max_access_count: Option<i32>,
    pub access_count: i32,

    #[serde(deserialize_with = "sqlite::datetime")]
    pub creation_date: NaiveDateTime,
    #[serde(deserialize_with = "sqlite::datetime")]
    pub revision_date: NaiveDateTime,
    #[serde(deserialize_with = "sqlite::opt_datetime")]
    pub expiration_date: Option<NaiveDateTime>,
    #[serde(deserialize_with = "sqlite::datetime")]
    pub deletion_date: NaiveDateTime,

    #[serde(deserialize_with = "sqlite::bool")]
    pub disabled: bool,
    #[serde(deserialize_with = "sqlite::opt_bool")]
    pub hide_email: Option<bool>,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum SendType {
    Text = 0,
    File = 1,
}

enum SendAuthType {
    #[allow(dead_code, reason = "Same enum variants as upstream")]
    // Send requires email OTP verification
    Email = 0, // Not yet supported by Vaultwarden
    // Send requires a password
    Password = 1,
    // Send requires no auth
    None = 2,
}

#[derive(Deserialize)]
pub struct SendFileRow {
    pub uuid: SendId,
    pub data: String,
}

impl SendFileRow {
    pub fn storage_key(&self) -> Option<String> {
        extract_file_id(&self.data).map(|file_id| storage::send_key(&self.uuid, &file_id))
    }
}

fn extract_file_id(data: &str) -> Option<SendFileId> {
    #[derive(Deserialize)]
    struct FileIdOnly {
        id: SendFileId,
    }
    serde_json::from_str::<FileIdOnly>(data).ok().map(|d| d.id)
}

impl Send {
    pub fn new(atype: i32, name: String, data: String, akey: String, deletion_date: NaiveDateTime) -> Self {
        let now = Utc::now().naive_utc();

        Self {
            uuid: SendId::from(crate::util::get_uuid()),
            user_uuid: None,
            organization_uuid: None,

            name,
            notes: None,

            atype,
            data,
            akey,
            password_hash: None,
            password_salt: None,
            password_iter: None,

            max_access_count: None,
            access_count: 0,

            creation_date: now,
            revision_date: now,
            expiration_date: None,
            deletion_date,

            disabled: false,
            hide_email: None,
        }
    }

    pub async fn set_password(&mut self, password: Option<&str>) -> EmptyResult {
        const PASSWORD_ITER: i32 = 100_000;

        if let Some(password) = password {
            self.password_iter = Some(PASSWORD_ITER);
            let salt = crate::crypto::get_random_bytes::<64>().to_vec();
            let hash = crate::crypto::hash_password(password.as_bytes(), &salt, PASSWORD_ITER.cast_unsigned()).await?;
            self.password_salt = Some(salt);
            self.password_hash = Some(hash);
        } else {
            self.password_iter = None;
            self.password_salt = None;
            self.password_hash = None;
        }
        Ok(())
    }

    pub async fn check_password(&self, password: &str) -> bool {
        match (&self.password_hash, &self.password_salt, self.password_iter) {
            (Some(hash), Some(salt), Some(iter)) if iter > 0 && !hash.is_empty() && !salt.is_empty() => {
                crate::crypto::verify_password_hash(password.as_bytes(), salt, hash, iter.cast_unsigned()).await
            }
            _ => false,
        }
    }

    pub async fn creator_identifier(&self, conn: &DbConn) -> Option<String> {
        if let Some(hide_email) = self.hide_email
            && hide_email
        {
            return None;
        }

        if let Some(user_uuid) = &self.user_uuid
            && let Some(user) = User::find_by_uuid(user_uuid, conn).await
        {
            return Some(user.email);
        }

        None
    }

    pub fn access_id(&self) -> String {
        BASE64URL_NOPAD.encode(Uuid::parse_str(&self.uuid).unwrap_or_default().as_bytes())
    }

    pub fn storage_key(&self) -> Option<String> {
        (self.atype == SendType::File as i32)
            .then(|| extract_file_id(&self.data).map(|file_id| storage::send_key(&self.uuid, &file_id)))
            .flatten()
    }

    pub fn user_uuids(&self) -> Vec<UserId> {
        self.user_uuid.iter().cloned().collect()
    }

    pub fn to_json(&self) -> Value {
        let mut data = serde_json::from_str::<LowerCase<Value>>(&self.data).map(|d| d.data).unwrap_or_default();

        // Mobile clients expect size to be a string instead of a number
        if let Some(size) = data.get("size").and_then(Value::as_i64) {
            data["size"] = Value::String(size.to_string());
        }

        json!({
            "id": self.uuid,
            "accessId": self.access_id(),
            "type": self.atype,

            "name": self.name,
            "notes": self.notes,
            "text": if self.atype == SendType::Text as i32 { Some(&data) } else { None },
            "file": if self.atype == SendType::File as i32 { Some(&data) } else { None },

            "key": self.akey,
            "maxAccessCount": self.max_access_count,
            "accessCount": self.access_count,
            "password": self.password_hash.as_deref().map(|h| BASE64URL_NOPAD.encode(h)),
            "authType": if self.password_hash.is_some() { SendAuthType::Password as i32 } else { SendAuthType::None as i32 },
            "disabled": self.disabled,
            "hideEmail": self.hide_email.unwrap_or(false),

            "revisionDate": format_date(&self.revision_date),
            "expirationDate": self.expiration_date.as_ref().map(format_date),
            "deletionDate": format_date(&self.deletion_date),
            "object": "send",
        })
    }

    pub async fn to_json_access(&self, conn: &DbConn) -> Value {
        let creator = self.creator_identifier(conn).await;
        self.to_json_access_with_creator(creator.as_deref())
    }

    fn to_json_access_with_creator(&self, creator_identifier: Option<&str>) -> Value {
        let mut data = serde_json::from_str::<LowerCase<Value>>(&self.data).map(|d| d.data).unwrap_or_default();

        // Mobile clients expect size to be a string instead of a number
        if let Some(size) = data.get("size").and_then(Value::as_i64) {
            data["size"] = Value::String(size.to_string());
        }

        json!({
            "id": self.access_id(),
            "type": self.atype,

            "name": self.name,
            "text": if self.atype == SendType::Text as i32 { Some(&data) } else { None },
            "file": if self.atype == SendType::File as i32 { Some(&data) } else { None },

            "expirationDate": self.expiration_date.as_ref().map(format_date),
            "creatorIdentifier": creator_identifier,
            "object": "send-access",
        })
    }

    /// Whether the Send is currently within its validity window: not disabled, not past its
    /// expiration date, and not past its deletion date. Does not consider `max_access_count`
    /// (counted on each access) or the password.
    pub fn is_accessible(&self) -> bool {
        self.is_accessible_at(Utc::now().naive_utc())
    }

    fn is_accessible_at(&self, now: NaiveDateTime) -> bool {
        if self.disabled {
            return false;
        }
        if let Some(expiration) = self.expiration_date
            && now >= expiration
        {
            return false;
        }
        now < self.deletion_date
    }
}

/// Database methods
impl Send {
    pub fn save_query<'a>(&mut self, conn: &'a DbConn) -> Query<'a> {
        self.revision_date = Utc::now().naive_utc();
        conn.query(
            "INSERT INTO sends (uuid, user_uuid, organization_uuid, name, notes, atype, data, akey,
                password_hash, password_salt, password_iter, max_access_count, access_count,
                creation_date, revision_date, expiration_date, deletion_date, disabled, hide_email)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
        )
        .bind(&self.uuid)
        .bind(&self.user_uuid)
        .bind(&self.organization_uuid)
        .bind(&self.name)
        .bind(&self.notes)
        .bind(self.atype)
        .bind(&self.data)
        .bind(&self.akey)
        .bind(&self.password_hash)
        .bind(&self.password_salt)
        .bind(self.password_iter)
        .bind(self.max_access_count)
        .bind(self.access_count)
        .bind(self.creation_date)
        .bind(self.revision_date)
        .bind(self.expiration_date)
        .bind(self.deletion_date)
        .bind(self.disabled)
        .bind(self.hide_email)
    }

    pub async fn save(&mut self, conn: &DbConn) -> EmptyResult {
        let mut queries = Vec::with_capacity(2);
        if let Some(ref user_uuid) = self.user_uuid {
            queries.push(User::update_revision_query(user_uuid, conn));
        }
        queries.push(self.save_query(conn));
        conn.batch(queries).await.map_res("Error saving send")
    }

    /// Atomically inserts a new File Send only if the user's total file-Send bytes remain within
    /// `max_bytes` (when configured), preventing concurrent uploads from exceeding `USER_SEND_LIMIT`.
    pub async fn insert_file_send(
        &mut self,
        user_uuid: &UserId,
        file_length: i64,
        max_bytes: Option<i64>,
        conn: &DbConn,
    ) -> Result<bool, crate::Error> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: SendId,
        }

        if file_length < 0 {
            return Ok(false);
        }

        let max_existing = match max_bytes {
            Some(limit) => {
                let Some(rem) = limit.checked_sub(file_length) else {
                    return Ok(false);
                };
                if rem < 0 {
                    return Ok(false);
                }
                Some(rem)
            }
            None => None,
        };
        let now = Utc::now().naive_utc();
        self.revision_date = now;

        let insert = conn
            .query(
                "INSERT INTO sends (uuid, user_uuid, organization_uuid, name, notes, atype, data, akey,
                    password_hash, password_salt, password_iter, max_access_count, access_count,
                    creation_date, revision_date, expiration_date, deletion_date, disabled, hide_email)
                SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19
                WHERE ?20 IS NULL
                    OR (
                        SELECT COALESCE(SUM(COALESCE(
                            CAST(json_extract(data, '$.size') AS INTEGER),
                            CAST(json_extract(data, '$.Size') AS INTEGER),
                            0
                        )), 0)
                        FROM sends
                        WHERE user_uuid = ?2 AND atype = 1
                    ) <= ?20
                RETURNING uuid",
            )
            .bind(&self.uuid)
            .bind(&self.user_uuid)
            .bind(&self.organization_uuid)
            .bind(&self.name)
            .bind(&self.notes)
            .bind(self.atype)
            .bind(&self.data)
            .bind(&self.akey)
            .bind(&self.password_hash)
            .bind(&self.password_salt)
            .bind(self.password_iter)
            .bind(self.max_access_count)
            .bind(self.access_count)
            .bind(self.creation_date)
            .bind(self.revision_date)
            .bind(self.expiration_date)
            .bind(self.deletion_date)
            .bind(self.disabled)
            .bind(self.hide_email)
            .bind(max_existing);

        let rev = conn
            .query("UPDATE users SET updated_at = ?1 WHERE uuid = ?2 AND EXISTS (SELECT 1 FROM sends WHERE uuid = ?3)")
            .bind(now)
            .bind(user_uuid)
            .bind(&self.uuid);

        let results = conn.batch_results(vec![insert, rev]).await.map_res("Error saving send")?;
        Ok(!rows::<IdRow>(&results[0])?.is_empty())
    }

    /// Updates editable Send columns in place without touching `access_count` or resurrecting a
    /// concurrently deleted Send. Refreshes `self.access_count` from the current row and returns
    /// `Ok(false)` if the Send no longer exists.
    pub async fn update(&mut self, user_uuid: &UserId, conn: &DbConn) -> Result<bool, crate::Error> {
        #[derive(Deserialize)]
        struct AccessRow {
            access_count: i32,
        }

        let now = Utc::now().naive_utc();
        let update = conn
            .query(
                "UPDATE sends
                SET name = ?1, notes = ?2, data = ?3, akey = ?4, password_hash = ?5, password_salt = ?6,
                    password_iter = ?7, max_access_count = ?8, revision_date = ?9, expiration_date = ?10,
                    deletion_date = ?11, disabled = ?12, hide_email = ?13
                WHERE uuid = ?14 AND user_uuid = ?15
                RETURNING access_count",
            )
            .bind(&self.name)
            .bind(&self.notes)
            .bind(&self.data)
            .bind(&self.akey)
            .bind(&self.password_hash)
            .bind(&self.password_salt)
            .bind(self.password_iter)
            .bind(self.max_access_count)
            .bind(now)
            .bind(self.expiration_date)
            .bind(self.deletion_date)
            .bind(self.disabled)
            .bind(self.hide_email)
            .bind(&self.uuid)
            .bind(user_uuid);

        let rev = conn
            .query(
                "UPDATE users SET updated_at = ?1
                WHERE uuid = ?2 AND EXISTS (SELECT 1 FROM sends WHERE uuid = ?3 AND revision_date = ?1)",
            )
            .bind(now)
            .bind(user_uuid)
            .bind(&self.uuid);

        let results = conn.batch_results(vec![update, rev]).await.map_res("Error saving send")?;
        let Some(row) = rows::<AccessRow>(&results[0])?.into_iter().next() else {
            return Ok(false);
        };
        self.access_count = row.access_count;
        self.revision_date = now;
        Ok(true)
    }

    /// Confirms a File Send still exists after its R2 blob finishes uploading, bumping both the
    /// Send and user revision dates in one atomic batch. Returns `Ok(false)` if deleted concurrently.
    pub async fn confirm_file_upload(&mut self, user_uuid: &UserId, conn: &DbConn) -> Result<bool, crate::Error> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: SendId,
        }

        let now = Utc::now().naive_utc();
        let touch = conn
            .query("UPDATE sends SET revision_date = ?1 WHERE uuid = ?2 AND user_uuid = ?3 RETURNING uuid")
            .bind(now)
            .bind(&self.uuid)
            .bind(user_uuid);
        let rev = conn
            .query(
                "UPDATE users SET updated_at = ?1
                WHERE uuid = ?2 AND EXISTS (SELECT 1 FROM sends WHERE uuid = ?3 AND revision_date = ?1)",
            )
            .bind(now)
            .bind(user_uuid)
            .bind(&self.uuid);

        let results = conn.batch_results(vec![touch, rev]).await.map_res("Error confirming send file upload")?;
        if rows::<IdRow>(&results[0])?.is_empty() {
            return Ok(false);
        }
        self.revision_date = now;
        Ok(true)
    }

    /// Builds chunked key updates for account key rotation (only `akey` and `revision_date` change),
    /// scoped to `user_uuid`.
    pub fn rotate_keys_queries<'a>(sends: &mut [Self], user_uuid: &UserId, conn: &'a DbConn) -> Vec<Query<'a>> {
        let now = Utc::now().naive_utc();
        // 3 params per send (uuid, akey, uuid in IN) + 2 shared (revision_date, user_uuid) -> 30 sends = 92 params <= 100
        sends
            .chunks_mut(30)
            .map(|chunk| {
                let mut sql = String::from("UPDATE sends SET akey = CASE uuid ");
                for _ in chunk.iter() {
                    sql.push_str("WHEN ? THEN ? ");
                }
                sql.push_str("END, revision_date = ? WHERE user_uuid = ? AND uuid IN (");
                sql.push_str(&placeholders(chunk.len()));
                sql.push(')');

                let mut q = conn.query(sql);
                for send in chunk.iter_mut() {
                    send.revision_date = now;
                    q = q.bind(&send.uuid).bind(&send.akey);
                }
                q = q.bind(now).bind(user_uuid);
                for send in chunk.iter() {
                    q = q.bind(&send.uuid);
                }
                q
            })
            .collect()
    }

    /// Registers an access, incrementing `access_count` and updating the owner's revision date
    /// atomically in one D1 batch only while below `max_access_count` and still accessible.
    pub async fn register_access(&mut self, conn: &DbConn) -> Result<bool, crate::Error> {
        #[derive(Deserialize)]
        struct AccessRow {
            access_count: i32,
        }

        let now = Utc::now().naive_utc();
        let mut queries = Vec::with_capacity(2);
        queries.push(
            conn.query(
                "UPDATE sends SET access_count = access_count + 1, revision_date = ?1
                WHERE uuid = ?2
                    AND disabled = 0
                    AND (expiration_date IS NULL OR expiration_date > ?1)
                    AND deletion_date > ?1
                    AND (max_access_count IS NULL OR access_count < max_access_count)
                RETURNING access_count",
            )
            .bind(now)
            .bind(&self.uuid),
        );
        if let Some(ref user_uuid) = self.user_uuid {
            queries.push(
                conn.query(
                    "UPDATE users SET updated_at = ?1
                    WHERE uuid = ?2 AND EXISTS (SELECT 1 FROM sends WHERE uuid = ?3 AND revision_date = ?1)",
                )
                .bind(now)
                .bind(user_uuid)
                .bind(&self.uuid),
            );
        }

        let results = conn.batch_results(queries).await.map_res("Error registering send access")?;
        let Some(row) = rows::<AccessRow>(&results[0])?.into_iter().next() else {
            return Ok(false);
        };

        self.access_count = row.access_count;
        self.revision_date = now;
        Ok(true)
    }

    pub async fn delete(&self, conn: &DbConn) -> EmptyResult {
        let mut queries = Vec::with_capacity(2);
        if let Some(ref user_uuid) = self.user_uuid {
            queries.push(User::update_revision_query(user_uuid, conn));
            queries.push(
                conn.query("DELETE FROM sends WHERE uuid = ?1 AND user_uuid = ?2").bind(&self.uuid).bind(user_uuid),
            );
        } else {
            queries.push(conn.query("DELETE FROM sends WHERE uuid = ?").bind(&self.uuid));
        }
        conn.batch(queries).await.map_res("Error deleting send")?;

        if self.atype == SendType::File as i32 {
            let res = if let Some(key) = self.storage_key() {
                storage::delete_key(&key).await
            } else {
                storage::delete_prefix(&storage::send_prefix(&self.uuid)).await
            };
            if let Err(e) = res {
                warn!("Error deleting R2 file for send {}: {e:?}", self.uuid);
            }
        }
        Ok(())
    }

    /// Purge expired sends in bounded batches so a large backlog drains across hourly
    /// cron ticks instead of exhausting D1/R2/CPU quotas in a single invocation.
    pub async fn purge(conn: &DbConn) {
        const PURGE_BATCH_SIZE: usize = 500;
        const MAX_PURGE_BATCHES: usize = 5;

        #[derive(Deserialize)]
        struct PurgedSendRow {
            uuid: SendId,
            user_uuid: Option<UserId>,
            atype: i32,
            data: String,
        }

        for _ in 0..MAX_PURGE_BATCHES {
            let now = Utc::now().naive_utc();
            let expired: Vec<PurgedSendRow> = match conn
                .query(
                    "DELETE FROM sends
                    WHERE uuid IN (SELECT uuid FROM sends WHERE deletion_date < ?1 LIMIT ?2)
                      AND deletion_date < ?1
                    RETURNING uuid, user_uuid, atype, data",
                )
                .bind(now)
                .bind(i32::try_from(PURGE_BATCH_SIZE).unwrap_or(500))
                .all()
                .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    error!("Error purging expired sends from DB: {e:?}");
                    return;
                }
            };
            if expired.is_empty() {
                return;
            }

            let count = expired.len();
            let mut r2_keys = Vec::new();
            let mut r2_prefixes = Vec::new();
            let mut user_ids = std::collections::HashSet::new();

            for send in expired {
                if let Some(uid) = send.user_uuid {
                    user_ids.insert(uid);
                }
                if send.atype == SendType::File as i32 {
                    if let Some(file_id) = extract_file_id(&send.data) {
                        r2_keys.push(storage::send_key(&send.uuid, &file_id));
                    } else {
                        r2_prefixes.push(storage::send_prefix(&send.uuid));
                    }
                }
            }

            let user_list: Vec<UserId> = user_ids.into_iter().collect();
            if !user_list.is_empty() {
                let mut queries = Vec::new();
                for chunk in user_list.chunks(MAX_IN_PARAMS) {
                    let mut q = conn
                        .query(format!("UPDATE users SET updated_at = ? WHERE uuid IN ({})", placeholders(chunk.len())))
                        .bind(now);
                    for uid in chunk {
                        q = q.bind(uid);
                    }
                    queries.push(q);
                }
                if let Err(e) = conn.batch(queries).await {
                    warn!("Error updating user revisions after send purge: {e:?}");
                }
            }

            if let Err(e) = storage::delete_keys(&r2_keys).await {
                warn!("Error deleting expired send files from R2: {e:?}");
            }
            for prefix in r2_prefixes {
                if let Err(e) = storage::delete_prefix(&prefix).await {
                    warn!("Error deleting expired send prefix '{prefix}' from R2: {e:?}");
                }
            }

            if count < PURGE_BATCH_SIZE {
                break;
            }
        }
    }

    pub async fn find_by_uuid(uuid: &SendId, conn: &DbConn) -> Option<Self> {
        conn.query("SELECT * FROM sends WHERE uuid = ?").bind(uuid).first().await.ok().flatten()
    }

    pub async fn exists_checked(uuid: &SendId, conn: &DbConn) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: SendId,
        }
        let row: Option<IdRow> = conn
            .query("SELECT uuid FROM sends WHERE uuid = ?")
            .bind(uuid)
            .first()
            .await
            .map_res("Error checking send existence")?;
        Ok(row.is_some())
    }

    pub async fn find_by_uuid_and_user(uuid: &SendId, user_uuid: &UserId, conn: &DbConn) -> Option<Self> {
        conn.query("SELECT * FROM sends WHERE uuid = ? AND user_uuid = ?")
            .bind(uuid)
            .bind(user_uuid)
            .first()
            .await
            .ok()
            .flatten()
    }

    pub fn find_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("SELECT * FROM sends WHERE user_uuid = ?").bind(user_uuid)
    }

    pub async fn find_by_user(user_uuid: &UserId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        Self::find_by_user_query(user_uuid, conn).all().await.map_res("Error loading sends")
    }

    pub fn find_file_sends_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("SELECT uuid, data FROM sends WHERE user_uuid = ? AND atype = ?")
            .bind(user_uuid)
            .bind(SendType::File as i32)
    }

    pub fn storage_cleanup_from_result(result: &worker::D1Result) -> ApiResult<(Vec<String>, Vec<String>)> {
        let mut keys = Vec::new();
        let mut prefixes = Vec::new();
        for row in rows::<SendFileRow>(result)? {
            if let Some(key) = row.storage_key() {
                keys.push(key);
            } else {
                prefixes.push(storage::send_prefix(&row.uuid));
            }
        }
        Ok((keys, prefixes))
    }

    pub async fn size_by_user(user_uuid: &UserId, conn: &DbConn) -> ApiResult<Option<i64>> {
        #[derive(Deserialize)]
        struct DataRow {
            data: String,
        }
        #[derive(Deserialize)]
        struct FileData {
            #[serde(alias = "Size")]
            size: NumberOrString,
        }

        let rows: Vec<DataRow> = conn
            .query("SELECT data FROM sends WHERE user_uuid = ? AND atype = ?")
            .bind(user_uuid)
            .bind(SendType::File as i32)
            .all()
            .await
            .map_res("Error loading sends")?;

        let mut total: i64 = 0;
        for row in rows {
            if let Ok(size) =
                serde_json::from_str::<FileData>(&row.data).map_err(Into::into).and_then(|d| d.size.into_i64())
                && size > 0
            {
                let Some(next) = total.checked_add(size) else {
                    return Ok(None);
                };
                total = next;
            }
        }

        Ok(Some(total))
    }
}

#[derive(Clone, Debug, AsRef, Deref, Display, From, Hash, PartialEq, Eq, Serialize, Deserialize)]
#[deref(forward)]
#[from(forward)]
pub struct SendId(String);

#[derive(Clone, Debug, AsRef, Deref, Display, From, Hash, PartialEq, Eq, Serialize, Deserialize)]
#[deref(forward)]
#[from(forward)]
pub struct SendFileId(String);

id_to_sql!(SendId, SendFileId);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::SendTokens;

    #[test]
    fn access_id_round_trips_with_send_tokens() {
        let now = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc();
        let mut send = Send::new(
            SendType::Text as i32,
            "2.name".to_owned(),
            r#"{"text":"2.secret","hidden":false}"#.to_owned(),
            "2.key".to_owned(),
            now + chrono::TimeDelta::days(7),
        );
        send.uuid = SendId::from("123e4567-e89b-12d3-a456-426614174000");

        let access_id = send.access_id();
        assert_eq!(SendTokens::as_send_id(&access_id), Some(send.uuid));
    }

    #[test]
    fn send_to_json_shapes_and_string_size() {
        let now = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc();
        let mut text_send = Send::new(
            SendType::Text as i32,
            "2.name".to_owned(),
            r#"{"Text":"2.body","Hidden":true}"#.to_owned(),
            "2.key".to_owned(),
            now + chrono::TimeDelta::days(1),
        );
        text_send.uuid = SendId::from("123e4567-e89b-12d3-a456-426614174000");
        text_send.revision_date = now;

        let json = text_send.to_json();
        assert_eq!(json["object"], "send");
        assert_eq!(json["type"], 0);
        assert_eq!(json["text"]["text"], "2.body");
        assert_eq!(json["text"]["hidden"], true);
        assert!(json["file"].is_null());
        assert_eq!(json["authType"], 2);
        assert_eq!(json["hideEmail"], false);

        let access = text_send.to_json_access_with_creator(Some("alice@example.com"));
        assert_eq!(access["object"], "send-access");
        assert_eq!(access["id"], text_send.access_id());
        assert_eq!(access["creatorIdentifier"], "alice@example.com");

        let mut file_send = Send::new(
            SendType::File as i32,
            "2.file".to_owned(),
            r#"{"id":"abc123","fileName":"2.doc","size":2048,"sizeName":"2.00 KB"}"#.to_owned(),
            "2.key".to_owned(),
            now + chrono::TimeDelta::days(1),
        );
        file_send.uuid = SendId::from("123e4567-e89b-12d3-a456-426614174001");
        let file_json = file_send.to_json();
        assert_eq!(file_json["file"]["size"], "2048");
        assert!(file_json["text"].is_null());
        assert_eq!(file_send.storage_key().as_deref(), Some("sends/123e4567-e89b-12d3-a456-426614174001/abc123"));
    }

    #[test]
    fn send_accessibility_and_password_round_trip() {
        let now = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc();
        let mut send = Send::new(
            SendType::Text as i32,
            "2.name".to_owned(),
            r#"{"text":"2.body"}"#.to_owned(),
            "2.key".to_owned(),
            now + chrono::TimeDelta::hours(2),
        );

        assert!(send.is_accessible_at(now));
        assert!(!send.is_accessible_at(now + chrono::TimeDelta::hours(2)));

        send.expiration_date = Some(now + chrono::TimeDelta::hours(1));
        assert!(send.is_accessible_at(now + chrono::TimeDelta::minutes(30)));
        assert!(!send.is_accessible_at(now + chrono::TimeDelta::hours(1)));

        send.expiration_date = None;
        send.disabled = true;
        assert!(!send.is_accessible_at(now));

        pollster::block_on(send.set_password(Some("secret-b64"))).unwrap();
        assert!(send.password_hash.is_some());
        assert!(pollster::block_on(send.check_password("secret-b64")));
        assert!(!pollster::block_on(send.check_password("wrong")));
        assert_eq!(send.to_json()["authType"], 1);

        pollster::block_on(send.set_password(None)).unwrap();
        assert!(send.password_hash.is_none());
        assert!(!pollster::block_on(send.check_password("secret-b64")));
        assert_eq!(send.to_json()["authType"], 2);
    }
}
