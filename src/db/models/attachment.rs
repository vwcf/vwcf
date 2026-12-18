use std::collections::HashMap;

use chrono::Utc;
use derive_more::{AsRef, Deref, Display, From};
use serde_json::Value;

use crate::{
    api::ApiResult,
    auth::{encode_jwt, generate_file_download_claims},
    db::{DbConn, MAX_IN_PARAMS, Query, id_to_sql, placeholders, rows},
    error::MapResult,
    storage,
};

use super::{CipherId, UserId};

#[derive(Clone, Deserialize)]
pub struct Attachment {
    pub id: AttachmentId,
    pub cipher_uuid: CipherId,
    pub file_name: String, // encrypted
    pub file_size: i64,
    pub akey: Option<String>,
}

#[derive(Deserialize)]
pub struct AttachmentKeyRow {
    pub cipher_uuid: CipherId,
    pub id: AttachmentId,
}

impl AttachmentKeyRow {
    pub fn storage_key(&self) -> String {
        storage::attachment_key(&self.cipher_uuid, &self.id)
    }
}

/// Local methods
impl Attachment {
    pub const fn new(
        id: AttachmentId,
        cipher_uuid: CipherId,
        file_name: String,
        file_size: i64,
        akey: Option<String>,
    ) -> Self {
        Self {
            id,
            cipher_uuid,
            file_name,
            file_size,
            akey,
        }
    }

    pub fn storage_key(&self) -> String {
        storage::attachment_key(&self.cipher_uuid, &self.id)
    }

    pub async fn get_url(&self, host: &str) -> Result<String, crate::Error> {
        let token = encode_jwt(&generate_file_download_claims(self.cipher_uuid.clone(), self.id.clone())).await;
        Ok(format!("{host}/attachments/{}/{}?token={token}", self.cipher_uuid, self.id))
    }

    pub async fn to_json(&self, host: &str) -> Result<Value, crate::Error> {
        Ok(json!({
            "id": self.id,
            "url": self.get_url(host).await?,
            "fileName": self.file_name,
            "size": self.file_size.to_string(),
            "sizeName": crate::util::get_display_size(self.file_size),
            "key": self.akey,
            "object": "attachment"
        }))
    }
}

/// Database methods
impl Attachment {
    /// Atomically inserts a new attachment row only if the cipher still belongs to `user_uuid`
    /// and the user's total attachment bytes stay within `max_bytes` (when configured).
    /// When `replace_attachment_id` is set (for attachment replacement/share), the old row is
    /// excluded from the quota check and deleted in the same transaction only if the insert succeeds.
    pub async fn insert_for_user(
        &self,
        user_uuid: &UserId,
        max_bytes: Option<i64>,
        replace_attachment_id: Option<&AttachmentId>,
        conn: &DbConn,
    ) -> Result<bool, crate::Error> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            id: AttachmentId,
        }

        if self.file_size < 0 {
            return Ok(false);
        }

        let max_existing = match max_bytes {
            Some(limit) => {
                let Some(rem) = limit.checked_sub(self.file_size) else {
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
        let mut queries = Vec::with_capacity(3);
        queries.push(
            conn.query(
                "INSERT INTO attachments (id, cipher_uuid, file_name, file_size, akey)
                SELECT ?1, ?2, ?3, ?4, ?5
                WHERE EXISTS (SELECT 1 FROM ciphers WHERE uuid = ?2 AND user_uuid = ?6)
                  AND (?8 IS NULL OR EXISTS (SELECT 1 FROM attachments WHERE id = ?8 AND cipher_uuid = ?2))
                  AND (?7 IS NULL OR (
                      SELECT COALESCE(SUM(attachments.file_size), 0)
                      FROM attachments
                      INNER JOIN ciphers ON ciphers.uuid = attachments.cipher_uuid
                      WHERE ciphers.user_uuid = ?6
                        AND (?8 IS NULL OR attachments.id != ?8)
                  ) <= ?7)
                RETURNING id",
            )
            .bind(&self.id)
            .bind(&self.cipher_uuid)
            .bind(&self.file_name)
            .bind(self.file_size)
            .bind(&self.akey)
            .bind(user_uuid)
            .bind(max_existing)
            .bind(replace_attachment_id),
        );
        if let Some(old_id) = replace_attachment_id {
            queries.push(
                conn.query(
                    "DELETE FROM attachments
                    WHERE id = ?1 AND cipher_uuid = ?2
                      AND EXISTS (SELECT 1 FROM attachments WHERE id = ?3)",
                )
                .bind(old_id)
                .bind(&self.cipher_uuid)
                .bind(&self.id),
            );
        }
        queries.push(
            conn.query(
                "UPDATE users SET updated_at = ?1
                WHERE uuid = ?2 AND EXISTS (SELECT 1 FROM attachments WHERE id = ?3)",
            )
            .bind(now)
            .bind(user_uuid)
            .bind(&self.id),
        );

        let results = conn.batch_results(queries).await.map_res("Error saving attachment")?;
        Ok(!rows::<IdRow>(&results[0])?.is_empty())
    }

    /// Confirms a pre-created v2 attachment row still exists after R2 upload finishes, updating
    /// `file_size` (while atomically enforcing `max_bytes` if the actual uploaded size differs)
    /// and bumping the user's revision date when the size changed.
    pub async fn confirm_v2_upload(
        &mut self,
        user_uuid: Option<&UserId>,
        new_size: i64,
        max_bytes: Option<i64>,
        conn: &DbConn,
    ) -> Result<bool, crate::Error> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            id: AttachmentId,
        }

        if new_size < 0 {
            return Ok(false);
        }

        let size_changed = new_size != self.file_size;
        let max_existing = if size_changed {
            match max_bytes {
                Some(limit) => {
                    let Some(rem) = limit.checked_sub(new_size) else {
                        return Ok(false);
                    };
                    if rem < 0 {
                        return Ok(false);
                    }
                    Some(rem)
                }
                None => None,
            }
        } else {
            None
        };

        let mut queries = Vec::with_capacity(2);
        queries.push(
            conn.query(
                "UPDATE attachments SET file_size = ?1
                WHERE id = ?2 AND cipher_uuid = ?3
                  AND (?4 IS NULL OR (
                      SELECT COALESCE(SUM(a.file_size), 0)
                      FROM attachments a
                      INNER JOIN ciphers c ON c.uuid = a.cipher_uuid
                      WHERE c.user_uuid = ?5 AND a.id != ?2
                  ) <= ?4)
                RETURNING id",
            )
            .bind(new_size)
            .bind(&self.id)
            .bind(&self.cipher_uuid)
            .bind(max_existing)
            .bind(user_uuid),
        );
        if size_changed && let Some(uid) = user_uuid {
            let now = Utc::now().naive_utc();
            queries.push(
                conn.query(
                    "UPDATE users SET updated_at = ?1
                    WHERE uuid = ?2 AND EXISTS (SELECT 1 FROM attachments WHERE id = ?3 AND file_size = ?4)",
                )
                .bind(now)
                .bind(uid)
                .bind(&self.id)
                .bind(new_size),
            );
        }

        let results = conn.batch_results(queries).await.map_res("Error confirming attachment upload")?;
        if rows::<IdRow>(&results[0])?.is_empty() {
            return Ok(false);
        }
        self.file_size = new_size;
        Ok(true)
    }

    /// Builds chunked `UPDATE` queries for updating attachment names and keys during key rotation
    /// or cipher updates without resurrecting concurrently deleted rows, scoped to `user_uuid`.
    pub fn update_keys_and_names_queries<'a>(
        attachments: &[Self],
        user_uuid: &UserId,
        conn: &'a DbConn,
    ) -> Vec<Query<'a>> {
        // 5 params per row (2 in file_name CASE + 2 in akey CASE + 1 in IN) + 1 user_uuid -> 18 rows = 91 params <= 100
        attachments
            .chunks(18)
            .map(|chunk| {
                let mut sql = String::from("UPDATE attachments SET file_name = CASE id ");
                for _ in chunk {
                    sql.push_str("WHEN ? THEN ? ");
                }
                sql.push_str("END, akey = CASE id ");
                for _ in chunk {
                    sql.push_str("WHEN ? THEN ? ");
                }
                sql.push_str("END WHERE cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ?) AND id IN (");
                sql.push_str(&placeholders(chunk.len()));
                sql.push(')');

                let mut q = conn.query(sql);
                for att in chunk {
                    q = q.bind(&att.id).bind(&att.file_name);
                }
                for att in chunk {
                    q = q.bind(&att.id).bind(&att.akey);
                }
                q = q.bind(user_uuid);
                for att in chunk {
                    q = q.bind(&att.id);
                }
                q
            })
            .collect()
    }

    pub fn delete_query<'a>(&self, conn: &'a DbConn) -> Query<'a> {
        conn.query("DELETE FROM attachments WHERE id = ?1 AND cipher_uuid = ?2").bind(&self.id).bind(&self.cipher_uuid)
    }

    pub async fn find_by_id(id: &AttachmentId, conn: &DbConn) -> Option<Self> {
        conn.query("SELECT * FROM attachments WHERE id = ?").bind(id.to_lowercase()).first().await.ok().flatten()
    }

    pub async fn find_by_id_checked(id: &AttachmentId, conn: &DbConn) -> ApiResult<Option<Self>> {
        conn.query("SELECT * FROM attachments WHERE id = ?")
            .bind(id.to_lowercase())
            .first()
            .await
            .map_res("Error loading attachment")
    }

    pub fn find_by_cipher_query<'a>(cipher_uuid: &CipherId, conn: &'a DbConn) -> Query<'a> {
        conn.query("SELECT * FROM attachments WHERE cipher_uuid = ?").bind(cipher_uuid)
    }

    pub async fn find_by_cipher(cipher_uuid: &CipherId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        Self::find_by_cipher_query(cipher_uuid, conn).all().await.map_res("Error loading attachments")
    }

    pub fn find_all_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        // Organizations are not ported yet, so only user-owned ciphers are returned.
        conn.query(
            "SELECT attachments.* FROM attachments
            INNER JOIN ciphers ON ciphers.uuid = attachments.cipher_uuid
            WHERE ciphers.user_uuid = ?",
        )
        .bind(user_uuid)
    }

    pub fn find_keys_by_cipher_query<'a>(cipher_uuid: &CipherId, conn: &'a DbConn) -> Query<'a> {
        conn.query("SELECT cipher_uuid, id FROM attachments WHERE cipher_uuid = ?").bind(cipher_uuid)
    }

    pub fn find_keys_by_cipher_for_user_query<'a>(
        cipher_uuid: &CipherId,
        user_uuid: &UserId,
        conn: &'a DbConn,
    ) -> Query<'a> {
        conn.query(
            "SELECT attachments.cipher_uuid, attachments.id FROM attachments
             INNER JOIN ciphers ON ciphers.uuid = attachments.cipher_uuid
             WHERE attachments.cipher_uuid = ?1 AND ciphers.user_uuid = ?2",
        )
        .bind(cipher_uuid)
        .bind(user_uuid)
    }

    pub fn find_keys_by_ciphers_for_user_queries<'a>(
        cipher_uuids: &[CipherId],
        user_uuid: &UserId,
        conn: &'a DbConn,
    ) -> Vec<Query<'a>> {
        cipher_uuids
            .chunks(MAX_IN_PARAMS)
            .map(|chunk| {
                let mut q = conn
                    .query(format!(
                        "SELECT attachments.cipher_uuid, attachments.id FROM attachments
                         INNER JOIN ciphers ON ciphers.uuid = attachments.cipher_uuid
                         WHERE ciphers.user_uuid = ? AND attachments.cipher_uuid IN ({})",
                        placeholders(chunk.len())
                    ))
                    .bind(user_uuid);
                for uuid in chunk {
                    q = q.bind(uuid);
                }
                q
            })
            .collect()
    }

    pub fn find_keys_by_personal_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query(
            "SELECT attachments.cipher_uuid, attachments.id FROM attachments
            INNER JOIN ciphers ON ciphers.uuid = attachments.cipher_uuid
            WHERE ciphers.user_uuid = ? AND ciphers.organization_uuid IS NULL",
        )
        .bind(user_uuid)
    }

    pub fn keys_from_result(result: &worker::D1Result) -> ApiResult<Vec<String>> {
        Ok(rows::<AttachmentKeyRow>(result)?.into_iter().map(|r| r.storage_key()).collect())
    }

    pub fn stats_by_user_query(conn: &DbConn) -> Query<'_> {
        conn.query(
            "SELECT ciphers.user_uuid AS user_uuid, COUNT(*) AS count, COALESCE(SUM(attachments.file_size), 0) AS total_size
            FROM attachments
            INNER JOIN ciphers ON ciphers.uuid = attachments.cipher_uuid
            WHERE ciphers.user_uuid IS NOT NULL AND ciphers.organization_uuid IS NULL
            GROUP BY ciphers.user_uuid",
        )
    }

    pub fn stats_map_from_result(result: &worker::D1Result) -> ApiResult<HashMap<UserId, (i64, i64)>> {
        #[derive(Deserialize)]
        struct StatsRow {
            user_uuid: UserId,
            count: i64,
            total_size: i64,
        }
        Ok(rows::<StatsRow>(result)?.into_iter().map(|r| (r.user_uuid, (r.count, r.total_size))).collect())
    }

    pub async fn size_by_user(user_uuid: &UserId, conn: &DbConn) -> ApiResult<i64> {
        #[derive(Deserialize)]
        struct SumRow {
            total: i64,
        }
        let row: Option<SumRow> = conn
            .query(
                "SELECT COALESCE(SUM(attachments.file_size), 0) AS total FROM attachments
                INNER JOIN ciphers ON ciphers.uuid = attachments.cipher_uuid
                WHERE ciphers.user_uuid = ?",
            )
            .bind(user_uuid)
            .first()
            .await
            .map_res("Error loading user attachment total size")?;
        Ok(row.map_or(0, |r| r.total))
    }
}

#[derive(Clone, Debug, AsRef, Deref, Display, From, Hash, PartialEq, Eq, Serialize, Deserialize)]
#[deref(forward)]
#[from(forward)]
pub struct AttachmentId(String);

id_to_sql!(AttachmentId);
