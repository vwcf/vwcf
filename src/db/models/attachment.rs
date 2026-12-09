use derive_more::{AsRef, Deref, Display, From};
use serde_json::Value;

use crate::{
    api::{ApiResult, EmptyResult},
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
    pub fn save_query<'a>(&self, conn: &'a DbConn) -> Query<'a> {
        conn.query(
            "INSERT INTO attachments (id, cipher_uuid, file_name, file_size, akey)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT (id) DO UPDATE SET cipher_uuid = ?2, file_name = ?3, file_size = ?4, akey = ?5",
        )
        .bind(&self.id)
        .bind(&self.cipher_uuid)
        .bind(&self.file_name)
        .bind(self.file_size)
        .bind(&self.akey)
    }

    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        self.save_query(conn).execute().await.map_res("Error saving attachment")
    }

    /// Builds chunked `UPDATE` queries for updating attachment names and keys during key rotation
    /// or cipher updates without resurrecting concurrently deleted rows.
    pub fn update_keys_and_names_queries<'a>(attachments: &[Self], conn: &'a DbConn) -> Vec<Query<'a>> {
        // 5 params per row (2 in file_name CASE + 2 in akey CASE + 1 in IN) -> 18 rows = 90 params <= 100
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
                sql.push_str("END WHERE id IN (");
                sql.push_str(&placeholders(chunk.len()));
                sql.push(')');

                let mut q = conn.query(sql);
                for att in chunk {
                    q = q.bind(&att.id).bind(&att.file_name);
                }
                for att in chunk {
                    q = q.bind(&att.id).bind(&att.akey);
                }
                for att in chunk {
                    q = q.bind(&att.id);
                }
                q
            })
            .collect()
    }

    pub fn delete_query<'a>(&self, conn: &'a DbConn) -> Query<'a> {
        conn.query("DELETE FROM attachments WHERE id = ?").bind(&self.id)
    }

    pub async fn delete(&self, conn: &DbConn) -> EmptyResult {
        let () = self.delete_query(conn).execute().await.map_res("Error deleting attachment")?;
        storage::delete_key(&self.storage_key()).await
    }

    pub async fn find_by_id(id: &AttachmentId, conn: &DbConn) -> Option<Self> {
        conn.query("SELECT * FROM attachments WHERE id = ?").bind(id.to_lowercase()).first().await.ok().flatten()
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

    pub fn find_keys_by_ciphers_queries<'a>(cipher_uuids: &[CipherId], conn: &'a DbConn) -> Vec<Query<'a>> {
        cipher_uuids
            .chunks(MAX_IN_PARAMS)
            .map(|chunk| {
                let mut q = conn.query(format!(
                    "SELECT cipher_uuid, id FROM attachments WHERE cipher_uuid IN ({})",
                    placeholders(chunk.len())
                ));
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
