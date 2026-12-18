use chrono::{NaiveDateTime, Utc};
use derive_more::{AsRef, Deref, Display, From};
use serde_json::Value;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{DbConn, Query, id_to_sql, sqlite},
    error::MapResult,
};

use super::{CipherId, User, UserId};

#[derive(Deserialize)]
pub struct Folder {
    pub uuid: FolderId,
    #[serde(deserialize_with = "sqlite::datetime")]
    pub created_at: NaiveDateTime,
    #[serde(deserialize_with = "sqlite::datetime")]
    pub updated_at: NaiveDateTime,
    pub user_uuid: UserId,
    pub name: String,
}

#[derive(Deserialize)]
pub struct FolderCipher {
    pub cipher_uuid: CipherId,
    pub folder_uuid: FolderId,
}

/// Local methods
impl Folder {
    pub fn new(user_uuid: UserId, name: String) -> Self {
        let now = Utc::now().naive_utc();

        Self {
            uuid: FolderId(crate::util::get_uuid()),
            created_at: now,
            updated_at: now,

            user_uuid,
            name,
        }
    }

    pub fn to_json(&self) -> Value {
        use crate::util::format_date;

        json!({
            "id": self.uuid,
            "revisionDate": format_date(&self.updated_at),
            "name": self.name,
            "object": "folder",
        })
    }
}

/// Database methods
impl Folder {
    pub fn insert_query<'a>(&mut self, conn: &'a DbConn) -> Query<'a> {
        self.updated_at = Utc::now().naive_utc();
        conn.query("INSERT INTO folders (uuid, created_at, updated_at, user_uuid, name) VALUES (?1, ?2, ?3, ?4, ?5)")
            .bind(&self.uuid)
            .bind(self.created_at)
            .bind(self.updated_at)
            .bind(&self.user_uuid)
            .bind(&self.name)
    }

    pub async fn insert(&mut self, conn: &DbConn) -> EmptyResult {
        conn.batch(vec![User::update_revision_query(&self.user_uuid, conn), self.insert_query(conn)])
            .await
            .map_res("Error saving folder")
    }

    pub async fn update(&mut self, conn: &DbConn) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: FolderId,
        }
        self.updated_at = Utc::now().naive_utc();
        let results = conn
            .batch_results(vec![
                User::update_revision_query(&self.user_uuid, conn),
                conn.query(
                    "UPDATE folders SET updated_at = ?1, name = ?2 WHERE uuid = ?3 AND user_uuid = ?4 RETURNING uuid",
                )
                .bind(self.updated_at)
                .bind(&self.name)
                .bind(&self.uuid)
                .bind(&self.user_uuid),
            ])
            .await
            .map_res("Error saving folder")?;
        Ok(crate::db::first_row::<IdRow>(&results[1]).map_res("Error saving folder")?.is_some())
    }

    /// Builds chunked multi-row INSERT queries for bulk folder creation (5 params/row, 18 rows/query <= 100 D1 limit).
    pub fn insert_many_queries<'a>(folders: &[Self], conn: &'a DbConn) -> Vec<Query<'a>> {
        folders
            .chunks(18)
            .map(|chunk| {
                let values = vec!["(?, ?, ?, ?, ?)"; chunk.len()].join(", ");
                let mut q = conn.query(format!(
                    "INSERT INTO folders (uuid, created_at, updated_at, user_uuid, name) VALUES {values}"
                ));
                for f in chunk {
                    q = q.bind(&f.uuid).bind(f.created_at).bind(f.updated_at).bind(&f.user_uuid).bind(&f.name);
                }
                q
            })
            .collect()
    }

    /// Builds chunked multi-row UPDATE queries for bulk folder updates (e.g. key rotation) without
    /// resurrecting deleted folders (3 params/folder -> 30 folders/query <= 100 D1 limit).
    pub fn update_many_queries<'a>(folders: &mut [Self], user_uuid: &UserId, conn: &'a DbConn) -> Vec<Query<'a>> {
        let now = Utc::now().naive_utc();
        folders
            .chunks_mut(30)
            .map(|chunk| {
                let mut sql = String::from("UPDATE folders SET updated_at = ?, name = CASE uuid ");
                for _ in chunk.iter() {
                    sql.push_str("WHEN ? THEN ? ");
                }
                sql.push_str("END WHERE user_uuid = ? AND uuid IN (");
                sql.push_str(&crate::db::placeholders(chunk.len()));
                sql.push(')');

                let mut q = conn.query(sql).bind(now);
                for f in chunk.iter_mut() {
                    f.updated_at = now;
                    q = q.bind(&f.uuid).bind(&f.name);
                }
                q = q.bind(user_uuid);
                for f in chunk.iter() {
                    q = q.bind(&f.uuid);
                }
                q
            })
            .collect()
    }

    pub async fn delete(&self, conn: &DbConn) -> EmptyResult {
        // Upstream deletes the folder's ciphers mapping first, then the folder (guarded by user_uuid).
        conn.batch(vec![
            User::update_revision_query(&self.user_uuid, conn),
            conn.query(
                "DELETE FROM folders_ciphers WHERE folder_uuid = ?1 AND EXISTS (SELECT 1 FROM folders WHERE uuid = ?1 AND user_uuid = ?2)",
            )
            .bind(&self.uuid)
            .bind(&self.user_uuid),
            conn.query("DELETE FROM folders WHERE uuid = ?1 AND user_uuid = ?2")
                .bind(&self.uuid)
                .bind(&self.user_uuid),
        ])
        .await
        .map_res("Error deleting folder")
    }

    pub async fn find_by_uuid_and_user(uuid: &FolderId, user_uuid: &UserId, conn: &DbConn) -> Option<Self> {
        conn.query("SELECT * FROM folders WHERE uuid = ? AND user_uuid = ?")
            .bind(uuid)
            .bind(user_uuid)
            .first()
            .await
            .ok()
            .flatten()
    }

    pub fn find_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("SELECT * FROM folders WHERE user_uuid = ?").bind(user_uuid)
    }

    pub async fn find_by_user(user_uuid: &UserId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        Self::find_by_user_query(user_uuid, conn).all().await.map_res("Error loading folders")
    }
}

impl FolderCipher {
    /// Query returning `FolderCipher` rows for a user's folders (used during full sync).
    pub fn find_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query(
            "SELECT folders_ciphers.cipher_uuid, folders_ciphers.folder_uuid FROM folders_ciphers
            INNER JOIN folders ON folders.uuid = folders_ciphers.folder_uuid WHERE folders.user_uuid = ?",
        )
        .bind(user_uuid)
    }
}

#[derive(Clone, Debug, AsRef, Deref, Display, From, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderId(String);

id_to_sql!(FolderId);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_to_json_shape() {
        let dt = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc();
        let folder = Folder {
            uuid: FolderId("folder-1".to_owned()),
            created_at: dt,
            updated_at: dt,
            user_uuid: UserId::from("user-1"),
            name: "2.encrypted-name".to_owned(),
        };
        assert_eq!(
            folder.to_json(),
            json!({
                "id": "folder-1",
                "revisionDate": "2023-11-14T22:13:20.000000Z",
                "name": "2.encrypted-name",
                "object": "folder",
            })
        );
    }
}
