use chrono::{NaiveDateTime, Utc};
use derive_more::{AsRef, Deref, Display, From};
use serde_json::Value;

use crate::{
    api::EmptyResult,
    db::{DbConn, id_to_sql, sqlite},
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

impl FolderCipher {
    pub fn new(folder_uuid: FolderId, cipher_uuid: CipherId) -> Self {
        Self {
            cipher_uuid,
            folder_uuid,
        }
    }
}

/// Database methods
impl Folder {
    pub async fn save(&mut self, conn: &DbConn) -> EmptyResult {
        User::update_uuid_revision(&self.user_uuid, conn).await;
        self.updated_at = Utc::now().naive_utc();

        conn.query(
            "INSERT INTO folders (uuid, created_at, updated_at, user_uuid, name) VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT (uuid) DO UPDATE SET created_at = ?2, updated_at = ?3, user_uuid = ?4, name = ?5",
        )
        .bind(&self.uuid)
        .bind(self.created_at)
        .bind(self.updated_at)
        .bind(&self.user_uuid)
        .bind(&self.name)
        .execute()
        .await
        .map_res("Error saving folder")
    }

    pub async fn delete(&self, conn: &DbConn) -> EmptyResult {
        User::update_uuid_revision(&self.user_uuid, conn).await;

        // Upstream deletes the folder's ciphers mapping first, then the folder
        conn.batch(vec![
            conn.query("DELETE FROM folders_ciphers WHERE folder_uuid = ?").bind(&self.uuid),
            conn.query("DELETE FROM folders WHERE uuid = ?").bind(&self.uuid),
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

    pub async fn find_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        conn.query("SELECT * FROM folders WHERE user_uuid = ?")
            .bind(user_uuid)
            .all()
            .await
            .expect("Error loading folders")
    }
}

impl FolderCipher {
    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        conn.query("INSERT INTO folders_ciphers (cipher_uuid, folder_uuid) VALUES (?, ?) ON CONFLICT DO NOTHING")
            .bind(&self.cipher_uuid)
            .bind(&self.folder_uuid)
            .execute()
            .await
            .map_res("Error adding cipher to folder")
    }

    pub async fn delete(self, conn: &DbConn) -> EmptyResult {
        conn.query("DELETE FROM folders_ciphers WHERE cipher_uuid = ? AND folder_uuid = ?")
            .bind(&self.cipher_uuid)
            .bind(&self.folder_uuid)
            .execute()
            .await
            .map_res("Error removing cipher from folder")
    }

    pub async fn find_by_folder_and_cipher(
        folder_uuid: &FolderId,
        cipher_uuid: &CipherId,
        conn: &DbConn,
    ) -> Option<Self> {
        conn.query("SELECT * FROM folders_ciphers WHERE folder_uuid = ? AND cipher_uuid = ?")
            .bind(folder_uuid)
            .bind(cipher_uuid)
            .first()
            .await
            .ok()
            .flatten()
    }

    /// Return a vec with (cipher_uuid, folder_uuid)
    /// This is used during a full sync so we only need one query for all folder matches.
    pub async fn find_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<(CipherId, FolderId)> {
        conn.query(
            "SELECT folders_ciphers.cipher_uuid, folders_ciphers.folder_uuid FROM folders_ciphers
            INNER JOIN folders ON folders.uuid = folders_ciphers.folder_uuid WHERE folders.user_uuid = ?",
        )
        .bind(user_uuid)
        .tuples()
        .await
        .unwrap_or_default()
    }
}

#[derive(Clone, Debug, AsRef, Deref, Display, From, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderId(String);

id_to_sql!(FolderId);
