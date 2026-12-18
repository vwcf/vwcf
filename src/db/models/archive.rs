use chrono::NaiveDateTime;

use crate::{
    api::EmptyResult,
    db::{DbConn, Query, sqlite},
    error::MapResult,
};

use super::{CipherId, User, UserId};

#[derive(Deserialize)]
pub struct ArchiveRow {
    pub cipher_uuid: CipherId,
    #[serde(deserialize_with = "sqlite::datetime")]
    pub archived_at: NaiveDateTime,
}

pub struct Archive;

impl Archive {
    pub fn save_query<'a>(
        user_uuid: &UserId,
        cipher_uuid: &CipherId,
        archived_at: NaiveDateTime,
        conn: &'a DbConn,
    ) -> Query<'a> {
        conn.query(
            "INSERT INTO archives (user_uuid, cipher_uuid, archived_at)
             SELECT ?1, ?2, ?3
             WHERE EXISTS (SELECT 1 FROM ciphers WHERE uuid = ?2 AND user_uuid = ?1)
             ON CONFLICT (user_uuid, cipher_uuid) DO UPDATE SET archived_at = ?3",
        )
        .bind(user_uuid)
        .bind(cipher_uuid)
        .bind(archived_at)
    }

    // Saves (inserts or updates) an archive record with the provided timestamp
    pub async fn save(
        user_uuid: &UserId,
        cipher_uuid: &CipherId,
        archived_at: NaiveDateTime,
        conn: &DbConn,
    ) -> EmptyResult {
        conn.batch(vec![
            User::update_revision_query(user_uuid, conn),
            Self::save_query(user_uuid, cipher_uuid, archived_at, conn),
        ])
        .await
        .map_res("Error saving archive")
    }

    pub fn delete_by_cipher_query<'a>(user_uuid: &UserId, cipher_uuid: &CipherId, conn: &'a DbConn) -> Query<'a> {
        conn.query("DELETE FROM archives WHERE user_uuid = ? AND cipher_uuid = ?").bind(user_uuid).bind(cipher_uuid)
    }

    // Deletes an archive record for a specific cipher
    pub async fn delete_by_cipher(user_uuid: &UserId, cipher_uuid: &CipherId, conn: &DbConn) -> EmptyResult {
        conn.batch(vec![
            User::update_revision_query(user_uuid, conn),
            Self::delete_by_cipher_query(user_uuid, cipher_uuid, conn),
        ])
        .await
        .map_res("Error deleting archive")
    }

    /// Query returning archive rows for a user (used during full sync).
    pub fn find_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("SELECT cipher_uuid, archived_at FROM archives WHERE user_uuid = ?").bind(user_uuid)
    }
}
