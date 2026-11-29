use chrono::NaiveDateTime;

use crate::{
    api::EmptyResult,
    db::{DbConn, sqlite},
    error::MapResult,
};

use super::{CipherId, User, UserId};

pub struct Archive;

impl Archive {
    // Returns the date the specified cipher was archived
    pub async fn get_archived_at(cipher_uuid: &CipherId, user_uuid: &UserId, conn: &DbConn) -> Option<NaiveDateTime> {
        #[derive(Deserialize)]
        struct Row {
            #[serde(deserialize_with = "sqlite::datetime")]
            archived_at: NaiveDateTime,
        }
        conn.query("SELECT archived_at FROM archives WHERE cipher_uuid = ? AND user_uuid = ?")
            .bind(cipher_uuid)
            .bind(user_uuid)
            .first::<Row>()
            .await
            .ok()
            .flatten()
            .map(|row| row.archived_at)
    }

    // Saves (inserts or updates) an archive record with the provided timestamp
    pub async fn save(
        user_uuid: &UserId,
        cipher_uuid: &CipherId,
        archived_at: NaiveDateTime,
        conn: &DbConn,
    ) -> EmptyResult {
        User::update_uuid_revision(user_uuid, conn).await;
        conn.query(
            "INSERT INTO archives (user_uuid, cipher_uuid, archived_at) VALUES (?1, ?2, ?3)
            ON CONFLICT (user_uuid, cipher_uuid) DO UPDATE SET archived_at = ?3",
        )
        .bind(user_uuid)
        .bind(cipher_uuid)
        .bind(archived_at)
        .execute()
        .await
        .map_res("Error saving archive")
    }

    // Deletes an archive record for a specific cipher
    pub async fn delete_by_cipher(user_uuid: &UserId, cipher_uuid: &CipherId, conn: &DbConn) -> EmptyResult {
        User::update_uuid_revision(user_uuid, conn).await;
        conn.query("DELETE FROM archives WHERE user_uuid = ? AND cipher_uuid = ?")
            .bind(user_uuid)
            .bind(cipher_uuid)
            .execute()
            .await
            .map_res("Error deleting archive")
    }

    /// Return a vec with (cipher_uuid, archived_at)
    /// This is used during a full sync so we only need one query for all archive matches
    pub async fn find_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<(CipherId, NaiveDateTime)> {
        #[derive(Deserialize)]
        struct Row {
            cipher_uuid: CipherId,
            #[serde(deserialize_with = "sqlite::datetime")]
            archived_at: NaiveDateTime,
        }
        conn.query("SELECT cipher_uuid, archived_at FROM archives WHERE user_uuid = ?")
            .bind(user_uuid)
            .all::<Row>()
            .await
            .map(|rows| rows.into_iter().map(|row| (row.cipher_uuid, row.archived_at)).collect())
            .unwrap_or_default()
    }
}
