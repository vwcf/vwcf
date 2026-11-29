use crate::{api::EmptyResult, db::DbConn, error::MapResult};

use super::{CipherId, User, UserId};

pub struct Favorite;

impl Favorite {
    // Returns whether the specified cipher is a favorite of the specified user.
    pub async fn is_favorite(cipher_uuid: &CipherId, user_uuid: &UserId, conn: &DbConn) -> bool {
        conn.query("SELECT COUNT(*) FROM favorites WHERE cipher_uuid = ? AND user_uuid = ?")
            .bind(cipher_uuid)
            .bind(user_uuid)
            .tuples::<(i64,)>()
            .await
            .ok()
            .and_then(|rows| rows.first().map(|row| row.0))
            .unwrap_or(0)
            != 0
    }

    // Sets whether the specified cipher is a favorite of the specified user.
    pub async fn set_favorite(
        favorite: bool,
        cipher_uuid: &CipherId,
        user_uuid: &UserId,
        conn: &DbConn,
    ) -> EmptyResult {
        let (old, new) = (Self::is_favorite(cipher_uuid, user_uuid, conn).await, favorite);
        match (old, new) {
            (false, true) => {
                User::update_uuid_revision(user_uuid, conn).await;
                conn.query("INSERT INTO favorites (user_uuid, cipher_uuid) VALUES (?, ?)")
                    .bind(user_uuid)
                    .bind(cipher_uuid)
                    .execute()
                    .await
                    .map_res("Error adding favorite")
            }
            (true, false) => {
                User::update_uuid_revision(user_uuid, conn).await;
                conn.query("DELETE FROM favorites WHERE user_uuid = ? AND cipher_uuid = ?")
                    .bind(user_uuid)
                    .bind(cipher_uuid)
                    .execute()
                    .await
                    .map_res("Error removing favorite")
            }
            // Otherwise, the favorite status is already what it should be.
            _ => Ok(()),
        }
    }

    /// Return a vec with (cipher_uuid) this will only contain favorite flagged ciphers
    /// This is used during a full sync so we only need one query for all favorite cipher matches.
    pub async fn get_all_cipher_uuid_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<CipherId> {
        conn.query("SELECT cipher_uuid FROM favorites WHERE user_uuid = ?")
            .bind(user_uuid)
            .tuples::<(CipherId,)>()
            .await
            .map(|rows| rows.into_iter().map(|row| row.0).collect())
            .unwrap_or_default()
    }
}
