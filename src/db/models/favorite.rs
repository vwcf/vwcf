use crate::db::{DbConn, Query};

use super::{CipherId, UserId};

#[derive(Deserialize)]
pub struct FavoriteCipherRow {
    pub cipher_uuid: CipherId,
}

pub struct Favorite;

impl Favorite {
    pub fn set_favorite_query<'a>(
        favorite: bool,
        cipher_uuid: &CipherId,
        user_uuid: &UserId,
        conn: &'a DbConn,
    ) -> Query<'a> {
        if favorite {
            conn.query(
                "INSERT INTO favorites (user_uuid, cipher_uuid)
                 SELECT ?1, ?2
                 WHERE EXISTS (SELECT 1 FROM ciphers WHERE uuid = ?2 AND user_uuid = ?1)
                 ON CONFLICT DO NOTHING",
            )
            .bind(user_uuid)
            .bind(cipher_uuid)
        } else {
            conn.query("DELETE FROM favorites WHERE user_uuid = ? AND cipher_uuid = ?")
                .bind(user_uuid)
                .bind(cipher_uuid)
        }
    }

    /// Query returning favorite cipher UUIDs for a user (used during full sync).
    pub fn get_all_cipher_uuid_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("SELECT cipher_uuid FROM favorites WHERE user_uuid = ?").bind(user_uuid)
    }
}
