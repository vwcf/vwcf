use chrono::Utc;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{DbConn, Query, models::UserId},
    error::MapResult,
};

#[derive(Deserialize)]
pub struct TwoFactorDuoContext {
    pub state: String,
    pub user_email: String,
    pub nonce: String,
    pub exp: i64,
}

impl TwoFactorDuoContext {
    /// Persists a Duo OIDC state/nonce row. An existing state is never overwritten.
    pub async fn save(state: &str, user_email: &str, nonce: &str, ttl: i64, conn: &DbConn) -> EmptyResult {
        let exp = Utc::now().timestamp() + ttl;
        conn.query("INSERT OR IGNORE INTO twofactor_duo_ctx (state, user_email, nonce, exp) VALUES (?1, ?2, ?3, ?4)")
            .bind(state)
            .bind(user_email.to_lowercase())
            .bind(nonce)
            .bind(exp)
            .execute()
            .await
            .map_res("Error saving context to twofactor_duo_ctx")
    }

    /// Loads a Duo authentication context by `state` without consuming it.
    pub async fn find_by_state(state: &str, conn: &DbConn) -> ApiResult<Option<Self>> {
        conn.query("SELECT * FROM twofactor_duo_ctx WHERE state = ?")
            .bind(state)
            .first()
            .await
            .map_res("Error loading context from twofactor_duo_ctx")
    }

    /// Atomically retrieves and deletes a single-use, unexpired Duo authentication context bound to
    /// `(state, user_email)`.
    pub async fn take_by_state_for_user(
        state: &str,
        user_email: &str,
        now: i64,
        conn: &DbConn,
    ) -> ApiResult<Option<Self>> {
        conn.query(
            "DELETE FROM twofactor_duo_ctx WHERE state = ?1 AND LOWER(user_email) = LOWER(?2) AND exp > ?3 RETURNING *",
        )
        .bind(state)
        .bind(user_email)
        .bind(now)
        .first()
        .await
        .map_res("Error consuming context from twofactor_duo_ctx")
    }

    pub fn delete_all_by_user_email_query<'a>(user_email: &str, conn: &'a DbConn) -> Query<'a> {
        conn.query("DELETE FROM twofactor_duo_ctx WHERE LOWER(user_email) = LOWER(?1)").bind(user_email)
    }

    pub fn delete_all_by_user_email_if_recover_matches_query<'a>(
        user_email: &str,
        user_uuid: &UserId,
        expected_recover: &str,
        conn: &'a DbConn,
    ) -> Query<'a> {
        conn.query(
            "DELETE FROM twofactor_duo_ctx
             WHERE LOWER(user_email) = LOWER(?1)
               AND EXISTS (SELECT 1 FROM users WHERE uuid = ?2 AND totp_recover = ?3)",
        )
        .bind(user_email)
        .bind(user_uuid)
        .bind(expected_recover)
    }

    pub async fn purge_expired_duo_contexts(conn: &DbConn) {
        let now = Utc::now().timestamp();
        if let Err(e) = conn.query("DELETE FROM twofactor_duo_ctx WHERE exp <= ?").bind(now).execute().await {
            error!("Error purging expired Duo authentication contexts: {e:?}");
        }
    }
}
