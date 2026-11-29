// Two-step login is not ported yet. Logins of users who enabled it are refused, see
// `twofactor_auth` in src/api/identity.rs.

use crate::db::DbConn;

use super::UserId;

#[derive(Deserialize)]
pub struct TwoFactor {
    pub atype: i32,
}

impl TwoFactor {
    pub async fn find_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        conn.query("SELECT * FROM twofactor WHERE user_uuid = ? AND atype < 1000") // Filter implementation types
            .bind(user_uuid)
            .all()
            .await
            .expect("Error loading twofactor")
    }
}
