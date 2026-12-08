// Two-step login is not ported yet. Logins of users who enabled it are refused, see
// `twofactor_auth` in src/api/identity.rs.

use crate::{
    api::ApiResult,
    db::{DbConn, Query},
    error::MapResult,
};

use super::UserId;

#[derive(Deserialize)]
pub struct TwoFactor {
    pub atype: i32,
}

impl TwoFactor {
    pub fn find_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("SELECT atype FROM twofactor WHERE user_uuid = ? AND atype < 1000") // Filter implementation types
            .bind(user_uuid)
    }

    pub async fn find_by_user(user_uuid: &UserId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        Self::find_by_user_query(user_uuid, conn).all().await.map_res("Error loading twofactor")
    }
}
