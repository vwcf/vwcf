use axum::{Router, routing::post};
use chrono::{NaiveDateTime, TimeDelta, Utc, naive::serde::ts_seconds};

use crate::{
    CONFIG,
    api::{EmptyResult, Json},
    auth::Headers,
    crypto,
    db::{
        DbConn,
        models::{TwoFactor, TwoFactorType, UserId},
    },
    error::{Error, MapResult},
    mail,
};

pub fn routes() -> Router {
    Router::new().route("/accounts/request-otp", post(request_otp)).route("/accounts/verify-otp", post(verify_otp))
}

/// Data stored in the TwoFactor table in the db
#[derive(Debug, Serialize, Deserialize)]
pub struct ProtectedActionData {
    /// Token issued to validate the protected action
    pub token: String,
    /// UNIX timestamp of token issue.
    #[serde(with = "ts_seconds")]
    pub token_sent: NaiveDateTime,
    // The total amount of attempts
    pub attempts: u64,
}

impl ProtectedActionData {
    pub fn new(token: String) -> Self {
        Self {
            token,
            token_sent: Utc::now().naive_utc(),
            attempts: 0,
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(&self).unwrap()
    }

    pub fn from_json(string: &str) -> Result<Self, Error> {
        let res: Result<Self, serde_json::Error> = serde_json::from_str(string);
        if let Ok(x) = res {
            Ok(x)
        } else {
            err!("Could not decode ProtectedActionData from string")
        }
    }

    pub fn add_attempt(&mut self) {
        self.attempts = self.attempts.saturating_add(1);
    }

    pub fn time_since_sent(&self) -> TimeDelta {
        Utc::now().naive_utc() - self.token_sent
    }
}

#[worker::send]
async fn request_otp(headers: Headers, conn: DbConn) -> EmptyResult {
    if !CONFIG.mail_enabled() {
        err!(
            "Email is disabled for this server. Either enable email or login using your master password instead of login via device."
        );
    }

    let user = headers.user;

    // Only one Protected Action per user is allowed to take place, enforce 30s cooldown before replacing
    if let Some(pa) = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::ProtectedActions, &conn).await? {
        let pa_data = ProtectedActionData::from_json(&pa.data)?;
        let elapsed = pa_data.time_since_sent().num_seconds();
        let delay = 30;
        if elapsed < delay {
            err!(format!("Please wait {} seconds before requesting another code.", (delay - elapsed)));
        }
    }

    let generated_token = crypto::generate_email_token(CONFIG.email_token_size());
    let pa_data = ProtectedActionData::new(generated_token);

    let mut twofactor = TwoFactor::new(user.uuid, TwoFactorType::ProtectedActions, pa_data.to_json());
    twofactor.last_used = Utc::now().timestamp();
    twofactor.save(&conn).await?;

    mail::send_protected_action_token(&user.email, &pa_data.token).await?;

    Ok(())
}

#[derive(Deserialize, Serialize, Debug)]
#[serde(rename_all = "camelCase")]
struct ProtectedActionVerify {
    #[serde(rename = "OTP", alias = "otp")]
    otp: String,
}

#[worker::send]
async fn verify_otp(data: Json<ProtectedActionVerify>, headers: Headers, conn: DbConn) -> EmptyResult {
    if !CONFIG.mail_enabled() {
        err!(
            "Email is disabled for this server. Either enable email or login using your master password instead of login via device."
        );
    }

    let user = headers.user;
    let data: ProtectedActionVerify = data.into_inner();

    // Delete the token after one validation attempt
    // This endpoint only gets called for the vault export, and doesn't need a second attempt
    validate_protected_action_otp(&data.otp, &user.uuid, true, &conn).await
}

pub async fn validate_protected_action_otp(
    otp: &str,
    user_id: &UserId,
    delete_if_valid: bool,
    conn: &DbConn,
) -> EmptyResult {
    let pa = TwoFactor::find_by_user_and_type(user_id, TwoFactorType::ProtectedActions, conn)
        .await?
        .map_res("Protected action token not found, try sending the code again or restart the process")?;
    let expected_data = pa.data.clone();
    let mut pa_data = ProtectedActionData::from_json(&expected_data)?;

    // Fail after x attempts if the token has been used too many times.
    // Don't delete it, as we use it to keep track of attempts.
    if pa_data.attempts >= u64::from(CONFIG.email_attempts_limit()) {
        err!("Token has expired")
    }

    // Check if the token has expired (Using the email 2fa expiration time)
    let max_time = i64::from(CONFIG.email_expiration_time());
    if pa_data.time_since_sent().num_seconds() > max_time {
        drop(pa.delete_if_data_matches_query(&expected_data, conn).execute().await);
        err!("Token has expired")
    }

    if !crypto::ct_eq(&pa_data.token, otp) {
        pa_data.add_attempt();
        let updated = pa_data.to_json();
        let _ = pa.compare_and_swap_data(&expected_data, &updated, conn).await?;
        err!("Token is invalid")
    }

    if delete_if_valid {
        let deleted = pa
            .delete_if_data_matches_query(&expected_data, conn)
            .first::<serde_json::Value>()
            .await
            .map_res("Error deleting protected action token")?
            .is_some();
        if !deleted {
            err!("Token is invalid")
        }
    }

    Ok(())
}
