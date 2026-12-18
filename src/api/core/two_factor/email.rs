use std::net::IpAddr;

use axum::{
    Router,
    routing::{post, put},
};
use chrono::{DateTime, TimeDelta, Utc};

use crate::{
    CONFIG,
    api::{
        ApiResult, EmptyResult, Json, JsonResult, PasswordOrOtpData, RateLimitedLoginIp,
        core::{
            log_user_event,
            two_factor::{VerificationTokenData, generate_recover_code_query},
        },
    },
    auth::{ClientHeaders, Headers, two_factor},
    crypto,
    db::{
        DbConn,
        models::{
            AuthRequest, AuthRequestId, Device, DeviceId, EventType, TwoFactor, TwoFactorIncomplete, TwoFactorType,
            User, UserId,
        },
    },
    error::{Error, MapResult},
    mail,
    util::is_valid_email,
};

pub fn routes() -> Router {
    Router::new()
        .route("/two-factor/get-email", post(get_email))
        .route("/two-factor/send-email-login", post(send_email_login))
        .route("/two-factor/send-email", post(send_email))
        .route("/two-factor/email", put(email).delete(disable_email))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendEmailLoginData {
    #[serde(alias = "DeviceIdentifier")]
    device_identifier: Option<DeviceId>,
    #[serde(alias = "Email")]
    email: Option<String>,
    #[serde(alias = "MasterPasswordHash")]
    master_password_hash: Option<String>,
    auth_request_id: Option<AuthRequestId>,
    auth_request_access_code: Option<String>,
}

/// User is trying to login and wants to use email 2FA.
/// Does not require Bearer token
#[worker::send]
async fn send_email_login(
    _ip: RateLimitedLoginIp,
    data: Json<SendEmailLoginData>,
    client_headers: ClientHeaders,
    conn: DbConn,
) -> EmptyResult {
    let data: SendEmailLoginData = data.into_inner();

    if !CONFIG._enable_email_2fa() {
        err!("Email 2FA is disabled")
    }

    // Get the user
    let email = match &data.email {
        Some(email) if !email.is_empty() => Some(email),
        _ => None,
    };
    let master_password_hash = match &data.master_password_hash {
        Some(password_hash) if !password_hash.is_empty() => Some(password_hash),
        _ => None,
    };
    let auth_request_id = match &data.auth_request_id {
        Some(auth_request_id) if !auth_request_id.is_empty() => Some(auth_request_id),
        _ => None,
    };

    let auth_request_access_code = match &data.auth_request_access_code {
        Some(code) if !code.is_empty() => Some(code.as_str()),
        _ => None,
    };

    let user = if let Some(email) = email {
        // Validate credential shape before looking up the user to avoid account enumeration.
        if master_password_hash.is_none() && auth_request_id.is_none() && data.device_identifier.is_none() {
            err!("No password hash has been submitted.")
        }
        if master_password_hash.is_none() && auth_request_id.is_some() && auth_request_access_code.is_none() {
            err!("Username or password is incorrect. Try again")
        }

        let Some(user) = User::find_by_mail(email, &conn).await else {
            if let Some(master_password_hash) = master_password_hash {
                let dummy_salt = crypto::get_random_bytes::<32>();
                drop(
                    crypto::hash_password(
                        master_password_hash.as_bytes(),
                        &dummy_salt,
                        CONFIG.password_iterations().cast_unsigned(),
                    )
                    .await,
                );
            }
            err!(
                "Username or password is incorrect. Try again",
                format!("IP: {}. Username: {}.", client_headers.ip.ip, email.escape_debug())
            )
        };

        if let Some(master_password_hash) = master_password_hash {
            // Check password
            if !user.check_valid_password(master_password_hash).await {
                err!(
                    "Username or password is incorrect. Try again",
                    format!("IP: {}. Username: {}.", client_headers.ip.ip, email.escape_debug())
                )
            }
        } else if let Some(auth_request_id) = auth_request_id {
            let Some(code) = auth_request_access_code else {
                err!("Username or password is incorrect. Try again")
            };
            let Some(auth_request) = AuthRequest::find_by_uuid_and_user(auth_request_id, &user.uuid, &conn).await?
            else {
                err!("Username or password is incorrect. Try again", "Invalid auth request or does not belong to user")
            };

            if !auth_request.approved.unwrap_or(false)
                || auth_request.authentication_date.is_some()
                || auth_request.is_login_expired()
                || auth_request.device_type != client_headers.device_type
                || auth_request.request_ip != client_headers.ip.ip.to_string()
                || data.device_identifier.as_ref().is_some_and(|d| *d != auth_request.request_device_identifier)
                || !auth_request.check_access_code(code)
            {
                err!(
                    "Username or password is incorrect. Try again",
                    "Auth request not approved, already used or expired, or invalid device, IP or code"
                )
            }
        } else if let Some(device_identifier) = &data.device_identifier {
            // iOS/Android logins may send the email and device id without password hash,
            // so accept a device that has a pending 2FA login for this user
            if TwoFactorIncomplete::find_by_user_and_device(&user.uuid, device_identifier, &conn).await.is_none() {
                err!(
                    "Username or password is incorrect. Try again",
                    format!("IP: {}. Username: {}.", client_headers.ip.ip, email.escape_debug())
                )
            }
            debug!(
                "Email 2FA fallback: pending login. Username: {}. Device: {}.",
                user.email,
                device_identifier.to_string().escape_debug()
            );
        } else {
            err!("No password hash has been submitted.")
        }

        user
    } else {
        let Some(device_identifier) = &data.device_identifier else {
            err!("No device identifier has been submitted.")
        };
        let Some(user) = User::find_by_device_for_email2fa(device_identifier, &conn).await else {
            err!(
                "Username or password is incorrect. Try again",
                format!("IP: {}. Device: {}.", client_headers.ip.ip, device_identifier.to_string().escape_debug())
            )
        };

        user
    };

    if !user.enabled {
        err!(
            "Username or password is incorrect. Try again",
            format!(
                "Disabled user email 2FA request. IP: {}. Username: {}.",
                client_headers.ip.ip,
                user.email.escape_debug()
            )
        )
    }

    crate::ratelimit::check_limit_login_2fa(&user.uuid).await?;

    send_token(&user.uuid, &conn).await
}

const MAX_CAS_RETRIES: usize = 8;
const EMAIL_RESEND_COOLDOWN_SECS: i64 = 30;

fn is_token_expired(sent_at: i64, max_time: i64) -> bool {
    let Some(dt) = DateTime::from_timestamp(sent_at, 0) else {
        return true;
    };
    let Some(delta) = TimeDelta::try_seconds(max_time) else {
        return true;
    };
    let Some(expires_at) = dt.naive_utc().checked_add_signed(delta) else {
        return true;
    };
    expires_at < Utc::now().naive_utc()
}

/// Generate the token, save the data for later verification and send email to user
pub async fn send_token(user_id: &UserId, conn: &DbConn) -> EmptyResult {
    let twofactor =
        TwoFactor::find_by_user_and_type(user_id, TwoFactorType::Email, conn).await?.map_res("Two factor not found")?;

    let expected_data = twofactor.data.clone();
    let mut twofactor_data = EmailTokenData::from_json(&expected_data)?;
    if twofactor_data.last_token.is_some()
        && Utc::now().timestamp() - twofactor_data.token_sent < EMAIL_RESEND_COOLDOWN_SECS
    {
        err!("Please wait before requesting another verification email");
    }

    let generated_token = crypto::generate_email_token(CONFIG.email_token_size());
    crate::ratelimit::check_limit_email_recipient(&twofactor_data.email).await?;
    twofactor_data.set_token(generated_token);
    let updated_data = twofactor_data.to_json();

    // Conditional UPDATE (never upsert): cannot resurrect a concurrently disabled Email 2FA row
    // and ensures at most one concurrent request wins and mails the active token.
    if !twofactor.compare_and_swap_data(&expected_data, &updated_data, conn).await? {
        err!("Email two-factor state changed concurrently, please try again");
    }

    mail::send_token(&twofactor_data.email, &twofactor_data.last_token.map_res("Token is empty")?).await?;

    Ok(())
}

/// When user clicks on Manage email 2FA show the user the related information
#[worker::send]
async fn get_email(data: Json<PasswordOrOtpData>, headers: Headers, conn: DbConn) -> JsonResult {
    let data: PasswordOrOtpData = data.into_inner();
    let user = headers.user;

    data.validate(&user, false, &conn).await?;

    let (enabled, mfa_email) =
        if let Some(x) = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::Email, &conn).await? {
            let twofactor_data = EmailTokenData::from_json(&x.data)?;
            (true, Some(twofactor_data.email))
        } else {
            (false, None)
        };

    let verification_token = two_factor::email_token(user.uuid, mfa_email.clone(), enabled).await;
    Ok(Json(json!({
        "email": json!({
            "enabled": enabled,
            "email": mfa_email,
        }),
        "userVerificationToken": verification_token,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendEmailData {
    /// Email where 2FA codes will be sent to, can be different than user email account.
    email: String,
    user_verification_token: String,
}

/// Send a verification email to the specified email address to check whether it exists/belongs to user.
#[worker::send]
async fn send_email(data: Json<SendEmailData>, headers: Headers, conn: DbConn) -> JsonResult {
    let data: SendEmailData = data.into_inner();
    let user = headers.user;

    two_factor::validate_email(&data.user_verification_token, &user.uuid, &data.email, false)?;

    if !CONFIG._enable_email_2fa() {
        err!("Email 2FA is disabled")
    }

    if TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::Email, &conn).await?.is_some() {
        err!("Email 2FA is already enabled")
    }

    crate::ratelimit::check_limit_login_2fa(&user.uuid).await?;

    let existing_challenge =
        TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::EmailVerificationChallenge, &conn).await?;
    if let Some(ref challenge) = existing_challenge
        && let Ok(existing_data) = EmailTokenData::from_json(&challenge.data)
        && existing_data.last_token.is_some()
        && Utc::now().timestamp() - existing_data.token_sent < EMAIL_RESEND_COOLDOWN_SECS
    {
        err!("Please wait before requesting another verification email");
    }

    let target_email = data.email.trim().to_owned();
    if !is_valid_email(&target_email) {
        err!("Invalid email address")
    }
    crate::ratelimit::check_limit_email_recipient(&target_email).await?;

    let generated_token = crypto::generate_email_token(CONFIG.email_token_size());
    let twofactor_data = EmailTokenData::new(target_email, Some(generated_token));
    let new_data_json = twofactor_data.to_json();
    let now = Utc::now().timestamp();

    // Atomically persist/CAS the challenge before sending mail so concurrent resends cannot both
    // pass cooldown and email conflicting codes.
    let claimed = if let Some(ref challenge) = existing_challenge {
        challenge.compare_and_swap_data_and_last_used(&challenge.data, &new_data_json, now, &conn).await?
    } else {
        let mut twofactor =
            TwoFactor::new(user.uuid.clone(), TwoFactorType::EmailVerificationChallenge, new_data_json.clone());
        twofactor.last_used = now;
        twofactor.insert_if_missing(&conn).await?
    };
    if !claimed {
        err!("Please wait before requesting another verification email");
    }

    mail::send_token(&twofactor_data.email, &twofactor_data.last_token.map_res("Token is empty")?).await?;

    Ok(Json(json!({})))
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct EmailData {
    email: String,
    token: String,
    user_verification_token: String,
}

/// Verify email belongs to user and can be used for 2FA email codes.
#[worker::send]
async fn email(data: Json<EmailData>, headers: Headers, conn: DbConn) -> JsonResult {
    let data: EmailData = data.into_inner();
    let user = headers.user;

    two_factor::validate_email(&data.user_verification_token, &user.uuid, &data.email, false)?;

    if !CONFIG._enable_email_2fa() {
        err!("Email 2FA is disabled")
    }

    let attempts_limit = u64::from(CONFIG.email_attempts_limit());
    let max_time = i64::from(CONFIG.email_expiration_time());

    for _ in 0..MAX_CAS_RETRIES {
        let challenge = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::EmailVerificationChallenge, &conn)
            .await?
            .map_res("Two factor not found")?;
        let expected_data = challenge.data.clone();
        let mut email_data = EmailTokenData::from_json(&expected_data)?;

        if !email_data.email.eq_ignore_ascii_case(data.email.trim()) {
            err!("Email does not match verification challenge")
        }

        if email_data.attempts >= attempts_limit {
            drop(challenge.delete_if_data_matches_query(&expected_data, &conn).execute().await);
            err!("Token has expired")
        }

        let Some(issued_token) = &email_data.last_token else {
            err!("No token available")
        };

        if is_token_expired(email_data.token_sent, max_time) {
            drop(challenge.delete_if_data_matches_query(&expected_data, &conn).execute().await);
            err!("Token has expired")
        }

        if !crypto::ct_eq(issued_token, &data.token) {
            email_data.add_attempt();
            let recorded = if email_data.attempts >= attempts_limit {
                challenge
                    .delete_if_data_matches_query(&expected_data, &conn)
                    .first::<serde_json::Value>()
                    .await
                    .map_res("Error updating email verification challenge")?
                    .is_some()
            } else {
                let updated = email_data.to_json();
                challenge.compare_and_swap_data(&expected_data, &updated, &conn).await?
            };
            if recorded {
                err!("Token is invalid")
            }
            continue;
        }

        email_data.reset_token();
        let active_tf = TwoFactor::new(user.uuid.clone(), TwoFactorType::Email, email_data.to_json());

        // Atomically insert the new active Email 2FA row only if the verification challenge still
        // matches and Email 2FA is not already enabled, then delete the challenge and ensure a
        // recovery code exists in one D1 transaction.
        let results = conn
            .batch_results(vec![
                active_tf.insert_new_if_challenge_matches_query(&challenge, &expected_data, &conn),
                challenge.delete_if_data_and_active_match_query(&expected_data, &active_tf, &conn),
                generate_recover_code_query(&user, &conn),
            ])
            .await
            .map_res("Error saving email twofactor")?;
        if !TwoFactor::row_affected(&results[0])? {
            if TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::Email, &conn).await?.is_some() {
                err!("Email 2FA is already enabled")
            }
            err!("Token is invalid")
        }

        log_user_event(EventType::UserUpdated2fa, &user.uuid, headers.device.atype, &headers.ip.ip, &conn).await;

        return Ok(Json(json!({})));
    }

    err!("Token is invalid")
}

#[worker::send]
async fn disable_email(data: Json<VerificationTokenData>, headers: Headers, conn: DbConn) -> EmptyResult {
    let user = headers.user;

    if let Some(twofactor) = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::Email, &conn).await? {
        let twofactor_data = EmailTokenData::from_json(&twofactor.data)?;
        two_factor::validate_email(&data.user_verification_token, &user.uuid, &twofactor_data.email, true)?;

        let results = conn
            .batch_results(vec![
                Device::clear_twofactor_remember_if_factor_matches_query(
                    &user.uuid,
                    &twofactor,
                    &twofactor.data,
                    &conn,
                ),
                twofactor.delete_if_data_matches_query(&twofactor.data, &conn),
            ])
            .await
            .map_res("Error deleting email twofactor")?;
        if !TwoFactor::row_affected(&results[1])? {
            err!("Email two-factor configuration changed concurrently, please try again");
        }
        log_user_event(EventType::UserDisabled2fa, &user.uuid, headers.device.atype, &headers.ip.ip, &conn).await;
    } else {
        two_factor::validate_email(&data.user_verification_token, &user.uuid, "", false)?;
    }

    Ok(())
}

/// Validate the email code when used as TwoFactor token mechanism.
/// Returns the updated `twofactor.data` JSON string after consuming the single-use token.
pub async fn validate_email_code_str(
    user_id: &UserId,
    token: &str,
    _data: &str,
    ip: &IpAddr,
    conn: &DbConn,
) -> ApiResult<String> {
    let attempts_limit = u64::from(CONFIG.email_attempts_limit());
    let max_time = i64::from(CONFIG.email_expiration_time());

    for _ in 0..MAX_CAS_RETRIES {
        let twofactor = TwoFactor::find_by_user_and_type(user_id, TwoFactorType::Email, conn)
            .await?
            .map_res("Two factor not found")?;
        let expected_data = twofactor.data.clone();
        let mut email_data = EmailTokenData::from_json(&expected_data)?;

        let Some(issued_token) = &email_data.last_token else {
            err!(
                format!("No token available! IP: {ip}"),
                ErrorEvent {
                    event: EventType::UserFailedLogIn2fa
                }
            )
        };

        if email_data.attempts >= attempts_limit || is_token_expired(email_data.token_sent, max_time) {
            email_data.reset_token();
            let updated = email_data.to_json();
            drop(twofactor.compare_and_swap_data(&expected_data, &updated, conn).await);
            err!(
                "Token has expired",
                ErrorEvent {
                    event: EventType::UserFailedLogIn2fa
                }
            )
        }

        if !crypto::ct_eq(issued_token, token) {
            email_data.add_attempt();
            if email_data.attempts >= attempts_limit {
                email_data.reset_token();
            }
            let updated = email_data.to_json();
            if twofactor.compare_and_swap_data(&expected_data, &updated, conn).await? {
                err!(
                    format!("Token is invalid! IP: {ip}"),
                    ErrorEvent {
                        event: EventType::UserFailedLogIn2fa
                    }
                )
            }
            continue;
        }

        email_data.reset_token();
        let updated = email_data.to_json();
        if !twofactor.compare_and_swap_data(&expected_data, &updated, conn).await? {
            err!(
                format!("Token is invalid! IP: {ip}"),
                ErrorEvent {
                    event: EventType::UserFailedLogIn2fa
                }
            )
        }

        return Ok(updated);
    }

    err!(
        format!("Token is invalid! IP: {ip}"),
        ErrorEvent {
            event: EventType::UserFailedLogIn2fa
        }
    )
}

/// Data stored in the TwoFactor table in the db
#[derive(Serialize, Deserialize)]
pub struct EmailTokenData {
    /// Email address where the token will be sent to. Can be different from account email.
    pub email: String,
    /// Some(token): last valid token issued that has not been entered.
    /// None: valid token was used and removed.
    pub last_token: Option<String>,
    /// UNIX timestamp of token issue.
    pub token_sent: i64,
    /// Amount of token entry attempts for last_token.
    pub attempts: u64,
}

impl EmailTokenData {
    pub fn new(email: String, token: Option<String>) -> Self {
        Self {
            email,
            last_token: token,
            token_sent: Utc::now().timestamp(),
            attempts: 0,
        }
    }

    pub fn set_token(&mut self, token: String) {
        self.last_token = Some(token);
        self.token_sent = Utc::now().timestamp();
        self.attempts = 0;
    }

    pub fn reset_token(&mut self) {
        self.last_token = None;
        self.attempts = 0;
    }

    pub fn add_attempt(&mut self) {
        self.attempts = self.attempts.saturating_add(1);
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(&self).unwrap()
    }

    pub fn from_json(string: &str) -> Result<Self, Error> {
        let res: Result<Self, serde_json::Error> = serde_json::from_str(string);
        if let Ok(x) = res {
            Ok(x)
        } else {
            err!("Could not decode EmailTokenData from string")
        }
    }
}

/// Takes an email address and obscures it by replacing it with asterisks except two characters.
pub fn obscure_email(email: &str) -> String {
    let Some((name, domain)) = email.rsplit_once('@') else {
        return "***".to_owned();
    };

    let name_size = name.chars().count();
    let new_name = if name_size <= 3 {
        "*".repeat(name_size)
    } else {
        let prefix: String = name.chars().take(2).collect();
        let stars = "*".repeat(name_size - 2);
        format!("{prefix}{stars}")
    };

    format!("{new_name}@{domain}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_obscure_email_long() {
        assert_eq!(obscure_email("bytes@example.ext"), "by***@example.ext");
    }

    #[test]
    fn test_obscure_email_short() {
        assert_eq!(obscure_email("byt@example.ext"), "***@example.ext");
    }

    #[test]
    fn test_obscure_email_unicode_safe() {
        assert_eq!(obscure_email("éàüö@example.ext"), "éà**@example.ext");
    }
}
