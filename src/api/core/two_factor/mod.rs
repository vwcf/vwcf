use axum::{
    Router,
    routing::{get, post},
};
use chrono::{TimeDelta, Utc};
use data_encoding::BASE32;
use serde::Deserialize;
use serde_json::Value;

use crate::{
    CONFIG,
    api::{Json, JsonResult, PasswordOrOtpData},
    auth::Headers,
    config::is_valid_duo_host,
    crypto,
    db::{
        DbConn, Query,
        models::{DeviceType, TwoFactor, TwoFactorIncomplete, TwoFactorType, User},
    },
    mail,
};

pub mod authenticator;
pub mod duo;
pub mod duo_oidc;
pub mod email;
pub mod protected_actions;
pub mod webauthn;
pub mod yubikey;

fn has_global_duo_credentials() -> bool {
    CONFIG._enable_duo() && CONFIG.duo_host().is_some() && CONFIG.duo_ikey().is_some() && CONFIG.duo_skey().is_some()
}

pub fn is_twofactor_provider_usable(provider_type: TwoFactorType, provider_data: Option<&str>) -> bool {
    #[derive(Deserialize)]
    struct DuoProviderData {
        host: String,
        ik: String,
        sk: String,
    }

    match provider_type {
        TwoFactorType::Authenticator | TwoFactorType::RecoveryCode => true,
        TwoFactorType::Email => CONFIG._enable_email_2fa(),
        TwoFactorType::Duo | TwoFactorType::OrganizationDuo => match provider_data {
            Some("") | None => has_global_duo_credentials(),
            Some(raw) => serde_json::from_str::<DuoProviderData>(raw)
                .is_ok_and(|duo| is_valid_duo_host(&duo.host) && !duo.ik.is_empty() && !duo.sk.is_empty()),
        },
        TwoFactorType::YubiKey => {
            CONFIG._enable_yubico() && CONFIG.yubico_client_id().is_some() && CONFIG.yubico_secret_key().is_some()
        }
        TwoFactorType::Webauthn => CONFIG.is_webauthn_2fa_supported(),
        TwoFactorType::Remember => !CONFIG.disable_2fa_remember(),
        TwoFactorType::U2f
        | TwoFactorType::U2fRegisterChallenge
        | TwoFactorType::U2fLoginChallenge
        | TwoFactorType::EmailVerificationChallenge
        | TwoFactorType::WebauthnRegisterChallenge
        | TwoFactorType::WebauthnLoginChallenge
        | TwoFactorType::ProtectedActions => false,
    }
}

pub fn routes() -> Router {
    Router::new()
        .route("/two-factor", get(get_twofactor))
        .route("/two-factor/get-recover", post(get_recover))
        .route("/two-factor/get-device-verification-settings", get(get_device_verification_settings))
        .merge(authenticator::routes())
        .merge(duo::routes())
        .merge(email::routes())
        .merge(protected_actions::routes())
        .merge(webauthn::routes())
        .merge(yubikey::routes())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerificationTokenData {
    user_verification_token: String,
}

#[worker::send]
async fn get_twofactor(headers: Headers, conn: DbConn) -> JsonResult {
    let twofactors = TwoFactor::find_by_user(&headers.user.uuid, &conn).await?;
    let twofactors_json: Vec<Value> = twofactors
        .iter()
        .filter_map(|tf| {
            let provider_type = TwoFactorType::from_i32(tf.atype)?;
            is_twofactor_provider_usable(provider_type, Some(&tf.data)).then(|| TwoFactor::to_json_provider(tf))
        })
        .collect();

    Ok(Json(json!({
        "data": twofactors_json,
        "object": "list",
        "continuationToken": null,
    })))
}

#[worker::send]
async fn get_recover(data: Json<PasswordOrOtpData>, headers: Headers, conn: DbConn) -> JsonResult {
    let data: PasswordOrOtpData = data.into_inner();
    let user = headers.user;

    data.validate(&user, true, &conn).await?;

    Ok(Json(json!({
        "code": user.totp_recover,
        "object": "twoFactorRecover"
    })))
}

/// Builds a query that persists a newly generated recovery code iff `users.totp_recover` is
/// currently `NULL` and the user has an active 2FA provider row, without overwriting any other
/// columns on `users`. Always batched atomically with the provider activation write so setup never
/// reports success without a persisted recovery code.
pub(super) fn generate_recover_code_query<'a>(user: &User, conn: &'a DbConn) -> Query<'a> {
    let totp_recover = crypto::encode_random_bytes::<20>(&BASE32);
    User::ensure_totp_recover_query(&user.uuid, &totp_recover, conn)
}

pub async fn send_incomplete_2fa_notifications(conn: &DbConn) {
    // Cap outbound emails per hourly cron run so a burst never hits the Workers
    // subrequest limit (50 external subrequests/invocation); any remaining rows
    // drain on the next cron tick.
    const MAX_NOTIFICATIONS_PER_RUN: i32 = 20;

    debug!("Sending notifications for incomplete 2FA logins");

    if CONFIG.incomplete_2fa_time_limit() == 0 || !CONFIG.mail_enabled() {
        return;
    }

    let now = Utc::now().naive_utc();
    let Some(time_limit) = TimeDelta::try_minutes(i64::from(CONFIG.incomplete_2fa_time_limit())) else {
        error!("Failed to calculate the time limit for sending incomplete 2fa attempts");
        return;
    };
    let Some(time_before) = now.checked_sub_signed(time_limit) else {
        error!("Failed to calculate the timestamp for sending incomplete 2fa attempts");
        return;
    };

    let incomplete_logins =
        match TwoFactorIncomplete::find_logins_before_with_email(&time_before, MAX_NOTIFICATIONS_PER_RUN, conn).await {
            Ok(rows) => rows,
            Err(e) => {
                error!("Error loading incomplete 2FA logins: {e:?}");
                return;
            }
        };

    if incomplete_logins.is_empty() {
        return;
    }

    // Atomically claim & delete exact (user_uuid, device_uuid, login_time) rows before sending
    // emails so: (1) orphaned rows without a user are cleaned up, (2) a concurrently inserted
    // newer attempt for the same device is preserved, (3) a permanently failing recipient cannot
    // head-of-line block newer rows on subsequent ticks, and (4) a D1 failure never causes
    // duplicate alerts.
    let claim_queries = incomplete_logins
        .iter()
        .map(|login| {
            TwoFactorIncomplete::claim_by_user_device_and_time_query(
                &login.user_uuid,
                &login.device_uuid,
                login.login_time,
                conn,
            )
        })
        .collect();
    let claim_results = match conn.batch_results(claim_queries).await {
        Ok(results) => results,
        Err(e) => {
            error!("Error claiming incomplete 2FA records: {e:#?}");
            return;
        }
    };

    for (login, result) in incomplete_logins.into_iter().zip(claim_results.iter()) {
        if !TwoFactorIncomplete::was_claimed(result).unwrap_or(false) {
            continue;
        }
        let Some(user_email) = login.user_email else {
            error!("User '{}', not found!", login.user_uuid);
            continue;
        };
        info!(
            "User {} did not complete a 2FA login within the configured time limit. IP: {}",
            user_email, login.ip_address
        );
        if let Err(e) = mail::send_incomplete_2fa_login(
            &user_email,
            &login.ip_address,
            &login.login_time,
            &login.device_name,
            &DeviceType::from_i32(login.device_type).to_string(),
        )
        .await
        {
            error!("Error sending incomplete 2FA email: {e:#?}");
        }
    }
}

// Note: Remembered-device invalidation (`Device::clear_twofactor_remember_if_factor_matches_query`)
// is batched atomically with every factor/key removal so a failed clear can never leave a removed
// factor committed alongside valid remember tokens. Organization TwoFactorAuthentication policy
// enforcement (upstream `check_2fa_state`) is not ported yet.

// This function currently is just a dummy and the actual part is not implemented yet.
// This also prevents 404 errors.
//
// See the following Bitwarden PR's regarding this feature.
// https://github.com/bitwarden/clients/pull/2843
// https://github.com/bitwarden/clients/pull/2839
// https://github.com/bitwarden/server/pull/2016
//
// The HTML part is hidden via the CSS patches done via the bw_web_build repo
#[worker::send]
async fn get_device_verification_settings(_headers: Headers, _conn: DbConn) -> Json<Value> {
    Json(json!({
        "isDeviceVerificationSectionEnabled": false,
        "unknownDeviceVerificationEnabled": false,
        "object": "deviceVerificationSettings"
    }))
}
