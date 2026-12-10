use axum::{Router, routing::post};
use data_encoding::BASE32;
use totp_lite::{Sha1, totp_custom};

use crate::{
    CONFIG,
    api::{
        EmptyResult, Json, JsonResult, PasswordOrOtpData, core::log_user_event, core::two_factor::generate_recover_code,
    },
    auth::{ClientIp, Headers, two_factor},
    crypto,
    db::{
        DbConn,
        models::{EventType, TwoFactor, TwoFactorType, UserId},
    },
    util::NumberOrString,
};

pub fn routes() -> Router {
    Router::new().route("/two-factor/get-authenticator", post(generate_authenticator)).route(
        "/two-factor/authenticator",
        post(activate_authenticator).put(activate_authenticator_put).delete(disable_authenticator),
    )
}

#[worker::send]
async fn generate_authenticator(data: Json<PasswordOrOtpData>, headers: Headers, conn: DbConn) -> JsonResult {
    let user = headers.user;

    data.validate(&user, false, &conn).await?;

    let twofactor = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::Authenticator, &conn).await?;

    let (enabled, key) = match twofactor {
        Some(tf) => (true, tf.data),
        None => (false, crypto::encode_random_bytes::<20>(&BASE32)),
    };

    let verification_token = two_factor::authenticator_token(user.uuid, key.clone(), enabled).await;
    Ok(Json(json!({
        "authenticator": json!({
            "enabled": enabled,
            "key": key,
        }),
        "userVerificationToken": verification_token,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnableAuthenticatorData {
    key: String,
    token: NumberOrString,
    user_verification_token: String,
}

#[worker::send]
async fn activate_authenticator(data: Json<EnableAuthenticatorData>, headers: Headers, conn: DbConn) -> JsonResult {
    let data: EnableAuthenticatorData = data.into_inner();
    let key = data.key;
    let token = data.token.into_string();

    let mut user = headers.user;

    two_factor::validate_authenticator(&data.user_verification_token, &user.uuid, &key, false)?;

    // Validate key as base32 and 20 bytes length
    let Ok(decoded_key) = BASE32.decode(key.as_bytes()) else {
        err!("Invalid totp secret")
    };

    if decoded_key.len() != 20 {
        err!("Invalid key length")
    }

    // Validate the token provided with the key, and save new twofactor
    validate_totp_code(&user.uuid, &token, &key.to_uppercase(), &headers.ip, &conn).await?;

    generate_recover_code(&mut user, &conn).await;

    log_user_event(EventType::UserUpdated2fa, &user.uuid, headers.device.atype, &headers.ip.ip, &conn).await;

    Ok(Json(json!({
        "authenticator": json!({
            "enabled": true,
            "key": key,
        }),
    })))
}

#[worker::send]
async fn activate_authenticator_put(data: Json<EnableAuthenticatorData>, headers: Headers, conn: DbConn) -> JsonResult {
    activate_authenticator(data, headers, conn).await
}

pub async fn validate_totp_code_str(
    user_id: &UserId,
    totp_code: &str,
    secret: &str,
    ip: &ClientIp,
    conn: &DbConn,
) -> EmptyResult {
    if totp_code.is_empty() || !totp_code.bytes().all(|b| b.is_ascii_digit()) {
        err!("TOTP code is not a number");
    }

    validate_totp_code(user_id, totp_code, secret, ip, conn).await
}

#[derive(Debug, PartialEq, Eq)]
enum TotpMatch {
    Valid {
        time_step: i64,
        step: i64,
    },
    AlreadyUsed,
    Invalid,
}

fn match_totp_step(
    decoded_secret: &[u8],
    totp_code: &str,
    current_timestamp: i64,
    last_used: i64,
    allow_time_drift: bool,
) -> TotpMatch {
    let steps = i64::from(allow_time_drift);

    for step in -steps..=steps {
        let Some(shifted_timestamp) = current_timestamp.checked_add(step * 30) else {
            continue;
        };
        if shifted_timestamp < 0 {
            continue;
        }
        let time_step = current_timestamp / 30 + step;
        let time: u64 = shifted_timestamp.cast_unsigned();
        let generated = totp_custom::<Sha1>(30, 6, decoded_secret, time);

        if crypto::ct_eq(generated.as_bytes(), totp_code.as_bytes()) {
            if time_step > last_used {
                return TotpMatch::Valid {
                    time_step,
                    step,
                };
            }
            return TotpMatch::AlreadyUsed;
        }
    }

    TotpMatch::Invalid
}

pub async fn validate_totp_code(
    user_id: &UserId,
    totp_code: &str,
    secret: &str,
    ip: &ClientIp,
    conn: &DbConn,
) -> EmptyResult {
    let Ok(decoded_secret) = BASE32.decode(secret.as_bytes()) else {
        err!("Invalid TOTP secret")
    };

    let existing = TwoFactor::find_by_user_and_type(user_id, TwoFactorType::Authenticator, conn).await?;
    let last_used = existing.as_ref().map_or(0, |tf| tf.last_used);

    // Get the current system time in UNIX Epoch (UTC)
    let current_time = chrono::Utc::now();
    let current_timestamp = current_time.timestamp();
    let allow_time_drift = !CONFIG.authenticator_disable_time_drift();

    match match_totp_step(&decoded_secret, totp_code, current_timestamp, last_used, allow_time_drift) {
        TotpMatch::Valid {
            time_step,
            step,
        } => {
            if step != 0 {
                warn!("TOTP Time drift detected. The step offset is {step}");
            }

            if let Some(twofactor) = existing {
                if !twofactor.update_last_used(time_step, conn).await? {
                    warn!("Concurrent TOTP replay detected for user {user_id}");
                    err!(
                        format!("Invalid TOTP code! Server time: {} IP: {}", current_time.format("%F %T UTC"), ip.ip),
                        ErrorEvent {
                            event: EventType::UserFailedLogIn2fa
                        }
                    );
                }
            } else {
                let mut twofactor = TwoFactor::new(user_id.clone(), TwoFactorType::Authenticator, secret.to_owned());
                twofactor.last_used = time_step;
                if !twofactor.insert_new(conn).await? {
                    err!("Authenticator 2FA is already enabled");
                }
            }
            Ok(())
        }
        TotpMatch::AlreadyUsed => {
            let steps = i64::from(allow_time_drift);
            warn!("This TOTP or a TOTP code within {steps} steps back or forward has already been used!");
            err!(
                format!("Invalid TOTP code! Server time: {} IP: {}", current_time.format("%F %T UTC"), ip.ip),
                ErrorEvent {
                    event: EventType::UserFailedLogIn2fa
                }
            );
        }
        TotpMatch::Invalid => {
            err!(
                format!("Invalid TOTP code! Server time: {} IP: {}", current_time.format("%F %T UTC"), ip.ip),
                ErrorEvent {
                    event: EventType::UserFailedLogIn2fa
                }
            );
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DisableAuthenticatorData {
    key: String,
    user_verification_token: String,
}

#[worker::send]
async fn disable_authenticator(data: Json<DisableAuthenticatorData>, headers: Headers, conn: DbConn) -> EmptyResult {
    let user = headers.user;

    two_factor::validate_authenticator(&data.user_verification_token, &user.uuid, &data.key, true)?;

    if let Some(twofactor) = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::Authenticator, &conn).await? {
        if crypto::ct_eq(&twofactor.data, &data.key) {
            twofactor.delete(&conn).await?;
            log_user_event(EventType::UserDisabled2fa, &user.uuid, headers.device.atype, &headers.ip.ip, &conn).await;
            super::check_2fa_state(&user, headers.device.atype, &headers.ip.ip, &conn).await?;
        } else {
            err!(format!("TOTP key for user {} does not match recorded value, cannot deactivate", &user.email));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B SHA1 test secret: "12345678901234567890"
    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn totp_matches_rfc6238_and_enforces_replay_and_drift() {
        // At t = 59s, RFC 6238 SHA1 8-digit is 94287082, so 6-digit is 287082 (time_step = 1).
        assert_eq!(
            match_totp_step(RFC_SECRET, "287082", 59, 0, true),
            TotpMatch::Valid {
                time_step: 1,
                step: 0,
            }
        );

        // Same step rejected once last_used == 1.
        assert_eq!(match_totp_step(RFC_SECRET, "287082", 59, 1, true), TotpMatch::AlreadyUsed);

        // Previous step accepted with drift enabled (t = 89s, step -1 -> t = 59s, time_step = 1).
        assert_eq!(
            match_totp_step(RFC_SECRET, "287082", 89, 0, true),
            TotpMatch::Valid {
                time_step: 1,
                step: -1,
            }
        );

        // Previous step rejected when drift is disabled.
        assert_eq!(match_totp_step(RFC_SECRET, "287082", 89, 0, false), TotpMatch::Invalid);

        // Wrong code is rejected.
        assert_eq!(match_totp_step(RFC_SECRET, "000000", 59, 0, true), TotpMatch::Invalid);
    }
}
