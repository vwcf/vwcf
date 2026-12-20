use axum::{
    Router,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use chrono::{TimeDelta, Utc};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{
        AnonymousNotify, ApiResult, EmptyResult, Form, Json, JsonResult, RateLimitedClientIp, RateLimitedEmailIp,
        WorkerCtx,
        core::{
            accounts::{PreloginData, RegisterData, kdf_upgrade, prelogin, register},
            log_user_event,
            two_factor::{authenticator, duo_oidc, email, is_twofactor_provider_usable, webauthn, yubikey},
        },
        identity_master_password_policy, register_push_device,
    },
    auth,
    auth::{AuthMethod, ClientHeaders, ClientIp},
    crypto,
    db::{
        DbConn,
        models::{
            AuthRequest, AuthRequestGuard, AuthRequestId, Device, DeviceId, DeviceTouchResult, EventType, Invitation,
            RememberTokenGuard, TwoFactor, TwoFactorIncomplete, TwoFactorSnapshot, TwoFactorType, User, UserId,
        },
    },
    error::MapResult,
    mail, util,
};

// SSO is not ported yet.
pub fn routes() -> Router {
    Router::new()
        .route("/connect/token", post(login))
        .route("/accounts/prelogin", post(post_prelogin))
        .route("/accounts/prelogin/password", post(prelogin_password))
        .route("/accounts/register/send-verification-email", post(register_verification_email))
        .route("/accounts/register/verification-email-clicked", post(register_verification_email_clicked))
        .route("/accounts/register/finish", post(register_finish))
}

#[worker::send]
async fn login(
    _ip: RateLimitedClientIp,
    data: Form<ConnectData>,
    client_header: ClientHeaders,
    conn: DbConn,
) -> JsonResult {
    let data: ConnectData = data.into_inner();

    let mut user_id: Option<UserId> = None;

    let login_result = match data.grant_type.as_ref() {
        "refresh_token" => {
            crate::ratelimit::check_limit_login(&client_header.ip.ip).await?;
            check_is_some(data.refresh_token.as_ref(), "refresh_token cannot be blank")?;
            refresh_login(data, &conn, &client_header.ip).await
        }
        "password" if CONFIG.sso_enabled() && CONFIG.sso_only() => err!("SSO sign-in is required"),
        "password" => {
            check_is_some(data.client_id.as_ref(), "client_id cannot be blank")?;
            check_is_some(data.password.as_ref(), "password cannot be blank")?;
            check_is_some(data.scope.as_ref(), "scope cannot be blank")?;
            check_is_some(data.username.as_ref(), "username cannot be blank")?;

            check_is_some(data.device_identifier.as_ref(), "device_identifier cannot be blank")?;
            check_is_some(data.device_name.as_ref(), "device_name cannot be blank")?;
            check_is_some(data.device_type.as_ref(), "device_type cannot be blank")?;

            password_login(data, &mut user_id, &conn, &client_header.ip).await
        }
        "client_credentials" => {
            check_is_some(data.client_id.as_ref(), "client_id cannot be blank")?;
            check_is_some(data.client_secret.as_ref(), "client_secret cannot be blank")?;
            check_is_some(data.scope.as_ref(), "scope cannot be blank")?;

            api_key_login(data, &mut user_id, &conn, &client_header.ip).await
        }
        "authorization_code" => err!("SSO sign-in is not available"),
        "send_access" => {
            check_is_some(data.client_id.as_ref(), "client_id cannot be blank")?;
            check_is_some(data.send_id.as_ref(), "send_id cannot be blank")?;

            let tokens = auth::SendTokens::generate_tokens(
                data.send_id.as_ref().unwrap(),
                data.password_hash_b64,
                &client_header.ip,
                &conn,
            )
            .await?;
            Ok(Json(tokens.to_json().await))
        }
        t => err!("Invalid type", t.escape_debug().to_string()),
    };

    if let Some(user_id) = user_id {
        match &login_result {
            Ok(_) => {
                log_user_event(
                    EventType::UserLoggedIn,
                    &user_id,
                    client_header.device_type,
                    &client_header.ip.ip,
                    &conn,
                )
                .await;
            }
            Err(e) => {
                if let Some(ev) = e.get_event() {
                    log_user_event(ev.event, &user_id, client_header.device_type, &client_header.ip.ip, &conn).await;
                }
            }
        }
    }

    login_result
}

async fn refresh_login(data: ConnectData, conn: &DbConn, ip: &ClientIp) -> JsonResult {
    // When a refresh token is invalid or missing we need to respond with an HTTP BadRequest (400)
    // It also needs to return a json which holds at least a key `error` with the value `invalid_grant`
    // See the link below for details
    // https://github.com/bitwarden/clients/blob/2ee158e720a5e7dbe3641caf80b569e97a1dd91b/libs/common/src/services/api.service.ts#L1786-L1797

    let Some(refresh_token) = data.refresh_token else {
        err_json!(json!({"error": "invalid_grant"}), "Missing refresh_token")
    };

    match auth::refresh_tokens(ip, &refresh_token, data.client_id, conn).await {
        Err(err) => {
            err_json!(
                json!({"error": "invalid_grant"}),
                format!("Unable to refresh login credentials: {}", err.message())
            )
        }
        Ok((_device, auth_tokens)) => {
            let result = json!({
                "refresh_token": auth_tokens.refresh_token().await,
                "access_token": auth_tokens.access_token().await,
                "expires_in": auth_tokens.expires_in(),
                "token_type": "Bearer",
                "scope": auth_tokens.scope(),
            });

            Ok(Json(result))
        }
    }
}

async fn password_login(data: ConnectData, user_id: &mut Option<UserId>, conn: &DbConn, ip: &ClientIp) -> JsonResult {
    // Validate scope
    AuthMethod::Password.check_scope(data.scope.as_ref())?;

    // Ratelimit the login
    crate::ratelimit::check_limit_login(&ip.ip).await?;

    // Get the user
    let username = data.username.as_ref().unwrap().trim();
    let log_username = username.escape_debug();
    let Some(mut user) = User::find_by_mail(username, conn).await else {
        // Run a dummy PBKDF2 derivation (with a fresh random salt) on every unknown-email path
        // to reduce timing differences between known and unknown emails.
        let dummy_salt = crypto::get_random_bytes::<32>();
        drop(
            crypto::hash_password(
                data.password.as_ref().unwrap().as_bytes(),
                &dummy_salt,
                CONFIG.password_iterations().cast_unsigned(),
            )
            .await,
        );
        if data.auth_request.is_some() {
            err!("Username or access code is incorrect. Try again", format!("IP: {}. Username: {log_username}.", ip.ip))
        }
        err!("Username or password is incorrect. Try again", format!("IP: {}. Username: {log_username}.", ip.ip))
    };

    // Set the user_id here to be passed back used for event logging.
    *user_id = Some(user.uuid.clone());

    let password = data.password.as_ref().unwrap();

    // If we get an auth request, we don't check the user's password, but the access code of the auth request.
    // Return the same error message across all failure modes so callers cannot enumerate emails or request ownership.
    if let Some(ref auth_request_id) = data.auth_request {
        let Some(auth_request) = AuthRequest::find_by_uuid_and_user(auth_request_id, &user.uuid, conn).await? else {
            err!(
                "Username or access code is incorrect. Try again",
                format!("IP: {}. Username: {log_username}. Auth request not found.", ip.ip),
                ErrorEvent {
                    event: EventType::UserFailedLogIn,
                }
            )
        };

        if auth_request.user_uuid != user.uuid
            || !auth_request.approved.unwrap_or(false)
            || auth_request.authentication_date.is_some()
            || auth_request.is_login_expired()
            || data.device_identifier.as_ref() != Some(&auth_request.request_device_identifier)
            || ip.ip.to_string() != auth_request.request_ip
            || !auth_request.check_access_code(password)
        {
            err!(
                "Username or access code is incorrect. Try again",
                format!("IP: {}. Username: {log_username}.", ip.ip),
                ErrorEvent {
                    event: EventType::UserFailedLogIn,
                }
            )
        }
    } else if !user.check_valid_password(password).await {
        err!(
            "Username or password is incorrect. Try again",
            format!("IP: {}. Username: {log_username}.", ip.ip),
            ErrorEvent {
                event: EventType::UserFailedLogIn,
            }
        )
    }

    // Check if the user is disabled
    if !user.enabled {
        err!(
            "This user has been disabled",
            format!("IP: {}. Username: {log_username}.", ip.ip),
            ErrorEvent {
                event: EventType::UserFailedLogIn
            }
        )
    }

    // Change the KDF Iterations (only when not logging in with an auth request)
    if data.auth_request.is_none() {
        kdf_upgrade(&mut user, password, conn).await?;
    }

    let now = Utc::now().naive_utc();
    if user.verified_at.is_none() && CONFIG.mail_enabled() && CONFIG.signups_verify() {
        let resend_cutoff = now - TimeDelta::seconds(i64::from(CONFIG.signups_verify_resend_time()));
        let resend_limit = i32::from(CONFIG.signups_verify_resend_limit());
        match User::record_login_verify_email_sent(&user.uuid, now, resend_cutoff, resend_limit, conn).await {
            Ok(true) => {
                if let Err(e) = mail::send_verify_email(&user.email, &user.uuid).await {
                    error!("Error auto-sending email verification email: {e:#?}");
                }
            }
            Ok(false) => {}
            Err(e) => error!("Error updating user verification resend state: {e:#?}"),
        }

        err!(
            "Please verify your email before trying again.",
            format!("IP: {}. Username: {log_username}.", ip.ip),
            ErrorEvent {
                event: EventType::UserFailedLogIn
            }
        )
    }

    // Auth-request logins must match an existing device and never re-insert a device deleted by
    // a concurrent security-stamp reset (`post_sstamp`). Brand-new password-login devices stay in
    // memory until 2FA and required new-device email notifications succeed.
    let (mut device, device_persisted) = if data.auth_request.is_some() {
        let device_id = data.device_identifier.as_ref().expect("No device id provided");
        let Some(device) = Device::find_by_uuid_and_user_query(device_id, &user.uuid, conn)
            .first()
            .await
            .map_res("Error loading device")?
        else {
            err!(
                "Username or access code is incorrect. Try again",
                format!("IP: {}. Username: {log_username}. Device missing during auth request login.", ip.ip),
                ErrorEvent {
                    event: EventType::UserFailedLogIn,
                }
            )
        };
        (device, true)
    } else {
        get_device(&data, conn, &user).await?
    };

    let twofactor_remember = twofactor_auth(&mut user, &data, &mut device, ip, conn).await?;

    let auth_tokens = auth::AuthTokens::new(&device, &user, AuthMethod::Password, data.client_id);

    authenticated_response(
        &user,
        &mut device,
        device_persisted,
        auth_tokens,
        twofactor_remember,
        data.auth_request.as_ref(),
        conn,
        ip,
    )
    .await
}

#[expect(clippy::too_many_arguments, reason = "Carries login state from password_login")]
async fn authenticated_response(
    user: &User,
    device: &mut Device,
    device_persisted: bool,
    auth_tokens: auth::AuthTokens,
    twofactor_remember: Option<RememberTokenGuard>,
    auth_request_id: Option<&AuthRequestId>,
    conn: &DbConn,
    ip: &ClientIp,
) -> JsonResult {
    // Sign tokens before consuming any single-use auth request so everything after the D1 commit is infallible.
    let access_token = auth_tokens.access_token().await;
    let refresh_token = auth_tokens.refresh_token().await;
    let was_new = device.is_new();

    if was_new {
        send_new_device_email_if_needed(user, device, ip).await?;
    }

    let twofactor_token = if let Some(auth_request_id) = auth_request_id {
        // Like upstream, an auth request can be used for one login only (marked after 2FA).
        // Guard the device touch/remember update on the same unconsumed auth-request predicate
        // before marking it consumed in one D1 transaction, so an invalid/replayed auth request
        // never mutates the device and a DB failure never consumes the approval alone.
        let now = Utc::now().naive_utc();
        let auth_guard = AuthRequestGuard {
            auth_request_id,
            min_response_date: AuthRequest::login_cutoff(now),
        };
        let results = conn
            .batch_results(vec![
                device.touch_with_remember_query(
                    &user.security_stamp,
                    twofactor_remember.as_ref(),
                    Some(auth_guard),
                    conn,
                ),
                AuthRequest::set_authentication_date_query(auth_request_id, &user.uuid, &device.uuid, now, conn),
            ])
            .await
            .map_res("Error completing auth request login")?;
        if !AuthRequest::was_consumed(&results[1])? {
            err!(
                "Username or access code is incorrect. Try again",
                format!("IP: {}. Username: {}.", ip.ip, user.email.escape_debug()),
                ErrorEvent {
                    event: EventType::UserFailedLogIn,
                }
            )
        }
        let DeviceTouchResult::Updated {
            remember: persisted,
        } = Device::persisted_remember_row(&results[0])?
        else {
            err!(
                "Username or access code is incorrect. Try again",
                format!(
                    "IP: {}. Username: {}. Device removed during auth request login.",
                    ip.ip,
                    user.email.escape_debug()
                ),
                ErrorEvent {
                    event: EventType::UserFailedLogIn,
                }
            )
        };
        device.twofactor_remember.clone_from(&persisted);
        AnonymousNotify::close_auth_request(auth_request_id).await;
        twofactor_remember
            .filter(|guard| persisted.as_deref() == Some(guard.new_token.as_str()))
            .map(|guard| guard.new_token)
    } else if !device_persisted {
        // Atomically insert the brand-new device (only if the user is still enabled with the same
        // security stamp and not inserted concurrently) and advance `updated_at` + optional
        // `twofactor_remember` after 2FA and device email checks pass.
        let results = conn
            .batch_results(vec![
                device.insert_if_missing_query(&user.security_stamp, None, conn),
                device.touch_with_remember_query(&user.security_stamp, twofactor_remember.as_ref(), None, conn),
            ])
            .await
            .map_res("Error saving new device")?;
        let DeviceTouchResult::Updated {
            remember: persisted,
        } = Device::persisted_remember_row(&results[1])?
        else {
            err!(
                "Username or password is incorrect. Try again",
                format!(
                    "IP: {}. Username: {}. User disabled or rotated during login.",
                    ip.ip,
                    user.email.escape_debug()
                ),
                ErrorEvent {
                    event: EventType::UserFailedLogIn,
                }
            )
        };
        device.twofactor_remember.clone_from(&persisted);
        twofactor_remember
            .filter(|guard| persisted.as_deref() == Some(guard.new_token.as_str()))
            .map(|guard| guard.new_token)
    } else {
        // Update only `updated_at` (and conditionally `twofactor_remember` when newly issued and
        // unchanged concurrently) without clobbering concurrent `push_token` or `refresh_token`.
        let DeviceTouchResult::Updated {
            remember: token,
        } = device.touch_with_remember(&user.security_stamp, twofactor_remember.as_ref(), conn).await?
        else {
            err!(
                "Username or password is incorrect. Try again",
                format!("IP: {}. Username: {}. Device removed during login.", ip.ip, user.email.escape_debug()),
                ErrorEvent {
                    event: EventType::UserFailedLogIn,
                }
            )
        };
        token
    };

    // Register push device (best-effort so a push relay outage never blocks login)
    if !was_new && let Err(e) = register_push_device(device, conn).await {
        warn!("Unable to register push device on login: {e:?}");
    }

    let master_password_policy = identity_master_password_policy(user, conn);

    let (has_master_password, master_password_unlock, account_keys) = user_decryption_and_keys(user);

    let mut result = json!({
        "access_token": access_token,
        "expires_in": auth_tokens.expires_in(),
        "token_type": "Bearer",
        "refresh_token": refresh_token,
        "PrivateKey": user.private_key,
        "Kdf": user.client_kdf_type,
        "KdfIterations": user.client_kdf_iter,
        "KdfMemory": user.client_kdf_memory,
        "KdfParallelism": user.client_kdf_parallelism,
        "ForcePasswordReset": false,
        "MasterPasswordPolicy": master_password_policy,
        "scope": auth_tokens.scope(),
        "AccountKeys": account_keys,
        "UserDecryptionOptions": {
            "HasMasterPassword": has_master_password,
            "MasterPasswordUnlock": master_password_unlock,
            "Object": "userDecryptionOptions"
        },
    });

    if !user.akey.is_empty() {
        result["Key"] = Value::String(user.akey.clone());
    }

    if let Some(token) = twofactor_token {
        result["TwoFactorToken"] = Value::String(token);
    }

    info!("User {} logged in successfully. IP: {}", user.email, ip.ip);
    Ok(Json(result))
}

async fn send_new_device_email_if_needed(user: &User, device: &Device, ip: &ClientIp) -> EmptyResult {
    if CONFIG.mail_enabled() {
        let now = Utc::now().naive_utc();
        if let Err(e) = mail::send_new_device_logged_in(&user.email, &ip.ip.to_string(), &now, device).await {
            error!("Error sending new device email: {e:#?}");

            if CONFIG.require_device_email() {
                err!(
                    "Could not send login notification email. Please contact your administrator.",
                    ErrorEvent {
                        event: EventType::UserFailedLogIn
                    }
                )
            }
        }
    } else if CONFIG.require_device_email() {
        err!(
            "Could not send login notification email. Please contact your administrator.",
            ErrorEvent {
                event: EventType::UserFailedLogIn
            }
        )
    }
    Ok(())
}

fn user_decryption_and_keys(user: &User) -> (bool, Value, Value) {
    let has_master_password = !user.password_hash.is_empty();
    let master_password_unlock = if has_master_password {
        json!({
            "Kdf": {
                "KdfType": user.client_kdf_type,
                "Iterations": user.client_kdf_iter,
                "Memory": user.client_kdf_memory,
                "Parallelism": user.client_kdf_parallelism
            },
            // This field is named inconsistently and will be removed and replaced by the "wrapped" variant in the apps.
            // https://github.com/bitwarden/android/blob/release/2025.12-rc41/network/src/main/kotlin/com/bitwarden/network/model/MasterPasswordUnlockDataJson.kt#L22-L26
            "MasterKeyEncryptedUserKey": user.akey,
            "MasterKeyWrappedUserKey": user.akey,
            "Salt": user.email
        })
    } else {
        Value::Null
    };

    let account_keys = if user.private_key.is_some() {
        json!({
            "publicKeyEncryptionKeyPair": {
                "wrappedPrivateKey": user.private_key,
                "publicKey": user.public_key,
                "Object": "publicKeyEncryptionKeyPair"
            },
            "Object": "privateKeys"
        })
    } else {
        Value::Null
    };

    (has_master_password, master_password_unlock, account_keys)
}

async fn api_key_login(data: ConnectData, user_id: &mut Option<UserId>, conn: &DbConn, ip: &ClientIp) -> JsonResult {
    // Ratelimit the login
    crate::ratelimit::check_limit_login(&ip.ip).await?;

    // Validate scope
    match data.scope.as_ref() {
        Some(scope) if scope == &AuthMethod::UserApiKey.scope() => {
            // Like upstream, only the user API key logs in a device
            check_is_some(data.device_identifier.as_ref(), "device_identifier cannot be blank")?;
            check_is_some(data.device_name.as_ref(), "device_name cannot be blank")?;
            check_is_some(data.device_type.as_ref(), "device_type cannot be blank")?;

            user_api_key_login(data, user_id, conn, ip).await
        }
        Some(scope) if scope == &AuthMethod::OrgApiKey.scope() => {
            // Organization API key login is not ported yet.
            err!("Scope not supported")
        }
        _ => err!("Scope not supported"),
    }
}

async fn user_api_key_login(
    data: ConnectData,
    user_id: &mut Option<UserId>,
    conn: &DbConn,
    ip: &ClientIp,
) -> JsonResult {
    // Get the user via the client_id
    let client_id = data.client_id.as_ref().unwrap();
    let Some(client_user_id) = client_id.strip_prefix("user.").filter(|s| !s.is_empty()) else {
        err!("Malformed client_id", format!("IP: {}.", ip.ip))
    };
    let client_user_id: UserId = client_user_id.into();
    let Some(user) = User::find_by_uuid(&client_user_id, conn).await else {
        err!("Invalid client_id", format!("IP: {}.", ip.ip))
    };

    // Set the user_id here to be passed back used for event logging.
    *user_id = Some(user.uuid.clone());

    // Check API key before disabled status so callers cannot probe account status without a valid key.
    // Note that API key logins bypass 2FA.
    let client_secret = data.client_secret.as_ref().unwrap();
    if !user.check_valid_api_key(client_secret) {
        err!(
            "Incorrect client_secret",
            format!("IP: {}. Username: {}.", ip.ip, user.email.escape_debug()),
            ErrorEvent {
                event: EventType::UserFailedLogIn
            }
        )
    }

    // Check if the user is disabled
    if !user.enabled {
        err!(
            "This user has been disabled (API key login)",
            format!("IP: {}. Username: {}.", ip.ip, user.email.escape_debug()),
            ErrorEvent {
                event: EventType::UserFailedLogIn
            }
        )
    }

    if user.verified_at.is_none() && CONFIG.mail_enabled() && CONFIG.signups_verify() {
        err!(
            "Please verify your email before trying again.",
            format!("IP: {}. Username: {}.", ip.ip, user.email.escape_debug()),
            ErrorEvent {
                event: EventType::UserFailedLogIn
            }
        )
    }

    let (mut device, device_persisted) = get_device(&data, conn, &user).await?;
    let was_new = device.is_new();

    if was_new {
        send_new_device_email_if_needed(&user, &device, ip).await?;
    }

    let access_claims = auth::LoginJwtClaims::default(&device, &user, &AuthMethod::UserApiKey, data.client_id);
    let access_token = access_claims.token().await;

    // Persist device atomically while guarding `enabled`, `security_stamp`, and `api_key` so
    // concurrent API key rotation aborts an in-flight login without clobbering concurrent tokens.
    let touch_result = if device_persisted {
        device.touch_for_api_key(&user.security_stamp, client_secret, conn).await?
    } else {
        let results = conn
            .batch_results(vec![
                device.insert_if_missing_query(&user.security_stamp, Some(client_secret), conn),
                device.touch_for_api_key_query(&user.security_stamp, client_secret, conn),
            ])
            .await
            .map_res("Error saving new device")?;
        Device::persisted_remember_row(&results[1])?
    };

    if !matches!(touch_result, DeviceTouchResult::Updated { .. }) {
        err!(
            "Invalid client_id",
            format!(
                "IP: {}. Username: {}. User disabled or device removed during API key login.",
                ip.ip,
                user.email.escape_debug()
            ),
            ErrorEvent {
                event: EventType::UserFailedLogIn
            }
        )
    }

    info!("User {} logged in successfully via API key. IP: {}", user.email.escape_debug(), ip.ip);

    let (has_master_password, master_password_unlock, account_keys) = user_decryption_and_keys(&user);

    // Note: No refresh_token is returned. The CLI just repeats the
    // client_credentials login flow when the existing token expires.
    let result = json!({
        "access_token": access_token,
        "expires_in": access_claims.expires_in(),
        "token_type": "Bearer",
        "Key": user.akey,
        "PrivateKey": user.private_key,

        "Kdf": user.client_kdf_type,
        "KdfIterations": user.client_kdf_iter,
        "KdfMemory": user.client_kdf_memory,
        "KdfParallelism": user.client_kdf_parallelism,
        "ForcePasswordReset": false,
        "scope": AuthMethod::UserApiKey.scope(),
        "AccountKeys": account_keys,
        "UserDecryptionOptions": {
            "HasMasterPassword": has_master_password,
            "MasterPasswordUnlock": master_password_unlock,
            "Object": "userDecryptionOptions"
        },
    });

    Ok(Json(result))
}

async fn get_device(data: &ConnectData, conn: &DbConn, user: &User) -> ApiResult<(Device, bool)> {
    const MAX_DEVICE_ID_LEN: usize = 255;
    const MAX_DEVICE_NAME_LEN: usize = 255;

    // On iOS, device_type sends "iOS", on others it sends a number
    // When unknown or unable to parse, return 14, which is 'Unknown Browser'
    let device_type = util::try_parse_string(data.device_type.as_ref()).unwrap_or(14);
    let device_id = data.device_identifier.clone().expect("No device id provided");
    let device_name = data.device_name.clone().expect("No device name provided");
    if device_id.as_ref().trim().is_empty() {
        err!("device_identifier cannot be blank");
    }
    if device_id.as_ref().chars().count() > MAX_DEVICE_ID_LEN {
        err!("Device identifier is too long");
    }
    if device_name.trim().is_empty() {
        err!("device_name cannot be blank");
    }
    if device_name.chars().count() > MAX_DEVICE_NAME_LEN {
        err!("Device name is too long");
    }

    // Find device or construct an unsaved one; new devices are persisted only once login completes.
    if let Some(device) = Device::find_by_uuid_and_user(&device_id, &user.uuid, conn).await {
        Ok((device, true))
    } else {
        Ok((Device::new(device_id, user.uuid.clone(), device_name, device_type), false))
    }
}

async fn twofactor_auth(
    user: &mut User,
    data: &ConnectData,
    device: &mut Device,
    ip: &ClientIp,
    conn: &DbConn,
) -> ApiResult<Option<RememberTokenGuard>> {
    let twofactors = TwoFactor::find_by_user(&user.uuid, conn).await?;

    let is_recovery_request = data.two_factor_provider == Some(TwoFactorType::RecoveryCode as i32);

    // No twofactor token if twofactor is disabled (except explicit recovery-code attempts, so a
    // replayed or racing recovery request cannot silently succeed once 2FA has been cleared).
    if twofactors.is_empty() {
        if is_recovery_request {
            err!(
                "Two-step token is invalid. Try again.",
                ErrorEvent {
                    event: EventType::UserFailedLogIn2fa
                }
            )
        }
        return Ok(None);
    }

    TwoFactorIncomplete::mark_incomplete(&user.uuid, &device.uuid, &device.name, device.atype, ip, conn).await?;

    let twofactor_ids: Vec<_> = twofactors
        .iter()
        .filter_map(|tf| {
            let provider_type = TwoFactorType::from_i32(tf.atype)?;
            (tf.enabled && is_twofactor_provider_usable(provider_type, Some(&tf.data))).then_some(tf.atype)
        })
        .collect();
    if twofactor_ids.is_empty() && !is_recovery_request {
        err!("No enabled and usable two factor providers are available for this account")
    }

    let selected_id = data.two_factor_provider.unwrap_or_else(|| twofactor_ids[0]); // If we aren't given a two factor provider, assume the first one
    // Ignore Remember and RecoveryCode types during this check, these are special
    if ![TwoFactorType::Remember as i32, TwoFactorType::RecoveryCode as i32].contains(&selected_id)
        && !twofactor_ids.contains(&selected_id)
    {
        err_json!(json_err_twofactor(&twofactor_ids, user, data, conn).await?, "Invalid two factor provider")
    }

    // Like upstream, a blank token counts as not provided
    let Some(twofactor_code) = data.two_factor_token.as_deref().filter(|t| !t.trim().is_empty()) else {
        if twofactor_ids.is_empty() {
            err!(
                "Two-step token is invalid. Try again.",
                ErrorEvent {
                    event: EventType::UserFailedLogIn2fa
                }
            )
        }
        err_json!(json_err_twofactor(&twofactor_ids, user, data, conn).await?, "2FA token not provided")
    };

    // Per-account second-factor rate limit, independent of client IP.
    crate::ratelimit::check_limit_login_2fa(&user.uuid).await?;

    let expected_remember = device.twofactor_remember.clone();
    let mut factor_snapshots: Vec<TwoFactorSnapshot> = twofactors
        .iter()
        .map(|tf| TwoFactorSnapshot {
            uuid: tf.uuid.clone(),
            atype: tf.atype,
            enabled: tf.enabled,
            data: tf.data.clone(),
        })
        .collect();

    let selected_twofactor = twofactors.into_iter().find(|tf| tf.atype == selected_id && tf.enabled);

    match TwoFactorType::from_i32(selected_id) {
        Some(TwoFactorType::Authenticator) => {
            let secret = selected_data(selected_twofactor)?;
            authenticator::validate_totp_code_str(&user.uuid, twofactor_code, &secret, ip, conn).await?;
        }
        Some(TwoFactorType::Webauthn) => {
            if let Some(updated_data) = webauthn::validate_webauthn_login(&user.uuid, twofactor_code, conn).await?
                && let Some(snapshot) = factor_snapshots.iter_mut().find(|s| s.atype == TwoFactorType::Webauthn as i32)
                && webauthn::same_registration_keys(&snapshot.data, &updated_data)
            {
                snapshot.data = updated_data;
            }
        }
        Some(TwoFactorType::YubiKey) => {
            let provider_data = selected_data(selected_twofactor)?;
            yubikey::validate_yubikey_login(twofactor_code, &provider_data).await?;
        }
        Some(TwoFactorType::Duo) => {
            duo_oidc::validate_duo_login(
                &user.email,
                twofactor_code,
                data.client_id.as_ref().unwrap(),
                data.device_identifier.as_ref().unwrap(),
                conn,
            )
            .await?;
        }
        Some(TwoFactorType::Email) => {
            let provider_data = selected_data(selected_twofactor)?;
            let updated_data =
                email::validate_email_code_str(&user.uuid, twofactor_code, &provider_data, &ip.ip, conn).await?;
            if let Some(snapshot) = factor_snapshots.iter_mut().find(|s| s.atype == TwoFactorType::Email as i32) {
                snapshot.data = updated_data;
            }
        }
        Some(TwoFactorType::Remember) => {
            match device.twofactor_remember.clone() {
                // When a 2FA Remember token is used, check and validate this JWT token; if valid, continue.
                // If invalid or expired, clear it conditionally and trigger the 2FA login prompt.
                Some(ref token)
                    if !CONFIG.disable_2fa_remember()
                        && crypto::ct_eq(token, twofactor_code)
                        && auth::decode_2fa_remember(twofactor_code)
                            .is_ok_and(|t| t.sub == device.uuid && t.user_uuid == user.uuid) => {}
                existing => {
                    if let Some(old_token) = existing {
                        device.clear_twofactor_remember(&old_token, conn).await?;
                    }
                    err_json!(
                        json_err_twofactor(&twofactor_ids, user, data, conn).await?,
                        "2FA Remember token not provided or expired"
                    )
                }
            }
        }
        Some(TwoFactorType::RecoveryCode) => {
            // Like upstream, spaces and case don't matter
            let recovery_code = twofactor_code.replace(' ', "").trim().to_lowercase();
            if !user.check_valid_recovery_code(&recovery_code) {
                err!(
                    "Two-step token is invalid. Try again.",
                    ErrorEvent {
                        event: EventType::UserFailedLogIn2fa
                    }
                )
            }
            let Some(stored_recover) = user.totp_recover.clone() else {
                err!(
                    "Two-step token is invalid. Try again.",
                    ErrorEvent {
                        event: EventType::UserFailedLogIn2fa
                    }
                )
            };

            // Atomically remove all twofactors, clear all remembered devices, and consume the
            // recovery code guarded on `totp_recover = stored_recover`, so concurrent recovery
            // logins cannot both succeed and concurrent updates to other `users` columns are preserved.
            let results = conn
                .batch_results(vec![
                    TwoFactor::delete_all_by_user_if_recover_matches_query(&user.uuid, &stored_recover, conn),
                    crate::db::models::TwoFactorDuoContext::delete_all_by_user_email_if_recover_matches_query(
                        &user.email,
                        &user.uuid,
                        &stored_recover,
                        conn,
                    ),
                    Device::clear_twofactor_remember_if_recover_matches_query(&user.uuid, &stored_recover, conn),
                    User::consume_totp_recover_query(&user.uuid, &stored_recover, conn),
                ])
                .await
                .map_res("Error completing two-step recovery")?;
            if !User::was_totp_recover_consumed(&results[3])? {
                err!(
                    "Two-step token is invalid. Try again.",
                    ErrorEvent {
                        event: EventType::UserFailedLogIn2fa
                    }
                )
            }
            user.totp_recover = None;
            device.delete_twofactor_remember();

            log_user_event(EventType::UserRecovered2fa, &user.uuid, device.atype, &ip.ip, conn).await;
            TwoFactorIncomplete::mark_complete(&user.uuid, &device.uuid, conn).await?;

            if CONFIG.mail_enabled()
                && let Err(e) =
                    mail::send_recover_twofactor(&user.email, &ip.ip.to_string(), &Utc::now().naive_utc()).await
            {
                error!("Error sending two-step login recovered email: {e:#?}");
            }

            // All 2FA providers are now disabled, so do not issue a remember token.
            return Ok(None);
        }
        _ => err!(
            "Invalid two factor provider",
            ErrorEvent {
                event: EventType::UserFailedLogIn2fa
            }
        ),
    }

    TwoFactorIncomplete::mark_complete(&user.uuid, &device.uuid, conn).await?;

    let remember = data.two_factor_remember.unwrap_or(0);
    let two_factor = if !CONFIG.disable_2fa_remember() && remember == 1 {
        let new_token = device.refresh_twofactor_remember().await;
        Some(RememberTokenGuard {
            new_token,
            expected_remember,
            expected_factors: factor_snapshots,
        })
    } else {
        None
    };
    Ok(two_factor)
}

fn selected_data(tf: Option<TwoFactor>) -> ApiResult<String> {
    tf.map(|t| t.data).map_res("Two factor doesn't exist")
}

async fn json_err_twofactor(providers: &[i32], user: &User, data: &ConnectData, conn: &DbConn) -> ApiResult<Value> {
    let user_id = &user.uuid;
    let mut result = json!({
        "error" : "invalid_grant",
        "error_description" : "Two factor required.",
        "TwoFactorProviders" : providers.iter().map(ToString::to_string).collect::<Vec<String>>(),
        "TwoFactorProviders2" : {}, // { "0" : null }
        "MasterPasswordPolicy": identity_master_password_policy(user, conn),
    });

    for provider in providers {
        result["TwoFactorProviders2"][provider.to_string()] = Value::Null;

        match TwoFactorType::from_i32(*provider) {
            Some(TwoFactorType::Webauthn) if CONFIG.is_webauthn_2fa_supported() => {
                let request = webauthn::generate_webauthn_login(user_id, conn).await?;
                result["TwoFactorProviders2"][provider.to_string()] = request.0;
            }

            Some(TwoFactorType::Duo) => {
                let auth_url = duo_oidc::get_duo_auth_url(
                    &user.email,
                    data.client_id.as_ref().unwrap(),
                    data.device_identifier.as_ref().unwrap(),
                    conn,
                )
                .await?;

                result["TwoFactorProviders2"][provider.to_string()] = json!({
                    "AuthUrl": auth_url,
                });
            }

            Some(tf_type @ TwoFactorType::YubiKey) => {
                let Some(twofactor) = TwoFactor::find_by_user_and_type(user_id, tf_type, conn).await? else {
                    err!("No YubiKey devices registered")
                };

                let yubikey_metadata: yubikey::YubikeyMetadata = serde_json::from_str(&twofactor.data)?;

                result["TwoFactorProviders2"][provider.to_string()] = json!({
                    "Nfc": yubikey_metadata.nfc,
                });
            }

            Some(tf_type @ TwoFactorType::Email) => {
                let Some(twofactor) = TwoFactor::find_by_user_and_type(user_id, tf_type, conn).await? else {
                    err!("No twofactor email registered")
                };

                let email_data = email::EmailTokenData::from_json(&twofactor.data)?;
                result["TwoFactorProviders2"][provider.to_string()] = json!({
                    "Email": email::obscure_email(&email_data.email),
                });
            }

            None
            | Some(
                TwoFactorType::Authenticator
                | TwoFactorType::EmailVerificationChallenge
                | TwoFactorType::OrganizationDuo
                | TwoFactorType::ProtectedActions
                | TwoFactorType::RecoveryCode
                | TwoFactorType::Remember
                | TwoFactorType::U2f
                | TwoFactorType::U2fLoginChallenge
                | TwoFactorType::U2fRegisterChallenge
                | TwoFactorType::Webauthn
                | TwoFactorType::WebauthnLoginChallenge
                | TwoFactorType::WebauthnRegisterChallenge,
            ) => { /* Nothing special to do for these providers */ }
        }
    }

    Ok(result)
}

#[worker::send]
async fn post_prelogin(_ip: RateLimitedClientIp, data: Json<PreloginData>, conn: DbConn) -> JsonResult {
    prelogin(data, conn).await
}

#[worker::send]
async fn prelogin_password(_ip: RateLimitedClientIp, data: Json<PreloginData>, conn: DbConn) -> JsonResult {
    prelogin(data, conn).await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterVerificationData {
    email: String,
    name: Option<String>,
    // receiveMarketingEmails: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterVerificationEmailClickedData {
    email: String,
    email_verification_token: String,
}

enum RegisterVerificationResponse {
    NoContent,
    Token(Json<String>),
    PlainToken(String),
}

impl IntoResponse for RegisterVerificationResponse {
    fn into_response(self) -> Response {
        match self {
            Self::NoContent => StatusCode::NO_CONTENT.into_response(),
            Self::Token(token) => token.into_response(),
            Self::PlainToken(token) => token.into_response(),
        }
    }
}

// Return JSON only when the client explicitly requests it, otherwise return plain text.
fn accepts_json(headers: &HeaderMap) -> bool {
    util::header_str(headers, header::ACCEPT.as_str())
        .and_then(|accept| accept.split(',').next())
        .is_some_and(|preferred| preferred.split(';').next().is_some_and(|m| m.trim() == "application/json"))
}

#[worker::send]
async fn register_verification_email(
    _ip: RateLimitedEmailIp,
    data: Json<RegisterVerificationData>,
    accept: HeaderMap,
    conn: DbConn,
    ctx: WorkerCtx,
) -> ApiResult<RegisterVerificationResponse> {
    let data = data.into_inner();
    let email = data.email.trim().to_lowercase();
    if !util::is_valid_email(&email) {
        err!("Invalid email address")
    }

    // the registration can only continue if signup is allowed or there exists an invitation
    if !(CONFIG.is_signup_allowed(&email)
        || (!CONFIG.mail_enabled()
            && CONFIG.invitations_allowed()
            && Invitation::find_by_mail(&email, &conn).await.is_some()))
    {
        err!("Registration not allowed or user already exists")
    }

    let should_send_mail = CONFIG.mail_enabled() && CONFIG.signups_verify();
    if should_send_mail {
        crate::ratelimit::check_limit_email_recipient(&email).await?;
    }

    let token_claims = auth::generate_register_verify_claims(email.clone(), data.name.clone(), should_send_mail)?;
    let token = auth::encode_jwt(&token_claims).await;

    if should_send_mail {
        let user = User::find_by_mail(&email, &conn).await;
        if !user.as_ref().is_some_and(|u| u.private_key.is_some() || !u.password_hash.is_empty()) {
            // Dispatch asynchronously and log delivery failures internally so neither timing nor
            // recipient-dependent transport errors reveal whether an account already exists.
            let target_email = email;
            ctx.wait_until(async move {
                if let Err(e) = mail::send_register_verify_email(&target_email, &token).await {
                    error!("Error sending registration verification email: {e:#?}");
                }
            });
        }

        Ok(RegisterVerificationResponse::NoContent)
    } else {
        // If email verification is not required, return the token directly
        // the clients will use this token to finish the registration
        Ok(if accepts_json(&accept) {
            RegisterVerificationResponse::Token(Json(token))
        } else {
            RegisterVerificationResponse::PlainToken(token)
        })
    }
}

#[worker::send]
async fn register_verification_email_clicked(
    _ip: RateLimitedClientIp,
    data: Json<RegisterVerificationEmailClickedData>,
    conn: DbConn,
) -> EmptyResult {
    let data = data.into_inner();
    let email = data.email.trim().to_lowercase();
    let token_valid = auth::decode_register_verify(&data.email_verification_token)
        .is_ok_and(|claims| claims.verified && claims.sub.eq_ignore_ascii_case(&email));
    let user_exists = User::find_by_mail(&email, &conn)
        .await
        .is_some_and(|user| !user.password_hash.is_empty() || user.private_key.is_some());

    if !token_valid || user_exists {
        err!("Expired link. Please restart registration or try logging in. You may already have an account")
    }

    Ok(())
}

#[worker::send]
async fn register_finish(_ip: RateLimitedClientIp, data: Json<RegisterData>, conn: DbConn) -> JsonResult {
    register(data, conn).await
}

// https://github.com/bitwarden/jslib/blob/master/common/src/models/request/tokenRequest.ts
// https://github.com/bitwarden/mobile/blob/master/src/Core/Models/Request/TokenRequest.cs
// Field names are matched case-insensitively, the aliases are the names without underscores.
#[derive(Debug, Clone, Default, Deserialize)]
struct ConnectData {
    #[serde(alias = "granttype")]
    grant_type: String, // refresh_token, password, client_credentials (API key)

    // Needed for grant_type="refresh_token"
    #[serde(alias = "refreshtoken")]
    refresh_token: Option<String>,

    // Needed for grant_type = "password" | "client_credentials"
    #[serde(alias = "clientid")]
    client_id: Option<String>, // web, cli, desktop, browser, mobile
    #[serde(alias = "clientsecret")]
    client_secret: Option<String>,
    password: Option<String>,
    scope: Option<String>,
    username: Option<String>,

    #[serde(alias = "deviceidentifier")]
    device_identifier: Option<DeviceId>,
    #[serde(alias = "devicename")]
    device_name: Option<String>,
    #[serde(alias = "devicetype")]
    device_type: Option<String>,

    // Needed for two-factor auth
    #[serde(default, alias = "twofactorprovider", deserialize_with = "deser_opt_i32")]
    two_factor_provider: Option<i32>,
    #[serde(alias = "twofactortoken")]
    two_factor_token: Option<String>,
    #[serde(default, alias = "twofactorremember", deserialize_with = "deser_opt_remember")]
    two_factor_remember: Option<i32>,

    #[serde(alias = "authrequest")]
    auth_request: Option<AuthRequestId>,

    // Needed for grant_type = "send_access"
    #[serde(alias = "sendid")]
    send_id: Option<String>,
    #[serde(alias = "passwordhashb64")]
    password_hash_b64: Option<String>,
}

fn deser_opt_i32<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<i32>, D::Error> {
    let opt = <Option<String> as serde::Deserialize>::deserialize(deserializer)?;
    match opt.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(v) => v.parse::<i32>().map(Some).map_err(serde::de::Error::custom),
    }
}

fn deser_opt_remember<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<i32>, D::Error> {
    let opt = <Option<String> as serde::Deserialize>::deserialize(deserializer)?;
    match opt.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(v) if v.eq_ignore_ascii_case("true") => Ok(Some(1)),
        Some(v) if v.eq_ignore_ascii_case("false") => Ok(Some(0)),
        Some(v) => v.parse::<i32>().map(Some).map_err(serde::de::Error::custom),
    }
}

fn check_is_some<T>(value: Option<&T>, msg: &str) -> EmptyResult {
    if value.is_none() {
        err!(msg)
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_data_deserializes_two_factor_fields() {
        let form = "grant_type=password&twofactorprovider=0&twofactortoken=123456&twofactorremember=1";
        let data: ConnectData = serde_urlencoded::from_str(form).unwrap();
        assert_eq!(data.two_factor_provider, Some(0));
        assert_eq!(data.two_factor_token.as_deref(), Some("123456"));
        assert_eq!(data.two_factor_remember, Some(1));

        let empty_form = "grant_type=password&twofactorprovider=&twofactorremember=";
        let data: ConnectData = serde_urlencoded::from_str(empty_form).unwrap();
        assert_eq!(data.two_factor_provider, None);
        assert_eq!(data.two_factor_remember, None);

        let bool_form = "grant_type=password&twofactorremember=true";
        let data: ConnectData = serde_urlencoded::from_str(bool_form).unwrap();
        assert_eq!(data.two_factor_remember, Some(1));
    }

    #[test]
    fn connect_data_deserializes_client_credentials_fields() {
        let snake = "grant_type=client_credentials&client_id=user.abc&client_secret=sec123&scope=api&device_identifier=dev-1&device_name=cli&device_type=10";
        let data: ConnectData = serde_urlencoded::from_str(snake).unwrap();
        assert_eq!(data.grant_type, "client_credentials");
        assert_eq!(data.client_id.as_deref(), Some("user.abc"));
        assert_eq!(data.client_secret.as_deref(), Some("sec123"));
        assert_eq!(data.scope.as_deref(), Some("api"));
        assert_eq!(data.device_identifier.as_ref().map(|d| d.as_ref().as_str()), Some("dev-1"));
        assert_eq!(data.device_name.as_deref(), Some("cli"));
        assert_eq!(data.device_type.as_deref(), Some("10"));

        let alias = "granttype=client_credentials&clientid=user.xyz&clientsecret=sec456&scope=api&deviceidentifier=dev-2&devicename=cli2&devicetype=11";
        let data: ConnectData = serde_urlencoded::from_str(alias).unwrap();
        assert_eq!(data.grant_type, "client_credentials");
        assert_eq!(data.client_id.as_deref(), Some("user.xyz"));
        assert_eq!(data.client_secret.as_deref(), Some("sec456"));
        assert_eq!(data.scope.as_deref(), Some("api"));
        assert_eq!(data.device_identifier.as_ref().map(|d| d.as_ref().as_str()), Some("dev-2"));
        assert_eq!(data.device_name.as_deref(), Some("cli2"));
        assert_eq!(data.device_type.as_deref(), Some("11"));
    }
}
