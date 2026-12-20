use std::collections::{HashMap, HashSet};

use axum::{
    Router,
    extract::FromRequestParts,
    http::{HeaderMap, StatusCode, Uri, request::Parts},
    routing::{delete, get, post, put},
};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{
        AnonymousNotify, ApiResult, EmptyResult, Json, JsonResult, LargeJson, MAX_PUSH_UNREGISTER_PER_REQUEST, Notify,
        PasswordOrOtpData, RateLimitedClientIp, RateLimitedEmailIp, RateLimitedPasswordHeaders, WorkerCtx,
        core::{
            SendData,
            ciphers::{CipherData, apply_cipher_data},
            log_user_event,
        },
        master_password_policy, queue_overflow_push_unregistrations, register_push_device, unregister_push_device,
    },
    auth::{ClientHeaders, ClientIp, Headers, decode_delete, decode_invite, decode_verify_email},
    crypto,
    db::{
        DbConn,
        models::{
            Attachment, AuthRequest, AuthRequestId, Cipher, CipherId, CreateAuthRequestResult, Device, DeviceId,
            DeviceWithAuthRequest, EventType, Folder, FolderId, Invitation, KeyId, MAX_AUTH_REQUEST_ACCESS_CODE_LEN,
            MAX_AUTH_REQUEST_KEY_LEN, MAX_AUTH_REQUEST_MASTER_PASSWORD_HASH_LEN, Send as DbSend, SendId, User, UserId,
            UserKdfType,
        },
        rows,
    },
    error::MapResult,
    mail, storage,
    util::{NumberOrString, deser_opt_nonempty_str, format_date, get_uuid, header_str, is_valid_email, query_param_ci},
};

pub fn routes() -> Router {
    Router::new()
        .route("/accounts", delete(delete_account))
        .route("/accounts/delete", post(post_delete_account))
        .route("/accounts/profile", get(profile).put(put_profile).post(post_profile))
        .route("/accounts/avatar", put(put_avatar))
        .route("/users/{user_id}/public-key", get(get_public_keys))
        .route("/accounts/keys", get(get_keys).post(post_keys))
        .route("/accounts/password", post(post_password))
        .route("/accounts/kdf", post(post_kdf))
        .route("/accounts/key-management/rotate-user-account-keys", post(post_rotatekey))
        .route("/accounts/key-management/user-key-id", post(post_user_key))
        .route("/accounts/security-stamp", post(post_sstamp))
        .route("/accounts/email-token", post(post_email_token))
        .route("/accounts/email", post(post_email))
        .route("/accounts/verify-email", post(post_verify_email))
        .route("/accounts/verify-email-token", post(post_verify_email_token))
        .route("/accounts/delete-recover", post(post_delete_recover))
        .route("/accounts/delete-recover-token", post(post_delete_recover_token))
        .route("/accounts/password-hint", post(password_hint))
        .route("/accounts/verify-password", post(verify_password))
        .route("/accounts/api-key", post(post_api_key))
        .route("/accounts/rotate-api-key", post(rotate_api_key))
        .route("/accounts/revision-date", get(revision_date))
        .route("/devices/knowndevice", get(get_known_device))
        .route("/devices", get(get_all_devices))
        .route("/devices/identifier/{device_id}", get(get_device))
        .route("/devices/identifier/{device_id}/token", post(post_device_token).put(put_device_token))
        .route("/devices/identifier/{device_id}/clear-token", post(post_clear_device_token).put(put_clear_device_token))
        .route("/tasks", get(get_tasks))
        // Bitwarden Web Vault sends a trailing slash on `/auth-requests/`; register both forms.
        .route("/auth-requests", get(get_auth_requests).post(post_auth_request))
        .route("/auth-requests/", get(get_auth_requests).post(post_auth_request))
        .route("/auth-requests/pending", get(get_auth_requests_pending))
        .route("/auth-requests/{auth_request_id}", get(get_auth_request).put(put_auth_request))
        .route("/auth-requests/{auth_request_id}/response", get(get_auth_request_response))
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct KDFData {
    #[serde(alias = "kdfType")]
    kdf: i32,
    #[serde(alias = "iterations")]
    kdf_iterations: i32,
    #[serde(alias = "memory")]
    kdf_memory: Option<i32>,
    #[serde(alias = "parallelism")]
    kdf_parallelism: Option<i32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterData {
    email: String,

    #[serde(flatten)]
    compat: RegisterDataCompat,

    #[serde(alias = "userAsymmetricKeys")]
    keys: Option<KeysData>,

    master_password_hint: Option<String>,

    email_verification_token: Option<String>,
    organization_user_id: Option<String>,
    #[serde(alias = "token")]
    org_invite_token: Option<String>,
}

impl RegisterData {
    fn hash(&self) -> String {
        self.compat.fold(|rdc| &rdc.master_password_hash, |rdcu| &rdcu.master_password_authentication.hash).to_owned()
    }

    fn kdf(&self) -> &KDFData {
        self.compat.fold(|rdc| &rdc.kdf, |rdcu| &rdcu.master_password_authentication.kdf)
    }

    fn key(&self) -> String {
        self.compat.fold(|rdc| &rdc.key, |rdcu| &rdcu.master_password_unlock.key).to_owned()
    }

    // When comparing with salt, email need to be normalized:
    //  - https://github.com/bitwarden/clients/blob/web-v2026.5.0/libs/common/src/key-management/master-password/services/master-password.service.ts#L171
    fn unprocessable(&self) -> bool {
        let mut unprocessable = false;
        *self.compat.fold(
            |_| &false,
            |rdcu| {
                let email = self.email.trim().to_lowercase();
                unprocessable = rdcu.master_password_authentication.kdf != rdcu.master_password_unlock.kdf
                    || rdcu.master_password_authentication.salt != email
                    || rdcu.master_password_unlock.salt != email;
                &unprocessable
            },
        )
    }
}

#[derive(Debug, Deserialize)]
struct RegisterDataOld {
    #[serde(flatten)]
    kdf: KDFData,

    #[serde(alias = "userSymmetricKey")]
    key: String,

    #[serde(alias = "masterPasswordHash")]
    master_password_hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterDataCur {
    #[serde(alias = "MasterPasswordAuthentication")]
    master_password_authentication: MasterPasswordAuthentication,
    #[serde(alias = "MasterPasswordUnlock")]
    master_password_unlock: MasterPasswordUnlock,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RegisterDataCompat {
    RegisterDataOld(RegisterDataOld),
    RegisterDataCur(RegisterDataCur),
}

impl RegisterDataCompat {
    fn fold<'a, T>(
        &'a self,
        fct: impl FnOnce(&'a RegisterDataOld) -> &'a T,
        fcu: impl FnOnce(&'a RegisterDataCur) -> &'a T,
    ) -> &'a T {
        match self {
            RegisterDataCompat::RegisterDataOld(rdc) => fct(rdc),
            RegisterDataCompat::RegisterDataCur(rdcu) => fcu(rdcu),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeysData {
    encrypted_private_key: String,
    public_key: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MasterPasswordAuthentication {
    #[serde(alias = "Kdf")]
    kdf: KDFData,
    #[serde(alias = "Salt")]
    salt: String,

    #[serde(alias = "masterPasswordAuthenticationHash", alias = "MasterPasswordAuthenticationHash")]
    hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MasterPasswordUnlock {
    kdf: KDFData,
    salt: String,

    #[serde(alias = "masterKeyWrappedUserKey")]
    key: String,
}

/// Trims whitespace from password hints, and converts blank password hints to `None`.
fn clean_password_hint(password_hint: Option<&String>) -> Option<String> {
    match password_hint {
        None => None,
        Some(h) => match h.trim() {
            "" => None,
            ht => Some(ht.to_owned()),
        },
    }
}

fn enforce_password_hint_setting(password_hint: Option<&String>) -> EmptyResult {
    if password_hint.is_some() && !CONFIG.password_hints_allowed() {
        err!("Password hints have been disabled by the administrator. Remove the hint and try again.");
    }
    Ok(())
}

// Registration through organization invites and emergency access is not ported yet.
pub async fn register(data: Json<RegisterData>, conn: DbConn) -> JsonResult {
    let data: RegisterData = data.into_inner();
    let email = data.email.trim().to_lowercase();
    if !is_valid_email(&email) {
        err!("Invalid email address")
    }

    let name;

    if data.unprocessable() {
        err_code!("Unexpected RegisterData format", StatusCode::UNPROCESSABLE_ENTITY.as_u16());
    }

    // First, validate the provided verification tokens
    let mut invite_claims = None;
    let mut email_verified = match (&data.email_verification_token, &data.organization_user_id, &data.org_invite_token)
    {
        // Normal user registration, when email verification is required
        (Some(email_verification_token), None, None) => {
            let claims = crate::auth::decode_register_verify(email_verification_token)?;
            if !claims.sub.eq_ignore_ascii_case(&email) {
                err!("Email verification token does not match email");
            }

            // During this call we don't get the name, so extract it from the claims
            name = claims.name;
            claims.verified
        }

        // Admin / org invite token registration
        (None, Some(organization_user_id), Some(org_invite_token)) => {
            if !CONFIG.invitations_allowed() {
                err!("Invitations are not allowed");
            }
            let claims = decode_invite(org_invite_token)?;

            if !claims.email.eq_ignore_ascii_case(&email) {
                err!("Claim email does not match email");
            }

            if &claims.member_id != organization_user_id {
                err!("Claim org_user_id does not match organization_user_id");
            }

            invite_claims = Some(claims);
            name = None;
            true
        }

        _ => {
            err!("Registration is missing required parameters")
        }
    };

    // Check if the length of the username exceeds 50 characters (Same is Upstream Bitwarden)
    // This also prevents issues with very long usernames causing to large JWT's. See #2419
    if let Some(ref name) = name
        && name.len() > 50
    {
        err!("The field Name must be a string with a maximum length of 50.");
    }

    // Check against the password hint setting here so if it fails, the user
    // can retry without losing their invitation below.
    let password_hint = clean_password_hint(data.master_password_hint.as_ref());
    enforce_password_hint_setting(password_hint.as_ref())?;

    let signup_allowed = CONFIG.is_signup_allowed(&email);
    let mut requires_invitation_claim = false;
    let (mut user, is_existing_pending) = if let Some(user) = User::find_by_mail(&email, &conn).await {
        if !user.password_hash.is_empty() {
            err!("Registration not allowed or user already exists")
        }

        if let Some(ref claims) = invite_claims {
            if claims.email.eq_ignore_ascii_case(&email) && claims.sub == user.uuid {
                email_verified = true;
                (user, true)
            } else {
                err!("Registration email does not match invite email")
            }
        } else if signup_allowed {
            (user, true)
        } else if CONFIG.invitations_allowed() && Invitation::find_by_mail(&email, &conn).await.is_some() {
            requires_invitation_claim = true;
            (user, true)
        } else {
            err!("Registration not allowed or user already exists")
        }
    } else {
        // A signed invite token must match an existing pending user row; if the admin revoked
        // (deleted) the pending user, never fall back to open signups with `email_verified = true`.
        if invite_claims.is_some() {
            err!("Invitation is no longer valid")
        }
        if signup_allowed {
            (User::new(&email, None), false)
        } else if CONFIG.invitations_allowed() && Invitation::find_by_mail(&email, &conn).await.is_some() {
            requires_invitation_claim = true;
            (User::new(&email, None), false)
        } else {
            err!("Registration not allowed or user already exists")
        }
    };

    // Validate KDF and password before claiming/removing any invitation so validation errors
    // do not burn a pending user's invite.
    set_kdf_data(&mut user, data.kdf())?;

    user.apply_password_change(&data.hash(), Some(data.key()), true, None).await?;
    user.password_hint = password_hint;

    // Add extra fields if present
    if let Some(name) = name {
        user.name = name;
    }

    if let Some(keys) = data.keys {
        user.private_key = Some(keys.encrypted_private_key);
        user.public_key = Some(keys.public_key);
    }

    if email_verified {
        user.verified_at = Some(Utc::now().naive_utc());
    }

    // Atomically write the user (guarded by `length(password_hash) = 0` for existing pending rows,
    // `ON CONFLICT (email) DO NOTHING` for new users, and `EXISTS (invitations)` when claiming an
    // invitation) and remove any matching invitation row in a single D1 transaction.
    let write_query = if is_existing_pending {
        user.finalize_pending_query(&conn, requires_invitation_claim)?
    } else {
        user.insert_new_query(&conn, requires_invitation_claim)?
    };
    let results = conn.batch_results(vec![write_query, Invitation::delete_query(&email, &conn)]).await?;
    if !User::was_updated(&results[0])? {
        err!("Registration not allowed or user already exists")
    }

    if CONFIG.mail_enabled() {
        if CONFIG.signups_verify() && !email_verified {
            if let Err(e) = mail::send_welcome_must_verify(&user.email, &user.uuid).await {
                error!("Error sending welcome email: {e:#?}");
            }
            if let Err(e) = User::update_last_verifying_at(&user.uuid, user.created_at, &conn).await {
                error!("Error updating last_verifying_at: {e:#?}");
            }
        } else if let Err(e) = mail::send_welcome(&user.email).await {
            error!("Error sending welcome email: {e:#?}");
        }
    }

    Ok(Json(json!({
      "object": "registerFinish",
    })))
}

#[worker::send]
async fn profile(headers: Headers, conn: DbConn) -> JsonResult {
    Ok(Json(headers.user.to_json(&conn).await?))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileData {
    // culture: String, // Ignored, always use en-US
    name: String,
}

#[worker::send]
async fn put_profile(data: Json<ProfileData>, headers: Headers, conn: DbConn) -> JsonResult {
    post_profile(data, headers, conn).await
}

#[worker::send]
async fn post_profile(data: Json<ProfileData>, headers: Headers, conn: DbConn) -> JsonResult {
    let data: ProfileData = data.into_inner();

    // Check if the length of the username exceeds 50 characters (Same is Upstream Bitwarden)
    // This also prevents issues with very long usernames causing to large JWT's. See #2419
    if data.name.len() > 50 {
        err!("The field Name must be a string with a maximum length of 50.");
    }

    let mut user = headers.user;
    user.name = data.name;

    user.update_name(&conn).await?;
    Ok(Json(user.to_json(&conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AvatarData {
    avatar_color: Option<String>,
}

#[worker::send]
async fn put_avatar(data: Json<AvatarData>, headers: Headers, conn: DbConn) -> JsonResult {
    let data: AvatarData = data.into_inner();

    // It looks like it only supports the 6 hex color format.
    // If you try to add the short value it will not show that color.
    // Check and force 7 chars, including the #.
    if let Some(color) = &data.avatar_color
        && (color.len() != 7 || !color.starts_with('#') || !color[1..].bytes().all(|b| b.is_ascii_hexdigit()))
    {
        err!("The field AvatarColor must be a HTML/Hex color code with a length of 7 characters")
    }

    let mut user = headers.user;
    user.avatar_color = data.avatar_color;

    user.update_avatar_color(&conn).await?;
    Ok(Json(user.to_json(&conn).await?))
}

#[worker::send]
async fn get_public_keys(user_id: UserId, _headers: Headers, conn: DbConn) -> JsonResult {
    let user = match User::find_by_uuid(&user_id, &conn).await {
        Some(user) if user.public_key.is_some() => user,
        Some(_) => err_code!("User has no public_key", StatusCode::NOT_FOUND.as_u16()),
        None => err_code!("User doesn't exist", StatusCode::NOT_FOUND.as_u16()),
    };

    Ok(Json(json!({
        "userId": user.uuid,
        "publicKey": user.public_key,
        "object": "userKey"
    })))
}

#[worker::send]
async fn get_keys(headers: Headers) -> JsonResult {
    let user = headers.user;

    // The SDK reads a 404 as the user having no key pair yet
    if user.private_key.is_none() || user.public_key.is_none() {
        err_code!("User has no key pair", StatusCode::NOT_FOUND.as_u16())
    }

    Ok(Json(json!({
        "key": (!user.akey.is_empty()).then_some(&user.akey),
        "publicKey": user.public_key,
        "privateKey": user.private_key,
        "accountKeys": user.account_keys_json(),
        "object": "keys",
    })))
}

#[worker::send]
async fn post_keys(data: Json<KeysData>, headers: Headers, conn: DbConn) -> JsonResult {
    let data: KeysData = data.into_inner();

    let mut user = headers.user;

    if user.private_key.is_some() || user.public_key.is_some() {
        err!("User has existing keypair")
    }

    user.private_key = Some(data.encrypted_private_key);
    user.public_key = Some(data.public_key);

    if !user.set_keypair_if_missing(&conn).await? {
        err!("User has existing keypair")
    }

    Ok(Json(json!({
        "privateKey": user.private_key,
        "publicKey": user.public_key,
        "object":"keys"
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangePassData {
    master_password_hash: String,
    master_password_hint: Option<String>,
    authentication_data: Option<AuthenticationData>,
    unlock_data: Option<UnlockData>,

    // Outdated values, might still be used by older clients
    new_master_password_hash: Option<String>,
    key: Option<String>,
}

#[worker::send]
async fn post_password(data: Json<ChangePassData>, headers: Headers, conn: DbConn, nt: Notify) -> EmptyResult {
    let data: ChangePassData = data.into_inner();
    let user = headers.user;

    crate::ratelimit::check_limit_user_password(&user.uuid).await?;

    if !user.check_valid_password(&data.master_password_hash).await {
        err!("Invalid password")
    }

    log_user_event(EventType::UserChangedPassword, &user.uuid, headers.device.atype, &headers.ip.ip, &conn).await;

    let (new_master_password_hash, new_key, new_kdf) =
        if let (Some(unlock_data), Some(authentication_data)) = (data.unlock_data, data.authentication_data) {
            authentication_data.check(&user, &unlock_data)?;
            (
                authentication_data.master_password_authentication_hash,
                unlock_data.master_key_wrapped_user_key,
                Some(unlock_data.kdf),
            )
        } else if let (Some(new_master_password_hash), Some(new_key)) = (data.new_master_password_hash, data.key) {
            (new_master_password_hash, new_key, None)
        } else {
            err!("Invalid request!")
        };

    let mut user = user;

    if let Some(kdf) = &new_kdf {
        set_kdf_data(&mut user, kdf)?;
    }

    user.password_hint = clean_password_hint(data.master_password_hint.as_ref());
    enforce_password_hint_setting(user.password_hint.as_ref())?;

    user.apply_password_change(
        &new_master_password_hash,
        Some(new_key),
        true,
        Some(vec![
            String::from("post_rotatekey"),
            String::from("get_contacts"),
            String::from("get_public_keys"),
            String::from("get_api_webauthn"),
        ]),
    )
    .await?;

    let results = conn
        .batch_results(vec![
            Device::rotate_refresh_tokens_query(&user.uuid, &conn),
            AuthRequest::delete_all_by_user_query(&user.uuid, &conn),
            user.update_password_and_kdf_query(&conn),
        ])
        .await
        .map_res("Error saving password change")?;
    if !User::was_updated(&results[2])? {
        err!("Error saving password change")
    }

    // Prevent logging out the client where the user requested this endpoint from.
    // If you do logout the user it will causes issues at the client side.
    // Adding the device uuid will prevent this.
    nt.send_logout(&user, Some(&headers.device), &conn).await;

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthenticationData {
    #[serde(alias = "Salt")]
    salt: String,
    #[serde(alias = "Kdf")]
    kdf: KDFData,
    #[serde(alias = "MasterPasswordAuthenticationHash")]
    master_password_authentication_hash: String,
}

impl AuthenticationData {
    fn check(&self, user: &User, unlock: &UnlockData) -> EmptyResult {
        if self.kdf != unlock.kdf {
            err!("KDF settings must be equal for authentication and unlock")
        }

        if self.salt != user.master_password_salt() || self.salt != unlock.salt {
            err!("Invalid master password salt")
        }

        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UnlockData {
    salt: String,
    kdf: KDFData,
    master_key_wrapped_user_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangeKdfData {
    authentication_data: AuthenticationData,
    unlock_data: UnlockData,
    master_password_hash: String,
}

#[worker::send]
async fn post_kdf(data: Json<ChangeKdfData>, headers: Headers, conn: DbConn, nt: Notify) -> EmptyResult {
    let data: ChangeKdfData = data.into_inner();

    crate::ratelimit::check_limit_user_password(&headers.user.uuid).await?;

    if !headers.user.check_valid_password(&data.master_password_hash).await {
        err!("Invalid password")
    }

    data.authentication_data.check(&headers.user, &data.unlock_data)?;

    let mut user = headers.user;

    set_kdf_data(&mut user, &data.unlock_data.kdf)?;

    user.apply_password_change(
        &data.authentication_data.master_password_authentication_hash,
        Some(data.unlock_data.master_key_wrapped_user_key),
        true,
        None,
    )
    .await?;

    let results = conn
        .batch_results(vec![
            Device::rotate_refresh_tokens_query(&user.uuid, &conn),
            AuthRequest::delete_all_by_user_query(&user.uuid, &conn),
            user.update_password_and_kdf_query(&conn),
        ])
        .await
        .map_res("Error saving KDF change")?;
    if !User::was_updated(&results[2])? {
        err!("Error saving KDF change")
    }

    nt.send_logout(&user, Some(&headers.device), &conn).await;

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateFolderData {
    // There is a bug in 2024.3.x which adds a `null` item.
    // To bypass this we allow a Option here, but skip it during the updates
    // See: https://github.com/bitwarden/clients/issues/8453
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    id: Option<FolderId>,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyData {
    account_unlock_data: RotateAccountUnlockData,
    account_keys: RotateAccountKeys,
    account_data: RotateAccountData,
    old_master_key_authentication_hash: String,
    old_user_key_id: Option<KeyId>,
    new_user_key_id: Option<KeyId>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RotateAccountUnlockData {
    #[serde(default)]
    emergency_access_unlock_data: Vec<Value>,
    master_password_unlock_data: MasterPasswordUnlockData,
    #[serde(default)]
    organization_account_recovery_unlock_data: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MasterPasswordUnlockData {
    kdf_type: i32,
    kdf_iterations: i32,
    kdf_parallelism: Option<i32>,
    kdf_memory: Option<i32>,
    email: String,
    master_password_salt: Option<String>,
    master_key_authentication_hash: String,
    master_key_encrypted_user_key: String,
    master_password_hint: Option<String>,
    contained_key_id: Option<KeyId>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RotateAccountKeys {
    user_key_encrypted_account_private_key: String,
    account_public_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RotateAccountData {
    ciphers: Vec<CipherData>,
    folders: Vec<UpdateFolderData>,
    #[serde(default)]
    sends: Vec<SendData>,
}

fn validate_keydata(
    data: &KeyData,
    existing_ciphers: &[Cipher],
    existing_folders: &[Folder],
    existing_sends: &[DbSend],
    existing_attachments: &HashMap<(CipherId, String), Attachment>,
    user: &User,
) -> EmptyResult {
    let mp = &data.account_unlock_data.master_password_unlock_data;
    let salt = mp.master_password_salt.as_ref().unwrap_or(&mp.email);
    if user.client_kdf_type != mp.kdf_type
        || user.client_kdf_iter != mp.kdf_iterations
        || user.client_kdf_memory != mp.kdf_memory
        || user.client_kdf_parallelism != mp.kdf_parallelism
        || *salt != user.master_password_salt()
    {
        err!("Changing the kdf variant or email is not supported during key rotation");
    }
    if let (Some(current), Some(old)) = (&user.key_id, &data.old_user_key_id)
        && current != old
    {
        err_code!(
            "The user key being rotated is not the current user key. Sync and try again.",
            StatusCode::CONFLICT.as_u16()
        );
    }
    match (&mp.contained_key_id, &data.new_user_key_id) {
        (None, None) => {}
        (Some(contained), Some(new)) if contained == new => {}
        _ => err!("Invalid user key sent in master-password unlock data."),
    }
    if user.public_key.as_ref() != Some(&data.account_keys.account_public_key) {
        err!("Changing the asymmetric keypair is not possible during key rotation")
    }

    // Check that we're correctly rotating all the user's ciphers without duplicates
    let existing_cipher_ids = existing_ciphers.iter().map(|c| &c.uuid).collect::<HashSet<&CipherId>>();
    let mut provided_cipher_ids = HashSet::new();
    for cipher in data.account_data.ciphers.iter().filter(|c| c.organization_id.is_none()) {
        let Some(id) = cipher.id.as_ref() else {
            err!("Cipher doesn't exist")
        };
        if let (Some(cipher_key_id), Some(new_key_id)) = (&cipher.encrypted_by_key_id, &data.new_user_key_id)
            && cipher_key_id != new_key_id
        {
            err_code!("Invalid key cipher", StatusCode::UNPROCESSABLE_ENTITY.as_u16());
        }
        if !provided_cipher_ids.insert(id) {
            err!("Duplicate cipher in key rotation")
        }
    }
    if !provided_cipher_ids.is_superset(&existing_cipher_ids) {
        err!("All existing ciphers must be included in the rotation")
    }

    // Check that we're correctly rotating all the user's folders without duplicates
    let existing_folder_ids = existing_folders.iter().map(|f| &f.uuid).collect::<HashSet<&FolderId>>();
    let mut provided_folder_ids = HashSet::new();
    for folder_id in data.account_data.folders.iter().filter_map(|f| f.id.as_ref()) {
        if !provided_folder_ids.insert(folder_id) {
            err!("Duplicate folder in key rotation")
        }
    }
    if !provided_folder_ids.is_superset(&existing_folder_ids) {
        err!("All existing folders must be included in the rotation")
    }

    // Emergency access and organizations are not ported yet, so none exist.
    if !data.account_unlock_data.emergency_access_unlock_data.is_empty() {
        err!("Emergency access doesn't exist or is not owned by the user")
    }
    if !data.account_unlock_data.organization_account_recovery_unlock_data.is_empty() {
        err!("Reset password doesn't exist")
    }

    // Check that we're correctly rotating all the user's sends without duplicates
    let existing_send_ids = existing_sends.iter().map(|s| &s.uuid).collect::<HashSet<&SendId>>();
    let mut provided_send_ids = HashSet::new();
    for send in &data.account_data.sends {
        let Some(id) = send.id.as_ref() else {
            err!("Send doesn't exist")
        };
        if !provided_send_ids.insert(id) {
            err!("Duplicate send in key rotation")
        }
    }
    if !provided_send_ids.is_superset(&existing_send_ids) {
        err!("All existing sends must be included in the rotation")
    }

    // Check that all existing personal cipher attachments are included with valid rotated metadata
    let mut provided_attachments = HashSet::new();
    for cipher in data.account_data.ciphers.iter().filter(|c| c.organization_id.is_none()) {
        let Some(cipher_id) = cipher.id.as_ref() else {
            continue;
        };
        if let Some(attachments) = &cipher.attachments2 {
            for (att_id, att_data) in attachments {
                let key = (cipher_id.clone(), att_id.to_lowercase());
                if !existing_attachments.contains_key(&key) {
                    continue;
                }
                if att_data.key.trim().is_empty() || att_data.file_name.trim().is_empty() {
                    err!("Attachment key and fileName are required during key rotation")
                }
                if !provided_attachments.insert(key) {
                    err!("Duplicate attachment in key rotation")
                }
            }
        }
    }
    if provided_attachments.len() != existing_attachments.len() {
        err!("All existing attachments must be included in the rotation")
    }

    Ok(())
}

#[worker::send]
async fn post_rotatekey(
    RateLimitedPasswordHeaders(headers): RateLimitedPasswordHeaders,
    data: LargeJson<KeyData>,
    conn: DbConn,
    nt: Notify,
) -> EmptyResult {
    let data: KeyData = data.into_inner();

    if !headers.user.check_valid_password(&data.old_master_key_authentication_hash).await {
        err!("Invalid password")
    }

    Cipher::validate_cipher_data(&data.account_data.ciphers)?;

    let user_id = &headers.user.uuid;
    let results = conn
        .batch_results(vec![
            Cipher::find_owned_by_user_query(user_id, &conn),
            Folder::find_by_user_query(user_id, &conn),
            DbSend::find_by_user_query(user_id, &conn),
            Attachment::find_all_by_user_query(user_id, &conn),
        ])
        .await
        .map_res("Error loading account data for key rotation")?;
    let existing_ciphers = rows::<Cipher>(&results[0])?;
    let existing_folders = rows::<Folder>(&results[1])?;
    let existing_sends = rows::<DbSend>(&results[2])?;
    let personal_cipher_ids: HashSet<CipherId> = existing_ciphers.iter().map(|c| c.uuid.clone()).collect();
    let existing_attachments_vec: Vec<Attachment> =
        rows::<Attachment>(&results[3])?.into_iter().filter(|a| personal_cipher_ids.contains(&a.cipher_uuid)).collect();
    let existing_attachment_ids: HashSet<String> =
        existing_attachments_vec.iter().map(|a| a.id.to_lowercase()).collect();
    let mut existing_attachments: HashMap<(CipherId, String), Attachment> =
        existing_attachments_vec.into_iter().map(|a| ((a.cipher_uuid.clone(), a.id.to_lowercase()), a)).collect();

    validate_keydata(
        &data,
        &existing_ciphers,
        &existing_folders,
        &existing_sends,
        &existing_attachments,
        &headers.user,
    )?;

    let valid_folder_ids: HashSet<FolderId> = existing_folders.iter().map(|f| f.uuid.clone()).collect();
    let mut existing_folders_map: HashMap<FolderId, Folder> =
        existing_folders.into_iter().map(|f| (f.uuid.clone(), f)).collect();
    let mut existing_sends_map: HashMap<SendId, DbSend> =
        existing_sends.into_iter().map(|s| (s.uuid.clone(), s)).collect();
    let mut existing_ciphers_map: HashMap<CipherId, Cipher> =
        existing_ciphers.into_iter().map(|c| (c.uuid.clone(), c)).collect();

    // Prepare all updates in memory first, then commit everything in one chunked atomic D1 batch.
    let mut updated_folders = Vec::with_capacity(data.account_data.folders.len());
    for folder_data in data.account_data.folders {
        // Skip `null` folder id entries.
        // See: https://github.com/bitwarden/clients/issues/8453
        if let Some(folder_id) = folder_data.id {
            let Some(mut saved_folder) = existing_folders_map.remove(&folder_id) else {
                err!("Folder doesn't exist")
            };
            saved_folder.name = folder_data.name;
            updated_folders.push(saved_folder);
        }
    }

    let mut updated_sends = Vec::with_capacity(data.account_data.sends.len());
    for send_data in data.account_data.sends {
        let Some(mut saved_send) = send_data.id.as_ref().and_then(|id| existing_sends_map.remove(id)) else {
            err!("Send doesn't exist")
        };
        // Like upstream, only the key changes on rotation
        saved_send.akey = send_data.key;
        updated_sends.push(saved_send);
    }

    let mut updated_ciphers = Vec::with_capacity(data.account_data.ciphers.len());
    let mut updated_attachments = Vec::new();
    for cipher_data in data.account_data.ciphers {
        if cipher_data.organization_id.is_none() {
            let Some(mut saved_cipher) = cipher_data.id.as_ref().and_then(|id| existing_ciphers_map.remove(id)) else {
                err!("Cipher doesn't exist")
            };
            let state = apply_cipher_data(&mut saved_cipher, cipher_data, user_id, false, Some(&valid_folder_ids))?;
            if let Some(attachments) = state.attachments2 {
                for (id, att_data) in attachments {
                    let lower_id = id.to_lowercase();
                    let Some(mut saved_att) =
                        existing_attachments.remove(&(saved_cipher.uuid.clone(), lower_id.clone()))
                    else {
                        if existing_attachment_ids.contains(&lower_id) {
                            warn!("Attachment is not owned by the cipher");
                            continue;
                        }
                        warn!("Attachment {} doesn't exist", id.escape_debug());
                        continue;
                    };
                    saved_att.akey = Some(att_data.key);
                    saved_att.file_name = att_data.file_name;
                    updated_attachments.push(saved_att);
                }
            }
            updated_ciphers.push((saved_cipher, state.folder_id, state.favorite, state.archive));
        }
    }
    if !existing_attachments.is_empty() {
        err!("All existing attachments must be included in the rotation");
    }

    let password_hint_update = data
        .account_unlock_data
        .master_password_unlock_data
        .master_password_hint
        .as_ref()
        .map(|hint| {
            let cleaned = clean_password_hint(Some(hint));
            enforce_password_hint_setting(cleaned.as_ref())?;
            Ok::<Option<String>, crate::Error>(cleaned)
        })
        .transpose()?;

    // Update user data and rotate device refresh tokens in the same atomic batch.
    let mut user = headers.user;
    let old_security_stamp = user.security_stamp.clone();
    let old_password_hash = user.password_hash.clone();
    user.private_key = Some(data.account_keys.user_key_encrypted_account_private_key);
    // The old id names a key that no longer exists, so it is replaced even when the new key has none.
    user.key_id = data.new_user_key_id;
    if let Some(password_hint) = password_hint_update {
        user.password_hint = password_hint;
    }
    user.apply_password_change(
        &data.account_unlock_data.master_password_unlock_data.master_key_authentication_hash,
        Some(data.account_unlock_data.master_password_unlock_data.master_key_encrypted_user_key),
        true,
        None,
    )
    .await?;

    let mut queries = Vec::new();
    queries.extend(Folder::update_many_queries(&mut updated_folders, &user.uuid, &conn));
    queries.extend(DbSend::rotate_keys_queries(&mut updated_sends, &user.uuid, &conn));
    queries.extend(Attachment::update_keys_and_names_queries(&updated_attachments, &user.uuid, &conn));
    queries.extend(Cipher::update_many_with_user_state_queries(&mut updated_ciphers, &user.uuid, &conn));
    queries.push(Device::rotate_refresh_tokens_query(&user.uuid, &conn));
    queries.push(AuthRequest::delete_all_by_user_query(&user.uuid, &conn));
    let user_idx = queries.len();
    queries.push(user.update_rotated_keys_query(&old_security_stamp, &old_password_hash, &conn));

    let results = conn.batch_results(queries).await.map_res("Error rotating account encryption key")?;
    if !User::was_updated(&results[user_idx])? {
        err!("Error rotating account encryption key")
    }

    nt.send_logout(&user, Some(&headers.device), &conn).await;
    Ok(())
}

fn set_kdf_data(user: &mut User, data: &KDFData) -> EmptyResult {
    if data.kdf == UserKdfType::Pbkdf2 as i32 {
        if data.kdf_iterations < 100_000 {
            err!("PBKDF2 KDF iterations must be at least 100000.")
        }
        user.client_kdf_memory = None;
        user.client_kdf_parallelism = None;
    } else if data.kdf == UserKdfType::Argon2id as i32 {
        if data.kdf_iterations < 1 {
            err!("Argon2 KDF iterations must be at least 1.")
        }
        if let Some(m) = data.kdf_memory {
            if !(15..=1024).contains(&m) {
                err!("Argon2 memory must be between 15 MB and 1024 MB.")
            }
            user.client_kdf_memory = data.kdf_memory;
        } else {
            err!("Argon2 memory parameter is required.")
        }
        if let Some(p) = data.kdf_parallelism {
            if !(1..=16).contains(&p) {
                err!("Argon2 parallelism must be between 1 and 16.")
            }
            user.client_kdf_parallelism = data.kdf_parallelism;
        } else {
            err!("Argon2 parallelism parameter is required.")
        }
    } else {
        err!("Unsupported KDF type.")
    }
    user.client_kdf_iter = data.kdf_iterations;
    user.client_kdf_type = data.kdf;

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyIdData {
    user_key_id: KeyId,
}

#[worker::send]
async fn post_user_key(data: Json<KeyIdData>, headers: Headers, conn: DbConn) -> EmptyResult {
    let mut user = headers.user;
    if user.key_id.is_some() {
        err_code!("Unexpected data", StatusCode::UNPROCESSABLE_ENTITY.as_u16());
    }

    user.key_id = Some(data.into_inner().user_key_id);
    if !user.set_key_id_if_missing(&conn).await? {
        err_code!("Unexpected data", StatusCode::UNPROCESSABLE_ENTITY.as_u16());
    }
    Ok(())
}

#[worker::send]
async fn post_sstamp(data: Json<PasswordOrOtpData>, headers: Headers, conn: DbConn, nt: Notify) -> EmptyResult {
    let data: PasswordOrOtpData = data.into_inner();
    let mut user = headers.user;

    data.validate(&user, true, &conn).await?;

    user.security_stamp = get_uuid();
    user.reset_stamp_exception();

    // Capture active push UUIDs atomically in the same batch right before deleting devices.
    let mut queries = Vec::with_capacity(4);
    if CONFIG.push_enabled() {
        queries.push(Device::find_push_uuids_by_user_query(&user.uuid, &conn));
    }
    let user_idx = queries.len();
    queries.push(User::update_security_stamp_query(&user.uuid, &user.security_stamp, &conn));
    queries.push(Device::delete_all_by_user_query(&user.uuid, &conn));
    queries.push(AuthRequest::delete_all_by_user_query(&user.uuid, &conn));

    let results = conn.batch_results(queries).await.map_res("Error deauthorizing sessions")?;
    if !User::was_updated(&results[user_idx])? {
        err!("Error deauthorizing sessions")
    }
    let push_ids = if CONFIG.push_enabled() {
        Device::push_uuids_from_result(&results[0])?
    } else {
        Vec::new()
    };

    nt.send_logout_and_unregister(&user, None, push_ids).await;

    Ok(())
}

const EMAIL_CHANGE_COOLDOWN_SECS: i64 = 30;
const MAX_EMAIL_CHANGE_CAS_RETRIES: usize = 8;

/// Metadata stored as JSON in `users.email_new_token` so email-change OTPs have server-enforced
/// expiration, attempt limits, and resend cooldown without changing the upstream D1 schema.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct EmailChangeTokenData {
    token: String,
    sent: i64,
    attempts: u64,
}

impl EmailChangeTokenData {
    fn new(token: String) -> Self {
        Self {
            token,
            sent: Utc::now().timestamp(),
            attempts: 0,
        }
    }

    fn from_stored(raw: &str, fallback_sent: i64) -> Self {
        serde_json::from_str(raw).unwrap_or_else(|_| Self {
            token: raw.to_owned(),
            sent: fallback_sent,
            attempts: 0,
        })
    }

    fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap()
    }

    fn is_expired(&self, max_time_secs: i64, now: chrono::NaiveDateTime) -> bool {
        let Some(dt) = DateTime::from_timestamp(self.sent, 0) else {
            return true;
        };
        let Some(delta) = TimeDelta::try_seconds(max_time_secs) else {
            return true;
        };
        let Some(expires_at) = dt.naive_utc().checked_add_signed(delta) else {
            return true;
        };
        expires_at < now
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmailTokenData {
    master_password_hash: String,
    new_email: String,
}

#[worker::send]
async fn post_email_token(data: Json<EmailTokenData>, headers: Headers, conn: DbConn) -> EmptyResult {
    if !CONFIG.email_change_allowed() {
        err!("Email change is not allowed.");
    }

    let data: EmailTokenData = data.into_inner();
    let new_email = data.new_email.trim().to_lowercase();
    if !is_valid_email(&new_email) {
        err!("Invalid email address");
    }

    let user = headers.user;

    crate::ratelimit::check_limit_login_2fa(&user.uuid).await?;

    if !user.check_valid_password(&data.master_password_hash).await {
        err!("Invalid password")
    }

    if let Some(existing_raw) = user.email_new_token.as_deref() {
        let existing = EmailChangeTokenData::from_stored(existing_raw, user.updated_at.and_utc().timestamp());
        if Utc::now().timestamp() - existing.sent < EMAIL_CHANGE_COOLDOWN_SECS {
            err!("Please wait before requesting another email change token");
        }
    }

    if CONFIG.mail_enabled() {
        crate::ratelimit::check_limit_email_recipient(&new_email).await?;
    }

    if let Some(existing_user) = User::find_by_mail(&new_email, &conn).await {
        if CONFIG.mail_enabled() {
            // check if existing_user has already registered
            if existing_user.password_hash.is_empty() {
                // inform an invited user about how to delete their temporary account if the
                // request was done intentionally and they want to update their mail address
                if let Err(e) = mail::send_change_email_invited(&new_email, &user.email).await {
                    error!("Error sending change-email-invited email: {e:#?}");
                }
            } else {
                // inform existing user about the failed attempt to change their mail address
                if let Err(e) = mail::send_change_email_existing(&new_email, &user.email).await {
                    error!("Error sending change-email-existing email: {e:#?}");
                }
            }
        }
        err!("Email already in use");
    }

    if !CONFIG.is_email_domain_allowed(&new_email) {
        err!("Email domain not allowed");
    }

    let token = crypto::generate_email_token(6);
    let stored_token = EmailChangeTokenData::new(token.clone()).to_json();

    // Atomically claim the new token slot before sending mail so concurrent requests cannot both
    // pass cooldown and email conflicting codes.
    if !User::claim_email_change_pending(&user.uuid, user.email_new_token.as_deref(), &new_email, &stored_token, &conn)
        .await?
    {
        err!("Please wait before requesting another email change token");
    }

    if CONFIG.mail_enabled()
        && let Err(e) = mail::send_change_email(&new_email, &token).await
    {
        drop(User::clear_email_change_if_matches(&user.uuid, &new_email, &stored_token, &conn).await);
        return Err(e);
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangeEmailData {
    master_password_hash: String,
    new_email: String,

    key: String,
    new_master_password_hash: String,
    token: NumberOrString,
}

#[worker::send]
async fn post_email(data: Json<ChangeEmailData>, headers: Headers, conn: DbConn, nt: Notify) -> EmptyResult {
    if !CONFIG.email_change_allowed() {
        err!("Email change is not allowed.");
    }

    let data: ChangeEmailData = data.into_inner();
    let new_email = data.new_email.trim().to_lowercase();
    if !is_valid_email(&new_email) {
        err!("Invalid email address");
    }
    if !CONFIG.is_email_domain_allowed(&new_email) {
        err!("Email domain not allowed");
    }

    let mut user = headers.user;

    crate::ratelimit::check_limit_login_2fa(&user.uuid).await?;

    if !user.check_valid_password(&data.master_password_hash).await {
        err!("Invalid password")
    }

    if User::find_by_mail(&new_email, &conn).await.is_some() {
        err!("Email already in use");
    }

    let submitted_token = data.token.into_string();
    let attempts_limit = u64::from(CONFIG.email_attempts_limit());
    let max_time = i64::from(CONFIG.email_expiration_time());

    let (expected_email_new, expected_email_new_token) = if CONFIG.mail_enabled() {
        let mut verified = None;
        for attempt in 0..MAX_EMAIL_CHANGE_CAS_RETRIES {
            if attempt > 0 {
                let Some(reloaded) = User::find_by_uuid(&user.uuid, &conn).await else {
                    err!("No email change pending")
                };
                user = reloaded;
            }
            let Some(pending_email) = user.email_new.clone() else {
                err!("No email change pending")
            };
            if !pending_email.eq_ignore_ascii_case(&new_email) {
                err!("Email change mismatch");
            }
            let Some(raw_token) = user.email_new_token.clone() else {
                err!("No email change pending")
            };

            let mut token_data = EmailChangeTokenData::from_stored(&raw_token, user.updated_at.and_utc().timestamp());
            if token_data.attempts >= attempts_limit || token_data.is_expired(max_time, Utc::now().naive_utc()) {
                drop(User::clear_email_change_if_matches(&user.uuid, &pending_email, &raw_token, &conn).await);
                err!("Token has expired");
            }

            if !crypto::ct_eq(&token_data.token, &submitted_token) {
                token_data.attempts = token_data.attempts.saturating_add(1);
                let recorded = if token_data.attempts >= attempts_limit {
                    User::clear_email_change_if_matches(&user.uuid, &pending_email, &raw_token, &conn).await?
                } else {
                    let updated = token_data.to_json();
                    User::compare_and_swap_email_new_token(&user.uuid, &pending_email, &raw_token, &updated, &conn)
                        .await?
                };
                if recorded {
                    err!("Token mismatch");
                }
                continue;
            }

            verified = Some((pending_email, Some(raw_token)));
            break;
        }
        let Some(matched) = verified else {
            err!("Token mismatch")
        };
        user.verified_at = Some(Utc::now().naive_utc());
        matched
    } else {
        let Some(pending_email) = user.email_new.clone() else {
            err!("No email change pending")
        };
        if !pending_email.eq_ignore_ascii_case(&new_email) {
            err!("Email change mismatch");
        }
        user.verified_at = None;
        (pending_email, user.email_new_token.clone())
    };

    user.email = new_email;
    user.email_new = None;
    user.email_new_token = None;

    user.apply_password_change(&data.new_master_password_hash, Some(data.key), true, None).await?;

    // Guard device rotation, auth-request cleanup, and user update on the pending token still
    // matching so concurrent email-change submissions cannot both succeed.
    let queries = vec![
        Device::rotate_refresh_tokens_if_email_change_matches_query(
            &user.uuid,
            &expected_email_new,
            expected_email_new_token.as_deref(),
            &conn,
        ),
        AuthRequest::delete_all_by_user_if_email_change_matches_query(
            &user.uuid,
            &expected_email_new,
            expected_email_new_token.as_deref(),
            &conn,
        ),
        user.apply_email_change_query(&expected_email_new, expected_email_new_token.as_deref(), &conn)?,
    ];
    let results = conn.batch_results(queries).await.map_res("Error saving email change")?;
    if !User::was_row_updated(&results[2], "Error saving email change")? {
        err!("No email change pending")
    }

    nt.send_logout(&user, None, &conn).await;

    Ok(())
}

#[worker::send]
async fn post_verify_email(headers: Headers, conn: DbConn) -> EmptyResult {
    let user = headers.user;

    if !CONFIG.mail_enabled() {
        err!("Cannot verify email address");
    }

    crate::ratelimit::check_limit_user_action("verify-email", &user.uuid).await?;
    crate::ratelimit::check_limit_email_recipient(&user.email).await?;

    let now = Utc::now().naive_utc();
    let cutoff = now - TimeDelta::seconds(EMAIL_CHANGE_COOLDOWN_SECS);
    if !User::claim_verify_email_cooldown(&user.uuid, now, cutoff, &conn).await? {
        err!("Please wait before requesting another verification email");
    }

    if let Err(e) = mail::send_verify_email(&user.email, &user.uuid).await {
        drop(User::release_verify_email_cooldown(&user.uuid, now, user.last_verifying_at, &conn).await);
        return Err(e);
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifyEmailTokenData {
    user_id: UserId,
    token: String,
}

#[worker::send]
async fn post_verify_email_token(
    _ip: RateLimitedClientIp,
    data: Json<VerifyEmailTokenData>,
    conn: DbConn,
) -> EmptyResult {
    let data: VerifyEmailTokenData = data.into_inner();

    let Ok(claims) = decode_verify_email(&data.token) else {
        err!("Invalid claim")
    };
    if claims.sub != *data.user_id {
        err!("Invalid claim");
    }

    let Some(user) = User::find_by_uuid(&data.user_id, &conn).await else {
        err!("Invalid claim")
    };
    if !claims.email.eq_ignore_ascii_case(&user.email) {
        err!("Invalid claim");
    }
    if !User::mark_email_verified(&user.uuid, &claims.email, Utc::now().naive_utc(), &conn).await? {
        err!("Invalid claim");
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteRecoverData {
    email: String,
}

#[worker::send]
async fn post_delete_recover(
    _ip: RateLimitedEmailIp,
    data: Json<DeleteRecoverData>,
    conn: DbConn,
    ctx: WorkerCtx,
) -> EmptyResult {
    let data: DeleteRecoverData = data.into_inner();

    if CONFIG.mail_enabled() {
        crate::ratelimit::check_limit_email_recipient(&data.email).await?;
        if let Some(user) = User::find_by_mail(&data.email, &conn).await {
            // Dispatch asynchronously so known and unknown addresses take equivalent response paths.
            ctx.wait_until(async move {
                if let Err(e) = mail::send_delete_account(&user.email, &user.uuid).await {
                    error!("Error sending delete account email: {e:#?}");
                }
            });
        }
        Ok(())
    } else {
        // We don't support sending emails, but we shouldn't allow anybody
        // to delete accounts without at least logging in... And if the user
        // cannot remember their password then they will need to contact
        // the administrator to delete it...
        err!("Please contact the administrator to delete your account");
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteRecoverTokenData {
    user_id: UserId,
    token: String,
}

#[worker::send]
async fn post_delete_recover_token(
    _ip: RateLimitedClientIp,
    data: Json<DeleteRecoverTokenData>,
    conn: DbConn,
    nt: Notify,
) -> EmptyResult {
    let data: DeleteRecoverTokenData = data.into_inner();

    let Ok(claims) = decode_delete(&data.token) else {
        err!("Invalid claim")
    };

    let Some(user) = User::find_by_uuid(&data.user_id, &conn).await else {
        err!("User doesn't exist")
    };

    if claims.sub != *user.uuid {
        err!("Invalid claim");
    }

    delete_user_and_cleanup(&user, &conn, &nt).await
}

pub(crate) async fn delete_user_and_cleanup(user: &User, conn: &DbConn, nt: &Notify) -> EmptyResult {
    // Capture active push UUIDs and stored R2 keys atomically in the same batch right before deleting rows.
    let capture_push = CONFIG.push_enabled();
    let capture_r2 = storage::is_configured();
    let mut queries = Vec::with_capacity(23);
    let push_query_idx = capture_push.then(|| {
        queries.push(Device::find_push_uuids_by_user_query(&user.uuid, conn));
        queries.len() - 1
    });
    let r2_indices = capture_r2.then(|| {
        let att_idx = queries.len();
        queries.push(Attachment::find_keys_by_personal_user_query(&user.uuid, conn));
        let send_idx = queries.len();
        queries.push(DbSend::find_file_sends_by_user_query(&user.uuid, conn));
        (att_idx, send_idx)
    });
    queries.extend(user.delete_queries(conn));

    let results = conn.batch_results(queries).await.map_res("Error deleting user")?;
    let push_ids = match push_query_idx {
        Some(idx) => Device::push_uuids_from_result(&results[idx])?,
        None => Vec::new(),
    };
    if let Some((att_idx, send_idx)) = r2_indices {
        let mut r2_keys = Attachment::keys_from_result(&results[att_idx])?;
        let (send_keys, send_prefixes) = DbSend::storage_cleanup_from_result(&results[send_idx])?;
        r2_keys.extend(send_keys);
        if let Err(e) = storage::delete_keys(&r2_keys).await {
            warn!("Error deleting R2 files after account deletion: {e:?}");
        }
        for prefix in send_prefixes {
            if let Err(e) = storage::delete_prefix(&prefix).await {
                warn!("Error deleting R2 send prefix '{prefix}' after account deletion: {e:?}");
            }
        }
    }

    nt.send_logout_and_unregister(user, None, push_ids).await;
    Ok(())
}

#[worker::send]
async fn post_delete_account(data: Json<PasswordOrOtpData>, headers: Headers, conn: DbConn, nt: Notify) -> EmptyResult {
    delete_account(data, headers, conn, nt).await
}

#[worker::send]
async fn delete_account(data: Json<PasswordOrOtpData>, headers: Headers, conn: DbConn, nt: Notify) -> EmptyResult {
    let data: PasswordOrOtpData = data.into_inner();
    let user = headers.user;

    data.validate(&user, true, &conn).await?;

    delete_user_and_cleanup(&user, &conn, &nt).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasswordHintData {
    email: String,
}

#[worker::send]
async fn password_hint(
    _ip: RateLimitedEmailIp,
    data: Json<PasswordHintData>,
    conn: DbConn,
    ctx: WorkerCtx,
) -> EmptyResult {
    const NO_HINT: &str = "Sorry, you have no password hint...";

    if !CONFIG.password_hints_allowed() || (!CONFIG.mail_enabled() && !CONFIG.show_password_hint()) {
        err!("This server is not configured to provide password hints.");
    }

    let data: PasswordHintData = data.into_inner();
    let email = &data.email;
    if CONFIG.mail_enabled() {
        crate::ratelimit::check_limit_email_recipient(email).await?;
    }

    match User::find_by_mail(email, &conn).await {
        None => {
            // To prevent user enumeration, return the same response as for an existing user.
            if CONFIG.mail_enabled() {
                Ok(())
            } else {
                err!(NO_HINT);
            }
        }
        Some(user) => {
            let hint: Option<String> = user.password_hint;
            if CONFIG.mail_enabled() {
                // Dispatch asynchronously and log delivery failures internally so neither timing
                // nor recipient-dependent transport errors expose account existence.
                let address = user.email;
                ctx.wait_until(async move {
                    if let Err(e) = mail::send_password_hint(&address, hint).await {
                        error!("Error sending password hint email: {e:#?}");
                    }
                });
                Ok(())
            } else if let Some(hint) = hint {
                err_silent!(format!("Your password hint is: {hint}"));
            } else {
                err!(NO_HINT);
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecretVerificationRequest {
    master_password_hash: String,
}

#[worker::send]
async fn verify_password(data: Json<SecretVerificationRequest>, headers: Headers, conn: DbConn) -> JsonResult {
    let data: SecretVerificationRequest = data.into_inner();
    let mut user = headers.user;

    crate::ratelimit::check_limit_user_password(&user.uuid).await?;

    if !user.check_valid_password(&data.master_password_hash).await {
        err!("Invalid password")
    }

    kdf_upgrade(&mut user, &data.master_password_hash, &conn).await?;

    Ok(Json(master_password_policy(&user, &conn)))
}

async fn update_api_key(data: Json<PasswordOrOtpData>, rotate: bool, headers: Headers, conn: DbConn) -> JsonResult {
    let data: PasswordOrOtpData = data.into_inner();
    let mut user = headers.user;

    data.validate(&user, true, &conn).await?;

    if rotate {
        user.api_key = Some(crypto::generate_api_key());
        user.update_api_key(&conn).await?;
    } else if user.api_key.as_deref().is_none_or(str::is_empty) {
        user.ensure_api_key(&crypto::generate_api_key(), &conn).await?;
    }

    Ok(Json(json!({
        "apiKey": user.api_key,
        "revisionDate": format_date(&user.updated_at),
        "object": "apiKey",
    })))
}

#[worker::send]
async fn post_api_key(data: Json<PasswordOrOtpData>, headers: Headers, conn: DbConn) -> JsonResult {
    update_api_key(data, false, headers, conn).await
}

#[worker::send]
async fn rotate_api_key(data: Json<PasswordOrOtpData>, headers: Headers, conn: DbConn) -> JsonResult {
    update_api_key(data, true, headers, conn).await
}

#[worker::send]
async fn revision_date(headers: Headers) -> JsonResult {
    let revision_date = headers.user.updated_at.and_utc().timestamp_millis();
    Ok(Json(json!(revision_date)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreloginData {
    email: String,
}

/// Like upstream, an unknown email gets KDF settings picked from a list of common ones by a keyed hash of the email,
/// so they stay the same between requests. The salt stays null, as for existing users.
fn unknown_email_kdf(email: &str) -> (i32, i32, Option<i32>, Option<i32>) {
    const PBKDF2: i32 = UserKdfType::Pbkdf2 as i32;
    const ARGON2ID: i32 = UserKdfType::Argon2id as i32;
    // Same list as upstream, the default is in it twice to give it more weight
    const KDF_SETTINGS: [(i32, i32, Option<i32>, Option<i32>); 6] = [
        (User::CLIENT_KDF_TYPE_DEFAULT, User::CLIENT_KDF_ITER_DEFAULT, None, None),
        (User::CLIENT_KDF_TYPE_DEFAULT, User::CLIENT_KDF_ITER_DEFAULT, None, None),
        (PBKDF2, 100_000, None, None),
        (PBKDF2, 5_000, None, None),
        (ARGON2ID, 3, Some(64), Some(4)),
        (ARGON2ID, 6, Some(32), Some(4)),
    ];
    KDF_SETTINGS[crate::auth::prelogin_kdf_index(email, KDF_SETTINGS.len())]
}

pub async fn prelogin(data: Json<PreloginData>, conn: DbConn) -> JsonResult {
    let data: PreloginData = data.into_inner();
    // Normalized once, so the lookup and the settings for an unknown email use the same value
    let email = data.email.trim().to_lowercase();

    let (kdf_type, kdf_iter, kdf_mem, kdf_para) = match User::find_by_mail(&email, &conn).await {
        Some(user) => (user.client_kdf_type, user.client_kdf_iter, user.client_kdf_memory, user.client_kdf_parallelism),
        None => unknown_email_kdf(&email),
    };

    Ok(Json(json!({
        "kdf": kdf_type,
        "kdfIterations": kdf_iter,
        "kdfMemory": kdf_mem,
        "kdfParallelism": kdf_para,
        "kdfSettings": {
            "iterations": kdf_iter,
            "kdfType": kdf_type,
            "memory": kdf_mem,
            "parallelism": kdf_para
        },
        "salt": null,
    })))
}

// Change the KDF Iterations if necessary (also migrates legacy accounts above MAX_PASSWORD_ITERATIONS
// down to the configured iteration count on successful login without locking them out).
pub async fn kdf_upgrade(user: &mut User, pwd_hash: &str, conn: &DbConn) -> ApiResult<()> {
    if user.password_iterations < CONFIG.password_iterations()
        || user.password_iterations > crate::config::MAX_PASSWORD_ITERATIONS
    {
        let old_password_hash = user.password_hash.clone();
        let old_salt = user.salt.clone();
        user.password_iterations = CONFIG.password_iterations();
        user.apply_password_change(pwd_hash, None, false, None).await?;

        if let Err(e) = user.update_server_password_hash(&old_password_hash, &old_salt, conn).await {
            error!("Error updating user: {e:#?}");
        }
    }
    Ok(())
}

#[worker::send]
async fn get_known_device(device: KnownDevice, ip: ClientIp, conn: DbConn) -> JsonResult {
    crate::ratelimit::check_limit_unauthenticated(&ip.ip).await?;
    let result = if let Some(user) = User::find_by_mail(&device.email, &conn).await
        && user.enabled
    {
        Device::find_by_uuid_and_user(&device.uuid, &user.uuid, &conn).await.is_some()
    } else {
        false
    };
    Ok(Json(json!(result)))
}

struct KnownDevice {
    email: String,
    uuid: DeviceId,
}

impl<S: Send + Sync> FromRequestParts<S> for KnownDevice {
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let email = if let Some(email_b64) = header_str(&parts.headers, "X-Request-Email") {
            // Bitwarden seems to send padded Base64 strings since 2026.2.1
            // Since these values are not streamed and Headers are always split by newlines
            // we can safely ignore padding here and remove any '=' appended.
            let email_b64 = email_b64.trim_end_matches('=');

            let Ok(email_bytes) = data_encoding::BASE64URL_NOPAD.decode(email_b64.as_bytes()) else {
                return Err((StatusCode::BAD_REQUEST, "X-Request-Email value failed to decode as base64url"));
            };
            match String::from_utf8(email_bytes) {
                Ok(email) => email,
                Err(_) => {
                    return Err((StatusCode::BAD_REQUEST, "X-Request-Email value failed to decode as UTF-8"));
                }
            }
        } else {
            return Err((StatusCode::BAD_REQUEST, "X-Request-Email value is required"));
        };

        let uuid = if let Some(uuid) = header_str(&parts.headers, "X-Device-Identifier") {
            uuid.to_owned().into()
        } else {
            return Err((StatusCode::BAD_REQUEST, "X-Device-Identifier value is required"));
        };

        Ok(KnownDevice {
            email,
            uuid,
        })
    }
}

#[worker::send]
async fn get_all_devices(headers: Headers, conn: DbConn) -> JsonResult {
    let devices = Device::find_with_auth_request_by_user(&headers.user.uuid, &conn).await?;
    let devices: Vec<Value> = devices.iter().map(DeviceWithAuthRequest::to_json).collect();

    Ok(Json(json!({
        "data": devices,
        "continuationToken": null,
        "object": "list"
    })))
}

#[worker::send]
async fn get_device(device_id: DeviceId, headers: Headers, conn: DbConn) -> JsonResult {
    let Some(device) = Device::find_by_uuid_and_user(&device_id, &headers.user.uuid, &conn).await else {
        err!("No device found");
    };
    Ok(Json(device.to_json()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PushToken {
    push_token: String,
}

#[worker::send]
async fn post_device_token(device_id: DeviceId, data: Json<PushToken>, headers: Headers, conn: DbConn) -> EmptyResult {
    put_device_token(device_id, data, headers, conn).await
}

#[worker::send]
async fn put_device_token(device_id: DeviceId, data: Json<PushToken>, headers: Headers, conn: DbConn) -> EmptyResult {
    const MAX_PUSH_TOKEN_LEN: usize = 4096;
    let token = data.into_inner().push_token;
    if token.is_empty() || token.len() > MAX_PUSH_TOKEN_LEN || token.bytes().any(|b| b.is_ascii_control()) {
        err!("Invalid push token");
    }

    let mut device = if device_id == headers.device.uuid {
        headers.device
    } else if let Some(device) = Device::find_by_uuid_and_user(&device_id, &headers.user.uuid, &conn).await {
        device
    } else {
        err!(format!(
            "Error: device {} should be present before a token can be assigned",
            device_id.to_string().escape_debug()
        ))
    };

    if !CONFIG.push_enabled() || !device.is_push_device() {
        if device.push_token.as_ref() != Some(&token) {
            device.update_push_token(token, &conn).await?;
        }
        return Ok(());
    }

    // Skip the D1 write when `(push_token, push_uuid)` already match, while still re-registering
    // with the relay so tokens saved while push was disabled or migrated from SQLite self-heal.
    let already_stored = device.push_token.as_ref() == Some(&token) && device.push_uuid.is_some();
    let rollback = if already_stored {
        None
    } else {
        // Commit `(push_token, push_uuid)` to D1 before calling the relay so concurrent
        // `clear-token` requests can observe and clear it, and `register_push_device` can detect
        // and compensate if the row was cleared or superseded while `/push/register` was in flight.
        let previous_token = device.push_token.clone();
        let (push_uuid, committed_at) = device.set_push_registration(token.clone(), &conn).await?;
        Some((push_uuid, committed_at, previous_token))
    };

    if let Err(e) = register_push_device(&mut device, &conn).await {
        if let Some((push_uuid, committed_at, previous_token)) = rollback {
            device.rollback_push_token(&push_uuid, committed_at, &token, previous_token.as_deref(), &conn).await;
        }
        return Err(e);
    }

    Ok(())
}

#[worker::send]
async fn put_clear_device_token(device_id: DeviceId, headers: HeaderMap, ip: ClientIp, conn: DbConn) -> EmptyResult {
    crate::ratelimit::check_limit_unauthenticated(&ip.ip).await?;

    // Bitwarden mobile clients may call clear-token unauthenticated on logout, but when a Bearer
    // token is supplied we validate it and scope the clear strictly to the authenticated user.
    let auth_user_id = if let Some(auth_hdr) = header_str(&headers, "Authorization") {
        let Some(token) = auth_hdr.strip_prefix("Bearer ").or_else(|| auth_hdr.strip_prefix("bearer ")) else {
            err_code!("Invalid authorization header", StatusCode::UNAUTHORIZED.as_u16());
        };
        let Ok(claims) = crate::auth::decode_login(token.trim()) else {
            err_code!("Invalid token", StatusCode::UNAUTHORIZED.as_u16());
        };
        Some(claims.sub)
    } else {
        None
    };

    if !CONFIG.push_enabled() {
        return match &auth_user_id {
            Some(uid) => Device::clear_push_token_by_uuid_and_user(&device_id, uid, &conn).await,
            None => Device::clear_push_token_by_uuid(&device_id, &conn).await,
        };
    }

    let push_ids = if let Some(uid) = &auth_user_id {
        // Authenticated clear targets `(uuid, user_uuid)` (primary key: at most 1 row).
        let results = conn
            .batch_results(vec![
                Device::find_push_uuids_by_uuid_and_user_query(&device_id, uid, &conn),
                Device::clear_push_token_by_uuid_and_user_query(&device_id, uid, &conn),
            ])
            .await
            .map_res("Error clearing device push token")?;
        Device::push_uuids_from_result(&results[0])?
    } else {
        // Unauthenticated clear may match multiple rows; persist any overflow (>40) to the
        // cleanup Durable Object *before* clearing D1 so a queue failure never strands tokens.
        let initial = conn
            .batch_results(vec![Device::find_push_uuids_by_uuid_query(&device_id, &conn)])
            .await
            .map_res("Error loading device push tokens")?;
        let pre_ids = Device::push_uuids_from_result(&initial[0])?;
        if pre_ids.len() > MAX_PUSH_UNREGISTER_PER_REQUEST {
            queue_overflow_push_unregistrations(&pre_ids[MAX_PUSH_UNREGISTER_PER_REQUEST..]).await?;
        }
        let results = conn
            .batch_results(vec![
                Device::find_push_uuids_by_uuid_query(&device_id, &conn),
                Device::clear_push_token_by_uuid_query(&device_id, &conn),
            ])
            .await
            .map_res("Error clearing device push token")?;
        let mut all_ids = Device::push_uuids_from_result(&results[0])?;
        if all_ids.len() > MAX_PUSH_UNREGISTER_PER_REQUEST {
            let overflow = all_ids.split_off(MAX_PUSH_UNREGISTER_PER_REQUEST);
            queue_overflow_push_unregistrations(&overflow).await?;
        }
        all_ids
    };

    let mut first_err = None;
    for push_id in &push_ids {
        if let Err(e) = unregister_push_device(Some(push_id)).await
            && first_err.is_none()
        {
            first_err = Some(e);
        }
    }

    if let Some(e) = first_err {
        return Err(e);
    }

    Ok(())
}

#[worker::send]
async fn post_clear_device_token(device_id: DeviceId, headers: HeaderMap, ip: ClientIp, conn: DbConn) -> EmptyResult {
    put_clear_device_token(device_id, headers, ip, conn).await
}

#[worker::send]
async fn get_tasks(_client_headers: ClientHeaders) -> JsonResult {
    Ok(Json(json!({
        "data": [],
        "object": "list"
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthRequestRequest {
    access_code: String,
    device_identifier: DeviceId,
    email: String,
    public_key: String,
    // Not used for now
    // #[serde(alias = "type")]
    // _type: i32,
}

#[worker::send]
async fn post_auth_request(
    _ip: RateLimitedClientIp,
    data: Json<AuthRequestRequest>,
    client_headers: ClientHeaders,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    let data = data.into_inner();
    if data.access_code.is_empty()
        || data.access_code.len() > MAX_AUTH_REQUEST_ACCESS_CODE_LEN
        || data.public_key.is_empty()
        || data.public_key.len() > MAX_AUTH_REQUEST_KEY_LEN
    {
        err!("AuthRequest doesn't exist", "Invalid access code or public key")
    }

    // Atomically verify enabled user + device, deduplicate retries, check pending cap, and insert.
    let request_ip = client_headers.ip.ip.to_string();
    let auth_request = match AuthRequest::create_for_enabled_device(
        &data.email,
        &data.device_identifier,
        client_headers.device_type,
        &request_ip,
        &data.access_code,
        &data.public_key,
        &conn,
    )
    .await?
    {
        CreateAuthRequestResult::Created {
            auth_request,
            device,
        } => {
            nt.send_auth_request(&device.user_uuid, &auth_request.uuid, &device, &conn).await;

            log_user_event(
                EventType::UserRequestedDeviceApproval,
                &device.user_uuid,
                client_headers.device_type,
                &client_headers.ip.ip,
                &conn,
            )
            .await;

            auth_request
        }
        CreateAuthRequestResult::ExistingPending(auth_request) => auth_request,
        CreateAuthRequestResult::DuplicateAnswered => {
            err!("AuthRequest doesn't exist", "Duplicate auth request already answered")
        }
        CreateAuthRequestResult::DeviceNotFound => {
            err!("AuthRequest doesn't exist", "User or device verification failed")
        }
        CreateAuthRequestResult::TooManyPending => err!("Too many pending authentication requests"),
    };

    let mut json = auth_request.to_json();
    json["requestApproved"] = Value::Bool(false);
    Ok(Json(json))
}

#[worker::send]
async fn get_auth_request(auth_request_id: AuthRequestId, headers: Headers, conn: DbConn) -> JsonResult {
    let Some(auth_request) = AuthRequest::find_by_uuid_and_user(&auth_request_id, &headers.user.uuid, &conn).await?
    else {
        err!("AuthRequest doesn't exist", "Record not found or user uuid does not match")
    };

    if auth_request.is_expired() {
        err!("AuthRequest doesn't exist", "Auth request has expired")
    }

    Ok(Json(auth_request.to_json()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthResponseRequest {
    device_identifier: DeviceId,
    key: Option<String>,
    master_password_hash: Option<String>,
    request_approved: bool,
}

#[worker::send]
async fn put_auth_request(
    auth_request_id: AuthRequestId,
    data: Json<AuthResponseRequest>,
    headers: Headers,
    conn: DbConn,
    ant: AnonymousNotify,
    nt: Notify,
) -> JsonResult {
    let data = data.into_inner();
    let Some(mut auth_request) =
        AuthRequest::find_by_uuid_and_user(&auth_request_id, &headers.user.uuid, &conn).await?
    else {
        err!("AuthRequest doesn't exist", "Record not found or user uuid does not match")
    };

    if headers.device.uuid != data.device_identifier {
        err!("AuthRequest doesn't exist", "Device verification failed")
    }

    if auth_request.approved.is_some() {
        err!("An authentication request with the same device already exists")
    }

    if auth_request.is_expired() {
        err!("AuthRequest doesn't exist", "Auth request has expired")
    }

    let response_date = Utc::now().naive_utc();
    let response_date_utc = format_date(&response_date);

    if data.request_approved {
        let Some(key) = data.key.filter(|k| !k.is_empty() && k.len() <= MAX_AUTH_REQUEST_KEY_LEN) else {
            err!("Key is required to approve an authentication request")
        };
        if data.master_password_hash.as_deref().is_some_and(|h| h.len() > MAX_AUTH_REQUEST_MASTER_PASSWORD_HASH_LEN) {
            err!("Invalid master password hash")
        }
        if !auth_request.approve(key, data.master_password_hash, data.device_identifier, response_date, &conn).await? {
            err!("An authentication request with the same device already exists")
        }

        ant.send_auth_response(&auth_request.user_uuid, &auth_request.uuid, auth_request.expiry_timestamp()).await;
        nt.send_auth_response(&auth_request.user_uuid, &auth_request.uuid, &headers.device, &conn).await;

        log_user_event(
            EventType::OrganizationUserApprovedAuthRequest,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            &conn,
        )
        .await;
    } else {
        // If denied, there's no reason to keep the request
        if !auth_request.deny(&conn).await? {
            err!("An authentication request with the same device already exists")
        }
        auth_request.approved = Some(false);
        AnonymousNotify::close_auth_request(&auth_request.uuid).await;
        log_user_event(
            EventType::OrganizationUserRejectedAuthRequest,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            &conn,
        )
        .await;
    }

    let mut json = auth_request.to_json();
    json["responseDate"] = Value::String(response_date_utc);
    Ok(Json(json))
}

#[worker::send]
async fn get_auth_request_response(
    auth_request_id: AuthRequestId,
    uri: Uri,
    client_headers: ClientHeaders,
    conn: DbConn,
) -> JsonResult {
    crate::ratelimit::check_limit_unauthenticated(&client_headers.ip.ip).await?;

    let Some(code) = query_param_ci(&uri, "code") else {
        err!("AuthRequest doesn't exist", "Missing access code")
    };

    let Some(auth_request) = AuthRequest::find_by_uuid(&auth_request_id, &conn).await? else {
        err!("AuthRequest doesn't exist", "Record not found")
    };

    if auth_request.is_expired()
        || auth_request.authentication_date.is_some()
        || auth_request.device_type != client_headers.device_type
        || auth_request.request_ip != client_headers.ip.ip.to_string()
        || !auth_request.check_access_code(&code)
    {
        err!("AuthRequest doesn't exist", "Invalid device, IP or code")
    }

    Ok(Json(auth_request.to_json()))
}

// Now unused by newer clients, kept for compatibility with older clients
#[worker::send]
async fn get_auth_requests(headers: Headers, conn: DbConn) -> JsonResult {
    get_auth_requests_pending(headers, conn).await
}

#[worker::send]
async fn get_auth_requests_pending(headers: Headers, conn: DbConn) -> JsonResult {
    let auth_requests = AuthRequest::find_pending_by_user(&headers.user.uuid, &conn).await?;

    Ok(Json(json!({
        "data": auth_requests.iter().map(AuthRequest::to_json).collect::<Vec<Value>>(),
        "continuationToken": null,
        "object": "list"
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_change_token_parses_json_and_legacy_and_enforces_expiry() {
        let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc();
        let data = EmailChangeTokenData {
            token: "123456".to_owned(),
            sent: 1_700_000_000,
            attempts: 1,
        };
        let encoded = data.to_json();
        let decoded = EmailChangeTokenData::from_stored(&encoded, 0);
        assert_eq!(decoded, data);
        assert!(!decoded.is_expired(600, now + TimeDelta::seconds(300)));
        assert!(decoded.is_expired(600, now + TimeDelta::seconds(601)));

        let legacy = EmailChangeTokenData::from_stored("654321", 1_700_000_000);
        assert_eq!(legacy.token, "654321");
        assert_eq!(legacy.sent, 1_700_000_000);
        assert_eq!(legacy.attempts, 0);
        assert!(legacy.is_expired(600, now + TimeDelta::seconds(601)));
    }
}
