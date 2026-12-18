use axum::{Router, routing::post};
use chrono::Utc;
use data_encoding::BASE64;
use worker::{AbortSignal, Fetch, Headers as WorkerHeaders, Method, RequestInit, RequestRedirect, send::SendFuture};

use crate::{
    api::{
        ApiResult, EmptyResult, Json, JsonResult, PasswordOrOtpData,
        core::{
            log_user_event,
            two_factor::{VerificationTokenData, generate_recover_code_query},
        },
    },
    auth::{Headers, two_factor, two_factor::DuoData},
    config::is_valid_duo_host,
    crypto,
    db::{
        DbConn,
        models::{Device, EventType, TwoFactor, TwoFactorDuoContext, TwoFactorType, User, UserId},
    },
    error::MapResult,
};

const DUO_REQUEST_TIMEOUT_MS: u32 = 10_000;
const MAX_DUO_RESPONSE_BYTES: usize = 256 * 1024;

pub fn routes() -> Router {
    Router::new()
        .route("/two-factor/get-duo", post(get_duo))
        .route("/two-factor/duo", post(activate_duo).put(activate_duo_put).delete(disable_duo))
}

enum DuoStatus {
    Global(DuoData),
    // Using the global duo config
    User(DuoData),
    // Using the user's config
    Disabled(bool), // True if there is a global setting
}

impl DuoStatus {
    fn data(self) -> Option<DuoData> {
        match self {
            DuoStatus::Global(data) | DuoStatus::User(data) => Some(data),
            DuoStatus::Disabled(_) => None,
        }
    }
}

const DISABLED_MESSAGE_DEFAULT: &str = "<To use the global Duo keys, please leave these fields untouched>";

#[worker::send]
async fn get_duo(data: Json<PasswordOrOtpData>, headers: Headers, conn: DbConn) -> JsonResult {
    let data: PasswordOrOtpData = data.into_inner();
    let user = headers.user;

    data.validate(&user, false, &conn).await?;

    let (enabled, duo) = match get_user_duo_data(&user.uuid, &conn).await? {
        DuoStatus::Global(_) => (true, Some(DuoData::secret())),
        DuoStatus::User(data) => (true, Some(data.obscure())),
        DuoStatus::Disabled(true) => (false, Some(DuoData::msg(DISABLED_MESSAGE_DEFAULT))),
        DuoStatus::Disabled(false) => (false, None),
    };

    let duo_json = if let Some(data) = duo.as_ref() {
        json!({
            "enabled": enabled,
            "host": data.host,
            "clientSecret": data.sk,
            "clientId": data.ik,
        })
    } else {
        json!({
            "enabled": enabled,
            "host": null,
            "clientSecret": null,
            "clientId": null,
        })
    };

    let verification_token = two_factor::duo_token(user.uuid, duo, enabled).await;
    Ok(Json(json!({
        "duo": duo_json,
        "userVerificationToken": verification_token,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnableDuoData {
    host: String,
    client_secret: String,
    client_id: String,
    user_verification_token: String,
}

impl From<EnableDuoData> for DuoData {
    fn from(d: EnableDuoData) -> Self {
        Self {
            host: d.host.trim().to_ascii_lowercase(),
            ik: d.client_id.trim().to_owned(),
            sk: d.client_secret.trim().to_owned(),
        }
    }
}

fn check_duo_fields_custom(data: &EnableDuoData) -> bool {
    fn empty_or_default(s: &str) -> bool {
        let st = s.trim();
        st.is_empty() || s == DISABLED_MESSAGE_DEFAULT
    }

    !empty_or_default(&data.host) && !empty_or_default(&data.client_secret) && !empty_or_default(&data.client_id)
}

#[worker::send]
async fn activate_duo(headers: Headers, data: Json<EnableDuoData>, conn: DbConn) -> JsonResult {
    let data: EnableDuoData = data.into_inner();
    let user = headers.user;

    crate::ratelimit::check_limit_user_action("2fa-setup", &user.uuid).await?;

    two_factor::validate_duo(&data.user_verification_token, &user.uuid, None, false)?;

    let existing = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::Duo, &conn).await?;
    if let Some(ref existing_tf) = existing
        && !matches!(to_user_duo_data(existing_tf), DuoStatus::Disabled(_))
    {
        err!("Duo 2FA is already enabled");
    }

    let (data, data_str) = if check_duo_fields_custom(&data) {
        let data_req: DuoData = data.into();
        if !is_valid_duo_host(&data_req.host) {
            err!("Invalid Duo API hostname");
        }
        let data_str = serde_json::to_string(&data_req)?;
        duo_api_request("GET", "/auth/v2/check", "", &data_req).await.map_res("Failed to validate Duo credentials")?;
        (data_req.obscure(), data_str)
    } else if DuoData::global().is_some() {
        (DuoData::secret(), String::new())
    } else {
        err!("Global Duo credentials are not configured");
    };

    // Never overwrite an active Duo configuration with a stale `enabled: false` token; only insert
    // fresh or replace an already-disabled stale row via CAS (re-enabling `enabled = 1`), batched
    // with recovery code generation.
    let results = if let Some(existing_tf) = existing {
        conn.batch_results(vec![
            existing_tf.compare_and_swap_data_and_enable_query(&existing_tf.data, &data_str, &conn),
            generate_recover_code_query(&user, &conn),
        ])
        .await
        .map_res("Error saving Duo twofactor")?
    } else {
        let twofactor = TwoFactor::new(user.uuid.clone(), TwoFactorType::Duo, data_str);
        conn.batch_results(vec![twofactor.insert_new_query(&conn), generate_recover_code_query(&user, &conn)])
            .await
            .map_res("Error saving Duo twofactor")?
    };
    if !TwoFactor::row_affected(&results[0])? {
        err!("Duo 2FA is already enabled");
    }

    log_user_event(EventType::UserUpdated2fa, &user.uuid, headers.device.atype, &headers.ip.ip, &conn).await;

    Ok(Json(json!({
        "duo": json!({
            "enabled": true,
            "host": data.host,
            "clientSecret": data.sk,
            "clientId": data.ik,
        }),
    })))
}

#[worker::send]
async fn activate_duo_put(headers: Headers, data: Json<EnableDuoData>, conn: DbConn) -> JsonResult {
    activate_duo(headers, data, conn).await
}

#[worker::send]
async fn disable_duo(data: Json<VerificationTokenData>, headers: Headers, conn: DbConn) -> EmptyResult {
    let user = headers.user;

    if let Some(twofactor) = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::Duo, &conn).await? {
        // Apply the same transformation as in `get_duo` to check we are disabling the correct one
        let (enabled, duo) = match to_user_duo_data(&twofactor) {
            DuoStatus::Global(_) => (true, Some(DuoData::secret())),
            DuoStatus::User(data) => (true, Some(data.obscure())),
            DuoStatus::Disabled(_) => (false, None),
        };

        two_factor::validate_duo(&data.user_verification_token, &user.uuid, duo.as_ref(), enabled)?;

        let results = conn
            .batch_results(vec![
                Device::clear_twofactor_remember_if_factor_matches_query(
                    &user.uuid,
                    &twofactor,
                    &twofactor.data,
                    &conn,
                ),
                twofactor.delete_if_data_matches_query(&twofactor.data, &conn),
                TwoFactorDuoContext::delete_all_by_user_email_query(&user.email, &conn),
            ])
            .await
            .map_res("Error deleting Duo twofactor")?;
        if !TwoFactor::row_affected(&results[1])? {
            err!("Duo configuration changed concurrently, please try again");
        }
        log_user_event(EventType::UserDisabled2fa, &user.uuid, headers.device.atype, &headers.ip.ip, &conn).await;
    } else {
        two_factor::validate_duo(&data.user_verification_token, &user.uuid, None, false)?;
    }

    Ok(())
}

#[derive(Deserialize)]
struct DuoCheckResponse {
    stat: String,
}

async fn duo_api_request(method: &str, path: &str, params: &str, data: &DuoData) -> EmptyResult {
    if !is_valid_duo_host(&data.host) {
        err!("Invalid Duo API hostname");
    }

    // https://duo.com/docs/authapi#api-details
    let url = format!("https://{}{path}", data.host);
    let dt = Utc::now().to_rfc2822();
    let username = &data.ik;
    let fields = [&dt, method, &data.host, path, params];
    let password = crypto::hmac_sign(&data.sk, &fields.join("\n"));
    let auth_header = format!("Basic {}", BASE64.encode(format!("{username}:{password}").as_bytes()));
    let worker_method = match method {
        "POST" => Method::Post,
        _ => Method::Get,
    };

    let (status, body) = SendFuture::new(async move {
        let headers = WorkerHeaders::new();
        headers.set("Authorization", &auth_header)?;
        headers.set("User-Agent", "vwcf:Duo/1.0 (Rust)")?;
        headers.set("Date", &dt)?;

        let mut init = RequestInit::new();
        init.with_method(worker_method).with_headers(headers).with_redirect(RequestRedirect::Manual);

        let req = worker::Request::new_with_init(&url, &init)?;
        let signal = AbortSignal::from(web_sys::AbortSignal::timeout_with_u32(DUO_REQUEST_TIMEOUT_MS));
        let mut resp = Fetch::Request(req).send_with_signal(&signal).await?;
        let status = resp.status_code();
        let bytes = crate::util::read_worker_response_bounded(&mut resp, MAX_DUO_RESPONSE_BYTES).await?;
        Ok::<_, worker::Error>((status, bytes))
    })
    .await
    .map_err(|e| crate::Error::new("Failed to reach Duo API", e.to_string()))?;

    if !(200..300).contains(&status) {
        err!(format!("Duo API returned HTTP {status}"));
    }

    let parsed: DuoCheckResponse =
        serde_json::from_slice(&body).map_err(|e| crate::Error::new("Invalid Duo API response", e.to_string()))?;
    if parsed.stat != "OK" {
        err!(format!("Duo API returned stat '{}'", parsed.stat));
    }

    Ok(())
}

async fn get_user_duo_data(user_id: &UserId, conn: &DbConn) -> ApiResult<DuoStatus> {
    // If the user doesn't have an entry, disabled
    let Some(twofactor) = TwoFactor::find_by_user_and_type(user_id, TwoFactorType::Duo, conn).await? else {
        return Ok(DuoStatus::Disabled(DuoData::global().is_some()));
    };

    Ok(to_user_duo_data(&twofactor))
}

fn to_user_duo_data(twofactor: &TwoFactor) -> DuoStatus {
    // Only empty `data` rows opt into global Duo credentials; invalid non-empty per-user rows
    // must never silently fall back to global credentials.
    if twofactor.data.is_empty() {
        return match DuoData::global() {
            Some(global) => DuoStatus::Global(global),
            None => DuoStatus::Disabled(false),
        };
    }

    if let Ok(mut data) = serde_json::from_str::<DuoData>(&twofactor.data)
        && is_valid_duo_host(&data.host)
        && !data.ik.is_empty()
        && !data.sk.is_empty()
    {
        data.host = data.host.trim().to_ascii_lowercase();
        return DuoStatus::User(data);
    }

    DuoStatus::Disabled(DuoData::global().is_some())
}

pub(crate) async fn get_duo_keys_email(email: &str, conn: &DbConn) -> ApiResult<(String, String, String)> {
    let data = match User::find_by_mail(email, conn).await {
        Some(u) => get_user_duo_data(&u.uuid, conn).await?.data(),
        None => DuoData::global(),
    }
    .map_res("Can't fetch Duo Keys")?;

    Ok((data.ik, data.sk, data.host))
}
