use axum::{Router, routing::post};
use serde_json::Value;
use worker::{AbortSignal, Fetch, Headers as WorkerHeaders, Method, RequestInit, RequestRedirect, send::SendFuture};
use yubico_ng::{
    Verifier, YubicoError,
    config::Config,
    transport::{AsyncTransport, Response},
};

use crate::{
    CONFIG,
    api::{
        EmptyResult, Json, JsonResult, PasswordOrOtpData,
        core::{
            log_user_event,
            two_factor::{VerificationTokenData, generate_recover_code_query},
        },
    },
    auth::{Headers, two_factor},
    db::{
        DbConn,
        models::{Device, EventType, TwoFactor, TwoFactorType},
    },
    error::{Error, MapResult},
};

const YUBICO_REQUEST_TIMEOUT_MS: u32 = 10_000;
const MAX_YUBICO_RESPONSE_BYTES: usize = 256 * 1024;

pub fn routes() -> Router {
    Router::new()
        .route("/two-factor/get-yubikey", post(generate_yubikey))
        .route("/two-factor/yubikey", post(activate_yubikey).put(activate_yubikey_put).delete(delete_yubikeys))
}

struct WorkerYubicoTransport;

impl AsyncTransport for WorkerYubicoTransport {
    type Error = YubicoError;

    fn yubico_get(&self, url: &str) -> impl Future<Output = Result<Response, Self::Error>> + Send {
        let url = url.to_owned();
        SendFuture::new(async move {
            let headers = WorkerHeaders::new();
            headers.set("User-Agent", "vwcf").map_err(YubicoError::transport)?;

            let mut init = RequestInit::new();
            init.with_method(Method::Get).with_headers(headers).with_redirect(RequestRedirect::Manual);

            let req = worker::Request::new_with_init(&url, &init).map_err(YubicoError::transport)?;
            let signal = AbortSignal::from(web_sys::AbortSignal::timeout_with_u32(YUBICO_REQUEST_TIMEOUT_MS));
            let mut resp = Fetch::Request(req).send_with_signal(&signal).await.map_err(YubicoError::transport)?;
            let status = resp.status_code();
            let bytes = crate::util::read_worker_response_bounded(&mut resp, MAX_YUBICO_RESPONSE_BYTES)
                .await
                .map_err(YubicoError::transport)?;
            let body = String::from_utf8(bytes).map_err(YubicoError::transport)?;
            Ok(Response {
                status,
                body,
            })
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnableYubikeyData {
    key1: Option<String>,
    key2: Option<String>,
    key3: Option<String>,
    key4: Option<String>,
    key5: Option<String>,
    nfc: bool,
    user_verification_token: String,
}

#[derive(Deserialize, Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct YubikeyMetadata {
    #[serde(rename = "keys", alias = "Keys")]
    keys: Vec<String>,
    #[serde(rename = "nfc", alias = "Nfc")]
    pub nfc: bool,
}

fn parse_yubikeys(data: &EnableYubikeyData) -> Vec<String> {
    let data_keys = [&data.key1, &data.key2, &data.key3, &data.key4, &data.key5];
    data_keys.into_iter().flatten().map(|e| e.trim()).filter(|e| !e.is_empty()).map(str::to_owned).collect()
}

fn jsonify_yubikeys(yubikeys: Vec<String>) -> Value {
    let mut result = Value::Object(serde_json::Map::new());

    for (i, key) in yubikeys.into_iter().enumerate() {
        result[format!("Key{}", i + 1)] = Value::String(key);
    }

    result
}

fn get_yubico_credentials() -> Result<(String, String), Error> {
    if !CONFIG._enable_yubico() {
        err!("Yubico support is disabled");
    }

    if let (Some(id), Some(secret)) = (CONFIG.yubico_client_id(), CONFIG.yubico_secret_key()) {
        Ok((id, secret))
    } else {
        err!("`YUBICO_CLIENT_ID` or `YUBICO_SECRET_KEY` environment variable is not set. Yubikey OTP Disabled")
    }
}

async fn verify_yubikey_otp(otp: String) -> EmptyResult {
    let (yubico_id, yubico_secret) = get_yubico_credentials()?;

    let mut config = Config::default().set_client_id(yubico_id).set_key(yubico_secret)?;
    if let Some(yubico_server) = CONFIG.yubico_server() {
        config = config.set_api_host(yubico_server);
    }

    let verifier = Verifier::with_client(config, WorkerYubicoTransport)?;
    verifier.verify(otp).await.map_res("Failed to verify OTP")
}

#[worker::send]
async fn generate_yubikey(data: Json<PasswordOrOtpData>, headers: Headers, conn: DbConn) -> JsonResult {
    // Make sure the credentials are set
    get_yubico_credentials()?;

    let data: PasswordOrOtpData = data.into_inner();
    let user = headers.user;

    data.validate(&user, false, &conn).await?;

    let user_id = &user.uuid;

    let (enabled, keys, yubikey_json) =
        if let Some(r) = TwoFactor::find_by_user_and_type(user_id, TwoFactorType::YubiKey, &conn).await? {
            let yubikey_metadata: YubikeyMetadata = serde_json::from_str(&r.data)?;
            let enabled = !yubikey_metadata.keys.is_empty();
            let mut result = jsonify_yubikeys(yubikey_metadata.keys.clone());
            result["enabled"] = Value::Bool(enabled);
            result["nfc"] = Value::Bool(yubikey_metadata.nfc);
            (enabled, yubikey_metadata.keys, result)
        } else {
            (false, Vec::new(), json!({"enabled": false}))
        };
    let verification_token = two_factor::yubikey_token(user.uuid, keys, enabled).await;
    Ok(Json(json!({
        "yubiKey": yubikey_json,
        "userVerificationToken": verification_token,
    })))
}

#[worker::send]
async fn activate_yubikey(headers: Headers, data: Json<EnableYubikeyData>, conn: DbConn) -> JsonResult {
    get_yubico_credentials()?;

    let data: EnableYubikeyData = data.into_inner();
    let yubikeys = parse_yubikeys(&data);
    let user = headers.user;

    crate::ratelimit::check_limit_user_action("2fa-setup", &user.uuid).await?;

    if yubikeys.is_empty() {
        // Return an error to prevent saving empty keys which would cause users not being able to login anymore.
        // To remove all keys users should click the `Deactivate all keys` button
        err!("A key is required.");
    }

    // Check if we already have some data
    let existing = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::YubiKey, &conn).await?;
    let existing_keys = if let Some(ref yd) = existing {
        let ym: YubikeyMetadata = serde_json::from_str(&yd.data)?;
        two_factor::validate_yubikey(&data.user_verification_token, &user.uuid, &ym.keys, !ym.keys.is_empty())?;
        ym.keys
    } else {
        two_factor::validate_yubikey(&data.user_verification_token, &user.uuid, &[], false)?;
        Vec::new()
    };

    // Ensure newly submitted keys are valid 44-char OTPs (matching `validate_yubikey_login`);
    // already-registered 12-char key IDs can be kept as-is.
    for yubikey in &yubikeys {
        if yubikey.is_empty()
            || (yubikey.is_ascii() && yubikey.len() == 12 && existing_keys.iter().any(|k| k == yubikey))
        {
            continue;
        }
        if !yubikey.is_ascii() || yubikey.len() != 44 {
            err!("Invalid Yubikey OTP length");
        }

        verify_yubikey_otp(yubikey.to_owned()).await.map_res("Invalid Yubikey OTP provided")?;
    }

    let yubikey_ids: Vec<String> = yubikeys.into_iter().filter_map(|x| x.get(..12).map(str::to_owned)).collect();
    if yubikey_ids.is_empty() {
        err!("A key is required.");
    }

    let key_removed = existing_keys.iter().any(|k| !yubikey_ids.contains(k));
    let yubikey_metadata = YubikeyMetadata {
        keys: yubikey_ids,
        nfc: data.nfc,
    };
    let new_data = serde_json::to_string(&yubikey_metadata)?;

    if let Some(existing_tf) = existing {
        let mut queries = Vec::new();
        if key_removed {
            // Removing a registered key invalidates remembered devices atomically with the update.
            queries.push(Device::clear_twofactor_remember_if_factor_matches_query(
                &user.uuid,
                &existing_tf,
                &existing_tf.data,
                &conn,
            ));
        }
        let cas_idx = queries.len();
        queries.push(existing_tf.compare_and_swap_data_query(&existing_tf.data, &new_data, &conn));
        queries.push(generate_recover_code_query(&user, &conn));
        let results = conn.batch_results(queries).await.map_res("Error saving YubiKey twofactor")?;
        if !TwoFactor::row_affected(&results[cas_idx])? {
            err!("YubiKey configuration changed concurrently, please try again");
        }
    } else {
        let new_tf = TwoFactor::new(user.uuid.clone(), TwoFactorType::YubiKey, new_data);
        let results = conn
            .batch_results(vec![new_tf.insert_new_query(&conn), generate_recover_code_query(&user, &conn)])
            .await
            .map_res("Error saving YubiKey twofactor")?;
        if !TwoFactor::row_affected(&results[0])? {
            err!("YubiKey configuration changed concurrently, please try again");
        }
    }

    log_user_event(EventType::UserUpdated2fa, &user.uuid, headers.device.atype, &headers.ip.ip, &conn).await;

    let mut result = jsonify_yubikeys(yubikey_metadata.keys);
    result["enabled"] = Value::Bool(true);
    result["nfc"] = Value::Bool(yubikey_metadata.nfc);
    Ok(Json(json!({"yubiKey": result})))
}

#[worker::send]
async fn activate_yubikey_put(headers: Headers, data: Json<EnableYubikeyData>, conn: DbConn) -> JsonResult {
    activate_yubikey(headers, data, conn).await
}

#[worker::send]
async fn delete_yubikeys(data: Json<VerificationTokenData>, headers: Headers, conn: DbConn) -> EmptyResult {
    let user = headers.user;

    if let Some(r) = TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::YubiKey, &conn).await? {
        let yubikey_metadata: YubikeyMetadata = serde_json::from_str(&r.data)?;
        two_factor::validate_yubikey(&data.user_verification_token, &user.uuid, &yubikey_metadata.keys, true)?;

        let results = conn
            .batch_results(vec![
                Device::clear_twofactor_remember_if_factor_matches_query(&user.uuid, &r, &r.data, &conn),
                r.delete_if_data_matches_query(&r.data, &conn),
            ])
            .await
            .map_res("Error deleting YubiKey twofactor")?;
        if !TwoFactor::row_affected(&results[1])? {
            err!("YubiKey configuration changed concurrently, please try again");
        }
        log_user_event(EventType::UserDisabled2fa, &user.uuid, headers.device.atype, &headers.ip.ip, &conn).await;
    } else {
        two_factor::validate_yubikey(&data.user_verification_token, &user.uuid, &[], false)?;
    }

    Ok(())
}

pub async fn validate_yubikey_login(response: &str, twofactor_data: &str) -> EmptyResult {
    if response.len() != 44 {
        err!(
            "Invalid Yubikey OTP length",
            ErrorEvent {
                event: EventType::UserFailedLogIn2fa
            }
        );
    }

    let yubikey_metadata: YubikeyMetadata = serde_json::from_str(twofactor_data)?;
    let Some(response_id) = response.get(..12) else {
        err!(
            "Invalid Yubikey OTP",
            ErrorEvent {
                event: EventType::UserFailedLogIn2fa
            }
        );
    };

    if !yubikey_metadata.keys.iter().any(|k| crate::crypto::ct_eq(k, response_id)) {
        err!(
            "Given Yubikey is not registered",
            ErrorEvent {
                event: EventType::UserFailedLogIn2fa
            }
        );
    }

    verify_yubikey_otp(response.to_owned()).await.map_err(|e| {
        e.with_msg("Failed to verify Yubikey against OTP server").with_event(crate::error::ErrorEvent {
            event: EventType::UserFailedLogIn2fa,
        })
    })?;
    Ok(())
}
