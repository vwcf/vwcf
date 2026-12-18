// Port of upstream's `api/push.rs`.
//
// Sends mobile push notifications (APNs / FCM) through Bitwarden's push relay using the Workers
// runtime's outbound `fetch()`. Fire-and-forget updates run inside `worker::Context::wait_until`
// so they complete after the response is returned without adding relay latency to API calls.

use std::sync::{LazyLock, Mutex};

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;
use wasm_bindgen::JsValue;
use worker::{AbortSignal, Fetch, Headers as WorkerHeaders, Method, RequestInit, RequestRedirect, send::SendFuture};

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, UpdateType},
    db::{
        DbConn,
        models::{AuthRequestId, Cipher, Device, Folder, PushId, Send as DbSend, User, UserId},
    },
    util::format_date,
};

const USER_AGENT: &str = "vwcf";
const PUSH_REQUEST_TIMEOUT_MS: u32 = 10_000;

#[derive(Deserialize)]
struct AuthPushToken {
    access_token: String,
    expires_in: i32,
}

#[derive(Debug)]
struct LocalAuthPushToken {
    access_token: String,
    valid_until: DateTime<Utc>,
}

static API_TOKEN: LazyLock<Mutex<LocalAuthPushToken>> = LazyLock::new(|| {
    Mutex::new(LocalAuthPushToken {
        access_token: String::new(),
        valid_until: DateTime::UNIX_EPOCH,
    })
});

fn token_is_valid(token: &LocalAuthPushToken, now: DateTime<Utc>) -> bool {
    !token.access_token.is_empty() && token.valid_until > now
}

fn compute_valid_until(now: DateTime<Utc>, expires_in: i32) -> DateTime<Utc> {
    // Token valid for half the specified time, matching upstream.
    let half_expires_in = i64::from((expires_in / 2).max(0));
    now + TimeDelta::seconds(half_expires_in)
}

fn invalidate_cached_token(cache: &mut LocalAuthPushToken, failed_token: &str) {
    if cache.access_token == failed_token {
        cache.access_token.clear();
        cache.valid_until = DateTime::UNIX_EPOCH;
    }
}

fn store_cached_token(cache: &mut LocalAuthPushToken, access_token: String, valid_until: DateTime<Utc>) {
    if cache.access_token.is_empty() || valid_until > cache.valid_until {
        cache.valid_until = valid_until;
        cache.access_token = access_token;
    }
}

fn invalidate_auth_api_token(failed_token: &str) {
    let mut api_token = API_TOKEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    invalidate_cached_token(&mut api_token, failed_token);
}

fn token_request_form(installation_id: &str, installation_key: &str) -> ApiResult<String> {
    let client_id = format!("installation.{installation_id}");
    let params = [
        ("grant_type", "client_credentials"),
        ("scope", "api.push"),
        ("client_id", client_id.as_str()),
        ("client_secret", installation_key),
    ];
    serde_urlencoded::to_string(params)
        .map_err(|e| crate::Error::new("Error encoding push token request", e.to_string()))
}

async fn get_auth_api_token_with(cfg: &crate::config::PushRelayConfig) -> ApiResult<String> {
    {
        let api_token = API_TOKEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if token_is_valid(&api_token, Utc::now()) {
            debug!("Auth Push token still valid, no need for a new one");
            return Ok(api_token.access_token.clone());
        }
    }

    let url = format!("{}/connect/token", cfg.identity_uri);
    let body = token_request_form(&cfg.installation_id, &cfg.installation_key)?;

    let (status, resp_bytes) = SendFuture::new(async move {
        let headers = WorkerHeaders::new();
        headers.set("Content-Type", "application/x-www-form-urlencoded")?;
        headers.set("Accept", "application/json")?;
        headers.set("User-Agent", USER_AGENT)?;

        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(JsValue::from_str(&body)))
            .with_redirect(RequestRedirect::Manual);

        let req = worker::Request::new_with_init(&url, &init)?;
        let signal = AbortSignal::from(web_sys::AbortSignal::timeout_with_u32(PUSH_REQUEST_TIMEOUT_MS));
        let mut resp = Fetch::Request(req).send_with_signal(&signal).await?;
        let status = resp.status_code();
        let bytes = resp.bytes().await?;
        Ok::<_, worker::Error>((status, bytes))
    })
    .await
    .map_err(|e| crate::Error::new("Error getting push token from bitwarden server", e.to_string()))?;

    if !(200..300).contains(&status) {
        err_silent!(format!("Error getting push token from bitwarden server: HTTP {status}"));
    }

    let json_pushtoken = match serde_json::from_slice::<AuthPushToken>(&resp_bytes) {
        Ok(r) if !r.access_token.is_empty() => r,
        Ok(_) => err_silent!("Unexpected push token received from bitwarden server: empty access_token"),
        Err(e) => err_silent!("Unexpected push token received from bitwarden server", e.to_string()),
    };

    let valid_until = compute_valid_until(Utc::now(), json_pushtoken.expires_in);
    let access_token = json_pushtoken.access_token;

    {
        let mut api_token = API_TOKEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        store_cached_token(&mut api_token, access_token.clone(), valid_until);
    }

    Ok(access_token)
}

async fn post_push_relay(path: &str, data: &Value) -> EmptyResult {
    let cfg = crate::config::PushRelayConfig {
        relay_uri: CONFIG.push_relay_uri(),
        identity_uri: CONFIG.push_identity_uri(),
        installation_id: CONFIG.push_installation_id(),
        installation_key: CONFIG.push_installation_key(),
    };
    post_push_relay_with(&cfg, path, data).await
}

async fn post_push_relay_with(cfg: &crate::config::PushRelayConfig, path: &str, data: &Value) -> EmptyResult {
    let body = serde_json::to_string(data)
        .map_err(|e| crate::Error::new("Error serializing push relay payload", e.to_string()))?;

    for attempt in 0..2 {
        let auth_api_token = get_auth_api_token_with(cfg).await?;
        let auth_header = format!("Bearer {auth_api_token}");
        let url = format!("{}{path}", cfg.relay_uri);
        let body_attempt = body.clone();

        let status = SendFuture::new(async move {
            let headers = WorkerHeaders::new();
            headers.set("Content-Type", "application/json")?;
            headers.set("Accept", "application/json")?;
            headers.set("Authorization", &auth_header)?;
            headers.set("User-Agent", USER_AGENT)?;

            let mut init = RequestInit::new();
            init.with_method(Method::Post)
                .with_headers(headers)
                .with_body(Some(JsValue::from_str(&body_attempt)))
                .with_redirect(RequestRedirect::Manual);

            let req = worker::Request::new_with_init(&url, &init)?;
            let signal = AbortSignal::from(web_sys::AbortSignal::timeout_with_u32(PUSH_REQUEST_TIMEOUT_MS));
            let mut resp = Fetch::Request(req).send_with_signal(&signal).await?;
            let status = resp.status_code();
            // Drain the response body so the Workers runtime releases the connection immediately.
            drop(resp.bytes().await);
            Ok::<_, worker::Error>(status)
        })
        .await
        .map_err(|e| crate::Error::new("Push relay request failed", e.to_string()))?;

        if (200..300).contains(&status) {
            return Ok(());
        }

        if status == 401 && attempt == 0 {
            debug!("Push relay returned HTTP 401, refreshing push auth token and retrying");
            invalidate_auth_api_token(&auth_api_token);
            continue;
        }

        err_silent!(format!("Push relay returned HTTP {status}"));
    }

    err_silent!("Push relay request failed after token refresh")
}

fn register_device_payload(device: &Device, installation_id: &str) -> Value {
    // Needed to register a device for push to bitwarden:
    json!({
        "deviceId": device.push_uuid, // Unique UUID per user/device
        "pushToken": device.push_token,
        "userId": device.user_uuid,
        "type": device.atype,
        "identifier": device.uuid,    // Unique UUID of the device/app, determined by the device/app itself
        // "organizationIds": [] // TODO: This is not yet implemented by Vaultwarden!
        "installationId": installation_id,
    })
}

fn unregister_device_payload(push_id: &PushId) -> Value {
    json!({
        "id": push_id,
    })
}

fn cipher_update_payload(ut: UpdateType, cipher: &Cipher, device: &Device) -> Option<Value> {
    // We shouldn't send a push notification on cipher update if the cipher belongs to an organization,
    // this isn't implemented in the upstream server too.
    if cipher.organization_uuid.is_some() {
        return None;
    }
    let Some(user_id) = &cipher.user_uuid else {
        debug!("Cipher has no uuid");
        return None;
    };

    Some(json!({
        "userId": user_id,
        "organizationId": null,
        "deviceId": device.push_uuid, // Unique UUID per user/device
        "identifier": device.uuid,    // Acting device id (uuid per device/app)
        "type": ut as i32,
        "payload": {
            "id": cipher.uuid,
            "userId": cipher.user_uuid,
            "organizationId": null,
            "collectionIds": null,
            "revisionDate": format_date(&cipher.updated_at)
        },
        "clientType": null,
        "installationId": null
    }))
}

fn logout_payload(user: &User, acting_device: Option<&Device>) -> Value {
    json!({
        "userId": user.uuid,
        "organizationId": null,
        "deviceId": acting_device.and_then(|d| d.push_uuid.as_ref()),
        "identifier": acting_device.map(|d| &d.uuid),
        "type": UpdateType::LogOut as i32,
        "payload": {
            "userId": user.uuid,
            "date": format_date(&user.updated_at)
        },
        "clientType": null,
        "installationId": null
    })
}

fn user_update_payload(ut: UpdateType, user: &User, push_uuid: Option<&PushId>) -> Value {
    json!({
        "userId": user.uuid,
        "organizationId": null,
        "deviceId": push_uuid,
        "identifier": null,
        "type": ut as i32,
        "payload": {
            "userId": user.uuid,
            "date": format_date(&user.updated_at)
        },
        "clientType": null,
        "installationId": null
    })
}

fn folder_update_payload(ut: UpdateType, folder: &Folder, device: &Device) -> Value {
    json!({
        "userId": folder.user_uuid,
        "organizationId": null,
        "deviceId": device.push_uuid, // Unique UUID per user/device
        "identifier": device.uuid,    // Acting device id (uuid per device/app)
        "type": ut as i32,
        "payload": {
            "id": folder.uuid,
            "userId": folder.user_uuid,
            "revisionDate": format_date(&folder.updated_at)
        },
        "clientType": null,
        "installationId": null
    })
}

fn send_update_payload(ut: UpdateType, send: &DbSend, device: &Device) -> Option<Value> {
    let user_id = send.user_uuid.as_ref()?;
    Some(json!({
        "userId": user_id,
        "organizationId": null,
        "deviceId": device.push_uuid, // Unique UUID per user/device
        "identifier": device.uuid,    // Acting device id (uuid per device/app)
        "type": ut as i32,
        "payload": {
            "id": send.uuid,
            "userId": user_id,
            "revisionDate": format_date(&send.revision_date)
        },
        "clientType": null,
        "installationId": null
    }))
}

fn auth_request_payload(ut: UpdateType, user_id: &UserId, auth_request_id: &AuthRequestId, device: &Device) -> Value {
    json!({
        "userId": user_id,
        "organizationId": null,
        "deviceId": device.push_uuid, // Unique UUID per user/device
        "identifier": device.uuid,    // Acting device id (uuid per device/app)
        "type": ut as i32,
        "payload": {
            "userId": user_id,
            "id": auth_request_id,
        },
        "clientType": null,
        "installationId": null
    })
}

pub async fn register_push_device(device: &mut Device, conn: &DbConn) -> EmptyResult {
    if !CONFIG.push_enabled() || !device.is_push_device() {
        return Ok(());
    }

    let Some(registered_token) = device.push_token.clone() else {
        warn!("Skipping the registration of the device {:?} because the push_token field is empty.", device.uuid);
        warn!("To get rid of this message you need to logout, clear the app data and login again on the device.");
        return Ok(());
    };

    // Atomically establish a persistent push_uuid in D1 before calling the relay, so concurrent
    // registrations converge on one ID and relay calls cannot be orphaned by a DB failure.
    let registered_push_uuid = match device.ensure_push_uuid(conn).await {
        Ok(id) => id,
        Err(e) => err!(
            format!("An error occurred while trying to save the (registered) device push uuid: {}", e.message()),
            format!("{e:?}")
        ),
    };

    debug!("Registering Device {registered_push_uuid:?}");

    let data = register_device_payload(device, &CONFIG.push_installation_id());

    if let Err(e) = post_push_relay("/push/register", &data).await {
        err!(format!("An error occurred while proceeding registration of a device: {}", e.message()), format!("{e:?}"));
    }

    // Reconcile relay state with current D1 state in case clear-token, device deletion, or a
    // newer token PUT committed while `/push/register` was in flight.
    reconcile_push_registration(device, &registered_push_uuid, &registered_token, conn).await;

    Ok(())
}

async fn reconcile_push_registration(
    device: &Device,
    registered_push_uuid: &PushId,
    registered_token: &str,
    conn: &DbConn,
) {
    match Device::find_by_uuid_and_user_query(&device.uuid, &device.user_uuid, conn).first::<Device>().await {
        Err(e) => {
            warn!("Error reading device state while reconciling push registration: {e:?}");
        }
        Ok(Some(current))
            if current.push_uuid.as_ref().is_some_and(|id| id.0 == registered_push_uuid.0)
                && current.push_token.as_deref() == Some(registered_token) => {}
        Ok(Some(current))
            if current.push_uuid.as_ref().is_some_and(|id| id.0 == registered_push_uuid.0)
                && current.push_token.is_some() =>
        {
            // A concurrent token PUT committed a newer token under the same push_uuid; re-register
            // the committed token so the relay matches D1.
            let data = register_device_payload(&current, &CONFIG.push_installation_id());
            if let Err(e) = post_push_relay("/push/register", &data).await {
                warn!("Unable to reconcile superseded push token registration: {e:?}");
            }
        }
        Ok(_) => {
            // The device was deleted, cleared (`push_token`/`push_uuid` cleared), or re-registered
            // under a new `push_uuid` while our `/push/register` was in flight; remove our stale
            // relay registration so a cleared device cannot remain registered.
            if let Err(e) = unregister_push_device(Some(registered_push_uuid)).await {
                warn!("Unable to compensate stale push registration {registered_push_uuid:?}: {e:?}");
            }
        }
    }
}

pub async fn unregister_push_device(push_id: Option<&PushId>) -> EmptyResult {
    if !CONFIG.push_enabled() {
        return Ok(());
    }
    let Some(push_id) = push_id else {
        return Ok(());
    };

    let data = unregister_device_payload(push_id);

    if let Err(e) = post_push_relay("/push/delete", &data).await {
        err!(format!("An error occurred during device unregistration: {}", e.message()), format!("{e:?}"));
    }

    Ok(())
}

/// Unregisters a single push device using credentials read from `env` directly, safe to call from
/// a Durable Object `alarm()` before any HTTP request has initialized global `CONFIG`.
pub(crate) async fn unregister_push_device_with_env(env: &worker::Env, push_id: &PushId) -> EmptyResult {
    let Some(cfg) = crate::config::push_relay_config(env) else {
        return Ok(());
    };
    let data = unregister_device_payload(push_id);
    if let Err(e) = post_push_relay_with(&cfg, "/push/delete", &data).await {
        err!(format!("An error occurred during device unregistration: {}", e.message()), format!("{e:?}"));
    }
    Ok(())
}

/// Persists overflow push IDs (> `MAX_PUSH_UNREGISTER_PER_REQUEST`) into the `push-cleanup`
/// Durable Object so they are drained in bounded batches across `alarm()` ticks without hitting
/// Workers' 50 external subrequests/invocation limit or discarding registrations.
pub(crate) async fn queue_overflow_push_unregistrations(overflow: &[PushId]) -> EmptyResult {
    if overflow.is_empty() {
        return Ok(());
    }
    let body = serde_json::to_vec(overflow)
        .map_err(|e| crate::Error::new("Error serializing overflow push unregistrations", e.to_string()))?;
    SendFuture::new(async move {
        let ns = crate::env()
            .durable_object("NOTIFICATIONS")
            .map_err(|e| crate::Error::new("Notifications hub is unavailable", e.to_string()))?;
        let stub = ns
            .get_by_name(crate::api::notifications::PUSH_CLEANUP_HUB_NAME)
            .map_err(|e| crate::Error::new("Error getting push cleanup hub", e.to_string()))?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post);
        let bytes = js_sys::Uint8Array::from(body.as_slice());
        init.with_body(Some(bytes.into()));
        let req = worker::Request::new_with_init("https://notifications/queue-push-unregister", &init)
            .map_err(|e| crate::Error::new("Error creating push cleanup request", e.to_string()))?;
        let resp = stub
            .fetch_with_request(req)
            .await
            .map_err(|e| crate::Error::new("Error queueing overflow push unregistrations", e.to_string()))?;
        if !(200..300).contains(&resp.status_code()) {
            err!(format!("Push cleanup hub returned HTTP {}", resp.status_code()));
        }
        Ok(())
    })
    .await
}

async fn schedule_push(ctx: Option<&worker::Context>, notification_data: Value) {
    if let Some(ctx) = ctx {
        ctx.wait_until(send_to_push_relay(notification_data));
    } else {
        send_to_push_relay(notification_data).await;
    }
}

/// Dispatches a push notification without blocking the HTTP response on D1 or relay I/O.
/// Skips D1 altogether when `known_has_push_device` is true (e.g. acting mobile device).
async fn schedule_push_if_user_has_device(
    user_id: UserId,
    known_has_push_device: bool,
    notification_data: Value,
    conn: &DbConn,
    ctx: Option<&worker::Context>,
) {
    if known_has_push_device {
        schedule_push(ctx, notification_data).await;
        return;
    }
    if let Some(ctx) = ctx {
        ctx.wait_until(async move {
            let Ok(conn) = DbConn::get() else {
                error!("Error getting DB while checking push devices for user {user_id}");
                return;
            };
            if Device::check_user_has_push_device(&user_id, &conn).await {
                send_to_push_relay(notification_data).await;
            }
        });
    } else if Device::check_user_has_push_device(&user_id, conn).await {
        send_to_push_relay(notification_data).await;
    }
}

pub async fn push_cipher_update(
    ut: UpdateType,
    cipher: &Cipher,
    device: &Device,
    conn: &DbConn,
    ctx: Option<&worker::Context>,
) {
    let Some(data) = cipher_update_payload(ut, cipher, device) else {
        return;
    };
    let Some(user_id) = &cipher.user_uuid else {
        return;
    };

    schedule_push_if_user_has_device(user_id.clone(), device.has_registered_push_for(user_id), data, conn, ctx).await;
}

pub async fn push_logout(user: &User, acting_device: Option<&Device>, conn: &DbConn, ctx: Option<&worker::Context>) {
    let known_has_push_device = acting_device.is_some_and(|d| d.has_registered_push_for(&user.uuid));
    schedule_push_if_user_has_device(
        user.uuid.clone(),
        known_has_push_device,
        logout_payload(user, acting_device),
        conn,
        ctx,
    )
    .await;
}

/// Maximum sequential push-relay unregister calls performed in a single invocation so a user
/// with many devices cannot exceed Workers' 50 external subrequests/invocation limit. Any overflow
/// is persisted to the `push-cleanup` Durable Object and drained across bounded `alarm()` batches.
pub(crate) const MAX_PUSH_UNREGISTER_PER_REQUEST: usize = 40;

/// Sends a logout notification while devices are still registered at the relay, then best-effort
/// unregisters each device so revoked/deleted accounts do not leave stale relay registrations.
pub async fn push_logout_and_unregister(
    user: &User,
    acting_device: Option<&Device>,
    push_ids: Vec<PushId>,
    ctx: Option<&worker::Context>,
) {
    let payload = logout_payload(user, acting_device);
    let task = async move {
        let (immediate, overflow) = if push_ids.len() > MAX_PUSH_UNREGISTER_PER_REQUEST {
            push_ids.split_at(MAX_PUSH_UNREGISTER_PER_REQUEST)
        } else {
            (push_ids.as_slice(), &[][..])
        };
        // Persist overflow IDs durably to the cleanup Durable Object before running immediate
        // relay calls (with one retry on transient DO failure) so an isolate interruption or
        // relay slowdown cannot strand overflow registrations.
        if !overflow.is_empty()
            && let Err(first_err) = queue_overflow_push_unregistrations(overflow).await
            && let Err(retry_err) = queue_overflow_push_unregistrations(overflow).await
        {
            error!("Unable to queue remaining push unregistrations: {first_err:?}; retry failed: {retry_err:?}");
        }
        send_to_push_relay(payload).await;
        for push_id in immediate {
            if let Err(e) = unregister_push_device(Some(push_id)).await {
                error!("Unable to unregister device from push relay: {e:?}");
            }
        }
    };
    if let Some(ctx) = ctx {
        ctx.wait_until(task);
    } else {
        task.await;
    }
}

pub async fn push_user_update(
    ut: UpdateType,
    user: &User,
    push_uuid: Option<&PushId>,
    conn: &DbConn,
    ctx: Option<&worker::Context>,
) {
    schedule_push_if_user_has_device(user.uuid.clone(), false, user_update_payload(ut, user, push_uuid), conn, ctx)
        .await;
}

pub async fn push_folder_update(
    ut: UpdateType,
    folder: &Folder,
    device: &Device,
    conn: &DbConn,
    ctx: Option<&worker::Context>,
) {
    schedule_push_if_user_has_device(
        folder.user_uuid.clone(),
        device.has_registered_push_for(&folder.user_uuid),
        folder_update_payload(ut, folder, device),
        conn,
        ctx,
    )
    .await;
}

pub async fn push_send_update(
    ut: UpdateType,
    send: &DbSend,
    device: &Device,
    conn: &DbConn,
    ctx: Option<&worker::Context>,
) {
    let Some(user_id) = &send.user_uuid else {
        return;
    };
    let Some(data) = send_update_payload(ut, send, device) else {
        return;
    };
    schedule_push_if_user_has_device(user_id.clone(), device.has_registered_push_for(user_id), data, conn, ctx).await;
}

pub async fn push_auth_request(
    user_id: &UserId,
    auth_request_id: &AuthRequestId,
    device: &Device,
    conn: &DbConn,
    ctx: Option<&worker::Context>,
) {
    schedule_push_if_user_has_device(
        user_id.clone(),
        device.has_registered_push_for(user_id),
        auth_request_payload(UpdateType::AuthRequest, user_id, auth_request_id, device),
        conn,
        ctx,
    )
    .await;
}

pub async fn push_auth_response(
    user_id: &UserId,
    auth_request_id: &AuthRequestId,
    device: &Device,
    conn: &DbConn,
    ctx: Option<&worker::Context>,
) {
    schedule_push_if_user_has_device(
        user_id.clone(),
        device.has_registered_push_for(user_id),
        auth_request_payload(UpdateType::AuthRequestResponse, user_id, auth_request_id, device),
        conn,
        ctx,
    )
    .await;
}

async fn send_to_push_relay(notification_data: Value) {
    if !CONFIG.push_enabled() {
        return;
    }

    if let Err(e) = post_push_relay("/push/send", &notification_data).await {
        error!("An error occurred while sending an update to the push relay: {e:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::models::{DeviceId, UserId};

    fn sample_device() -> Device {
        let mut device = Device::new(DeviceId::from("dev-1".to_owned()), UserId::from("user-1"), "Phone".to_owned(), 0);
        device.push_uuid = Some(PushId("push-1".to_owned()));
        device.push_token = Some("fcm-token-abc".to_owned());
        device
    }

    #[test]
    fn token_cache_validity_and_half_ttl() {
        let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let empty = LocalAuthPushToken {
            access_token: String::new(),
            valid_until: now + TimeDelta::seconds(60),
        };
        assert!(!token_is_valid(&empty, now));

        let valid_until = compute_valid_until(now, 3600);
        assert_eq!(valid_until, now + TimeDelta::seconds(1800));

        let cached = LocalAuthPushToken {
            access_token: "tok".to_owned(),
            valid_until,
        };
        assert!(token_is_valid(&cached, now));
        assert!(!token_is_valid(&cached, valid_until));

        // Non-positive or 1s expires_in clamps half-TTL to 0
        assert_eq!(compute_valid_until(now, 0), now);
        assert_eq!(compute_valid_until(now, 1), now);
        assert_eq!(compute_valid_until(now, -10), now);

        // Concurrent 401 invalidation only clears when the failed token matches the cached token
        let mut cache = LocalAuthPushToken {
            access_token: "tok-new".to_owned(),
            valid_until,
        };
        invalidate_cached_token(&mut cache, "tok-old");
        assert_eq!(cache.access_token, "tok-new");
        assert_eq!(cache.valid_until, valid_until);

        // Storing an older or same-expiry token does not clobber a newer cached token
        store_cached_token(&mut cache, "tok-stale".to_owned(), valid_until - TimeDelta::seconds(10));
        assert_eq!(cache.access_token, "tok-new");
        store_cached_token(&mut cache, "tok-same-ts".to_owned(), valid_until);
        assert_eq!(cache.access_token, "tok-new");
        store_cached_token(&mut cache, "tok-newer".to_owned(), valid_until + TimeDelta::seconds(10));
        assert_eq!(cache.access_token, "tok-newer");

        invalidate_cached_token(&mut cache, "tok-newer");
        assert_eq!(cache.access_token, "");
        assert_eq!(cache.valid_until, DateTime::UNIX_EPOCH);
    }

    #[test]
    fn token_form_encodes_installation_credentials() {
        let form = token_request_form("my-id", "key+with/chars=").unwrap();
        let decoded: Vec<(String, String)> = serde_urlencoded::from_str(&form).unwrap();
        assert_eq!(
            decoded,
            vec![
                ("grant_type".to_owned(), "client_credentials".to_owned()),
                ("scope".to_owned(), "api.push".to_owned()),
                ("client_id".to_owned(), "installation.my-id".to_owned()),
                ("client_secret".to_owned(), "key+with/chars=".to_owned()),
            ]
        );
    }

    #[test]
    fn register_and_unregister_payload_shapes() {
        let device = sample_device();
        let reg = register_device_payload(&device, "inst-123");
        assert_eq!(reg["deviceId"], "push-1");
        assert_eq!(reg["pushToken"], "fcm-token-abc");
        assert_eq!(reg["userId"], "user-1");
        assert_eq!(reg["type"], 0);
        assert_eq!(reg["identifier"], "dev-1");
        assert_eq!(reg["installationId"], "inst-123");

        let unreg = unregister_device_payload(&PushId("push-1".to_owned()));
        assert_eq!(unreg, json!({ "id": "push-1" }));
    }

    #[test]
    fn cipher_update_payload_matches_upstream_and_skips_org_ciphers() {
        let device = sample_device();
        let mut cipher = Cipher::new(2, "2.name".to_owned());
        cipher.user_uuid = Some(UserId::from("user-1"));

        let payload = cipher_update_payload(UpdateType::SyncCipherCreate, &cipher, &device).unwrap();
        assert_eq!(payload["userId"], "user-1");
        assert_eq!(payload["organizationId"], Value::Null);
        assert_eq!(payload["deviceId"], "push-1");
        assert_eq!(payload["identifier"], "dev-1");
        assert_eq!(payload["type"], 1);
        assert_eq!(payload["payload"]["id"], cipher.uuid.to_string());
        assert_eq!(payload["payload"]["userId"], "user-1");
        assert_eq!(payload["payload"]["organizationId"], Value::Null);
        assert_eq!(payload["payload"]["collectionIds"], Value::Null);
        assert_eq!(payload["payload"]["revisionDate"], format_date(&cipher.updated_at));
        assert_eq!(payload["clientType"], Value::Null);
        assert_eq!(payload["installationId"], Value::Null);

        cipher.organization_uuid = Some("org-1".to_owned());
        assert!(cipher_update_payload(UpdateType::SyncCipherCreate, &cipher, &device).is_none());

        cipher.organization_uuid = None;
        cipher.user_uuid = None;
        assert!(cipher_update_payload(UpdateType::SyncCipherCreate, &cipher, &device).is_none());
    }

    #[test]
    fn user_folder_and_logout_payloads_match_upstream() {
        let device = sample_device();
        let user = User::new_for_test("alice@example.com");
        let folder = Folder::new(user.uuid.clone(), "2.folder".to_owned());

        let folder_msg = folder_update_payload(UpdateType::SyncFolderCreate, &folder, &device);
        assert_eq!(folder_msg["userId"], user.uuid.to_string());
        assert_eq!(folder_msg["deviceId"], "push-1");
        assert_eq!(folder_msg["identifier"], "dev-1");
        assert_eq!(folder_msg["type"], 7);
        assert_eq!(folder_msg["payload"]["id"], folder.uuid.to_string());
        assert_eq!(folder_msg["payload"]["revisionDate"], format_date(&folder.updated_at));

        let user_msg = user_update_payload(UpdateType::SyncVault, &user, device.push_uuid.as_ref());
        assert_eq!(user_msg["userId"], user.uuid.to_string());
        assert_eq!(user_msg["deviceId"], "push-1");
        assert_eq!(user_msg["identifier"], Value::Null);
        assert_eq!(user_msg["type"], 5);
        assert_eq!(user_msg["payload"]["userId"], user.uuid.to_string());
        assert_eq!(user_msg["payload"]["date"], format_date(&user.updated_at));

        let logout_with_device = logout_payload(&user, Some(&device));
        assert_eq!(logout_with_device["type"], 11);
        assert_eq!(logout_with_device["deviceId"], "push-1");
        assert_eq!(logout_with_device["identifier"], "dev-1");

        let logout_all = logout_payload(&user, None);
        assert_eq!(logout_all["type"], 11);
        assert_eq!(logout_all["deviceId"], Value::Null);
        assert_eq!(logout_all["identifier"], Value::Null);

        let mut send = DbSend::new(
            0,
            "2.send".to_owned(),
            r#"{"text":"2.body"}"#.to_owned(),
            "2.key".to_owned(),
            user.updated_at + TimeDelta::days(1),
        );
        send.user_uuid = Some(user.uuid.clone());
        let send_msg = send_update_payload(UpdateType::SyncSendCreate, &send, &device).unwrap();
        assert_eq!(send_msg["userId"], user.uuid.to_string());
        assert_eq!(send_msg["deviceId"], "push-1");
        assert_eq!(send_msg["identifier"], "dev-1");
        assert_eq!(send_msg["type"], 12);
        assert_eq!(send_msg["payload"]["id"], send.uuid.to_string());
        assert_eq!(send_msg["payload"]["userId"], user.uuid.to_string());
        assert_eq!(send_msg["payload"]["revisionDate"], format_date(&send.revision_date));

        let req_id = AuthRequestId::from("auth-req-1".to_owned());
        let auth_req = auth_request_payload(UpdateType::AuthRequest, &user.uuid, &req_id, &device);
        assert_eq!(auth_req["userId"], user.uuid.to_string());
        assert_eq!(auth_req["deviceId"], "push-1");
        assert_eq!(auth_req["identifier"], "dev-1");
        assert_eq!(auth_req["type"], 15);
        assert_eq!(auth_req["payload"]["id"], "auth-req-1");
        assert_eq!(auth_req["payload"]["userId"], user.uuid.to_string());

        let auth_resp = auth_request_payload(UpdateType::AuthRequestResponse, &user.uuid, &req_id, &device);
        assert_eq!(auth_resp["type"], 16);
        assert_eq!(auth_resp["payload"]["id"], "auth-req-1");
    }
}
