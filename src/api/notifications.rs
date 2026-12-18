// Port of upstream's `api/notifications.rs`.
//
// Live sync uses a per-user Cloudflare Durable Object (`NotificationHub`) with the WebSocket
// Hibernation API instead of an in-memory map, so idle connections stay open across isolates
// without incurring active compute time. Mobile push notifications go through `api/push.rs`.

use std::sync::Arc;

use axum::{
    Router,
    extract::{FromRequestParts, Query},
    http::{HeaderMap, StatusCode, Uri, request::Parts},
    response::{IntoResponse, Response},
    routing::get,
};
use chrono::{NaiveDateTime, Utc};
use data_encoding::BASE64;
use rmpv::Value;
use worker::{Method, RequestInit, send::SendFuture};

use crate::{
    CONFIG, Error,
    api::{
        ApiResult, push_auth_request, push_auth_response, push_cipher_update, push_folder_update, push_logout,
        push_logout_and_unregister, push_send_update, push_user_update,
    },
    auth::{ClientIp, WsAccessTokenHeader},
    db::{
        DbConn, first_row,
        models::{
            AuthRequest, AuthRequestId, Cipher, CollectionId, Device, DeviceId, Folder, PushId, Send as DbSend, User,
            UserId,
        },
    },
    util::{header_str, query_param_ci},
};

const RECORD_SEPARATOR: u8 = 0x1e;
const INITIAL_RESPONSE: &[u8] = &[0x7b, 0x7d, RECORD_SEPARATOR]; // {, }, <RS>
const PING: &[u8] = &[0x02, 0x91, 0x06];
/// Maximum concurrent anonymous WebSocket connections allowed per pending auth request.
const MAX_ANONYMOUS_SOCKETS_PER_REQUEST: usize = 4;
/// Maximum concurrent authenticated WebSocket connections allowed per user hub.
const MAX_AUTHENTICATED_SOCKETS_PER_USER: usize = 25;
/// Maximum allowed incoming client WebSocket frame size (handshake or SignalR ping).
const MAX_WS_INCOMING_BYTES: usize = 256;
/// Fixed window for per-socket SignalR ping throttling (Bitwarden pings every 15s).
const PING_WINDOW_MS: i64 = 30_000;
/// Maximum SignalR pings allowed per socket in `PING_WINDOW_MS` (3x normal 15s keepalive rate).
const MAX_PINGS_PER_WINDOW: u32 = 6;
/// Upper bound on in-memory ping-window entries before pruning expired entries.
const MAX_TRACKED_PING_WINDOWS: usize = 256;
/// Dedicated Durable Object name used to drain overflow push-relay unregistrations across
/// bounded `alarm()` batches so no push registration is ever discarded when >40 devices exist.
pub(crate) const PUSH_CLEANUP_HUB_NAME: &str = "push-cleanup";
const PENDING_PUSH_UNREG_PREFIX: &str = "push_unreg:";
const MAX_PUSH_UNREG_RETRIES: u32 = 5;
const DO_STORAGE_BATCH_LIMIT: usize = 128;

fn push_unreg_storage_key(push_id: &str) -> Option<String> {
    if push_id.is_empty() {
        None
    } else {
        Some(format!("{PENDING_PUSH_UNREG_PREFIX}{push_id}"))
    }
}

fn push_unreg_retry_delay_secs(attempts: u32) -> i64 {
    let shift = attempts.saturating_sub(1).min(4);
    5_i64 << shift
}

#[derive(Default)]
struct PingRateLimiter {
    windows: std::collections::HashMap<u32, (i64, u32)>,
}

impl PingRateLimiter {
    fn check_and_record(&mut self, conn_id: u32, now_ms: i64) -> bool {
        if self.windows.len() >= MAX_TRACKED_PING_WINDOWS {
            self.windows.retain(|_, (start, _)| now_ms.saturating_sub(*start) < PING_WINDOW_MS);
        }
        let entry = self.windows.entry(conn_id).or_insert((now_ms, 0));
        if now_ms.saturating_sub(entry.0) >= PING_WINDOW_MS {
            *entry = (now_ms, 1);
            return true;
        }
        if entry.1 >= MAX_PINGS_PER_WINDOW {
            return false;
        }
        entry.1 += 1;
        true
    }

    fn remove(&mut self, conn_id: u32) {
        self.windows.remove(&conn_id);
    }
}

#[derive(Deserialize, Copy, Clone, Eq, PartialEq)]
struct InitialMessage<'a> {
    protocol: &'a str,
    version: i32,
}

const INITIAL_MESSAGE: InitialMessage<'static> = InitialMessage {
    protocol: "messagepack",
    version: 1,
};

pub fn routes() -> Router {
    Router::new().route("/hub", get(websockets_hub)).route("/anonymous-hub", get(anonymous_websockets_hub))
}

#[derive(Deserialize)]
struct WsAccessToken {
    access_token: Option<String>,
}

#[worker::send]
async fn websockets_hub(
    Query(data): Query<WsAccessToken>,
    headers: HeaderMap,
    ip: ClientIp,
    header_token: WsAccessTokenHeader,
    conn: DbConn,
) -> ApiResult<Response> {
    if !CONFIG.enable_websocket() {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }

    crate::ratelimit::check_limit_unauthenticated(&ip.ip).await?;

    let Some(token) = data.access_token.filter(|t| !t.is_empty()).or(header_token.access_token) else {
        err_code!("Invalid claim", 401)
    };

    let Ok(claims) = crate::auth::decode_login(&token) else {
        err_code!("Invalid token", 401)
    };

    // Reject revoked sessions (deleted device or rotated security stamp) before accepting the socket.
    let results = conn
        .batch_results(vec![
            Device::find_by_uuid_and_user_query(&claims.device, &claims.sub, &conn),
            User::find_by_uuid_query(&claims.sub, &conn),
        ])
        .await
        .map_err(|e| Error::new("Error validating WebSocket session", e.to_string()))?;

    let Ok(Some(_device)) = first_row::<Device>(&results[0]) else {
        err_code!("Invalid device id", 401)
    };
    let Ok(Some(user)) = first_row::<User>(&results[1]) else {
        err_code!("Device has no user associated", 401)
    };
    if !user.enabled {
        err_code!("User is disabled", 401)
    }
    if user.security_stamp != claims.sstamp {
        err_code!("Invalid security stamp", 401)
    }

    if !header_str(&headers, "Upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket")) {
        return Ok(StatusCode::UPGRADE_REQUIRED.into_response());
    }

    info!("Accepting WS connection from {}", ip.ip);

    let stub = crate::env()
        .durable_object("NOTIFICATIONS")
        .map_err(|e| Error::new("Notifications hub is unavailable", e.to_string()))?
        .get_by_name(claims.sub.as_ref())
        .map_err(|e| Error::new("Error getting notifications hub", e.to_string()))?;

    let mut req = worker::Request::new("https://notifications/hub", Method::Get)
        .map_err(|e| Error::new("Error creating hub request", e.to_string()))?;
    req.headers_mut()
        .and_then(|h| {
            h.set("Upgrade", "websocket")?;
            h.set("X-Hub-Kind", "user")?;
            h.set("X-Token-Exp", &claims.exp.to_string())?;
            h.set("X-Max-Sockets", &MAX_AUTHENTICATED_SOCKETS_PER_USER.to_string())?;
            h.set("X-Device-Id", claims.device.as_ref())
        })
        .map_err(|e| Error::new("Error setting hub request headers", e.to_string()))?;

    let resp = stub
        .fetch_with_request(req)
        .await
        .map_err(|e| Error::new("Error connecting to notifications hub", e.to_string()))?;

    Ok(Response::from(resp))
}

#[worker::send]
async fn anonymous_websockets_hub(uri: Uri, headers: HeaderMap, ip: ClientIp, conn: DbConn) -> ApiResult<Response> {
    if !CONFIG.enable_websocket() {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }

    crate::ratelimit::check_limit_unauthenticated(&ip.ip).await?;

    let raw_token = query_param_ci(&uri, "token");
    if raw_token.as_deref() == Some("admin-diagnostics") && CONFIG.is_admin_enabled() {
        let is_ws = header_str(&headers, "Upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        if !is_ws {
            err_code!("Expected WebSocket upgrade", 426)
        }
        let pair = worker::WebSocketPair::new()
            .map_err(|e| Error::new("Error creating diagnostic WebSocket", e.to_string()))?;
        pair.server.accept().map_err(|e| Error::new("Error accepting diagnostic WebSocket", e.to_string()))?;
        drop(pair.server.close(Some(1000), Some("ok")));
        let resp = worker::Response::from_websocket(pair.client)
            .map_err(|e| Error::new("Error creating diagnostic WebSocket response", e.to_string()))?;
        return Ok(Response::from(resp));
    }

    let Some(token) = raw_token.filter(|t| uuid::Uuid::parse_str(t).is_ok()) else {
        err_code!("Invalid token", 401)
    };
    let auth_request_id = AuthRequestId::from(token);

    // Only open a Durable Object socket for an active, unexpired auth request created from this IP.
    let Some(auth_request) = AuthRequest::find_by_uuid(&auth_request_id, &conn).await? else {
        err_code!("Invalid token", 401)
    };
    if auth_request.is_expired()
        || auth_request.approved == Some(false)
        || auth_request.authentication_date.is_some()
        || auth_request.request_ip != ip.ip.to_string()
    {
        err_code!("Invalid token", 401)
    }

    if !header_str(&headers, "Upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket")) {
        return Ok(StatusCode::UPGRADE_REQUIRED.into_response());
    }

    info!("Accepting anonymous WS connection from {}", ip.ip);

    // Namespace anonymous hubs under `anon:` so they are completely disjoint from authenticated user hubs.
    let stub = crate::env()
        .durable_object("NOTIFICATIONS")
        .map_err(|e| Error::new("Notifications hub is unavailable", e.to_string()))?
        .get_by_name(&format!("anon:{auth_request_id}"))
        .map_err(|e| Error::new("Error getting notifications hub", e.to_string()))?;

    let mut req = worker::Request::new("https://notifications/hub", Method::Get)
        .map_err(|e| Error::new("Error creating hub request", e.to_string()))?;
    let immediate_payload = (auth_request.approved == Some(true)).then(|| {
        let bytes = create_anonymous_update(
            vec![
                ("Id".into(), auth_request.uuid.to_string().into()),
                ("UserId".into(), auth_request.user_uuid.to_string().into()),
            ],
            UpdateType::AuthRequestResponse,
            &auth_request.user_uuid,
        );
        BASE64.encode(&bytes)
    });
    req.headers_mut()
        .and_then(|h| {
            h.set("Upgrade", "websocket")?;
            h.set("X-Hub-Kind", "anon")?;
            h.set("X-Token-Exp", &auth_request.expiry_timestamp().to_string())?;
            h.set("X-Max-Sockets", &MAX_ANONYMOUS_SOCKETS_PER_REQUEST.to_string())?;
            if let Some(ref payload) = immediate_payload {
                h.set("X-Immediate-Payload", payload)?;
            }
            Ok(())
        })
        .map_err(|e| Error::new("Error setting hub request headers", e.to_string()))?;

    let resp = stub
        .fetch_with_request(req)
        .await
        .map_err(|e| Error::new("Error connecting to notifications hub", e.to_string()))?;

    Ok(Response::from(resp))
}

/// Per-user Durable Object holding hibernatable WebSocket connections for SignalR live sync.
mod hub {
    #![expect(tail_expr_drop_order, reason = "Generated by worker's #[durable_object] macro")]

    use std::cell::{Cell, RefCell};

    use chrono::{DateTime, Utc};
    use data_encoding::BASE64;
    use worker::{DurableObject, Method, State, WebSocket, WebSocketIncomingMessage, WebSocketPair, durable_object};

    use super::{
        DO_STORAGE_BATCH_LIMIT, INITIAL_RESPONSE, MAX_PUSH_UNREG_RETRIES, MAX_WS_INCOMING_BYTES,
        PENDING_PUSH_UNREG_PREFIX, PING, PingRateLimiter, is_initial_message, push_unreg_retry_delay_secs,
        push_unreg_storage_key, valid_close_code,
    };
    use crate::{
        api::push::{MAX_PUSH_UNREGISTER_PER_REQUEST, unregister_push_device_with_env},
        db::models::PushId,
    };

    #[derive(Serialize, Deserialize)]
    struct SocketState {
        exp: i64,
        handshaked: bool,
        #[serde(default)]
        conn_id: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pending_message: Option<Vec<u8>>,
    }

    #[durable_object]
    pub struct NotificationHub {
        state: State,
        env: worker::Env,
        /// Cached last `/broadcast-anon` payload and extended expiry in memory for single-request
        /// `anon:*` hubs so an approval arriving between the Worker's D1 check and DO `GET /hub`
        /// is never lost and inherits the extended redemption window.
        last_anon_broadcast: RefCell<Option<(Vec<u8>, Option<i64>)>>,
        /// Set by `/close` when an auth request is denied or redeemed so late in-flight `GET /hub`
        /// upgrades validated before `/close` are rejected instead of accepted.
        closed: Cell<bool>,
        /// Cached DO alarm timestamp so warm hubs avoid redundant SQLite `get_alarm`/`delete_alarm`
        /// storage operations on every socket connect or empty `/close`.
        alarm_known: Cell<bool>,
        alarm_ms: Cell<Option<i64>>,
        /// Cached knowledge of whether `PENDING_PUSH_UNREG_KEY` may exist in storage so normal
        /// WebSocket hubs avoid extra storage reads during expiry alarms.
        pending_push_known: Cell<bool>,
        has_pending_push: Cell<bool>,
        /// In-memory per-socket SignalR ping limiter to prevent rapid WS ping floods from burning
        /// Durable Object request/duration quotas.
        ping_limiter: RefCell<PingRateLimiter>,
    }

    impl NotificationHub {
        async fn cached_alarm_ms(&self) -> Option<i64> {
            if self.alarm_known.get() {
                return self.alarm_ms.get();
            }
            let existing = self.state.storage().get_alarm().await.ok().flatten();
            self.alarm_known.set(true);
            self.alarm_ms.set(existing);
            existing
        }

        async fn set_cached_alarm(&self, alarm_at: DateTime<Utc>, context: &str) {
            match self.state.storage().set_alarm(alarm_at).await {
                Ok(()) => {
                    self.alarm_known.set(true);
                    self.alarm_ms.set(Some(alarm_at.timestamp_millis()));
                }
                Err(e) => warn!("Error {context}: {e}"),
            }
        }
    }

    impl DurableObject for NotificationHub {
        fn new(state: State, env: worker::Env) -> Self {
            Self {
                state,
                env,
                last_anon_broadcast: RefCell::new(None),
                closed: Cell::new(false),
                alarm_known: Cell::new(false),
                alarm_ms: Cell::new(None),
                pending_push_known: Cell::new(false),
                has_pending_push: Cell::new(false),
                ping_limiter: RefCell::new(PingRateLimiter::default()),
            }
        }

        async fn fetch(&self, mut req: worker::Request) -> worker::Result<worker::Response> {
            match (req.method(), req.path().as_str()) {
                (Method::Get, "/hub") => {
                    let Some(mut exp) = req.headers().get("X-Token-Exp")?.and_then(|v| v.parse::<i64>().ok()) else {
                        return worker::Response::error("Missing token expiry", 400);
                    };
                    let max_sockets = req.headers().get("X-Max-Sockets")?.and_then(|v| v.parse::<usize>().ok());
                    let is_anon = req.headers().get("X-Hub-Kind")?.as_deref() == Some("anon");
                    let device_id = req.headers().get("X-Device-Id")?.filter(|v| !v.is_empty());
                    if is_anon && self.closed.get() {
                        return worker::Response::error("Auth request closed", 401);
                    }
                    let cached_anon = if is_anon {
                        self.last_anon_broadcast.borrow().clone()
                    } else {
                        None
                    };
                    if let Some((_, Some(cached_exp))) = &cached_anon {
                        exp = exp.max(*cached_exp);
                    }
                    let now = Utc::now().timestamp();
                    let mut active = 0usize;
                    for ws in self.state.get_websockets() {
                        if let Ok(Some(state)) = ws.deserialize_attachment::<SocketState>()
                            && now > state.exp
                        {
                            ws.close(Some(1000), Some("Token expired")).ok();
                        } else {
                            active += 1;
                        }
                    }
                    if let Some(max_sockets) = max_sockets
                        && active >= max_sockets
                    {
                        return worker::Response::error("Too many connections", 429);
                    }
                    if let Some(alarm_at) = DateTime::from_timestamp(exp.saturating_add(1), 0) {
                        let alarm_ms = alarm_at.timestamp_millis();
                        let existing = self.cached_alarm_ms().await;
                        if existing.is_none_or(|a| alarm_ms < a) {
                            self.set_cached_alarm(alarm_at, "setting hub expiry alarm").await;
                        }
                    }
                    let pending_message = req
                        .headers()
                        .get("X-Immediate-Payload")?
                        .and_then(|v| BASE64.decode(v.as_bytes()).ok())
                        .or_else(|| cached_anon.map(|(payload, _)| payload));

                    let conn_id = u32::from_le_bytes(crate::crypto::get_random_bytes::<4>()).max(1);
                    let pair = WebSocketPair::new()?;
                    self.state.accept_web_socket(&pair.server);
                    if let Err(e) = pair.server.serialize_attachment(SocketState {
                        exp,
                        handshaked: false,
                        conn_id,
                        device_id,
                        pending_message,
                    }) {
                        warn!("Error initializing WS state: {e}");
                        pair.server.close(None, None::<&str>).ok();
                        return worker::Response::error("Failed to initialize WebSocket", 500);
                    }
                    worker::Response::from_websocket(pair.client)
                }
                (Method::Post, "/logout") => {
                    let exclude_device = req.headers().get("X-Exclude-Device-Id")?.filter(|v| !v.is_empty());
                    let data = req.bytes().await?;
                    let now = Utc::now().timestamp();
                    for ws in self.state.get_websockets() {
                        let Ok(Some(state)) = ws.deserialize_attachment::<SocketState>() else {
                            ws.close(Some(1000), Some("Logged out")).ok();
                            continue;
                        };
                        if now > state.exp {
                            ws.close(Some(1000), Some("Token expired")).ok();
                            continue;
                        }
                        if state.handshaked {
                            ws.send_with_bytes(&data).ok();
                        }
                        let is_excluded = exclude_device
                            .as_deref()
                            .is_some_and(|excluded| state.device_id.as_deref() == Some(excluded));
                        if !is_excluded {
                            ws.close(Some(1000), Some("Logged out")).ok();
                        }
                    }
                    worker::Response::empty()
                }
                (Method::Post, "/broadcast") => {
                    let data = req.bytes().await?;
                    let now = Utc::now().timestamp();
                    for ws in self.state.get_websockets() {
                        let Ok(Some(state)) = ws.deserialize_attachment::<SocketState>() else {
                            continue;
                        };
                        if now > state.exp {
                            ws.close(Some(1000), Some("Token expired")).ok();
                            continue;
                        }
                        if !state.handshaked {
                            continue;
                        }
                        if let Err(e) = ws.send_with_bytes(&data) {
                            warn!("Error sending WS update, closing socket: {e}");
                            ws.close(None, None::<&str>).ok();
                        }
                    }
                    worker::Response::empty()
                }
                (Method::Post, "/broadcast-anon") => {
                    if self.closed.get() {
                        return worker::Response::empty();
                    }
                    let new_exp = req.headers().get("X-Token-Exp")?.and_then(|v| v.parse::<i64>().ok());
                    let data = req.bytes().await?;
                    *self.last_anon_broadcast.borrow_mut() = Some((data.clone(), new_exp));
                    let now = Utc::now().timestamp();
                    let mut earliest_active_exp: Option<i64> = None;
                    for ws in self.state.get_websockets() {
                        let Ok(Some(mut state)) = ws.deserialize_attachment::<SocketState>() else {
                            continue;
                        };
                        let mut state_dirty = if let Some(extended_exp) = new_exp
                            && extended_exp > state.exp
                        {
                            state.exp = extended_exp;
                            true
                        } else {
                            false
                        };
                        if now > state.exp {
                            ws.close(Some(1000), Some("Token expired")).ok();
                            continue;
                        }
                        earliest_active_exp = Some(earliest_active_exp.map_or(state.exp, |e| e.min(state.exp)));
                        if !state.handshaked {
                            // Socket upgraded but SignalR handshake hasn't finished yet: queue in
                            // attachment so `websocket_message` flushes it right after `{}\x1e`.
                            state.pending_message = Some(data.clone());
                            state_dirty = true;
                        }
                        if state_dirty && let Err(e) = ws.serialize_attachment(&state) {
                            warn!("Error updating anonymous WS state, closing socket: {e}");
                            ws.close(None, None::<&str>).ok();
                            continue;
                        }
                        if state.handshaked
                            && let Err(e) = ws.send_with_bytes(&data)
                        {
                            warn!("Error sending anonymous WS update, closing socket: {e}");
                            ws.close(None, None::<&str>).ok();
                        }
                    }
                    // If approval extended the login window past the initial pending expiry, move the
                    // expiry alarm forward so open or un-handshaked sockets don't close prematurely.
                    if let Some(next_exp) = earliest_active_exp
                        && let Some(alarm_at) = DateTime::from_timestamp(next_exp.saturating_add(1), 0)
                    {
                        let existing = self.cached_alarm_ms().await;
                        if existing.is_none_or(|a| alarm_at.timestamp_millis() > a) {
                            self.set_cached_alarm(alarm_at, "updating anonymous hub expiry alarm").await;
                        }
                    }
                    worker::Response::empty()
                }
                (Method::Post, "/close") => {
                    self.closed.set(true);
                    *self.last_anon_broadcast.borrow_mut() = None;
                    let sockets = self.state.get_websockets();
                    let had_sockets = !sockets.is_empty();
                    for ws in sockets {
                        ws.close(Some(1000), Some("Auth request closed")).ok();
                    }
                    // Delete any persisted alarm (including on a cold hub whose in-memory alarm
                    // cache was reset after hibernation), while skipping the storage write when we
                    // confirm no alarm exists.
                    let has_alarm = had_sockets || self.cached_alarm_ms().await.is_some();
                    if has_alarm {
                        if self.state.storage().delete_alarm().await.is_ok() {
                            self.alarm_known.set(true);
                            self.alarm_ms.set(None);
                        }
                    } else {
                        self.alarm_known.set(true);
                        self.alarm_ms.set(None);
                    }
                    worker::Response::empty()
                }
                (Method::Post, "/queue-push-unregister") => {
                    let body = req.bytes().await?;
                    let Ok(incoming) = serde_json::from_slice::<Vec<String>>(&body) else {
                        return worker::Response::error("Invalid push unregister payload", 400);
                    };
                    let mut unique_keys: Vec<String> = Vec::new();
                    let mut seen = std::collections::HashSet::new();
                    for id in incoming {
                        if let Some(key) = push_unreg_storage_key(&id)
                            && seen.insert(key.clone())
                        {
                            unique_keys.push(key);
                        }
                    }
                    if unique_keys.is_empty() {
                        return worker::Response::empty();
                    }
                    // Store each pending push ID under its own key (`push_unreg:<id>`) in bounded
                    // 128-key transactions so concurrent queue requests and alarm drains never
                    // overwrite each other and there is no single-key value size cap.
                    for chunk in unique_keys.chunks(DO_STORAGE_BATCH_LIMIT) {
                        let batch: std::collections::BTreeMap<&str, u32> =
                            chunk.iter().map(|k| (k.as_str(), 0u32)).collect();
                        if let Err(e) = self.state.storage().put_multiple(batch).await {
                            error!("Error persisting overflow push unregistrations: {e}");
                            return worker::Response::error("Failed to queue push unregistrations", 500);
                        }
                    }
                    self.pending_push_known.set(true);
                    self.has_pending_push.set(true);
                    let next_tick = Utc::now() + chrono::TimeDelta::seconds(1);
                    let existing_alarm = self.cached_alarm_ms().await;
                    if existing_alarm.is_none_or(|a| next_tick.timestamp_millis() < a) {
                        self.set_cached_alarm(next_tick, "scheduling push unregistration alarm").await;
                    }
                    worker::Response::empty()
                }
                _ => worker::Response::error("Not Found", 404),
            }
        }

        async fn alarm(&self) -> worker::Result<worker::Response> {
            self.alarm_known.set(true);
            self.alarm_ms.set(None);
            let now = Utc::now().timestamp();
            let mut earliest_active_exp: Option<i64> = None;
            let sockets = self.state.get_websockets();
            let has_sockets = !sockets.is_empty();
            for ws in sockets {
                if let Ok(Some(state)) = ws.deserialize_attachment::<SocketState>()
                    && now <= state.exp
                {
                    earliest_active_exp = Some(earliest_active_exp.map_or(state.exp, |e| e.min(state.exp)));
                } else {
                    ws.close(Some(1000), Some("Token expired")).ok();
                }
            }
            if earliest_active_exp.is_none() {
                *self.last_anon_broadcast.borrow_mut() = None;
            }

            let mut push_reschedule_at: Option<DateTime<Utc>> = None;
            if !has_sockets && (!self.pending_push_known.get() || self.has_pending_push.get()) {
                let opts = worker::ListOptions::new()
                    .prefix(PENDING_PUSH_UNREG_PREFIX)
                    .limit(MAX_PUSH_UNREGISTER_PER_REQUEST + 1);
                match self.state.storage().list_with_options(opts).await {
                    Ok(map) => {
                        let mut entries: Vec<(String, u32)> = Vec::new();
                        for pair in map.entries().into_iter().flatten() {
                            let arr = js_sys::Array::from(&pair);
                            if let Some(key) = arr.get(0).as_string() {
                                #[expect(
                                    clippy::cast_possible_truncation,
                                    clippy::cast_sign_loss,
                                    reason = "Attempt counter is a small non-negative integer"
                                )]
                                let attempts = arr.get(1).as_f64().map_or(0, |v| v.max(0.0) as u32);
                                entries.push((key, attempts));
                            }
                        }
                        if entries.is_empty() {
                            self.pending_push_known.set(true);
                            self.has_pending_push.set(false);
                        } else {
                            let has_more = entries.len() > MAX_PUSH_UNREGISTER_PER_REQUEST;
                            entries.truncate(MAX_PUSH_UNREGISTER_PER_REQUEST);
                            let mut to_delete: Vec<String> = Vec::new();
                            let mut to_retry: std::collections::BTreeMap<String, u32> =
                                std::collections::BTreeMap::new();
                            let mut min_retry_attempts: Option<u32> = None;

                            for (key, attempts) in entries {
                                let Some(raw_id) = key.strip_prefix(PENDING_PUSH_UNREG_PREFIX) else {
                                    to_delete.push(key);
                                    continue;
                                };
                                match unregister_push_device_with_env(&self.env, &PushId::from(raw_id.to_owned())).await
                                {
                                    Ok(()) => to_delete.push(key),
                                    Err(e) => {
                                        let next_attempts = attempts.saturating_add(1);
                                        if next_attempts >= MAX_PUSH_UNREG_RETRIES {
                                            error!(
                                                "Dropping push unregistration after {MAX_PUSH_UNREG_RETRIES} failed attempts: {e:?}"
                                            );
                                            to_delete.push(key);
                                        } else {
                                            warn!("Retrying failed push unregistration later: {e:?}");
                                            min_retry_attempts = Some(
                                                min_retry_attempts.map_or(next_attempts, |m| m.min(next_attempts)),
                                            );
                                            to_retry.insert(key, next_attempts);
                                        }
                                    }
                                }
                            }

                            if !to_delete.is_empty()
                                && let Err(e) = self.state.storage().delete_multiple(to_delete).await
                            {
                                error!("Error deleting completed push unregistrations: {e}");
                            }
                            if !to_retry.is_empty()
                                && let Err(e) = self.state.storage().put_multiple(&to_retry).await
                            {
                                error!("Error persisting retry state for push unregistrations: {e}");
                            }

                            self.pending_push_known.set(true);
                            if has_more {
                                self.has_pending_push.set(true);
                                push_reschedule_at = Some(Utc::now() + chrono::TimeDelta::seconds(1));
                            } else if let Some(min_attempts) = min_retry_attempts {
                                self.has_pending_push.set(true);
                                push_reschedule_at = Some(
                                    Utc::now() + chrono::TimeDelta::seconds(push_unreg_retry_delay_secs(min_attempts)),
                                );
                            } else {
                                self.has_pending_push.set(false);
                            }
                        }
                    }
                    Err(e) => {
                        error!("Error listing queued push unregistrations in alarm: {e}");
                        push_reschedule_at = Some(Utc::now() + chrono::TimeDelta::seconds(5));
                    }
                }
            }

            let ws_alarm_at = earliest_active_exp.and_then(|exp| DateTime::from_timestamp(exp.saturating_add(1), 0));
            let next_alarm = match (ws_alarm_at, push_reschedule_at) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            if let Some(alarm_at) = next_alarm {
                self.set_cached_alarm(alarm_at, "rescheduling hub alarm").await;
            }
            worker::Response::empty()
        }

        async fn websocket_message(&self, ws: WebSocket, message: WebSocketIncomingMessage) -> worker::Result<()> {
            let Ok(Some(mut state)) = ws.deserialize_attachment::<SocketState>() else {
                ws.close(None, None::<&str>).ok();
                return Ok(());
            };
            if Utc::now().timestamp() > state.exp {
                ws.close(Some(1000), Some("Token expired")).ok();
                return Ok(());
            }

            match message {
                WebSocketIncomingMessage::String(text) => {
                    if text.len() > MAX_WS_INCOMING_BYTES {
                        ws.close(Some(1009), Some("Message too big")).ok();
                        return Ok(());
                    }
                    if state.handshaked || !is_initial_message(&text) {
                        ws.close(Some(1002), Some("Unexpected message")).ok();
                        return Ok(());
                    }
                    let pending = state.pending_message.take();
                    state.handshaked = true;
                    if let Err(e) = ws.serialize_attachment(&state) {
                        warn!("Error marking WS handshake complete, closing socket: {e}");
                        ws.close(None, None::<&str>).ok();
                        return Ok(());
                    }
                    if let Err(e) = ws.send_with_bytes(INITIAL_RESPONSE) {
                        warn!("Error sending WS handshake response: {e}");
                        ws.close(None, None::<&str>).ok();
                        return Ok(());
                    }
                    if let Some(payload) = pending
                        && let Err(e) = ws.send_with_bytes(&payload)
                    {
                        warn!("Error sending initial WS update: {e}");
                        ws.close(None, None::<&str>).ok();
                    }
                }
                WebSocketIncomingMessage::Binary(data) => {
                    if data.len() > MAX_WS_INCOMING_BYTES {
                        ws.close(Some(1009), Some("Message too big")).ok();
                        return Ok(());
                    }
                    if !state.handshaked || data != PING {
                        ws.close(Some(1002), Some("Unexpected message")).ok();
                        return Ok(());
                    }
                    // Upgrade pre-deploy hibernated attachments that lack a `conn_id` once so
                    // legacy sockets never share a single rate-limit bucket (`0`).
                    if state.conn_id == 0 {
                        state.conn_id = u32::from_le_bytes(crate::crypto::get_random_bytes::<4>()).max(1);
                        if let Err(e) = ws.serialize_attachment(&state) {
                            warn!("Error upgrading legacy WS state, closing socket: {e}");
                            ws.close(None, None::<&str>).ok();
                            return Ok(());
                        }
                    }
                    if !self.ping_limiter.borrow_mut().check_and_record(state.conn_id, Utc::now().timestamp_millis()) {
                        self.ping_limiter.borrow_mut().remove(state.conn_id);
                        ws.close(Some(1008), Some("Ping rate limit exceeded")).ok();
                        return Ok(());
                    }
                    if let Err(e) = ws.send_with_bytes(PING) {
                        warn!("Error sending WS ping response: {e}");
                        self.ping_limiter.borrow_mut().remove(state.conn_id);
                        ws.close(None, None::<&str>).ok();
                    }
                }
            }
            Ok(())
        }

        async fn websocket_close(
            &self,
            ws: WebSocket,
            code: usize,
            reason: String,
            _was_clean: bool,
        ) -> worker::Result<()> {
            if let Ok(Some(state)) = ws.deserialize_attachment::<SocketState>() {
                self.ping_limiter.borrow_mut().remove(state.conn_id);
            }
            match valid_close_code(code) {
                Some(c) => ws.close(Some(c), Some(reason.as_str())),
                None => ws.close(None, None::<&str>),
            }
            .ok();
            Ok(())
        }

        async fn websocket_error(&self, ws: WebSocket, error: worker::Error) -> worker::Result<()> {
            warn!("WS error: {error}");
            if let Ok(Some(state)) = ws.deserialize_attachment::<SocketState>() {
                self.ping_limiter.borrow_mut().remove(state.conn_id);
            }
            ws.close(None, None::<&str>).ok();
            Ok(())
        }
    }
}

pub use hub::NotificationHub;

fn valid_close_code(code: usize) -> Option<u16> {
    u16::try_from(code).ok().filter(|&c| matches!(c, 1000..=1003 | 1007..=1014 | 3000..=4999))
}

fn is_initial_message(message: &str) -> bool {
    let msg = message.strip_suffix(RECORD_SEPARATOR as char).unwrap_or(message);
    serde_json::from_str::<InitialMessage<'_>>(msg).ok() == Some(INITIAL_MESSAGE)
}

//
// Websockets notifications serialization (same SignalR MessagePack wire format as upstream)
//

fn serialize(val: &Value) -> Vec<u8> {
    use rmpv::encode::write_value;

    let mut buf = Vec::new();
    write_value(&mut buf, val).expect("Error encoding MsgPack");

    // Add size bytes at the start
    // Extracted from BinaryMessageFormat.js
    let mut size: usize = buf.len();
    let mut len_buf: Vec<u8> = Vec::new();

    loop {
        #[expect(clippy::cast_possible_truncation, reason = "masked to 7 bits, fits u8")]
        let mut size_part = (size & 0x7f) as u8;
        size >>= 7;

        if size > 0 {
            size_part |= 0x80;
        }

        len_buf.push(size_part);

        if size == 0 {
            break;
        }
    }

    len_buf.append(&mut buf);
    len_buf
}

fn serialize_date(date: NaiveDateTime) -> Value {
    let seconds: i64 = date.and_utc().timestamp();
    let nanos: i64 = date.and_utc().timestamp_subsec_nanos().into();
    let timestamp = (nanos << 34) | seconds;

    let bs = timestamp.to_be_bytes();

    // -1 is Timestamp
    // https://github.com/msgpack/msgpack/blob/master/spec.md#timestamp-extension-type
    Value::Ext(-1, bs.to_vec())
}

fn convert_option<T: Into<Value>>(option: Option<T>) -> Value {
    match option {
        Some(a) => a.into(),
        None => Value::Nil,
    }
}

/* Message Structure
[
    1, // MessageType.Invocation
    {}, // Headers (map)
    null, // InvocationId
    "ReceiveMessage", // Target
    [ // Arguments
        {
            "ContextId": acting_device_id || Nil,
            "Type": ut as i32,
            "Payload": {}
        }
    ]
]
*/
fn create_update(payload: Vec<(Value, Value)>, ut: UpdateType, acting_device_id: Option<&DeviceId>) -> Vec<u8> {
    use rmpv::Value as V;

    let value = V::Array(vec![
        1.into(),
        V::Map(vec![]),
        V::Nil,
        "ReceiveMessage".into(),
        V::Array(vec![V::Map(vec![
            ("ContextId".into(), acting_device_id.map_or(V::Nil, |v| v.to_string().into())),
            ("Type".into(), (ut as i32).into()),
            ("Payload".into(), payload.into()),
        ])]),
    ]);

    serialize(&value)
}

fn create_anonymous_update(payload: Vec<(Value, Value)>, ut: UpdateType, user_id: &UserId) -> Vec<u8> {
    use rmpv::Value as V;

    let value = V::Array(vec![
        1.into(),
        V::Map(vec![]),
        V::Nil,
        // Intentionally misspelled to match upstream Bitwarden server and clients:
        // https://github.com/bitwarden/server/blob/dff9f1cf538198819911cf2c20f8cda3307701c5/src/Notifications/HubHelpers.cs#L86
        "AuthRequestResponseRecieved".into(),
        V::Array(vec![V::Map(vec![
            ("Type".into(), (ut as i32).into()),
            ("Payload".into(), payload.into()),
            ("UserId".into(), user_id.to_string().into()),
        ])]),
    ]);

    serialize(&value)
}

async fn post_to_hub(
    hub_name: String,
    path: &'static str,
    data: Option<Vec<u8>>,
    token_exp: Option<i64>,
    exclude_device_id: Option<&DeviceId>,
) {
    if !CONFIG.enable_websocket() {
        return;
    }
    let exclude_device_id = exclude_device_id.map(ToString::to_string);
    SendFuture::new(async move {
        let Ok(ns) = crate::env().durable_object("NOTIFICATIONS") else {
            error!("NOTIFICATIONS Durable Object binding is not available");
            return;
        };
        let Ok(stub) = ns.get_by_name(&hub_name) else {
            error!("Error getting notification hub");
            return;
        };
        let mut init = RequestInit::new();
        init.with_method(Method::Post);
        if let Some(bytes) = data {
            let body = js_sys::Uint8Array::from(bytes.as_slice());
            init.with_body(Some(body.into()));
        }
        let Ok(mut req) = worker::Request::new_with_init(&format!("https://notifications{path}"), &init) else {
            error!("Error creating hub request");
            return;
        };
        if let Some(exp) = token_exp
            && let Err(e) = req.headers_mut().and_then(|h| h.set("X-Token-Exp", &exp.to_string()))
        {
            error!("Error setting hub request header: {e}");
            return;
        }
        if let Some(device_id) = exclude_device_id
            && let Err(e) = req.headers_mut().and_then(|h| h.set("X-Exclude-Device-Id", &device_id))
        {
            error!("Error setting hub exclude-device header: {e}");
            return;
        }
        match stub.fetch_with_request(req).await {
            Ok(resp) if !(200..300).contains(&resp.status_code()) => {
                error!("Error posting to WS hub ({path}): HTTP {}", resp.status_code());
            }
            Err(e) => error!("Error posting to WS hub ({path}): {e}"),
            Ok(_) => {}
        }
    })
    .await;
}

pub struct Notify {
    ctx: Option<Arc<worker::Context>>,
}

impl<S: Send + Sync> FromRequestParts<S> for Notify {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Notify {
            ctx: parts.extensions.get::<Arc<worker::Context>>().map(Arc::clone),
        })
    }
}

pub struct AnonymousNotify;

impl<S: Send + Sync> FromRequestParts<S> for AnonymousNotify {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(_parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(AnonymousNotify)
    }
}

impl AnonymousNotify {
    pub async fn send_auth_response(&self, user_id: &UserId, auth_request_id: &AuthRequestId, expiry_timestamp: i64) {
        if !CONFIG.enable_websocket() {
            return;
        }
        let data = create_anonymous_update(
            vec![("Id".into(), auth_request_id.to_string().into()), ("UserId".into(), user_id.to_string().into())],
            UpdateType::AuthRequestResponse,
            user_id,
        );
        post_to_hub(format!("anon:{auth_request_id}"), "/broadcast-anon", Some(data), Some(expiry_timestamp), None)
            .await;
    }

    pub async fn close_auth_request(auth_request_id: &AuthRequestId) {
        post_to_hub(format!("anon:{auth_request_id}"), "/close", None, None, None).await;
    }
}

impl Notify {
    fn ctx(&self) -> Option<&worker::Context> {
        self.ctx.as_deref()
    }

    async fn send_update(&self, user_id: &UserId, data: &[u8]) {
        post_to_hub(user_id.to_string(), "/broadcast", Some(data.to_vec()), None, None).await;
    }

    async fn send_logout_ws(&self, user_id: &UserId, data: &[u8], acting_device_id: Option<&DeviceId>) {
        post_to_hub(user_id.to_string(), "/logout", Some(data.to_vec()), None, acting_device_id).await;
    }

    // NOTE: The last modified date needs to be updated before calling these methods
    pub async fn send_user_update(&self, ut: UpdateType, user: &User, push_uuid: Option<&PushId>, conn: &DbConn) {
        if !CONFIG.enable_websocket() && !CONFIG.push_enabled() {
            return;
        }
        if CONFIG.enable_websocket() {
            let data = create_update(
                vec![("UserId".into(), user.uuid.to_string().into()), ("Date".into(), serialize_date(user.updated_at))],
                ut,
                None,
            );
            self.send_update(&user.uuid, &data).await;
        }
        if CONFIG.push_enabled() {
            push_user_update(ut, user, push_uuid, conn, self.ctx()).await;
        }
    }

    pub async fn send_logout(&self, user: &User, acting_device: Option<&Device>, conn: &DbConn) {
        if !CONFIG.enable_websocket() && !CONFIG.push_enabled() {
            return;
        }
        if CONFIG.enable_websocket() {
            let data = create_update(
                vec![("UserId".into(), user.uuid.to_string().into()), ("Date".into(), serialize_date(user.updated_at))],
                UpdateType::LogOut,
                acting_device.map(|d| &d.uuid),
            );
            self.send_logout_ws(&user.uuid, &data, acting_device.map(|d| &d.uuid)).await;
        }
        if CONFIG.push_enabled() {
            push_logout(user, acting_device, conn, self.ctx()).await;
        }
    }

    /// Sends a logout over WebSockets (closing revoked connections) and, when `push_ids` is
    /// non-empty, sends a LogOut push and unregisters each device from the push relay (for callers
    /// that just deleted the user or all devices).
    pub async fn send_logout_and_unregister(&self, user: &User, acting_device: Option<&Device>, push_ids: Vec<PushId>) {
        if CONFIG.enable_websocket() {
            let data = create_update(
                vec![("UserId".into(), user.uuid.to_string().into()), ("Date".into(), serialize_date(user.updated_at))],
                UpdateType::LogOut,
                acting_device.map(|d| &d.uuid),
            );
            self.send_logout_ws(&user.uuid, &data, acting_device.map(|d| &d.uuid)).await;
        }
        if CONFIG.push_enabled() && !push_ids.is_empty() {
            push_logout_and_unregister(user, acting_device, push_ids, self.ctx()).await;
        }
    }

    pub async fn send_folder_update(&self, ut: UpdateType, folder: &Folder, device: &Device, conn: &DbConn) {
        if !CONFIG.enable_websocket() && !CONFIG.push_enabled() {
            return;
        }
        if CONFIG.enable_websocket() {
            let data = create_update(
                vec![
                    ("Id".into(), folder.uuid.to_string().into()),
                    ("UserId".into(), folder.user_uuid.to_string().into()),
                    ("RevisionDate".into(), serialize_date(folder.updated_at)),
                ],
                ut,
                Some(&device.uuid),
            );
            self.send_update(&folder.user_uuid, &data).await;
        }
        if CONFIG.push_enabled() {
            push_folder_update(ut, folder, device, conn, self.ctx()).await;
        }
    }

    pub async fn send_cipher_update(
        &self,
        ut: UpdateType,
        cipher: &Cipher,
        user_ids: &[UserId],
        device: &Device,
        collection_uuids: Option<Vec<CollectionId>>,
        conn: &DbConn,
    ) {
        if !CONFIG.enable_websocket() && !CONFIG.push_enabled() {
            return;
        }
        if CONFIG.enable_websocket() {
            let data = cipher_update_message(ut, cipher, device, collection_uuids);

            for uuid in user_ids {
                self.send_update(uuid, &data).await;
            }
        }
        if CONFIG.push_enabled() && user_ids.len() == 1 {
            push_cipher_update(ut, cipher, device, conn, self.ctx()).await;
        }
    }

    pub async fn send_send_update(
        &self,
        ut: UpdateType,
        send: &DbSend,
        user_ids: &[UserId],
        device: &Device,
        conn: &DbConn,
    ) {
        if !CONFIG.enable_websocket() && !CONFIG.push_enabled() {
            return;
        }
        if CONFIG.enable_websocket() {
            let user_id = convert_option(send.user_uuid.as_deref());
            let data = create_update(
                vec![
                    ("Id".into(), send.uuid.to_string().into()),
                    ("UserId".into(), user_id),
                    ("RevisionDate".into(), serialize_date(send.revision_date)),
                ],
                ut,
                None,
            );
            for uuid in user_ids {
                self.send_update(uuid, &data).await;
            }
        }
        if CONFIG.push_enabled() && user_ids.len() == 1 {
            push_send_update(ut, send, device, conn, self.ctx()).await;
        }
    }

    pub async fn send_auth_request(
        &self,
        user_id: &UserId,
        auth_request_id: &AuthRequestId,
        device: &Device,
        conn: &DbConn,
    ) {
        if !CONFIG.enable_websocket() && !CONFIG.push_enabled() {
            return;
        }
        if CONFIG.enable_websocket() {
            let data = create_update(
                vec![("Id".into(), auth_request_id.to_string().into()), ("UserId".into(), user_id.to_string().into())],
                UpdateType::AuthRequest,
                Some(&device.uuid),
            );
            self.send_update(user_id, &data).await;
        }
        if CONFIG.push_enabled() {
            push_auth_request(user_id, auth_request_id, device, conn, self.ctx()).await;
        }
    }

    pub async fn send_auth_response(
        &self,
        user_id: &UserId,
        auth_request_id: &AuthRequestId,
        device: &Device,
        conn: &DbConn,
    ) {
        if !CONFIG.enable_websocket() && !CONFIG.push_enabled() {
            return;
        }
        if CONFIG.enable_websocket() {
            let data = create_update(
                vec![("Id".into(), auth_request_id.to_string().into()), ("UserId".into(), user_id.to_string().into())],
                UpdateType::AuthRequestResponse,
                Some(&device.uuid),
            );
            self.send_update(user_id, &data).await;
        }
        if CONFIG.push_enabled() {
            push_auth_response(user_id, auth_request_id, device, conn, self.ctx()).await;
        }
    }
}

fn cipher_update_message(
    ut: UpdateType,
    cipher: &Cipher,
    device: &Device,
    collection_uuids: Option<Vec<CollectionId>>,
) -> Vec<u8> {
    let org_id = convert_option(cipher.organization_uuid.as_deref());
    // Depending if there are collections provided or not, we need to have different values for the following variables.
    // The user_uuid should be `null`, and the revision date should be set to now, else the clients won't sync the collection change.
    let (user_id, collection_uuids, revision_date) =
        if let Some(collection_uuids) = collection_uuids.filter(|c| !c.is_empty()) {
            (
                Value::Nil,
                Value::Array(collection_uuids.into_iter().map(|v| v.to_string().into()).collect::<Vec<Value>>()),
                serialize_date(Utc::now().naive_utc()),
            )
        } else {
            (convert_option(cipher.user_uuid.as_deref()), Value::Nil, serialize_date(cipher.updated_at))
        };

    create_update(
        vec![
            ("Id".into(), cipher.uuid.to_string().into()),
            ("UserId".into(), user_id),
            ("OrganizationId".into(), org_id),
            ("CollectionIds".into(), collection_uuids),
            ("RevisionDate".into(), revision_date),
        ],
        ut,
        Some(&device.uuid), // Acting device id (unique device/app uuid)
    )
}

// https://github.com/bitwarden/server/blob/375af7c43b10d9da03525d41452f95de3f921541/src/Core/Enums/PushType.cs
#[derive(Copy, Clone, Eq, PartialEq)]
#[allow(dead_code, reason = "All upstream update types, not every one is sent yet")]
pub enum UpdateType {
    SyncCipherUpdate = 0,
    SyncCipherCreate = 1,
    SyncLoginDelete = 2,
    SyncFolderDelete = 3,
    SyncCiphers = 4,

    SyncVault = 5,
    SyncOrgKeys = 6,
    SyncFolderCreate = 7,
    SyncFolderUpdate = 8,
    // SyncCipherDelete = 9, // Redirects to `SyncLoginDelete` on upstream
    SyncSettings = 10,

    LogOut = 11,

    SyncSendCreate = 12,
    SyncSendUpdate = 13,
    SyncSendDelete = 14,

    AuthRequest = 15,
    AuthRequestResponse = 16,

    // SyncOrganizations = 17, // Not supported
    // SyncOrganizationStatusChanged = 18, // Not supported
    // SyncOrganizationCollectionSettingChanged = 19, // Not supported

    // Notification = 20, // Not supported
    // NotificationStatus = 21, // Not supported

    // RefreshSecurityTasks = 22, // Not supported
    None = 100,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_framed(bytes: &[u8]) -> Value {
        let mut size: usize = 0;
        let mut shift = 0;
        let mut offset = 0;
        loop {
            let b = bytes[offset];
            offset += 1;
            size |= usize::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        assert_eq!(bytes.len() - offset, size);
        let mut slice = &bytes[offset..];
        rmpv::decode::read_value(&mut slice).expect("valid msgpack")
    }

    #[test]
    fn valid_close_code_filters_reserved_codes() {
        assert_eq!(valid_close_code(1000), Some(1000));
        assert_eq!(valid_close_code(1001), Some(1001));
        assert_eq!(valid_close_code(1008), Some(1008));
        assert_eq!(valid_close_code(1012), Some(1012));
        assert_eq!(valid_close_code(3000), Some(3000));
        assert_eq!(valid_close_code(4999), Some(4999));
        assert_eq!(valid_close_code(1004), None);
        assert_eq!(valid_close_code(1005), None);
        assert_eq!(valid_close_code(1006), None);
        assert_eq!(valid_close_code(1015), None);
        assert_eq!(valid_close_code(2000), None);
        assert_eq!(valid_close_code(5000), None);
    }

    #[test]
    fn cipher_update_empty_collections_preserves_personal_user_id() {
        let user_id = UserId::from("user-1".to_owned());
        let mut cipher = Cipher::new(2, "2.name".to_owned());
        cipher.user_uuid = Some(user_id.clone());
        let device = Device::new(DeviceId::from("dev-1".to_owned()), user_id, "web".to_owned(), 10);

        let bytes = cipher_update_message(UpdateType::SyncCipherCreate, &cipher, &device, Some(vec![]));
        let decoded = decode_framed(&bytes);
        let payload = decoded.as_array().unwrap()[4].as_array().unwrap()[0].as_map().unwrap()[2].1.as_map().unwrap();
        assert_eq!(payload[1], (Value::from("UserId"), Value::from("user-1")));
        assert_eq!(payload[3], (Value::from("CollectionIds"), Value::Nil));
    }

    #[test]
    fn initial_message_matches_signalr_msgpack_handshake() {
        assert!(is_initial_message("{\"protocol\":\"messagepack\",\"version\":1}\x1e"));
        assert!(is_initial_message("{\"protocol\":\"messagepack\",\"version\":1}"));
        assert!(!is_initial_message("{\"protocol\":\"json\",\"version\":1}\x1e"));
        assert!(!is_initial_message("{\"protocol\":\"messagepack\",\"version\":2}\x1e"));
        assert!(!is_initial_message("not json"));
    }

    #[test]
    fn serialize_varint_framing_small_and_large() {
        // Small payload (< 128 bytes): 1-byte length prefix
        let small = serialize(&Value::from("hi"));
        assert_eq!(small[0], 3);
        assert_eq!(decode_framed(&small), Value::from("hi"));

        // Larger payload (>= 128 bytes): 2-byte varint length prefix
        let long_str = "a".repeat(200);
        let large = serialize(&Value::from(long_str.as_str()));
        assert_ne!(large[0] & 0x80, 0);
        assert_eq!(decode_framed(&large), Value::from(long_str.as_str()));
    }

    #[test]
    fn serialize_date_uses_msgpack_timestamp_ext() {
        let seconds: i64 = 1_700_000_000;
        let nanos: u32 = 123_456_789;
        let dt = chrono::DateTime::from_timestamp(seconds, nanos).unwrap().naive_utc();
        let val = serialize_date(dt);
        let expected = ((i64::from(nanos) << 34) | seconds).to_be_bytes().to_vec();
        assert_eq!(val, Value::Ext(-1, expected));
    }

    #[test]
    fn create_update_encodes_signalr_receive_message() {
        let device = DeviceId::from("device-123".to_owned());
        let dt = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc();
        let bytes = create_update(
            vec![
                ("Id".into(), "cipher-1".into()),
                ("UserId".into(), "user-1".into()),
                ("RevisionDate".into(), serialize_date(dt)),
            ],
            UpdateType::SyncCipherCreate,
            Some(&device),
        );

        let decoded = decode_framed(&bytes);
        let arr = decoded.as_array().unwrap();
        assert_eq!(arr[0], Value::from(1));
        assert_eq!(arr[1], Value::Map(vec![]));
        assert_eq!(arr[2], Value::Nil);
        assert_eq!(arr[3], Value::from("ReceiveMessage"));

        let args = arr[4].as_array().unwrap();
        assert_eq!(args.len(), 1);
        let msg = args[0].as_map().unwrap();
        assert_eq!(msg[0], (Value::from("ContextId"), Value::from("device-123")));
        assert_eq!(msg[1], (Value::from("Type"), Value::from(1)));
        let payload = msg[2].1.as_map().unwrap();
        assert_eq!(payload[0], (Value::from("Id"), Value::from("cipher-1")));
        assert_eq!(payload[1], (Value::from("UserId"), Value::from("user-1")));
        assert_eq!(payload[2], (Value::from("RevisionDate"), serialize_date(dt)));
    }

    #[test]
    fn create_anonymous_update_encodes_auth_request_response() {
        let user_id = UserId::from("user-1".to_owned());
        let bytes = create_anonymous_update(
            vec![("Id".into(), "req-1".into()), ("UserId".into(), "user-1".into())],
            UpdateType::AuthRequestResponse,
            &user_id,
        );

        let decoded = decode_framed(&bytes);
        let arr = decoded.as_array().unwrap();
        assert_eq!(arr[0], Value::from(1));
        assert_eq!(arr[1], Value::Map(vec![]));
        assert_eq!(arr[2], Value::Nil);
        assert_eq!(arr[3], Value::from("AuthRequestResponseRecieved"));

        let args = arr[4].as_array().unwrap();
        assert_eq!(args.len(), 1);
        let msg = args[0].as_map().unwrap();
        assert_eq!(msg[0], (Value::from("Type"), Value::from(16)));
        let payload = msg[1].1.as_map().unwrap();
        assert_eq!(payload[0], (Value::from("Id"), Value::from("req-1")));
        assert_eq!(payload[1], (Value::from("UserId"), Value::from("user-1")));
        assert_eq!(msg[2], (Value::from("UserId"), Value::from("user-1")));
    }

    #[test]
    fn ping_rate_limiter_allows_normal_keepalives_and_blocks_floods() {
        let mut limiter = PingRateLimiter::default();
        // Normal Bitwarden 15s keepalive interval passes indefinitely
        for step in 0..20 {
            assert!(limiter.check_and_record(1, step * 15_000));
        }

        // Burst up to MAX_PINGS_PER_WINDOW is allowed, next immediate ping is rejected
        let base = 1_000_000;
        for _ in 0..MAX_PINGS_PER_WINDOW {
            assert!(limiter.check_and_record(2, base));
        }
        assert!(!limiter.check_and_record(2, base + 100));

        // Window resets after PING_WINDOW_MS
        assert!(limiter.check_and_record(2, base + PING_WINDOW_MS));

        // Explicit removal clears connection state
        limiter.remove(2);
        assert!(limiter.check_and_record(2, base + PING_WINDOW_MS));
    }

    #[test]
    fn push_unreg_key_and_backoff_helpers() {
        assert_eq!(push_unreg_storage_key(""), None);
        assert_eq!(push_unreg_storage_key("abc-123").as_deref(), Some("push_unreg:abc-123"));
        assert_eq!(push_unreg_retry_delay_secs(1), 5);
        assert_eq!(push_unreg_retry_delay_secs(2), 10);
        assert_eq!(push_unreg_retry_delay_secs(3), 20);
        assert_eq!(push_unreg_retry_delay_secs(4), 40);
        assert_eq!(push_unreg_retry_delay_secs(10), 80);
    }
}
