mod admin;
pub mod core;
mod icons;
mod identity;
mod notifications;
mod push;
mod web;

use std::{
    future::Future,
    ops::Deref,
    pin::Pin,
    sync::{Arc, LazyLock, Mutex},
    task::{Context, Poll},
};

use axum::{
    Router,
    body::Body,
    extract::{FromRequestParts, Request},
    http::{StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use http_body::Body as _;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use worker::send::{SendFuture, SendWrapper};

pub(crate) use crate::api::push::{MAX_PUSH_UNREGISTER_PER_REQUEST, queue_overflow_push_unregistrations};
pub use crate::api::{
    notifications::{AnonymousNotify, NotificationHub, Notify, UpdateType},
    push::{
        push_auth_request, push_auth_response, push_cipher_update, push_folder_update, push_logout,
        push_logout_and_unregister, push_send_update, push_user_update, register_push_device, unregister_push_device,
    },
};
use crate::{
    db::{DbConn, models::User},
    util::header_str,
};

// Type aliases for API methods results
pub type ApiResult<T> = Result<T, crate::error::Error>;
pub type JsonResult = ApiResult<Json<Value>>;
pub type EmptyResult = ApiResult<()>;

/// All routes, mounted like upstream's `main.rs` does.
pub fn router() -> Router {
    static ROUTER: LazyLock<Router> = LazyLock::new(|| {
        Router::new()
            .nest("/admin", admin::routes())
            .nest("/api", core::routes())
            .nest("/identity", identity::routes())
            .nest("/icons", icons::routes())
            .nest("/notifications", notifications::routes())
            .merge(web::routes())
            .fallback(not_found)
    });
    ROUTER.clone()
}

/// Routes the request. Its body and Worker context are moved into request extensions first,
/// so extractors can read them from any argument position, like Rocket's guards.
pub async fn handle(req: worker::HttpRequest, ctx: worker::Context) -> Response {
    use tower_service::Service;

    let (mut parts, body) = req.into_parts();
    parts.extensions.insert(RequestBody(Arc::new(Mutex::new(Some(SendWrapper(body))))));
    parts.extensions.insert(Arc::new(ctx));
    match router().call(Request::from_parts(parts, Body::empty())).await {
        Ok(response) => response,
        Err(infallible) => match infallible {},
    }
}

pub(crate) fn render_404() -> Response {
    match crate::CONFIG.render_template("404", &json!({ "urlpath": crate::CONFIG.domain_path() })) {
        Ok(html) => (StatusCode::NOT_FOUND, [(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn not_found(parts: Parts) -> Response {
    if parts.uri.path().starts_with("/api/") {
        // Upstream's `api_not_found` catcher
        return Json(json!({
            "error": {
                "code": 404,
                "reason": "Not Found",
                "description": "The requested resource could not be found."
            }
        }))
        .with_status(StatusCode::NOT_FOUND);
    }
    render_404()
}

#[derive(Clone)]
struct RequestBody(Arc<Mutex<Option<SendWrapper<worker::Body>>>>);

/// Extractor providing access to the Worker's `Context` (for `wait_until` background tasks).
pub struct WorkerCtx(Option<Arc<worker::Context>>);

impl WorkerCtx {
    pub fn wait_until<F: Future<Output = ()> + 'static>(&self, fut: F) {
        if let Some(ctx) = &self.0 {
            ctx.wait_until(fut);
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for WorkerCtx {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.extensions.get::<Arc<worker::Context>>().cloned()))
    }
}

/// Takes the raw streaming `worker::Body` out of request extensions.
fn take_raw_body(parts: &Parts) -> ApiResult<worker::Body> {
    let body = parts.extensions.get::<RequestBody>().and_then(|b| b.0.lock().ok()?.take());
    let Some(SendWrapper(body)) = body else {
        err!("Request body already read")
    };
    Ok(body)
}

/// Reads the request body, at most `limit` bytes.
async fn take_body(parts: &Parts, limit: usize) -> ApiResult<axum::body::Bytes> {
    let body = take_raw_body(parts)?;
    match axum::body::to_bytes(Body::new(body), limit).await {
        Ok(bytes) => Ok(bytes),
        Err(e) => err_code!("Unable to read the request body", e.to_string(), StatusCode::PAYLOAD_TOO_LARGE.as_u16()),
    }
}

/// Maximum bytes pulled while searching for the next multipart boundary or field headers.
/// Checked before pulling another chunk so a single legitimate chunk carrying headers + data
/// still succeeds, while a boundary-less/header-less malicious body cannot OOM the isolate.
const MULTIPART_HEADER_LIMIT: u64 = 128 * 1024;
/// Extra headroom above a handler's `max_data_bytes` so `StagedUpload` catches normal file
/// overflows with Bitwarden's exact error messages before `multer`'s hard stream cap trips.
const MULTIPART_DATA_HEADROOM: u64 = 1024 * 1024;

#[derive(Default)]
struct HeaderBudget {
    active: std::sync::atomic::AtomicBool,
    bytes: std::sync::atomic::AtomicU64,
}

impl HeaderBudget {
    fn reset_active(&self) {
        self.bytes.store(0, std::sync::atomic::Ordering::Relaxed);
        self.active.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn deactivate(&self) {
        self.active.store(false, std::sync::atomic::Ordering::Relaxed);
    }

    fn is_active(&self) -> bool {
        self.active.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn record(&self, len: usize) {
        self.bytes.fetch_add(u64::try_from(len).unwrap_or(u64::MAX), std::sync::atomic::Ordering::Relaxed);
    }

    fn exceeded(&self) -> bool {
        self.bytes.load(std::sync::atomic::Ordering::Relaxed) > MULTIPART_HEADER_LIMIT
    }
}

struct BodyDataStream {
    body: worker::Body,
    header_budget: Arc<HeaderBudget>,
    yielded_in_header: bool,
}

impl futures_util::Stream for BodyDataStream {
    type Item = Result<axum::body::Bytes, String>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let in_header = self.header_budget.is_active();
        if in_header {
            if self.yielded_in_header {
                self.yielded_in_header = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if self.header_budget.exceeded() {
                return Poll::Ready(Some(Err("Multipart preamble or headers too large".to_owned())));
            }
        } else {
            self.yielded_in_header = false;
        }

        loop {
            match Pin::new(&mut self.body).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        if in_header {
                            self.header_budget.record(data.len());
                            self.yielded_in_header = true;
                        }
                        return Poll::Ready(Some(Ok(data)));
                    }
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e.to_string()))),
            }
        }
    }
}

/// Extracted `multipart/form-data` request body + boundary. Call [`Multipart::into_stream`] with
/// endpoint-specific field allowlist and data size cap before reading fields.
pub struct Multipart {
    body: SendWrapper<worker::Body>,
    boundary: String,
}

impl Multipart {
    pub fn into_stream(self, allowed_fields: &[&str], max_data_bytes: u64) -> MultipartStream {
        let data_limit = max_data_bytes.saturating_add(MULTIPART_DATA_HEADROOM);
        let stream_limit = data_limit.saturating_add(MULTIPART_DATA_HEADROOM);
        let constraints = multer::Constraints::new()
            .allowed_fields(allowed_fields.iter().copied().map(str::to_owned).collect())
            .size_limit(
                multer::SizeLimit::new()
                    .whole_stream(stream_limit)
                    .per_field(FORM_LIMIT as u64)
                    .for_field("data", data_limit),
            );
        let header_budget = Arc::new(HeaderBudget::default());
        let stream = BodyDataStream {
            body: self.body.0,
            header_budget: Arc::clone(&header_budget),
            yielded_in_header: false,
        };
        MultipartStream {
            inner: SendWrapper::new(multer::Multipart::with_constraints(stream, self.boundary, constraints)),
            header_budget,
        }
    }
}

/// Bounded streaming `multipart/form-data` reader backed by `multer`, preserving raw unsanitized
/// filenames (Bitwarden's encrypted filenames contain base64 `/` characters).
pub struct MultipartStream {
    inner: SendWrapper<multer::Multipart<'static>>,
    header_budget: Arc<HeaderBudget>,
}

impl MultipartStream {
    pub async fn next_field(&mut self) -> ApiResult<Option<multer::Field<'static>>> {
        self.header_budget.reset_active();
        let inner = &mut self.inner.0;
        let res = SendFuture::new(inner.next_field()).await;
        self.header_budget.deactivate();
        res.map_err(|e| crate::Error::new("Error reading multipart form", e.to_string()))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Multipart {
    type Rejection = crate::Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let Some(content_type) = header_str(&parts.headers, header::CONTENT_TYPE.as_str()) else {
            err!("Missing Content-Type header")
        };
        let Ok(boundary) = multer::parse_boundary(content_type) else {
            err!("Invalid multipart/form-data Content-Type header")
        };
        let body = take_raw_body(parts)?;
        Ok(Self {
            body: SendWrapper::new(body),
            boundary,
        })
    }
}

// Default JSON body cap for normal API requests (1 MiB) and large JSON cap (20 MiB, matching
// upstream's Rocket limit) reserved for authenticated bulk import and key rotation endpoints.
const JSON_LIMIT: usize = 1024 * 1024;
const LARGE_JSON_LIMIT: usize = 20 * 1024 * 1024;
const FORM_LIMIT: usize = 32 * 1024;

/// Extracts `ClientIp` and enforces the unauthenticated per-IP rate limit before subsequent
/// extractors (such as `Json<T>`) read or parse the request body.
pub struct RateLimitedClientIp(pub crate::auth::ClientIp);

impl Deref for RateLimitedClientIp {
    type Target = crate::auth::ClientIp;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S: Send + Sync> FromRequestParts<S> for RateLimitedClientIp {
    type Rejection = crate::Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let ip = crate::auth::ClientIp::from_request_parts(parts, state).await?;
        crate::ratelimit::check_limit_unauthenticated(&ip.ip).await?;
        Ok(Self(ip))
    }
}

/// Extracts `ClientIp` and enforces the stricter email-endpoint per-IP rate limit before reading
/// or parsing the request body.
pub struct RateLimitedEmailIp(pub crate::auth::ClientIp);

impl Deref for RateLimitedEmailIp {
    type Target = crate::auth::ClientIp;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S: Send + Sync> FromRequestParts<S> for RateLimitedEmailIp {
    type Rejection = crate::Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let ip = crate::auth::ClientIp::from_request_parts(parts, state).await?;
        crate::ratelimit::check_limit_email_ip(&ip.ip).await?;
        Ok(Self(ip))
    }
}

/// Extracts `ClientIp` and enforces the login per-IP rate limit before reading or parsing the
/// request body.
pub struct RateLimitedLoginIp(pub crate::auth::ClientIp);

impl Deref for RateLimitedLoginIp {
    type Target = crate::auth::ClientIp;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S: Send + Sync> FromRequestParts<S> for RateLimitedLoginIp {
    type Rejection = crate::Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let ip = crate::auth::ClientIp::from_request_parts(parts, state).await?;
        crate::ratelimit::check_limit_login(&ip.ip).await?;
        Ok(Self(ip))
    }
}

/// Extracts authenticated `Headers` and enforces the per-account `import` rate limit before
/// `LargeJson<T>` buffers or parses a 20 MiB request body.
pub struct RateLimitedImportHeaders(pub crate::auth::Headers);

impl<S: Send + Sync> FromRequestParts<S> for RateLimitedImportHeaders {
    type Rejection = crate::Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let headers = crate::auth::Headers::from_request_parts(parts, state).await?;
        crate::ratelimit::check_limit_user_action("import", &headers.user.uuid).await?;
        Ok(Self(headers))
    }
}

/// Extracts authenticated `Headers` and enforces the per-account password-verification rate limit
/// before `LargeJson<T>` buffers or parses a 20 MiB request body.
pub struct RateLimitedPasswordHeaders(pub crate::auth::Headers);

impl<S: Send + Sync> FromRequestParts<S> for RateLimitedPasswordHeaders {
    type Rejection = crate::Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let headers = crate::auth::Headers::from_request_parts(parts, state).await?;
        crate::ratelimit::check_limit_user_password(&headers.user.uuid).await?;
        Ok(Self(headers))
    }
}

/// A JSON request body or response, like Rocket's `Json` (capped at 1 MiB for incoming bodies).
pub struct Json<T>(pub T);

/// A large JSON request body (up to 20 MiB) for authenticated bulk vault operations (import and
/// key rotation).
pub struct LargeJson<T>(pub T);

impl<T> LargeJson<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T: DeserializeOwned, S: Send + Sync> FromRequestParts<S> for LargeJson<T> {
    type Rejection = crate::Error;

    fn from_request_parts(parts: &mut Parts, _state: &S) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        SendFuture::new(async move {
            let body = take_body(parts, LARGE_JSON_LIMIT).await?;
            match serde_json::from_slice(&body) {
                Ok(value) => Ok(LargeJson(value)),
                Err(e) => err_code!("Error parsing JSON", e.to_string(), StatusCode::UNPROCESSABLE_ENTITY.as_u16()),
            }
        })
    }
}

impl<T> Json<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for Json<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Serialize> Json<T> {
    fn with_status(self, status: StatusCode) -> Response {
        let mut response = self.into_response();
        *response.status_mut() = status;
        response
    }
}

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        match serde_json::to_vec(&self.0) {
            Ok(body) => ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
            Err(e) => crate::Error::from(e).into_response(),
        }
    }
}

impl<T: DeserializeOwned, S: Send + Sync> FromRequestParts<S> for Json<T> {
    type Rejection = crate::Error;

    fn from_request_parts(parts: &mut Parts, _state: &S) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        SendFuture::new(async move {
            let body = take_body(parts, JSON_LIMIT).await?;
            match serde_json::from_slice(&body) {
                Ok(value) => Ok(Json(value)),
                Err(e) => err_code!("Error parsing JSON", e.to_string(), StatusCode::UNPROCESSABLE_ENTITY.as_u16()),
            }
        })
    }
}

/// A form request body, like Rocket's `Form`. Field names are matched case-insensitively.
pub struct Form<T>(pub T);

impl<T> Form<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T: DeserializeOwned, S: Send + Sync> FromRequestParts<S> for Form<T> {
    type Rejection = crate::Error;

    fn from_request_parts(parts: &mut Parts, _state: &S) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        SendFuture::new(async move {
            let body = take_body(parts, FORM_LIMIT).await?;
            let fields: Vec<(String, String)> = match serde_urlencoded::from_bytes(&body) {
                Ok(fields) => fields,
                Err(e) => err!("Error parsing form", e.to_string()),
            };
            let fields: Vec<(String, String)> = fields.into_iter().map(|(k, v)| (k.to_lowercase(), v)).collect();
            let encoded = serde_urlencoded::to_string(&fields).unwrap_or_default();
            match serde_urlencoded::from_str(&encoded) {
                Ok(value) => Ok(Form(value)),
                Err(e) => err_code!("Error parsing form", e.to_string(), StatusCode::UNPROCESSABLE_ENTITY.as_u16()),
            }
        })
    }
}

/// Lets ID types be route parameters, like upstream's `UuidFromParam`: `cipher_id: CipherId`
/// reads the `{cipher_id}` path segment, which must be a UUID.
macro_rules! uuid_from_param {
    ($($id:ty => $name:literal),+ $(,)?) => {$(
        impl<S: Send + Sync> axum::extract::FromRequestParts<S> for $id {
            type Rejection = axum::response::Response;

            async fn from_request_parts(
                parts: &mut axum::http::request::Parts,
                state: &S,
            ) -> Result<Self, Self::Rejection> {
                use axum::response::IntoResponse;

                let params = axum::extract::RawPathParams::from_request_parts(parts, state)
                    .await
                    .map_err(IntoResponse::into_response)?;
                match params.iter().find(|(name, _)| *name == $name) {
                    Some((_, value)) if uuid::Uuid::parse_str(value).is_ok() => Ok(Self::from(value.to_owned())),
                    _ => Err(axum::http::StatusCode::NOT_FOUND.into_response()),
                }
            }
        }
    )+};
}

uuid_from_param! {
    crate::db::models::AuthRequestId => "auth_request_id",
    crate::db::models::CipherId => "cipher_id",
    crate::db::models::FolderId => "folder_id",
    crate::db::models::SendId => "send_id",
    crate::db::models::UserId => "user_id",
}

/// Lets arbitrary non-empty ID types be route parameters, like upstream's `IdFromParam`.
macro_rules! id_from_param {
    ($($id:ty => $name:literal),+ $(,)?) => {$(
        impl<S: Send + Sync> axum::extract::FromRequestParts<S> for $id {
            type Rejection = axum::response::Response;

            async fn from_request_parts(
                parts: &mut axum::http::request::Parts,
                state: &S,
            ) -> Result<Self, Self::Rejection> {
                use axum::response::IntoResponse;

                let params = axum::extract::RawPathParams::from_request_parts(parts, state)
                    .await
                    .map_err(IntoResponse::into_response)?;
                match params.iter().find(|(name, _)| *name == $name) {
                    Some((_, value))
                        if !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') =>
                    {
                        Ok(Self::from(value.to_owned()))
                    }
                    _ => Err(axum::http::StatusCode::NOT_FOUND.into_response()),
                }
            }
        }
    )+};
}

id_from_param! {
    crate::db::models::AttachmentId => "attachment_id",
    crate::db::models::DeviceId => "device_id",
    crate::db::models::SendFileId => "file_id",
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordOrOtpData {
    #[serde(alias = "MasterPasswordHash")]
    master_password_hash: Option<String>,
    otp: Option<String>,
}

impl PasswordOrOtpData {
    pub async fn validate(&self, user: &User, delete_if_valid: bool, conn: &DbConn) -> EmptyResult {
        crate::ratelimit::check_limit_user_password(&user.uuid).await?;
        match (self.master_password_hash.as_deref(), self.otp.as_deref()) {
            (Some(pw_hash), None) => {
                if !user.check_valid_password(pw_hash).await {
                    err!("Invalid password");
                }
            }
            (None, Some(otp)) => {
                core::two_factor::protected_actions::validate_protected_action_otp(
                    otp,
                    &user.uuid,
                    delete_if_valid,
                    conn,
                )
                .await?;
            }
            _ => err!("No validation provided"),
        }
        Ok(())
    }
}

// Fetch all valid Master Password Policies and merge them into one with all trues and largest numbers as one policy
// Organization policies are not ported yet, so there are none.
pub(crate) fn master_password_policy(_user: &User, _conn: &DbConn) -> Value {
    let mut mpp_json = json!({});

    // NOTE: Upstream still uses PascalCase here for `Object`!
    mpp_json["Object"] = json!("masterPasswordPolicy");
    mpp_json
}

// Identity responses use PascalCase keys like upstream, some clients (Android) only read those
fn identity_master_password_policy(user: &User, conn: &DbConn) -> Value {
    match master_password_policy(user, conn) {
        Value::Object(policy) => Value::Object(
            policy
                .into_iter()
                .map(|(mut key, value)| {
                    if let Some(first) = key.get_mut(..1) {
                        first.make_ascii_uppercase();
                    }
                    (key, value)
                })
                .collect(),
        ),
        policy => policy,
    }
}
